#!/usr/bin/env python3
"""Build guest SELinux context maps and patched libandroid_runtime.so from the GSI."""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
GSI_IMG = BASE / "gsi" / "system.raw"
WORK = BASE / "work" / "guest_selinux"
OUT = BASE / "out"
DEBUGFS = shutil.which("debugfs") or "/usr/sbin/debugfs"

OLD_SYSTEM_SERVER_DOMAIN = b"u:r:system_server:s0"
NEW_SYSTEM_SERVER_DOMAIN = b"u:r:hl_sys_srv:s0"

SERVICE_CONTEXTS = [
    ("plat_service_contexts", "plat_service_contexts_patched", "hl_system_service"),
    ("plat_hwservice_contexts", "plat_hwservice_contexts_patched", "hl_system_hwservice"),
    ("system_ext_service_contexts", "system_ext_service_contexts_patched", "hl_system_service"),
    ("system_ext_hwservice_contexts", "system_ext_hwservice_contexts_patched", "hl_system_hwservice"),
    ("product_service_contexts", "product_service_contexts_patched", "hl_system_service"),
    ("product_hwservice_contexts", "product_hwservice_contexts_patched", "hl_system_hwservice"),
]

SEAPP_CONTEXTS = [
    ("plat_seapp_contexts", "plat_seapp_contexts_patched"),
    ("system_ext_seapp_contexts", "system_ext_seapp_contexts_patched"),
    ("product_seapp_contexts", "product_seapp_contexts_patched"),
]


def run(cmd, capture=False):
    return subprocess.run(
        [str(c) for c in cmd],
        check=True,
        capture_output=capture,
        text=True,
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def gsi_layout():
    r = run([DEBUGFS, "-R", "ls -p /system", str(GSI_IMG)], capture=True)
    prefix = "/system/system" if "/system/" in r.stdout else "/system"
    return prefix


def dump_gsi_file(src: str, dst: Path):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    run([DEBUGFS, "-R", f'dump "{src}" "{dst}"', str(GSI_IMG)])
    if not dst.exists():
        raise RuntimeError(f"missing GSI file: {src}")


def rewrite_service_contexts(text: str, context: str) -> str:
    out = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            out.append(raw)
            continue
        body, sep, comment = stripped.partition("#")
        tokens = body.split()
        if len(tokens) != 2:
            raise ValueError(f"line {lineno}: expected '<name> <context>', got {raw!r}")
        name, old_context = tokens
        if not old_context.startswith("u:object_r:") or not old_context.endswith(":s0"):
            raise ValueError(f"line {lineno}: unexpected context {old_context!r}")
        line = f"{name} u:object_r:{context}:s0"
        if sep:
            line += f" #{comment}"
        out.append(line)
    return "\n".join(out) + ("\n" if out else "")


def rewrite_seapp_contexts(text: str) -> str:
    out = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            out.append(raw)
            continue
        tokens = stripped.split()
        domain_idx = None
        is_system_server = False
        is_isolated = False
        for i, tok in enumerate(tokens):
            if tok.startswith("domain="):
                if domain_idx is not None:
                    raise ValueError(f"line {lineno}: duplicate domain= token")
                domain_idx = i
            elif tok == "isSystemServer=true":
                is_system_server = True
            elif tok == "user=_isolated":
                is_isolated = True
        if domain_idx is None:
            raise ValueError(f"line {lineno}: missing domain= token in {raw!r}")
        if is_system_server:
            domain = "hl_sys_srv_start"
        elif is_isolated:
            domain = "hl_isolated_app"
        else:
            domain = "hl_app"
        tokens[domain_idx] = f"domain={domain}"
        out.append(" ".join(tokens))
    return "\n".join(out) + ("\n" if out else "")


def patch_libandroid_runtime(blob: bytes) -> bytes:
    positions = []
    start = 0
    while True:
        idx = blob.find(OLD_SYSTEM_SERVER_DOMAIN, start)
        if idx < 0:
            break
        positions.append(idx)
        start = idx + 1
    if len(positions) != 1:
        raise RuntimeError(
            f"expected exactly one {OLD_SYSTEM_SERVER_DOMAIN!r} in libandroid_runtime.so, found {len(positions)}"
        )
    idx = positions[0]
    end = idx + len(OLD_SYSTEM_SERVER_DOMAIN)
    if blob[end:end + 1] != b"\x00":
        raise RuntimeError("system_server domain string is not NUL-terminated in libandroid_runtime.so")
    if len(NEW_SYSTEM_SERVER_DOMAIN) > len(OLD_SYSTEM_SERVER_DOMAIN):
        raise RuntimeError("replacement domain string is longer than the original")
    padded = NEW_SYSTEM_SERVER_DOMAIN.ljust(len(OLD_SYSTEM_SERVER_DOMAIN), b"\x00")
    patched = blob[:idx] + padded + blob[end:]
    if patched.count(OLD_SYSTEM_SERVER_DOMAIN) != 0:
        raise RuntimeError("old system_server domain string survived patching")
    if patched.count(NEW_SYSTEM_SERVER_DOMAIN) != 1:
        raise RuntimeError("patched system_server domain string count is not one")
    if patched[idx + len(OLD_SYSTEM_SERVER_DOMAIN):idx + len(OLD_SYSTEM_SERVER_DOMAIN) + 1] != b"\x00":
        raise RuntimeError("patched system_server domain string is not NUL-terminated")
    return patched


def main() -> int:
    if not GSI_IMG.exists():
        print(f"ERROR: missing GSI image {GSI_IMG}", file=sys.stderr)
        return 1
    if not Path(DEBUGFS).exists() and not shutil.which(DEBUGFS):
        print("ERROR: debugfs not found", file=sys.stderr)
        return 1
    OUT.mkdir(parents=True, exist_ok=True)
    WORK.mkdir(parents=True, exist_ok=True)
    prefix = gsi_layout()
    print(f"[guest-selinux] GSI layout prefix={prefix}")

    src_paths = {
        "plat_service_contexts": f"{prefix}/etc/selinux/plat_service_contexts",
        "plat_hwservice_contexts": f"{prefix}/etc/selinux/plat_hwservice_contexts",
        "plat_seapp_contexts": f"{prefix}/etc/selinux/plat_seapp_contexts",
        "system_ext_service_contexts": "/system/system_ext/etc/selinux/system_ext_service_contexts",
        "system_ext_hwservice_contexts": "/system/system_ext/etc/selinux/system_ext_hwservice_contexts",
        "system_ext_seapp_contexts": "/system/system_ext/etc/selinux/system_ext_seapp_contexts",
        "product_service_contexts": "/system/product/etc/selinux/product_service_contexts",
        "product_hwservice_contexts": "/system/product/etc/selinux/product_hwservice_contexts",
        "product_seapp_contexts": "/system/product/etc/selinux/product_seapp_contexts",
        "libandroid_runtime.so": f"{prefix}/lib64/libandroid_runtime.so",
    }

    extracted = WORK / "orig"
    for name, gsi_path in src_paths.items():
        dst = extracted / name
        dump_gsi_file(gsi_path, dst)
        if name == "libandroid_runtime.so" and dst.stat().st_size == 0:
            raise RuntimeError(f"empty libandroid_runtime.so extracted from {gsi_path}")

    for gsi_name, out_name, context in SERVICE_CONTEXTS:
        src = extracted / gsi_name
        text = src.read_text(encoding="utf-8")
        patched_text = rewrite_service_contexts(text, context)
        dst = OUT / out_name
        dst.write_text(patched_text, encoding="utf-8")
        print(f"  wrote {out_name} ({len(patched_text.splitlines())} lines -> {context})")

    for gsi_name, out_name in SEAPP_CONTEXTS:
        src = extracted / gsi_name
        text = src.read_text(encoding="utf-8")
        patched_text = rewrite_seapp_contexts(text)
        dst = OUT / out_name
        dst.write_text(patched_text, encoding="utf-8")
        print(f"  wrote {out_name} ({len(patched_text.splitlines())} lines)")

    original = (extracted / "libandroid_runtime.so").read_bytes()
    patched = patch_libandroid_runtime(original)
    dst = OUT / "libandroid_runtime_patched.so"
    dst.write_bytes(patched)
    print(
        f"  wrote libandroid_runtime_patched.so "
        f"({sha256_file(extracted / 'libandroid_runtime.so')[:12]} -> {sha256_file(dst)[:12]})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
