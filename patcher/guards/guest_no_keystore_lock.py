#!/usr/bin/env python3
"""Standalone mandatory guard blocking guest lock-state reports to host keystore2.

TrustManagerService.notifyKeystoreOfDeviceLockState(IZ)V calls
KeyStoreAuthorization.onDeviceLocked(I[JZ)I when locked=true. On a shared host
keystore2 daemon, that report can drop host user 0's unlocked-device-required
keys. Previously this hook only ran inside guest_local_lock.py, which skips
silently on Android 15 (no Duration-based VerifyCredentialResponse).

This guard keeps that protection mandatory and independent of optional guest
screen-lock support. It uses its own marker so guest_local_lock.py's partial-
application check stays clean on compatible builds.

Usage: guest_no_keystore_lock.py <apktool decoded services.jar dir>
"""
import os
import re
import sys
from pathlib import Path

MARK = "# OneOS: blocked by guest_no_keystore_lock.py"
TMS_REL = os.path.join("com", "android", "server", "trust", "TrustManagerService.smali")
METHOD_HDR = re.compile(r"^\.method private notifyKeystoreOfDeviceLockState\(IZ\)V$")


def find_one(root: Path, rel: str) -> Path:
    hits = [
        Path(d) / f
        for d, _, files in os.walk(root)
        for f in files
        if os.path.join(d, f).endswith(os.sep + rel)
    ]
    if len(hits) != 1:
        raise RuntimeError(f"expected exactly 1 {rel}, found {len(hits)}")
    return hits[0]


def guard_tms(text: str) -> str:
    if MARK in text:
        return text
    lines = text.splitlines()
    starts = [i for i, l in enumerate(lines) if METHOD_HDR.match(l)]
    if len(starts) != 1:
        raise RuntimeError(f"notifyKeystoreOfDeviceLockState(IZ)V found {len(starts)} times")
    s = starts[0]
    e = next((i for i in range(s + 1, len(lines)) if lines[i] == ".end method"), None)
    if e is None:
        raise RuntimeError("unterminated notifyKeystoreOfDeviceLockState(IZ)V")
    body = "\n".join(lines[s:e + 1])
    if (
        "Landroid/security/KeyStoreAuthorization;->onDeviceLocked(" not in body
        and not (
            "Landroid/security/authorization/IKeystoreAuthorization" in body
            and "->onDeviceLocked(" in body
        )
    ):
        raise RuntimeError("notifyKeystoreOfDeviceLockState does not match expected onDeviceLocked call")
    loc_i = next((i for i in range(s + 1, e) if re.fullmatch(r"\s*\.locals \d+", lines[i])), None)
    if loc_i is None:
        raise RuntimeError("no .locals directive in notifyKeystoreOfDeviceLockState")
    n_locals = int(lines[loc_i].split()[-1])
    if n_locals < 2:
        lines[loc_i] = "    .locals 2"
    ins = loc_i + 1
    while ins < e and (
        not lines[ins].strip()
        or lines[ins].lstrip().startswith((".param", ".end param", ".annotation"))
    ):
        if lines[ins].lstrip().startswith(".annotation"):
            ins += 1
            while ins < e and lines[ins].strip() != ".end annotation":
                ins += 1
        ins += 1
    hook = [
        f"    {MARK}",
        "    # Guest lock state must never trigger host keystore2 onDeviceLocked.",
        "    if-eqz p2, :oneos_ks_unlocked",
        '    const-string v0, "TrustManagerService"',
        '    const-string v1, "OneOS: guest lock-state report to host keystore2 blocked"',
        "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
        "    return-void",
        "    :oneos_ks_unlocked",
    ]
    lines[ins:ins] = hook
    return "\n".join(lines) + "\n"


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: guest_no_keystore_lock.py <smali-root>")
    root = Path(sys.argv[1])
    if not root.is_dir():
        raise SystemExit(f"FAIL CLOSED: not a directory: {root}")
    try:
        tms = find_one(root, TMS_REL)
        old = tms.read_text(encoding="utf-8")
        new = guard_tms(old)
        if new != old:
            tms.write_text(new, encoding="utf-8")
            print(f"guest_no_keystore_lock: guarded {tms.relative_to(root)}")
        else:
            print("guest_no_keystore_lock: already guarded")
    except RuntimeError as exc:
        raise SystemExit(f"FAIL CLOSED: guest_no_keystore_lock: {exc}")


if __name__ == "__main__":
    main()
