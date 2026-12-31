#!/usr/bin/env python3
"""Positive and negative PC-only tests for the A15/A16 vold patch logic."""
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "patcher"))

import build_overlays  # noqa: E402

VOLD_STR_OFF = 0x405
A16_TBZ_OFF = 0x100


def make_elf64_aarch64(size: int = 0x1000) -> bytearray:
    data = bytearray(size)
    data[0:4] = b"\x7fELF"
    data[4] = 2  # ELFCLASS64
    data[5] = 1  # little-endian
    data[6] = 1  # EV_CURRENT
    struct.pack_into("<H", data, 16, 2)  # ET_EXEC
    struct.pack_into("<H", data, 18, 183)  # EM_AARCH64
    struct.pack_into("<I", data, 20, 1)
    struct.pack_into("<Q", data, 32, 64)  # e_phoff
    struct.pack_into("<H", data, 52, 64)  # e_ehsize
    struct.pack_into("<H", data, 54, 56)  # e_phentsize
    struct.pack_into("<H", data, 56, 1)  # e_phnum
    struct.pack_into("<I", data, 64, 1)  # PT_LOAD
    struct.pack_into("<I", data, 68, 5)  # PF_R | PF_X
    struct.pack_into("<Q", data, 72, 0)  # p_offset
    struct.pack_into("<Q", data, 80, 0)  # p_vaddr
    struct.pack_into("<Q", data, 88, 0)  # p_paddr
    struct.pack_into("<Q", data, 96, size)  # p_filesz
    struct.pack_into("<Q", data, 104, size)  # p_memsz
    struct.pack_into("<Q", data, 112, 0x1000)  # p_align
    return data


def make_vold_bytes(api: str, vold_str: bytes = b"\x00vold\x00") -> bytes:
    data = make_elf64_aarch64()
    data[VOLD_STR_OFF:VOLD_STR_OFF + 6] = vold_str
    if api == "36":
        data[A16_TBZ_OFF:A16_TBZ_OFF + 4] = bytes.fromhex("b3060036")
    return bytes(data)


def a15_disasm(str_vaddr: int, *, dm_calls: int = 1, refs: int = 1,
               include_string16: bool = True, include_blr: bool = True) -> str:
    page = str_vaddr & ~0xFFF
    lo = str_vaddr - page
    lines = [
        "0000000000000100 <main>:",
        "     100: d503201f \tnop",
    ]
    for k in range(dm_calls):
        addr = 0x104 + k * 4
        lines.append(
            f"     {addr:x}: 94000000 \tbl\t0xe7640 <_ZN7android21defaultServiceManagerEv@plt>"
        )
    for k in range(refs):
        base = 0x140 + k * 0x40
        lines.append(f"     {base:x}: 90000001 \tadrp\tx1, 0x{page:x}")
        lines.append(f"     {base + 4:x}: 91000021 \tadd\tx1, x1, #0x{lo:x}")
        if include_string16:
            lines.append(
                f"     {base + 8:x}: 94000000 \tbl\t0xe7480 <_ZN7android8String16C1EPKc@plt>"
            )
            if include_blr:
                lines.append(f"     {base + 12:x}: 94000000 \tblr\tx8")
    lines.append("     900: d65f03c0 \tret")
    return "\n".join(lines) + "\n"


def a16_disasm(*, include_fn: bool = True, include_tbz: bool = True) -> str:
    if not include_fn:
        return ""
    body = ""
    if include_tbz:
        body = (
            f"     {A16_TBZ_OFF:x}: 360006b3 \ttbz\tw19, #0x0, 0x1d4\n"
        )
    return (
        "00000000000000f0 <android::vold::VendorVoldNativeService::try_start()>:\n"
        + body
        + "\n"
    )


def write_orig(root: Path, vold: bytes, inc: bytes = b"abc\x00vold\x00xyz") -> None:
    root.mkdir(parents=True, exist_ok=True)
    (root / "vold").write_bytes(vold)
    (root / "service.incremental.so").write_bytes(inc)


class VoldPatchTest(unittest.TestCase):
    def test_a15_renames_vold_to_gvld_without_a16_patch(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            original = make_vold_bytes("35")
            expected = bytearray(original)
            expected[VOLD_STR_OFF:VOLD_STR_OFF + 6] = b"\x00gvld\x00"
            write_orig(orig, original)

            build_overlays.patch_vold_to_gvld(
                android_api="35",
                orig_dir=orig,
                out_dir=out,
                disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1),
            )

            patched = (out / "vold_patched").read_bytes()
            self.assertEqual(patched, bytes(expected))
            self.assertNotIn(b"\x00vold\x00", patched)
            self.assertEqual((out / "vold_patched").stat().st_mode & 0o111, 0o111)
            inc_patched = (out / "service.incremental_patched.so").read_bytes()
            self.assertEqual(inc_patched, b"abc\x00gvld\x00xyz")
            self.assertFalse((out / "vold_patched.tmp").exists())
            self.assertFalse((out / "service.incremental_patched.so.tmp").exists())

    def test_a15_fails_when_registration_missing_or_ambiguous(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35"))
            with self.assertRaisesRegex(RuntimeError, "no standard Vold registration reference"):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1, refs=0),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35"))
            with self.assertRaisesRegex(RuntimeError, "expected exactly 1 standard Vold registration reference"):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1, refs=2),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35"))
            with self.assertRaisesRegex(RuntimeError, "String16"):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(
                        VOLD_STR_OFF + 1, include_string16=False
                    ),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            data = make_elf64_aarch64()
            data[0x100:0x106] = b"\x00vold\x00"
            data[0x200:0x206] = b"\x00vold\x00"
            write_orig(orig, bytes(data))
            with self.assertRaisesRegex(RuntimeError, "found vold=2"):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(0x101),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

    def test_a15_fails_if_vendor_marker_present(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            data = bytearray(make_vold_bytes("35"))
            marker = b"android.system.vold.IVold/default\x00"
            data[0x800:0x800 + len(marker)] = marker
            write_orig(orig, bytes(data))
            with self.assertRaisesRegex(RuntimeError, "unexpected Android 16 vendor vold marker"):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

    def test_a16_applies_try_start_patch(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            original = make_vold_bytes("36")
            expected = bytearray(original)
            expected[VOLD_STR_OFF:VOLD_STR_OFF + 6] = b"\x00gvld\x00"
            expected[A16_TBZ_OFF:A16_TBZ_OFF + 4] = bytes.fromhex("35000014")
            write_orig(orig, original)

            build_overlays.patch_vold_to_gvld(
                android_api="36", orig_dir=orig, out_dir=out,
                disassemble=lambda _p: a16_disasm(),
            )

            patched = (out / "vold_patched").read_bytes()
            self.assertEqual(patched, bytes(expected))
            self.assertEqual(patched[VOLD_STR_OFF:VOLD_STR_OFF + 6], b"\x00gvld\x00")
            self.assertEqual(patched[A16_TBZ_OFF:A16_TBZ_OFF + 4], bytes.fromhex("35000014"))
            self.assertEqual(
                (out / "service.incremental_patched.so").read_bytes(),
                b"abc\x00gvld\x00xyz",
            )

    def test_a16_fails_when_pattern_missing_or_ambiguous(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            data = bytearray(make_vold_bytes("35"))
            write_orig(orig, bytes(data))
            with self.assertRaisesRegex(RuntimeError, "pattern hits=0"):
                build_overlays.patch_vold_to_gvld(
                    android_api="36", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a16_disasm(include_fn=False),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            data = bytearray(make_vold_bytes("36"))
            data[A16_TBZ_OFF + 4:A16_TBZ_OFF + 8] = bytes.fromhex("b3060036")
            write_orig(orig, bytes(data))
            with self.assertRaisesRegex(RuntimeError, "pattern hits=2"):
                build_overlays.patch_vold_to_gvld(
                    android_api="36", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a16_disasm(include_fn=False),
                )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

    def test_unknown_api_fails_closed(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35"))
            for api in ("34", "37", "35.0", ""):
                with self.assertRaisesRegex(RuntimeError, "Unsupported ANDROID_API"):
                    build_overlays.patch_vold_to_gvld(
                        android_api=api, orig_dir=orig, out_dir=out,
                        disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1),
                    )
            self.assertEqual(list(out.iterdir()) if out.exists() else [], [])

    def test_repeated_patching_produces_identical_output(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35"))
            kwargs = dict(
                android_api="35", orig_dir=orig, out_dir=out,
                disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1),
            )
            build_overlays.patch_vold_to_gvld(**kwargs)
            first_vold = (out / "vold_patched").read_bytes()
            first_inc = (out / "service.incremental_patched.so").read_bytes()
            build_overlays.patch_vold_to_gvld(**kwargs)
            self.assertEqual((out / "vold_patched").read_bytes(), first_vold)
            self.assertEqual(
                (out / "service.incremental_patched.so").read_bytes(), first_inc
            )
            self.assertEqual(first_vold[VOLD_STR_OFF:VOLD_STR_OFF + 6], b"\x00gvld\x00")

        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("36"))
            kwargs = dict(
                android_api="36", orig_dir=orig, out_dir=out,
                disassemble=lambda _p: a16_disasm(),
            )
            build_overlays.patch_vold_to_gvld(**kwargs)
            first_vold = (out / "vold_patched").read_bytes()
            build_overlays.patch_vold_to_gvld(**kwargs)
            self.assertEqual((out / "vold_patched").read_bytes(), first_vold)
            self.assertEqual(first_vold[A16_TBZ_OFF:A16_TBZ_OFF + 4], bytes.fromhex("35000014"))

    def test_a15_already_patched_vold_is_idempotent(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            write_orig(orig, make_vold_bytes("35", vold_str=b"\x00gvld\x00"))
            build_overlays.patch_vold_to_gvld(
                android_api="35", orig_dir=orig, out_dir=out,
                disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1),
            )
            patched = (out / "vold_patched").read_bytes()
            self.assertEqual(patched[VOLD_STR_OFF:VOLD_STR_OFF + 6], b"\x00gvld\x00")
            self.assertNotIn(b"\x00vold\x00", patched)

    def test_failed_validation_leaves_no_partial_output(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            orig, out = root / "orig", root / "out"
            out.mkdir()
            write_orig(orig, make_vold_bytes("35"))
            with self.assertRaises(RuntimeError):
                build_overlays.patch_vold_to_gvld(
                    android_api="35", orig_dir=orig, out_dir=out,
                    disassemble=lambda _p: a15_disasm(VOLD_STR_OFF + 1, refs=0),
                )
            self.assertFalse((out / "vold_patched").exists())
            self.assertFalse((out / "service.incremental_patched.so").exists())
            self.assertEqual(list(out.iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
