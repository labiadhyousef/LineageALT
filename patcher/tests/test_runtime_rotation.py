import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
ROTATION_SCRIPTS = (
    ROOT / "runtime" / "hl",
    ROOT / "runtime" / "prepare.sh",
    ROOT / "runtime" / "switch.sh",
    ROOT / "runtime" / "inner.sh",
)
NO_DELETE_SCRIPTS = (
    ROOT / "runtime" / "hl",
    ROOT / "runtime" / "switch.sh",
    ROOT / "runtime" / "inner.sh",
)


def rotation_helper(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    start = text.index("rotate_to_prev() {")
    end = text.index("\n}\n", start) + len("\n}")
    return text[start:end]


class RuntimeRotationTests(unittest.TestCase):
    def run_helper(self, source: Path, body: str, path: Path) -> subprocess.CompletedProcess:
        prefix = "ROTATE_SEQUENCE=0\n"
        if source.name in ("prepare.sh", "switch.sh"):
            prefix += "say() { :; }\n"
        script = prefix + rotation_helper(source) + "\n" + body
        return subprocess.run(
            ["/bin/sh", "-c", script, "rotation-test", str(path)],
            check=False,
            capture_output=True,
            text=True,
        )

    def test_absent_path_is_skipped_and_existing_file_is_rotated(self):
        for source in ROTATION_SCRIPTS:
            with self.subTest(script=source.name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "guest_boot.log"
                result = self.run_helper(
                    source,
                    'rotate_to_prev "$1" || exit 10\n'
                    'printf payload > "$1"\n'
                    'rotate_to_prev "$1" || exit 11\n'
                    '[ ! -e "$1" ] || exit 12\n',
                    path,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                backups = list(Path(tmp).glob("guest_boot.log.prev_*"))
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_text(), "payload")

    def test_suffix_collision_fails_without_moving_source(self):
        for source in ROTATION_SCRIPTS:
            with self.subTest(script=source.name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "guest_boot.log"
                seq = "-1" if source.name == "switch.sh" else ""
                result = self.run_helper(
                    source,
                    "date() { printf '20300101-000000'; }\n"
                    'printf source > "$1"\n'
                    f'printf prior > "$1.prev_20300101-000000{seq}_$$"\n'
                    'if rotate_to_prev "$1"; then exit 20; fi\n'
                    '[ "$(cat "$1")" = source ] || exit 21\n',
                    path,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.read_text(), "source")

    def test_repeated_rotations_get_distinct_names(self):
        source = ROOT / "runtime" / "switch.sh"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state"
            result = self.run_helper(
                source,
                'printf first > "$1"\n'
                'rotate_to_prev "$1" || exit 50\n'
                'printf second > "$1"\n'
                'rotate_to_prev "$1" || exit 51\n',
                path,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            backups = sorted(Path(tmp).glob("state.prev_*"))
            self.assertEqual(len(backups), 2)
            self.assertEqual({item.read_text() for item in backups}, {"first", "second"})

    def test_existing_directory_is_rotated_without_losing_contents(self):
        for source in ROTATION_SCRIPTS:
            with self.subTest(script=source.name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "guest_state"
                path.mkdir()
                (path / "owner").write_text("preserved")
                result = self.run_helper(source, 'rotate_to_prev "$1" || exit 40\n', path)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(path.exists())
                backups = list(Path(tmp).glob("guest_state.prev_*"))
                self.assertEqual(len(backups), 1)
                self.assertEqual((backups[0] / "owner").read_text(), "preserved")

    def test_prepare_can_quarantine_a_directory_outside_module_tree(self):
        source = ROOT / "runtime" / "prepare.sh"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "modules" / "sample"
            quarantine = root / "quarantine"
            path.mkdir(parents=True)
            (path / "module.prop").write_text("preserved")
            # Exercise the optional quarantine destination with two arguments.
            script = "say() { :; }\n" + rotation_helper(source) + '\nrotate_to_prev "$1" "$2"\n'
            result = subprocess.run(
                ["/bin/sh", "-c", script, "rotation-test", str(path), str(quarantine)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(path.exists())
            backups = list(quarantine.glob("sample.prev_*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual((backups[0] / "module.prop").read_text(), "preserved")

    def test_mv_failure_returns_error_without_losing_source(self):
        for source in ROTATION_SCRIPTS:
            with self.subTest(script=source.name), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "guest_boot.log"
                result = self.run_helper(
                    source,
                    "date() { printf '20300101-000000'; }\n"
                    "mv() { return 1; }\n"
                    'printf source > "$1"\n'
                    'if rotate_to_prev "$1"; then exit 30; fi\n'
                    '[ "$(cat "$1")" = source ] || exit 31\n',
                    path,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(path.read_text(), "source")

    def test_no_phone_delete_commands_remain_in_scoped_scripts(self):
        import re

        delete_cmd = re.compile(r"(?m)(?:^|[;&|()]\s*)\s*(?:(?:command|busybox)\s+)?(?:rm|rmdir)(?:\s|$)")
        for source in NO_DELETE_SCRIPTS:
            with self.subTest(script=source.name):
                matches = delete_cmd.findall(source.read_text(encoding="utf-8"))
                self.assertEqual([], matches, f"phone-side delete command remains in {source}")

    def test_inner_uses_config_gates_and_fails_closed_on_uncertain_socket_or_lock(self):
        text = (ROOT / "runtime" / "inner.sh").read_text(encoding="utf-8")
        self.assertIn('[ "$HL_GUEST_AUDIO" = "1" ]', text)
        self.assertIn('[ "$HL_GUEST_CAMERA" = "1" ]', text)
        self.assertIn('[ "$HL_GUEST_MEDIA" = "1" ]', text)
        self.assertIn("socket is still bound or ownership is uncertain", text)
        self.assertIn("helper owns its lock lifecycle", text)
        self.assertIn('ZYG_WORK="/data/system_de/0/.nz_${INNER_RUN_ID}"', text)

    def test_generated_app_storage_helper_rotates_state_and_checks_lock_owner(self):
        text = (ROOT / "runtime" / "prepare.sh").read_text(encoding="utf-8")
        helper = text.split("<<'ENSUREAPP'\n", 1)[1].split("\nENSUREAPP", 1)[0]
        self.assertIn('STATE_DIR="/data/local/tmp/honorlineage/app_storage_state"', helper)
        self.assertIn('owner_pid', helper)
        self.assertIn('owner_boot_id', helper)
        self.assertIn('rotate_path "$LOCK"', helper)
        self.assertNotRegex(helper, r"(?m)^\s*(?:rm|rmdir)(?:\s|$)")


if __name__ == "__main__":
    unittest.main()
