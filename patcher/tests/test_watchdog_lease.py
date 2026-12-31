import os
import re
import shlex
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
HL_WD = ROOT / "native" / "hl_wd.c"
HEARTBEAT = ROOT / "native" / "hl_guest_heartbeat.c"


class WatchdogLeaseTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = os.environ.get("CC") or "gcc"
        try:
            cls.tmp = tempfile.TemporaryDirectory(dir="/tmp/opencode")
        except OSError:
            cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.wd_bin = cls.dir / "hl_wd"
        cls.hb_bin = cls.dir / "hl_guest_heartbeat"
        for src, out in ((HL_WD, cls.wd_bin), (HEARTBEAT, cls.hb_bin)):
            subprocess.run(
                [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(out), str(src)],
                check=True, capture_output=True, text=True,
            )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(dir=self.dir, prefix="case."))
        self.lease = self.work / "lease"
        self.hb_file = self.work / "hb"
        self.fail_file = self.work / "failure"
        self.recovered = self.work / "recovered"
        self.status = self.work / "status"
        self.feeds = self.work / "feeds"
        self.logs = self.work / "wd.log"

    def _write(self, name, content=""):
        p = self.work / name
        p.write_text(content)
        return p

    def _start_hb(self, interval_ms=200):
        p = subprocess.Popen(
            [str(self.hb_bin), "--heartbeat-file", str(self.hb_file),
             "--parent-pid", "0", "--interval-ms", str(interval_ms)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 3
        while time.time() < deadline:
            if self.hb_file.exists():
                return p
            time.sleep(0.02)
        p.terminate()
        self.fail("heartbeat helper did not create the heartbeat file")
        return p

    def _stop_hb(self, p):
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()

    def _start_wd(self, feed_cmd, *, start_deadline=5000, max_hb_age=2000,
                  retries=2, interval=200, extra=None, recover_cmd=None):
        self.lease.write_text("active\n")
        cmd = [
            str(self.wd_bin),
            "--feed-cmd", feed_cmd,
            "--heartbeat-file", str(self.hb_file),
            "--lease-file", str(self.lease),
            "--failure-file", str(self.fail_file),
            "--status-file", str(self.status),
            "--recover-cmd", recover_cmd or f"touch {self.recovered}",
            "--feed-interval-ms", str(interval),
            "--start-deadline-ms", str(start_deadline),
            "--max-heartbeat-age-ms", str(max_hb_age),
            "--feed-fail-retries", str(retries),
        ]
        if extra:
            cmd.extend(extra)
        log = open(self.logs, "ab")
        p = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        self._logs_fp = log
        self.addCleanup(log.close)
        return p

    def _wait(self, predicate, timeout=6.0, msg="timeout"):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.05)
        self.fail(f"{msg}: log={self.logs.read_text(errors='replace')[-2000:] if self.logs.exists() else ''}")
        return False

    def _feeds(self):
        return len(self.feeds.read_text().splitlines()) if self.feeds.exists() else 0

    def _dead_pid(self):
        proc = subprocess.Popen(["/bin/true"])
        proc.wait()
        return proc.pid

    def _run_prepare_watchdog_state(self, stage, backup, reset="0"):
        text = (ROOT / "runtime" / "switch.sh").read_text(encoding="utf-8")

        def extract(name):
            start = text.index(f"{name}() {{")
            end = text.index("\n}\n", start) + len("\n}")
            return text[start:end]

        log = self.work / "prepare_watchdog_state.log"
        script = (
            "ROTATE_SEQUENCE=0\n"
            f"say() {{ printf '%s\\n' \"$*\" >> {shlex.quote(str(log))}; }}\n"
            f"STAGE={shlex.quote(str(stage))}\n"
            f"BACKUP={shlex.quote(str(backup))}\n"
            'WD_ACTIVE_FILE="$BACKUP/watchdog_active"\n'
            'WD_PID_FILE="$BACKUP/watchdog.pid"\n'
            'WD_BOOT_FILE="$BACKUP/watchdog_boot_id"\n'
            'WD_FAILURE_FILE="$BACKUP/watchdog_failure"\n'
            'WD_HEARTBEAT_FILE="$STAGE/data/local/tmp/honorlineage/guest_heartbeat"\n'
            f"HL_WD_RESET_FAILURE={shlex.quote(reset)}\n"
            + extract("rotate_to_prev") + "\n"
            + extract("prepare_watchdog_state") + "\n"
            "prepare_watchdog_state\n"
        )
        result = subprocess.run(
            ["/bin/sh", "-c", script], capture_output=True, text=True, timeout=5,
        )
        return result, log

    def _state_paths(self, stage, backup):
        hb = stage / "data/local/tmp/honorlineage/guest_heartbeat"
        hb.parent.mkdir(parents=True, exist_ok=True)
        backup.mkdir(parents=True, exist_ok=True)
        return hb, {
            "watchdog_active": backup / "watchdog_active",
            "watchdog.pid": backup / "watchdog.pid",
            "watchdog_boot_id": backup / "watchdog_boot_id",
            "watchdog_failure": backup / "watchdog_failure",
            "guest_heartbeat": hb,
        }

    def test_prepare_watchdog_state_rotates_stale_heartbeat_without_markers(self):
        stage = self.work / "stage_hb_only"
        backup = self.work / "backup_hb_only"
        hb, _ = self._state_paths(stage, backup)
        hb.write_text("1798630016314 16046")
        prior = hb.parent / "guest_heartbeat.prev_keep"
        prior.write_text("prior heartbeat")
        crash = backup / "crash_logcat_tail_sentinel.log"
        crash.write_text("keep crash log")
        result, log = self._run_prepare_watchdog_state(stage, backup)
        self.assertEqual(result.returncode, 0,
                         result.stderr + (log.read_text() if log.exists() else ""))
        self.assertFalse(hb.exists())
        rotated = [p for p in hb.parent.glob("guest_heartbeat.prev_*") if p != prior]
        self.assertEqual(len(rotated), 1)
        self.assertEqual(rotated[0].read_text(), "1798630016314 16046")
        self.assertEqual(prior.read_text(), "prior heartbeat")
        self.assertEqual(crash.read_text(), "keep crash log")

    def test_prepare_watchdog_state_rotates_heartbeat_with_stale_markers(self):
        stage = self.work / "stage_hb_stale"
        backup = self.work / "backup_hb_stale"
        hb, paths = self._state_paths(stage, backup)
        contents = {
            "watchdog_active": "",
            "watchdog.pid": f"{self._dead_pid()}\n",
            "watchdog_boot_id": "00000000-0000-0000-0000-000000000000\n",
            "watchdog_failure": "reason=guest heartbeat stale time=1\n",
            "guest_heartbeat": "stale heartbeat\n",
        }
        for name, content in contents.items():
            paths[name].write_text(content)
        kept_prev = backup / "watchdog_failure.prev_keep"
        kept_prev.write_text("prior failure archive")
        crash = backup / "crash_logcat_tail_sentinel.log"
        crash.write_text("keep crash log")
        result, log = self._run_prepare_watchdog_state(stage, backup, reset="1")
        self.assertEqual(result.returncode, 0,
                         result.stderr + (log.read_text() if log.exists() else ""))
        for name, path in paths.items():
            self.assertFalse(path.exists(), f"{name} was not rotated")
            rotated = [
                p for p in path.parent.glob(path.name + ".prev_*")
                if p != kept_prev and not p.name.endswith(".prev_keep")
            ]
            self.assertEqual(len(rotated), 1, f"missing archive for {name}")
            self.assertEqual(rotated[0].read_text(), contents[name])
        self.assertEqual(kept_prev.read_text(), "prior failure archive")
        self.assertEqual(crash.read_text(), "keep crash log")

    def test_prepare_watchdog_state_blocks_failure_without_reset(self):
        stage = self.work / "stage_fail_gate"
        backup = self.work / "backup_fail_gate"
        hb, paths = self._state_paths(stage, backup)
        paths["watchdog_failure"].write_text("reason=old\n")
        hb.write_text("stale heartbeat\n")
        result, log = self._run_prepare_watchdog_state(stage, backup)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(paths["watchdog_failure"].read_text(), "reason=old\n")
        self.assertEqual(hb.read_text(), "stale heartbeat\n")
        self.assertIn("watchdog failure marker exists; preserving it", log.read_text())

    def test_prepare_watchdog_state_refuses_boot_marker_without_pid(self):
        # Retry18 left watchdog_boot_id with no watchdog.pid. Current behavior
        # fails closed and preserves the stale heartbeat for explicit handling.
        stage = self.work / "stage_boot_no_pid"
        backup = self.work / "backup_boot_no_pid"
        hb, paths = self._state_paths(stage, backup)
        paths["watchdog_boot_id"].write_text("old-boot-id\n")
        hb.write_text("stale heartbeat\n")
        result, log = self._run_prepare_watchdog_state(stage, backup, reset="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(paths["watchdog_boot_id"].read_text(), "old-boot-id\n")
        self.assertEqual(hb.read_text(), "stale heartbeat\n")
        self.assertIn("watchdog owner is uncertain; preserving state", log.read_text())

    def test_prepare_watchdog_state_preserves_heartbeat_when_watchdog_live(self):
        stage = self.work / "stage_wd_live"
        backup = self.work / "backup_wd_live"
        hb, paths = self._state_paths(stage, backup)
        live = subprocess.Popen(["/bin/sleep", "30"])
        try:
            paths["watchdog_active"].write_text("")
            paths["watchdog.pid"].write_text(f"{live.pid}\n")
            paths["watchdog_boot_id"].write_text(
                Path("/proc/sys/kernel/random/boot_id").read_text()
            )
            hb.write_text("stale heartbeat\n")
            result, log = self._run_prepare_watchdog_state(stage, backup)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(hb.read_text(), "stale heartbeat\n")
            self.assertTrue(paths["watchdog.pid"].exists())
            self.assertIn("is still live; preserving state", log.read_text())
        finally:
            live.terminate()
            live.wait(timeout=2)

    def test_prepare_watchdog_state_rejects_symlink_heartbeat(self):
        stage = self.work / "stage_hb_link"
        backup = self.work / "backup_hb_link"
        hb, _ = self._state_paths(stage, backup)
        target = self.work / "heartbeat_target"
        target.write_text("target")
        hb.symlink_to(target)
        result, log = self._run_prepare_watchdog_state(stage, backup)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(hb.is_symlink())
        self.assertEqual(target.read_text(), "target")
        self.assertIn("guest heartbeat path has uncertain type", log.read_text())

    def test_feeds_and_clean_revoke(self):
        hb = self._start_hb()
        try:
            wd = self._start_wd(f"echo feed >> {self.feeds}")
            self._wait(lambda: self._feeds() >= 3, msg="feeder did not run")
            self.lease.unlink()
            self.assertEqual(wd.wait(timeout=5), 0)
            self.assertFalse(self.fail_file.exists(), "clean revoke must not recover")
            self.assertFalse(self.recovered.exists(), "clean revoke must not run recovery")
            feeds = self._feeds()
            time.sleep(0.4)
            self.assertEqual(self._feeds(), feeds, "feeder kept feeding after revoke")
        finally:
            self._stop_hb(hb)

    def test_stale_heartbeat_recovers_once(self):
        hb = self._start_hb()
        try:
            wd = self._start_wd(f"echo feed >> {self.feeds}", max_hb_age=1200)
            self._wait(lambda: self._feeds() >= 2, msg="feeder did not run")
            self._stop_hb(hb)
            self._wait(lambda: self.fail_file.exists(), msg="no failure marker after stale heartbeat")
            self.assertTrue(lambda: self.recovered.exists(), msg="recovery command did not run")
            self.assertNotEqual(wd.wait(timeout=5), 0)
            recovered_mtime = self.recovered.stat().st_mtime_ns
            time.sleep(0.3)
            # A second supervisor must refuse to start and must not recover again.
            wd2 = self._start_wd(f"echo feed >> {self.feeds}", max_hb_age=1200)
            self.assertEqual(wd2.wait(timeout=5), 3)
            self.assertEqual(self.recovered.stat().st_mtime_ns, recovered_mtime,
                             "second supervisor ran recovery again")
        finally:
            self._stop_hb(hb)

    def test_feed_failure_recovers(self):
        hb = self._start_hb()
        try:
            wd = self._start_wd("false", retries=2)
            self._wait(lambda: self.fail_file.exists(), msg="no failure marker after feed failure")
            self._wait(lambda: self.recovered.exists(), msg="recovery did not run")
            self.assertNotEqual(wd.wait(timeout=5), 0)
        finally:
            self._stop_hb(hb)

    def test_start_deadline_without_heartbeat(self):
        self.lease.write_text("active\n")
        cmd = [
            str(self.wd_bin), "--feed-cmd", "true",
            "--heartbeat-file", str(self.hb_file),
            "--lease-file", str(self.lease),
            "--failure-file", str(self.fail_file),
            "--status-file", str(self.status),
            "--recover-cmd", f"touch {self.recovered}",
            "--feed-interval-ms", "200",
            "--start-deadline-ms", "800",
            "--max-heartbeat-age-ms", "500",
        ]
        log = open(self.logs, "ab")
        wd = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        self._logs_fp = log
        self.addCleanup(log.close)
        self._wait(lambda: self.recovered.exists(), msg="no recovery without heartbeat")
        self.assertNotEqual(wd.wait(timeout=5), 0)

    def test_missing_lease_refuses(self):
        cmd = [
            str(self.wd_bin), "--feed-cmd", "true",
            "--heartbeat-file", str(self.hb_file),
            "--lease-file", str(self.work / "absent_lease"),
            "--failure-file", str(self.fail_file),
            "--recover-cmd", f"touch {self.recovered}",
        ]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode, 2)
        self.assertIn("missing", p.stderr.lower())
        self.assertFalse(self.recovered.exists())

    def test_failure_marker_refuses_restart(self):
        self.fail_file.write_text("reason=old\n")
        self.lease.write_text("active\n")
        cmd = [
            str(self.wd_bin), "--feed-cmd", "true",
            "--heartbeat-file", str(self.hb_file),
            "--lease-file", str(self.lease),
            "--failure-file", str(self.fail_file),
            "--recover-cmd", f"touch {self.recovered}",
        ]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        self.assertEqual(p.returncode, 3)
        self.assertFalse(self.recovered.exists())

    def test_heartbeat_helper_exits_when_parent_dies(self):
        parent = self._write("parent.sh", f"#!/bin/sh\n"
                            f"'{self.hb_bin}' --heartbeat-file '{self.hb_file}' --parent-pid $$ --interval-ms 200 &\n"
                            f"echo $! > '{self.work}/hbpid'\n"
                            f"sleep 1\nexit 0\n")
        parent.chmod(0o755)
        p = subprocess.Popen(["/bin/sh", str(parent)])
        try:
            pidfile = self.work / "hbpid"
            self._wait(lambda: pidfile.exists(), msg="helper pid file missing")
            pid = int(pidfile.read_text().strip())
            self.assertEqual(p.wait(timeout=5), 0)
            deadline = time.time() + 4
            while time.time() < deadline and Path(f"/proc/{pid}").exists():
                time.sleep(0.05)
            self.assertFalse(Path(f"/proc/{pid}").exists(),
                             "heartbeat helper outlived its parent")
        finally:
            if p.poll() is None:
                p.kill()

    def test_recovery_timeout_kills_entire_process_group(self):
        hb = self._start_hb()
        try:
            child_pid_file = self.work / "recover_child.pid"
            recover = self._write(
                "recover.sh",
                "#!/bin/sh\n"
                "sleep 30 &\n"
                f"echo $! > '{child_pid_file}'\n"
                "wait\n",
            )
            recover.chmod(0o755)
            wd = self._start_wd(
                f"echo feed >> {self.feeds}",
                max_hb_age=1200,
                recover_cmd=str(recover),
                extra=["--recover-timeout-ms", "500"],
            )
            self._wait(lambda: self._feeds() >= 2, msg="feeder did not run")
            self._stop_hb(hb)
            self._wait(lambda: self.fail_file.exists(), msg="no failure marker")
            self._wait(
                lambda: child_pid_file.exists() and child_pid_file.read_text().strip(),
                msg="recovery command did not start its child",
            )
            child = int(child_pid_file.read_text().strip())
            started = time.time()
            self.assertNotEqual(wd.wait(timeout=5), 0)
            self.assertLess(time.time() - started, 4.0,
                            "recovery timeout did not bound the recovery command")
            deadline = time.time() + 2.0
            while time.time() < deadline and Path(f"/proc/{child}").exists():
                time.sleep(0.05)
            self.assertFalse(Path(f"/proc/{child}").exists(),
                             "recovery descendant survived process-group timeout kill")
        finally:
            self._stop_hb(hb)

    def test_recover_script_default_timeout_is_strictly_under_60s(self):
        stage = self.work / "stage_default"
        (stage / "runtime").mkdir(parents=True)
        (stage / "runtime" / "return.sh").write_text("#!/bin/sh\nexit 0\n")
        args_file = stage / "timeout_args"
        fake_timeout = stage / "fake_timeout"
        fake_timeout.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > '{args_file}'\n"
            "exit 1\n"
        )
        fake_timeout.chmod(0o755)
        for requested, expected in ((None, 45), ("120", 50)):
            env = os.environ.copy()
            env.update({
                "HL_STAGE": str(stage),
                "HL_WD_TIMEOUT_BIN": str(fake_timeout),
                "HL_WD_REBOOT_BIN": "true",
            })
            if requested is not None:
                env["HL_WD_RETURN_TIMEOUT"] = requested
            p = subprocess.run(
                ["/bin/sh", str(ROOT / "runtime/hl_wd_recover.sh")],
                env=env, capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            args = args_file.read_text().splitlines()
            self.assertEqual(args[:3], ["-k", "5", str(expected)])
            self.assertEqual(args[-1], str(stage / "runtime" / "return.sh"))
            log = (stage / "watchdog_recover.log").read_text()
            self.assertIn(f"return timeout {expected}s", log)
            args_file.unlink()

    def test_recover_script_skips_reboot_when_return_succeeds(self):
        stage = self.work / "stage_ok"
        (stage / "runtime").mkdir(parents=True)
        (stage / "runtime" / "return.sh").write_text("#!/bin/sh\nexit 0\n")
        args_file = stage / "timeout_args"
        fake_timeout = stage / "fake_timeout"
        fake_timeout.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$@\" > '{args_file}'\n"
            "exit 0\n"
        )
        fake_timeout.chmod(0o755)
        reboot_marker = stage / "rebooted"
        reboot = stage / "fake_reboot"
        reboot.write_text(f"#!/bin/sh\ntouch '{reboot_marker}'\n")
        reboot.chmod(0o755)
        env = os.environ.copy()
        env.update({
            "HL_STAGE": str(stage),
            "HL_WD_TIMEOUT_BIN": str(fake_timeout),
            "HL_WD_SH_BIN": "/bin/sh",
            "HL_WD_REBOOT_BIN": str(reboot),
        })
        p = subprocess.run(
            ["/bin/sh", str(ROOT / "runtime/hl_wd_recover.sh")],
            env=env, capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(reboot_marker.exists())
        self.assertEqual(args_file.read_text().splitlines()[:3], ["-k", "5", "45"])
        log = (stage / "watchdog_recover.log").read_text()
        self.assertIn("hl_wd recovery: return ok", log)

    def test_return_wd_lease_stop_removes_only_active_and_pid(self):
        text = (ROOT / "runtime" / "return.sh").read_text(encoding="utf-8")
        start = text.index("wd_lease_stop() {")
        end = text.index("\n}\n", start) + len("\n}\n")
        backup = self.work / "return_backup"
        backup.mkdir()
        files = {
            "watchdog_active": "",
            "watchdog.pid": f"{self._dead_pid()}\n",
            "watchdog_boot_id": "old-boot-id\n",
            "watchdog_failure": "reason=old\n",
            "watchdog_failure.prev_keep": "kept failure archive\n",
            "crash_logcat_tail_keep.log": "kept crash log\n",
        }
        for name, content in files.items():
            (backup / name).write_text(content)
        script = f"BACKUP={shlex.quote(str(backup))}\n" + text[start:end] + "\nwd_lease_stop\n"
        result = subprocess.run(
            ["/bin/sh", "-c", script], capture_output=True, text=True, timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((backup / "watchdog_active").exists())
        self.assertFalse((backup / "watchdog.pid").exists())
        for name in ("watchdog_boot_id", "watchdog_failure",
                     "watchdog_failure.prev_keep", "crash_logcat_tail_keep.log"):
            self.assertEqual((backup / name).read_text(), files[name])

    def test_recover_script_runs_return_with_timeout_then_reboots(self):
        stage = self.work / "stage_fallback"
        (stage / "runtime").mkdir(parents=True)
        ret = stage / "runtime" / "return.sh"
        ret.write_text("#!/bin/sh\nsleep 30\n")
        ret.chmod(0o755)
        reboot_marker = stage / "rebooted"
        reboot = stage / "fake_reboot"
        reboot.write_text(f"#!/bin/sh\ntouch '{reboot_marker}'\n")
        reboot.chmod(0o755)
        env = os.environ.copy()
        env.update({
            "HL_STAGE": str(stage),
            "HL_WD_RETURN_TIMEOUT": "1",
            "HL_WD_SH_BIN": "/bin/sh",
            "HL_WD_REBOOT_BIN": str(reboot),
        })
        started = time.time()
        p = subprocess.run(
            ["/bin/sh", str(ROOT / "runtime/hl_wd_recover.sh")],
            env=env, capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertLess(time.time() - started, 8.0,
                        "recover.sh did not time out return.sh promptly")
        self.assertTrue(reboot_marker.exists(),
                        "recover.sh did not run the reboot fallback after timeout")
        log = (stage / "watchdog_recover.log").read_text()
        self.assertIn("return failed; rebooting to stock", log)

    def test_feed_once_modes(self):
        ok = subprocess.run([str(self.wd_bin), "--feed-once", "--feed-cmd", "true"],
                            capture_output=True, text=True, timeout=5)
        self.assertEqual(ok.returncode, 0)
        bad = subprocess.run([str(self.wd_bin), "--feed-once", "--feed-cmd", "false"],
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(bad.returncode, 1)
        missing = subprocess.run([str(self.wd_bin), "--feed-once"], capture_output=True, text=True, timeout=5)
        self.assertEqual(missing.returncode, 2)

    def test_rt_kick_source_and_build_hook(self):
        c = (ROOT / "native" / "hl_rt_kick.c").read_text()
        self.assertIn("/dev/RT_Monitor", c)
        self.assertIn("0x8004700a", c)
        b = (ROOT / "scripts" / "build_native_and_shim.sh").read_text()
        self.assertIn("hl_rt_kick", b)

    def test_switch_integration_requires_feed_command_and_lease(self):
        s = (ROOT / "runtime" / "switch.sh").read_text()
        self.assertIn("--feed-once", s)
        self.assertIn("HL_WD_FEED_CMD", s)
        self.assertIn("watchdog_active", s)
        self.assertIn("hl_wd_recover.sh", s)
        # Gates must run before any host state change.
        failure_gate = s.index("watchdog failure marker exists")
        recover_gate = s.index("hl_wd_recover.sh missing/not executable")
        for marker in ("escape_cgroup", "Running prepare.sh",
                       "echo 60 > /proc/sys/vm/swappiness",
                       "ndc network destroy", "ctl.stop update_engine"):
            self.assertLess(failure_gate, s.index(marker), marker)
            self.assertLess(recover_gate, s.index(marker), marker)
        # The lease must exist before the supervisor starts (hl_wd fails closed otherwise).
        feed_once = s.index("--feed-once --feed-cmd")
        lease_create = s.index(': > "$WD_ACTIVE_FILE"')
        state_preflight = s.index("prepare_watchdog_state || die")
        wd_start = s.index('setsid "$STAGE/out/hl_wd"')
        self.assertLess(feed_once, lease_create)
        self.assertLess(lease_create, wd_start)
        self.assertLess(state_preflight, s.index("# 1. Strict screen-lock check"))
        # Stale guest heartbeat rotation belongs to the same pre-lease preflight.
        self.assertIn(
            'WD_HEARTBEAT_FILE="$STAGE/data/local/tmp/honorlineage/guest_heartbeat"', s
        )
        self.assertIn('--heartbeat-file "$WD_HEARTBEAT_FILE"', s)
        heartbeat_rotate = s.index('rotate_to_prev "$WD_HEARTBEAT_FILE"')
        prepare_start = s.index("prepare_watchdog_state() {")
        self.assertLess(prepare_start, heartbeat_rotate)
        self.assertLess(heartbeat_rotate, wd_start)
        r = (ROOT / "runtime" / "return.sh").read_text()
        self.assertIn("wd_lease_stop", r)
        h = (ROOT / "runtime" / "hl").read_text()
        self.assertIn("HL_WD_FEED_CMD", h)

    def test_new_code_has_no_forbidden_writes(self):
        # Guard AGENTS rules: no /proc/hangdetect or hungtask writes in the new
        # watchdog/heartbeat code or the LineageALT switch/return/prepare scripts.
        text = ""
        for f in [ROOT / "native" / "hl_wd.c",
                  ROOT / "native" / "hl_guest_heartbeat.c",
                  ROOT / "runtime" / "switch.sh",
                  ROOT / "runtime" / "return.sh",
                  ROOT / "runtime" / "prepare.sh"]:
            text += f.read_text(errors="replace") + "\n"
        bad = re.findall(
            r"(?:>>?|open\s*\([^)]*)(?:[^;\n]*)?/(?:proc/hangdetect|sys/kernel/hungtask[^\s;\"']*)",
            text,
        )
        self.assertEqual([], bad, f"forbidden watchdog control writes found: {bad}")


if __name__ == "__main__":
    unittest.main()
