#!/usr/bin/env python3
"""PC-only tests for the minimal guest log sink and its narrow SELinux rules."""
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import gen_guest_selinux as gsel  # noqa: E402

SOURCE = ROOT / "native" / "hl_log_sink.c"
BUILD_SCRIPT = ROOT / "scripts" / "build_native_and_shim.sh"
PREPARE = ROOT / "runtime" / "prepare.sh"
SWITCH = ROOT / "runtime" / "switch.sh"
INNER = ROOT / "runtime" / "inner.sh"

HARNESS = r'''
#define HL_LOG_SINK_TEST 1
#include "native/hl_log_sink.c"
#undef HL_LOG_SINK_TEST
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void make_entry(uint8_t *buf, size_t *len, uint8_t log_id, uint16_t tid,
                       uint32_t sec, uint32_t nsec, uint8_t prio,
                       const char *tag, const char *msg) {
    size_t o = 0;
    buf[o++] = log_id;
    buf[o++] = (uint8_t)(tid & 0xff);
    buf[o++] = (uint8_t)((tid >> 8) & 0xff);
    buf[o++] = (uint8_t)(sec & 0xff);
    buf[o++] = (uint8_t)((sec >> 8) & 0xff);
    buf[o++] = (uint8_t)((sec >> 16) & 0xff);
    buf[o++] = (uint8_t)((sec >> 24) & 0xff);
    buf[o++] = (uint8_t)(nsec & 0xff);
    buf[o++] = (uint8_t)((nsec >> 8) & 0xff);
    buf[o++] = (uint8_t)((nsec >> 16) & 0xff);
    buf[o++] = (uint8_t)((nsec >> 24) & 0xff);
    buf[o++] = prio;
    size_t tl = strlen(tag);
    memcpy(buf + o, tag, tl);
    o += tl;
    buf[o++] = 0;
    size_t ml = strlen(msg);
    memcpy(buf + o, msg, ml);
    o += ml;
    buf[o++] = 0;
    *len = o;
}

int main(void) {
    (void)&sink_main;
    uint8_t buf[512];
    char out[1024];
    size_t len = 0;

    make_entry(buf, &len, 0, 16683, 0, 123000000, 4, "Zygote", "hello world");
    int n = hl_log_sink_decode(16680, buf, len, out, sizeof(out));
    assert(n > 0);
    assert(strcmp(out, "01-01 00:00:00.123 16680 16683 I Zygote: hello world\n") == 0);

    make_entry(buf, &len, 3, 7, 0, 0, 6, "Tag", "a\nb\tc\x01");
    n = hl_log_sink_decode(42, buf, len, out, sizeof(out));
    assert(n > 0);
    assert(strstr(out, " 42 7 E Tag: a\\nb\\tc\\x01\n") != NULL);

    uint8_t shortbuf[5] = {0};
    assert(hl_log_sink_decode(1, shortbuf, sizeof(shortbuf), out, sizeof(out)) == -1);

    /* tag without NUL is rejected */
    uint8_t nonul[15] = {0};
    nonul[0] = 0;
    nonul[11] = 4;
    memcpy(nonul + 12, "abc", 3);
    assert(hl_log_sink_decode(1, nonul, sizeof(nonul), out, sizeof(out)) == -1);

    /* bad log_id is rejected */
    make_entry(buf, &len, 16, 1, 0, 0, 4, "T", "m");
    assert(hl_log_sink_decode(1, buf, len, out, sizeof(out)) == -1);

    /* cap test: never write beyond max_bytes */
    char path[] = "/tmp/hl_log_sink_test_XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    size_t used = 0;
    const char *line = "0123456789\n";
    assert(hl_log_sink_append(fd, &used, 20, line, 11) == 1);
    assert(used == 11);
    assert(hl_log_sink_append(fd, &used, 20, line, 11) == 0);
    assert(used == 11);
    assert(hl_log_sink_append(fd, &used, 20, line, 9) == 1);
    assert(used == 20);
    assert(hl_log_sink_append(fd, &used, 20, line, 1) == 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    assert(st.st_size == 20);
    close(fd);
    unlink(path);
    return 0;
}
'''


class HlLogSinkNativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.tmp_path = Path(cls.tmp.name)
        cls.binary = cls.tmp_path / "hl_log_sink"
        subprocess.run(
            [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(cls.binary), str(SOURCE)],
            check=True, text=True, capture_output=True,
        )
        harness_src = cls.tmp_path / "harness.c"
        harness_bin = cls.tmp_path / "harness"
        harness_src.write_text(HARNESS, encoding="utf-8")
        subprocess.run(
            [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT),
             "-o", str(harness_bin), str(harness_src)],
            check=True, text=True, capture_output=True,
        )
        subprocess.run([str(harness_bin)], check=True, text=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_usage_fails_closed(self):
        r = subprocess.run([str(self.binary)], text=True, capture_output=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage:", r.stderr)
        r = subprocess.run([str(self.binary), "--socket", "/x", "--output", "/y",
                            "--max-bytes", "0"], text=True, capture_output=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("FATAL: invalid --max-bytes", r.stderr)

    def test_missing_output_reports_clearly(self):
        r = subprocess.run(
            [str(self.binary), "--socket", "/tmp/x.sock",
             "--output", "/tmp/nonexistent_dir_hl_log_sink/out.log"],
            text=True, capture_output=True,
        )
        self.assertEqual(r.returncode, 1)
        self.assertIn("[hl_log_sink] FATAL: cannot open output file", r.stderr)

    def test_socket_mode_is_world_writable_and_decodes_datagram(self):
        with tempfile.TemporaryDirectory() as td:
            sock_path = str(Path(td) / "logdw")
            out_path = Path(td) / "guest.log"
            out_path.write_bytes(b"")
            proc = subprocess.Popen(
                [str(self.binary), "--socket", sock_path, "--output", str(out_path),
                 "--max-bytes", "4096"],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.time() + 3.0
                while time.time() < deadline and not os.path.exists(sock_path):
                    if proc.poll() is not None:
                        break
                    time.sleep(0.02)
                if proc.poll() is not None:
                    err = proc.stderr.read() if proc.stderr else ""
                    self.fail(f"sink exited early rc={proc.returncode}: {err}")
                mode = stat.S_IMODE(os.stat(sock_path).st_mode)
                self.assertEqual(mode, 0o222)

                payload = (
                    bytes([0]) +
                    (16683).to_bytes(2, "little") +
                    (0).to_bytes(4, "little") +
                    (123000000).to_bytes(4, "little") +
                    bytes([4]) + b"Zygote\0" + b"hello world\0"
                )
                s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                try:
                    s.connect(sock_path)
                    s.send(payload)
                finally:
                    s.close()

                deadline = time.time() + 3.0
                content = ""
                while time.time() < deadline:
                    content = out_path.read_text(encoding="utf-8", errors="replace")
                    if content:
                        break
                    time.sleep(0.02)
                self.assertIn(f" {os.getpid()} 16683 I Zygote: hello world", content)
                self.assertIn("01-01 00:00:00.123 ", content)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    proc.stderr.close()

    def test_build_script_builds_sink(self):
        text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("native/hl_log_sink.c", text)
        self.assertIn("out/hl_log_sink", text)


class HlLogSinkRuntimeAndSelinuxTests(unittest.TestCase):
    def test_prepare_copy_chmod_chown_fail_explicitly(self):
        text = PREPARE.read_text(encoding="utf-8")
        block_start = text.index('hl_log_sink" ] || die "missing $OUT/hl_log_sink')
        block = text[block_start:text.index("[ -f \"$OUT/hl_guest_heartbeat\" ]", block_start)]
        self.assertIn("cp -f \"$OUT/hl_log_sink\" \"$GDATA/local/hlbin/hl_log_sink\" || die", block)
        self.assertIn("chmod 0700 \"$GDATA/local/hlbin/hl_log_sink\" || die", block)
        self.assertIn("chown 0:0 \"$GDATA/local/hlbin/hl_log_sink\" || die", block)
        self.assertNotIn("|| true", block)

    def test_switch_labels_sink_and_output_fail_closed(self):
        text = SWITCH.read_text(encoding="utf-8")
        self.assertIn('chcon u:object_r:hl_log_sink_exec:s0 "$_hl_sink"', text)
        self.assertIn('selinux_fail "chcon hl_log_sink_exec failed for $_hl_sink"', text)
        self.assertIn('chcon u:object_r:hl_log_sink_file:s0 "$_hl_sink_log"', text)
        self.assertIn('selinux_fail "chcon hl_log_sink_file failed for $_hl_sink_log"', text)
        self.assertIn('selinux_fail "log sink label readback mismatch', text)
        self.assertIn('selinux_fail "guest log file label readback mismatch', text)

    def test_switch_rotates_only_exact_current_sink_log(self):
        text = SWITCH.read_text(encoding="utf-8")
        self.assertIn('"$STAGE/data/guest_android_logcat.log" "$STAGE/adb_watchdog.log"', text)
        self.assertNotIn('"$STAGE/data/guest_android_logcat.log"*', text)
        # rotate_to_prev must keep earlier files: rename only, collision fail-closed.
        rotate = text[text.index("rotate_to_prev() {"):text.index("release_lock() {")]
        self.assertIn('mv "$_rotate_src" "$_rotate_dst"', rotate)
        self.assertIn('refusing prior-path suffix collision', rotate)
        self.assertNotIn("rm ", rotate)
        self.assertNotIn("unlink", rotate)

    def test_inner_starts_sink_and_reports_failure(self):
        text = INNER.read_text(encoding="utf-8")
        self.assertIn('"$HELPER" log_sink /data/local/hlbin/hl_log_sink', text)
        self.assertIn("--socket /dev/socket/logdw --output /data/guest_android_logcat.log --max-bytes 16777216", text)
        self.assertIn("ERROR: hl_log_sink exited during startup", text)
        self.assertIn("ERROR: /data/local/hlbin/hl_log_sink missing", text)

    def test_sink_rules_present_and_not_in_common_loops(self):
        section = gsel.build_section()
        self.assertNotIn("hl_log_sink", gsel.DOMAINS)
        self.assertIn("type hl_log_sink domain", section)
        self.assertIn("enforce hl_log_sink", section)
        self.assertIn("type_transition hl_log_sink socket_device sock_file hl_log_sink_socket", section)
        self.assertIn("allow hl_log_sink hl_log_sink_socket sock_file "
                      "{ create read write getattr unlink setattr }", section)
        self.assertIn("allow hl_log_sink hl_log_sink unix_dgram_socket "
                      "{ create bind read write getattr setopt recvfrom }", section)
        self.assertIn("allow hl_log_sink hl_log_sink fd { use }", section)
        self.assertIn("allow hl_log_sink hl_log_sink_file file "
                      "{ getattr open read write append }", section)
        sink_allows = [line for line in section if line.startswith("allow hl_log_sink ")]
        forbidden_targets = {
            "kmsg_device", "kmsg_debug_device", "proc_kmsg", "auditd", "kernel",
            "selinuxfs", "property_socket", "binder_device", "system_file",
            "properties_device",
            "hl_system_service", "hl_system_hwservice",
        }
        for line in sink_allows:
            parts = line.split()
            tgt = parts[2]
            self.assertNotIn(tgt, forbidden_targets, line)
            self.assertNotIn("capability", line, line)
            self.assertNotEqual(tgt, "chr_file", line)
            self.assertNotIn("audit", line, line)
            self.assertNotIn("netlink", line, line)
        # device dir search is only for /dev path traversal; no device files.
        self.assertIn("allow hl_log_sink device dir { search getattr }", section)
        # minimal self attr/current readback access; no broad proc file access.
        self.assertIn("allow hl_log_sink proc dir { search getattr }", section)
        self.assertIn("allow hl_log_sink hl_log_sink dir { search getattr }", section)
        self.assertIn("allow hl_log_sink hl_log_sink file { getattr open read }", section)
        self.assertNotIn("allow hl_log_sink proc file", "\n".join(section))
        self.assertFalse(any(" chr_file " in line for line in sink_allows))

    def test_writer_rules_only_for_needed_domains(self):
        section = gsel.build_section()
        expected = {
            "hl_zygote", "hl_sys_srv_start", "hl_sys_srv",
            "hl_installd", "hl_servicemanager",
        }
        self.assertEqual(set(gsel.LOG_SINK_CLIENTS), expected)
        sock_writers = set()
        sendto = set()
        self_sockets = set()
        for line in section:
            if not line.startswith("allow "):
                continue
            parts = line.split()
            src, tgt = parts[1], parts[2]
            if tgt == "hl_log_sink_socket" and "sock_file" in line and src != "hl_log_sink":
                sock_writers.add(src)
            if tgt == "hl_log_sink" and "unix_dgram_socket" in line and "sendto" in line and src != "hl_log_sink":
                sendto.add(src)
            if src == tgt and "unix_dgram_socket" in line and src != "hl_log_sink":
                self_sockets.add(src)
        self.assertEqual(sock_writers, expected)
        self.assertEqual(sendto, expected)
        self.assertEqual(self_sockets, expected)


if __name__ == "__main__":
    unittest.main()
