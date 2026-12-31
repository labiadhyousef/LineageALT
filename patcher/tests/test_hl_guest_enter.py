#!/usr/bin/env python3
"""PC-only tests for native/hl_guest_enter.c allowlist and capability policy."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "native" / "hl_guest_enter.c"
BUILD_SCRIPT = ROOT / "scripts" / "build_native_and_shim.sh"

HARNESS = r'''
#define main hl_guest_enter_program_main
#include "native/hl_guest_enter.c"
#undef main
#include <assert.h>

int main(void) {
    static const struct {
        const char *name;
        const char *domain;
        const char *program;
    } expected[] = {
        {"zygote", "u:r:hl_zygote:s0", "/data/local/hlbin/zygote_exec"},
        {"servicemanager", "u:r:hl_servicemanager:s0", "/system/bin/servicemanager"},
        {"hwservicemanager", "u:r:hl_hwservicemanager:s0", "/system/system_ext/bin/hwservicemanager"},
        {"vold", "u:r:hl_vold:s0", "/system/bin/vold"},
        {"installd", "u:r:hl_installd:s0", "/system/bin/installd"},
        {"surfaceflinger", "u:r:hl_surfaceflinger:s0", "/system/bin/surfaceflinger"},
        {"bootanim", "u:r:hl_bootanim:s0", "/system/bin/bootanimation"},
        {"wificond", "u:r:hl_wificond:s0", "/system/bin/wificond"},
        {"idmap2d", "u:r:hl_idmap2d:s0", "/system/bin/idmap2d"},
        {"artd", "u:r:hl_artd:s0", "/apex/com.android.art/bin/artd"},
        {"audioserver", "u:r:hl_audioserver:s0", "/system/bin/audioserver"},
        {"cameraserver", "u:r:hl_cameraserver:s0", "/system/bin/cameraserver"},
        {"mediaserver", "u:r:hl_mediaserver:s0", "/system/bin/mediaserver64"},
        {"sh", "u:r:hl_sh:s0", "/system/bin/sh"},
        {"inner", "u:r:hl_launcher:s0", "/system/bin/sh"},
        {"heartbeat", "u:r:hl_heartbeat:s0", "/data/local/hlbin/hl_guest_heartbeat"},
        {"log_sink", "u:r:hl_log_sink:s0", "/data/local/hlbin/hl_log_sink"},
    };
    const size_t n = sizeof(kTargets) / sizeof(kTargets[0]);
    assert(n == sizeof(expected) / sizeof(expected[0]));
    for (size_t i = 0; i < n; i++) {
        const Target *t = find_target(expected[i].name);
        assert(t != NULL);
        assert(strcmp(t->domain, expected[i].domain) == 0);
        assert(strcmp(t->program, expected[i].program) == 0);
        assert(strcmp(kTargets[i].name, expected[i].name) == 0);
    }
    assert(find_target("") == NULL);
    assert(find_target("bogus") == NULL);
    assert(find_target("zygote ") == NULL);
    assert(find_target("ZYGOTE") == NULL);

    static const int forbidden[] = {
        CAP_SYS_RAWIO, CAP_SYS_MODULE, CAP_MKNOD,
    };
    for (size_t i = 0; i < n; i++) {
        for (size_t j = 0; j < sizeof(forbidden) / sizeof(forbidden[0]); j++) {
            assert(!cap_in_mask(&kTargets[i], forbidden[j]));
        }
    }
    /* inner runs the init script and therefore needs CAP_SYS_ADMIN/CAP_SETPCAP
     * for mounts/chcon while remaining in the enforcing launcher domain;
     * no other target may have either. */
    const Target *inner = find_target("inner");
    assert(inner != NULL);
    assert(cap_in_mask(inner, CAP_SYS_ADMIN));
    assert(cap_in_mask(inner, CAP_SETPCAP));
    assert(cap_in_mask(inner, CAP_NET_BIND_SERVICE));
    assert(cap_in_mask(inner, CAP_NET_BROADCAST));
    assert(cap_in_mask(inner, CAP_IPC_LOCK));
    assert(cap_in_mask(inner, CAP_SYS_BOOT));
    assert(cap_in_mask(inner, CAP_SYS_TIME));
    assert(cap_in_mask(inner, CAP_SYS_TTY_CONFIG));
    assert(cap_in_mask(inner, CAP_WAKE_ALARM));
    assert(cap_in_mask(inner, CAP_BLOCK_SUSPEND));
    for (size_t i = 0; i < n; i++) {
        if (strcmp(kTargets[i].name, "inner") != 0 &&
            strcmp(kTargets[i].name, "installd") != 0 &&
            strcmp(kTargets[i].name, "zygote") != 0) {
            assert(!cap_in_mask(&kTargets[i], CAP_SYS_ADMIN));
            assert(!cap_in_mask(&kTargets[i], CAP_SETPCAP));
        }
    }

    const Target *zygote = find_target("zygote");
    assert(cap_in_mask(zygote, CAP_CHOWN));
    assert(cap_in_mask(zygote, CAP_DAC_OVERRIDE));
    assert(cap_in_mask(zygote, CAP_DAC_READ_SEARCH));
    assert(cap_in_mask(zygote, CAP_FOWNER));
    assert(cap_in_mask(zygote, CAP_SETGID));
    assert(cap_in_mask(zygote, CAP_SETUID));
    assert(cap_in_mask(zygote, CAP_KILL));
    assert(cap_in_mask(zygote, CAP_NET_BIND_SERVICE));
    assert(cap_in_mask(zygote, CAP_NET_BROADCAST));
    assert(cap_in_mask(zygote, CAP_NET_ADMIN));
    assert(cap_in_mask(zygote, CAP_NET_RAW));
    assert(cap_in_mask(zygote, CAP_IPC_LOCK));
    assert(cap_in_mask(zygote, CAP_SYS_BOOT));
    assert(cap_in_mask(zygote, CAP_SYS_NICE));
    assert(cap_in_mask(zygote, CAP_SYS_TIME));
    assert(cap_in_mask(zygote, CAP_SYS_TTY_CONFIG));
    assert(cap_in_mask(zygote, CAP_WAKE_ALARM));
    assert(cap_in_mask(zygote, CAP_BLOCK_SUSPEND));
    assert(cap_in_mask(zygote, CAP_SETPCAP));
    assert(cap_in_mask(zygote, CAP_SYS_ADMIN));
    assert((kZygoteCapLo >> 32) == 0);
    assert(kZygoteCapHi == (CAPBIT2(CAP_WAKE_ALARM) | CAPBIT2(CAP_BLOCK_SUSPEND)));
    assert(kZygoteCapLo == (kZygoteBaseCaps | kSystemServerCaps));

    const Target *vold = find_target("vold");
    assert(cap_in_mask(vold, CAP_CHOWN));
    assert(cap_in_mask(vold, CAP_FSETID));
    assert(cap_in_mask(vold, CAP_SYS_CHROOT));
    assert(!cap_in_mask(vold, CAP_NET_ADMIN));
    assert(!cap_in_mask(vold, CAP_SYS_ADMIN));
    assert(!cap_in_mask(vold, CAP_MKNOD));

    const Target *installd = find_target("installd");
    assert(cap_in_mask(installd, CAP_SETUID));
    assert(cap_in_mask(installd, CAP_SETGID));
    assert(cap_in_mask(installd, CAP_KILL));
    assert(cap_in_mask(installd, CAP_SYS_ADMIN));

    const Target *artd = find_target("artd");
    assert(cap_in_mask(artd, CAP_CHOWN));
    assert(cap_in_mask(artd, CAP_DAC_READ_SEARCH));
    assert(!cap_in_mask(artd, CAP_SYS_ADMIN));

    const Target *audioserver = find_target("audioserver");
    assert(cap_in_mask(audioserver, CAP_BLOCK_SUSPEND));
    assert(!cap_in_mask(audioserver, CAP_SYS_ADMIN));
    assert(find_target("surfaceflinger")->cap_lo == CAPBIT(CAP_SYS_NICE));
    assert(find_target("cameraserver")->cap_lo == CAPBIT(CAP_SYS_NICE));
    assert(find_target("wificond")->cap_lo == (CAPBIT(CAP_NET_ADMIN) | CAPBIT(CAP_NET_RAW)));
    assert(find_target("sh")->cap_lo == 0 && find_target("sh")->cap_hi == 0);
    assert(find_target("servicemanager")->cap_lo == 0 && find_target("servicemanager")->cap_hi == 0);
    assert(find_target("hwservicemanager")->cap_lo == 0 && find_target("hwservicemanager")->cap_hi == 0);

    struct __user_cap_data_struct data[2];
    fill_cap_data(data, 0x12345678u, 0x9abcdef0u);
    assert(data[0].effective == 0x12345678u);
    assert(data[0].permitted == 0x12345678u);
    assert(data[0].inheritable == 0);
    assert(data[1].effective == 0x9abcdef0u);
    assert(data[1].permitted == 0x9abcdef0u);
    assert(data[1].inheritable == 0);
    assert(mask_from_data(data) == 0x9abcdef012345678ULL);
    assert(permitted_from_data(data) == 0x9abcdef012345678ULL);

    int last = get_cap_last_cap();
    assert(last >= 0 && last <= 63);
    assert(cap_in_u64(1ULL << 5, 5));
    assert(!cap_in_u64(1ULL << 5, 6));
    assert(!cap_in_u64(1ULL << 5, -1));
    assert(!cap_in_u64(1ULL << 5, 64));
    return 0;
}
'''


class HlGuestEnterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
        if not cls.cc:
            raise unittest.SkipTest("no C compiler available")
        cls.tmp = tempfile.TemporaryDirectory(dir="/tmp/opencode")
        cls.tmp_path = Path(cls.tmp.name)
        cls.binary = cls.tmp_path / "hl_guest_enter"
        subprocess.run(
            [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(cls.binary), str(SOURCE)],
            check=True, text=True, capture_output=True,
        )
        harness_src = cls.tmp_path / "harness.c"
        harness_bin = cls.tmp_path / "harness"
        harness_src.write_text(HARNESS, encoding="utf-8")
        subprocess.run(
            [cls.cc, "-O2", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT), "-o", str(harness_bin), str(harness_src)],
            check=True, text=True, capture_output=True,
        )
        subprocess.run([str(harness_bin)], check=True, text=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_helper(self, *args):
        return subprocess.run(
            [str(self.binary), *args], text=True, capture_output=True,
        )

    def test_unknown_target_and_usage_fail_closed(self):
        r = self.run_helper("bogus", "/system/bin/sh")
        self.assertEqual(r.returncode, 2)
        self.assertIn("unknown target", r.stderr)
        for args in ((), ("--verify", "extra"), ("-x",)):
            r = self.run_helper(*args)
            self.assertEqual(r.returncode, 2)
            self.assertIn("usage:", r.stderr)

    def test_target_program_mismatch_rejected(self):
        r = self.run_helper("servicemanager", "/system/bin/sh")
        self.assertEqual(r.returncode, 1)
        self.assertIn("program mismatch", r.stderr)
        r = self.run_helper("zygote", "/system/bin/app_process64")
        self.assertEqual(r.returncode, 1)
        self.assertIn("program mismatch", r.stderr)

    def test_verify_fails_closed_without_launcher_domain(self):
        r = self.run_helper("--verify")
        self.assertNotEqual(r.returncode, 0)
        self.assertTrue(
            "verify requires euid 0" in r.stderr or
            "wrong SELinux domain" in r.stderr or
            "not enforcing" in r.stderr
        )

    def test_build_script_builds_helper(self):
        text = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("native/hl_guest_enter.c", text)
        self.assertIn("out/hl_guest_enter", text)


if __name__ == "__main__":
    unittest.main()
