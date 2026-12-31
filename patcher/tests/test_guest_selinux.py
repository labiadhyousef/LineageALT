#!/usr/bin/env python3
"""PC-only tests for guest SELinux context-map and libandroid_runtime patchers."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import build_guest_selinux as gs  # noqa: E402
import gen_guest_selinux as gsel  # noqa: E402


class ServiceContextTests(unittest.TestCase):
    def test_rewrites_every_active_entry(self):
        src = (
            "# comment\n"
            "\n"
            "foo\tu:object_r:foo_service:s0\n"
            "android.hardware.foo.IFoo/default u:object_r:hal_foo_service:s0\n"
            "* u:object_r:default_android_service:s0\n"
        )
        out = gs.rewrite_service_contexts(src, "hl_system_service")
        self.assertEqual(
            out,
            "# comment\n"
            "\n"
            "foo u:object_r:hl_system_service:s0\n"
            "android.hardware.foo.IFoo/default u:object_r:hl_system_service:s0\n"
            "* u:object_r:hl_system_service:s0\n",
        )

    def test_hwservice_target_context(self):
        out = gs.rewrite_service_contexts(
            "android.hardware.foo.IFoo/default u:object_r:hal_foo_service:s0\n",
            "hl_system_hwservice",
        )
        self.assertEqual(out, "android.hardware.foo.IFoo/default u:object_r:hl_system_hwservice:s0\n")

    def test_empty_input_stays_empty(self):
        self.assertEqual(gs.rewrite_service_contexts("", "hl_system_service"), "")

    def test_rejects_malformed_entry(self):
        with self.assertRaises(ValueError):
            gs.rewrite_service_contexts("foo\n", "hl_system_service")
        with self.assertRaises(ValueError):
            gs.rewrite_service_contexts("foo bar baz u:object_r:x:s0\n", "hl_system_service")
        with self.assertRaises(ValueError):
            gs.rewrite_service_contexts("foo badcontext\n", "hl_system_service")


class SeappContextTests(unittest.TestCase):
    def test_maps_system_server_isolated_and_apps(self):
        src = (
            "isSystemServer=true domain=system_server_startup\n"
            "user=_app seinfo=platform name=com.android.traceur domain=traceur_app type=app_data_file levelFrom=all\n"
            "user=_isolated domain=isolated_app levelFrom=user\n"
            "user=_isolated isIsolatedComputeApp=true domain=isolated_compute_app levelFrom=user\n"
            "user=radio seinfo=platform domain=radio type=radio_data_file\n"
            "user=_app isPrivApp=true domain=priv_app type=privapp_data_file levelFrom=user\n"
        )
        out = gs.rewrite_seapp_contexts(src)
        self.assertEqual(
            out,
            "isSystemServer=true domain=hl_sys_srv_start\n"
            "user=_app seinfo=platform name=com.android.traceur domain=hl_app type=app_data_file levelFrom=all\n"
            "user=_isolated domain=hl_isolated_app levelFrom=user\n"
            "user=_isolated isIsolatedComputeApp=true domain=hl_isolated_app levelFrom=user\n"
            "user=radio seinfo=platform domain=hl_app type=radio_data_file\n"
            "user=_app isPrivApp=true domain=hl_app type=privapp_data_file levelFrom=user\n",
        )

    def test_preserves_comments_and_blank_lines(self):
        src = "# header\n\nuser=_app domain=x type=app_data_file\n"
        self.assertEqual(
            gs.rewrite_seapp_contexts(src),
            "# header\n\nuser=_app domain=hl_app type=app_data_file\n",
        )

    def test_rejects_missing_or_duplicate_domain(self):
        with self.assertRaises(ValueError):
            gs.rewrite_seapp_contexts("user=_app type=app_data_file\n")
        with self.assertRaises(ValueError):
            gs.rewrite_seapp_contexts("user=_app domain=a domain=b\n")


class LibandroidRuntimePatchTests(unittest.TestCase):
    def make_blob(self, before: bytes = b"AAAA", after: bytes = b"BBBB") -> bytes:
        return before + gs.OLD_SYSTEM_SERVER_DOMAIN + b"\x00" + after

    def test_replaces_unique_nul_terminated_domain_in_place(self):
        blob = self.make_blob()
        patched = gs.patch_libandroid_runtime(blob)
        self.assertEqual(len(patched), len(blob))
        self.assertEqual(patched[:4], b"AAAA")
        self.assertEqual(patched[4:4 + len(gs.OLD_SYSTEM_SERVER_DOMAIN) + 1], b"u:r:hl_sys_srv:s0\x00\x00\x00\x00")
        self.assertEqual(patched[4 + len(gs.OLD_SYSTEM_SERVER_DOMAIN) + 1:], b"BBBB")
        self.assertNotIn(gs.OLD_SYSTEM_SERVER_DOMAIN, patched)
        self.assertEqual(patched.count(gs.NEW_SYSTEM_SERVER_DOMAIN), 1)

    def test_rejects_missing_or_duplicate_string(self):
        with self.assertRaises(RuntimeError):
            gs.patch_libandroid_runtime(b"no domain here")
        blob = self.make_blob(after=b"CC" + gs.OLD_SYSTEM_SERVER_DOMAIN + b"\x00")
        with self.assertRaises(RuntimeError):
            gs.patch_libandroid_runtime(blob)

    def test_rejects_unterminated_string(self):
        blob = gs.OLD_SYSTEM_SERVER_DOMAIN + b"X"
        with self.assertRaises(RuntimeError):
            gs.patch_libandroid_runtime(blob)


class GuestPolicyGeneratorTests(unittest.TestCase):
    def test_generated_section_is_valid_and_has_no_unknown_types(self):
        section = gsel.build_section()
        errors = gsel.validate(section, gsel.load_host_policy())
        self.assertEqual(errors, [])

    def test_generated_section_is_in_sync_with_rules_file(self):
        text = gsel.RULES.read_text(encoding="utf-8")
        self.assertIn(gsel.BEGIN, text)
        start = text.index(gsel.BEGIN)
        end = text.index(gsel.END) + len(gsel.END)
        current = text[start:end].splitlines()
        self.assertEqual(current, gsel.build_section())

    def test_transition_and_service_types_are_correct(self):
        section = gsel.build_section()
        self.assertIn("type hl_sys_srv_start domain", section)
        self.assertIn("type hl_system_service service_manager_type", section)
        self.assertIn("type hl_system_hwservice hwservice_manager_type", section)
        self.assertIn("allow ksu hl_launcher process { transition }", section)
        self.assertIn("allow hl_launcher hl_launcher process { transition }", section)
        self.assertIn("allow hl_launcher hl_zygote process { dyntransition }", section)
        self.assertIn("allow hl_launcher hl_zygote process { setcurrent }", section)
        self.assertIn("allow hl_zygote hl_app process { dyntransition }", section)
        self.assertIn("allow hl_launcher selinuxfs file { getattr open read }", section)
        self.assertIn("allow hl_launcher hl_launcher process { getcap setcap }", section)
        self.assertIn("allow hl_launcher hl_launcher capability { setpcap }", section)
        self.assertIn(
            "allow hl_sh shell_exec file { getattr open read execute map entrypoint execute_no_trans }",
            section,
        )
        for dom in gsel.DOMAINS:
            self.assertIn(f"allow {dom} {dom} dir {{ search getattr open read }}", section)
            if dom == "hl_zygote":
                self.assertIn(f"allow {dom} {dom} file {{ read open getattr write }}", section)
            else:
                self.assertIn(f"allow {dom} {dom} file {{ read open getattr }}", section)
            self.assertIn(f"allow {dom} {dom} lnk_file {{ read getattr }}", section)
        self.assertNotIn("allow ksu hl_guest_enter process", section)
        self.assertNotIn("service_manager service_manager", section)

    def test_launcher_setcurrent_matches_dyntransition_targets(self):
        section = gsel.build_section()
        dyn = {
            line.split()[2]
            for line in section
            if line.startswith("allow hl_launcher ")
            and line.endswith(" process { dyntransition }")
        }
        cur = {
            line.split()[2]
            for line in section
            if line.startswith("allow hl_launcher ")
            and line.endswith(" process { setcurrent }")
        }
        self.assertTrue(dyn)
        self.assertEqual(cur, dyn)
        self.assertNotIn("*", cur)

    def test_self_pipe_fifo_rules_are_narrow(self):
        section = gsel.build_section()
        self_pipe_rules = [
            line for line in section
            if line.startswith("allow ") and " fifo_file " in line
            and (
                "hl_launcher hl_launcher fifo_file" in line
                or "hl_sh hl_sh fifo_file" in line
            )
        ]
        self.assertEqual(
            set(self_pipe_rules),
            {
                "allow hl_launcher hl_launcher fifo_file { write }",
                "allow hl_launcher hl_launcher fifo_file { read getattr ioctl }",
                "allow hl_sh hl_sh fifo_file { read write getattr }",
            },
        )

    def test_fork_and_toolbox_exec_rules_are_narrow(self):
        section = gsel.build_section()
        fork_rules = [
            line for line in section
            if line.startswith("allow ") and " process { fork }" in line
        ]
        self.assertEqual(
            set(fork_rules),
            {
                "allow hl_servicemanager hl_servicemanager process { fork }",
                "allow hl_hwservicemanager hl_hwservicemanager process { fork }",
                "allow hl_launcher hl_launcher process { fork }",
                "allow hl_sh hl_sh process { fork }",
            },
        )
        self.assertIn(
            "allow hl_servicemanager hl_servicemanager process { fork }",
            section,
        )
        self.assertIn(
            "allow hl_hwservicemanager hl_hwservicemanager process { fork }",
            section,
        )
        toolbox_rules = [
            line for line in section
            if line.startswith("allow ") and " toolbox_exec " in line
        ]
        self.assertEqual(
            set(toolbox_rules),
            {
                "allow hl_launcher toolbox_exec file "
                "{ getattr open read execute map execute_no_trans }",
                "allow hl_sh toolbox_exec file "
                "{ getattr open read execute map execute_no_trans }",
            },
        )
        for line in section:
            if line.startswith("allow hl_launcher ") or line.startswith("allow hl_sh "):
                self.assertNotIn(
                    "system_file file { getattr open read execute map execute_no_trans }",
                    line,
                )

    def test_service_manager_startup_rules_present_and_narrow(self):
        section = gsel.build_section()
        expected = {
            "allow hl_servicemanager hl_servicemanager binder { set_context_mgr call transfer }",
            "allow hl_hwservicemanager hl_hwservicemanager binder { set_context_mgr call transfer }",
            "allow hl_servicemanager selinuxfs dir { search getattr open read }",
            "allow hl_hwservicemanager selinuxfs dir { search getattr open read }",
            "allow hl_servicemanager selinuxfs file { getattr open read map }",
            "allow hl_hwservicemanager selinuxfs file { getattr open read map }",
            "allow hl_servicemanager hl_servicemanager netlink_selinux_socket { create read write bind getattr }",
            "allow hl_hwservicemanager hl_hwservicemanager netlink_selinux_socket { create read write bind getattr }",
            "allow hl_servicemanager kernel security { compute_av }",
            "allow hl_hwservicemanager kernel security { compute_av }",
            "allow hl_servicemanager service_contexts_file file { getattr open read map }",
            "allow hl_servicemanager vendor_service_contexts_file file { getattr open read map }",
            "allow hl_hwservicemanager hwservice_contexts_file file { getattr open read map }",
        }
        for rule in expected:
            self.assertIn(rule, section)
        set_ctx = [line for line in section if "set_context_mgr" in line]
        self.assertEqual(
            set(set_ctx),
            {
                "allow hl_servicemanager hl_servicemanager binder { set_context_mgr call transfer }",
                "allow hl_hwservicemanager hl_hwservicemanager binder { set_context_mgr call transfer }",
            },
        )
        netlink = [line for line in section if " netlink_selinux_socket " in line]
        self.assertEqual(
            set(netlink),
            {
                "allow hl_servicemanager hl_servicemanager netlink_selinux_socket { create read write bind getattr }",
                "allow hl_hwservicemanager hl_hwservicemanager netlink_selinux_socket { create read write bind getattr }",
            },
        )
        compute_av = [line for line in section if " kernel security { compute_av }" in line]
        self.assertEqual(
            set(compute_av),
            {
                "allow hl_servicemanager kernel security { compute_av }",
                "allow hl_hwservicemanager kernel security { compute_av }",
            },
        )
        context_files = [
            line for line in section
            if " service_contexts_file " in line
            or " vendor_service_contexts_file " in line
            or " hwservice_contexts_file " in line
        ]
        self.assertEqual(
            set(context_files),
            {
                "allow hl_servicemanager service_contexts_file file { getattr open read map }",
                "allow hl_servicemanager vendor_service_contexts_file file { getattr open read map }",
                "allow hl_hwservicemanager hwservice_contexts_file file { getattr open read map }",
            },
        )
        # getcon() reads /proc/self/attr/current; the generic self/proc read
        # rules already cover that without a new write rule.
        for d in ("hl_servicemanager", "hl_hwservicemanager"):
            self.assertIn(f"allow {d} {d} file {{ read open getattr }}", section)
            self.assertIn(f"allow {d} proc file {{ read open getattr }}", section)

    def test_capability_allowlists_cover_zygote_and_inner_needs(self):
        section = gsel.build_section()
        launcher_caps = [
            "allow hl_launcher hl_launcher capability { setpcap }",
            "allow hl_launcher hl_launcher capability { sys_admin chown dac_override dac_read_search fowner fsetid }",
            "allow hl_launcher hl_launcher capability { kill setuid setgid setfcap setpcap sys_nice }",
            "allow hl_launcher hl_launcher capability { sys_chroot net_admin net_raw net_bind_service }",
            "allow hl_launcher hl_launcher capability { net_broadcast ipc_lock sys_boot sys_time sys_tty_config }",
        ]
        zygote_rule = (
            "allow hl_zygote hl_zygote capability "
            "{ chown dac_override dac_read_search fowner setgid setuid sys_admin setpcap }"
        )
        for rule in launcher_caps:
            self.assertIn(rule, section)
        self.assertIn(zygote_rule, section)
        cap_rules = [
            line for line in section
            if line.startswith("allow ") and " capability {" in line
        ]
        self.assertEqual(
            set(cap_rules),
            set(launcher_caps) | {zygote_rule},
        )
        for rule in cap_rules:
            for bad in ("mac_admin", "sys_module", "sys_ptrace"):
                self.assertNotIn(bad, rule)
        # sys_admin is now allowed for zygote (mount namespace unshare).
        # setpcap is now allowed for zygote (capget/capset in forkSystemServer).
        # getcap is NOT in capability class; it is in process class.
        self.assertIn("sys_admin", zygote_rule)
        self.assertIn("setpcap", zygote_rule)
        self.assertNotIn("getcap", zygote_rule)

    def test_no_host_control_or_storage_access(self):
        section = gsel.build_section()
        joined = "\n".join(section)
        for forbidden in (
            "ctl_default_prop", "ctl_start_prop", "ctl_stop_prop",
            "powerctl_prop", "property_socket", "vold_device",
            "block_device", "misc_block_device", "boot_block_device",
            "recovery_block_device", "update_engine_service",
            "recovery_service", "vold_service",
        ):
            self.assertNotIn(forbidden, joined)
        # No write/connect rule toward host init or property service.
        for dom in gsel.DOMAINS:
            self.assertNotIn(f"allow {dom} init ", joined)
            self.assertNotIn(f"allow {dom} property_socket ", joined)
            self.assertNotIn(f"allow {dom} ctl_", joined)

    def test_zygote_dex2oat_exec_rule_present_and_narrow(self):
        section = gsel.build_section()
        self.assertIn("allow hl_zygote apex_mnt_dir dir { search getattr }", section)
        self.assertIn("allow hl_zygote system_file dir { search getattr }", section)
        self.assertIn("allow hl_zygote same_process_hal_file file { read open getattr map execute }", section)
        self.assertIn(
            "allow hl_zygote dex2oat_exec file "
            "{ getattr open read execute map execute_no_trans }",
            section,
        )
        for line in section:
            if line.startswith("allow hl_zygote dex2oat_exec "):
                self.assertTrue(line.endswith("execute_no_trans }"))
                self.assertNotIn("transition", line)

    def test_zygote_self_file_rule_has_write(self):
        section = gsel.build_section()
        rule = "allow hl_zygote hl_zygote file { read open getattr write }"
        self.assertIn(rule, section)
        # Only hl_zygote has write on self file
        write_lines = [
            l for l in section
            if l.startswith("allow hl_zygote hl_zygote file ") and "write" in l
        ]
        self.assertEqual(write_lines, [rule])
        # write is a valid dir/file permission
        self.assertIn("write", rule)

    def test_zygote_self_process_rule_has_setcurrent(self):
        section = gsel.build_section()
        rule = "allow hl_zygote hl_zygote process { getcap setcap setcurrent }"
        self.assertIn(rule, section)
        # Only hl_zygote has setcurrent on self process
        setcurrent_lines = [
            l for l in section
            if l.startswith("allow hl_zygote hl_zygote process ") and "setcurrent" in l
        ]
        self.assertEqual(setcurrent_lines, [rule])

    def test_zygote_self_dir_rule_has_open_read(self):
        section = gsel.build_section()
        rule = "allow hl_zygote hl_zygote dir { search getattr open read }"
        self.assertIn(rule, section)
        # Only open and read added (no write, no create, no setattr)
        self.assertNotIn("write", rule)
        self.assertNotIn("create", rule)
        self.assertNotIn("setattr", rule)
        # Only one self-dir rule for hl_zygote
        self_dir_lines = [
            l for l in section
            if l.startswith("allow hl_zygote hl_zygote dir ")
        ]
        self.assertEqual(self_dir_lines, [rule])

    def test_zygote_capability_rule_exact_and_narrow(self):
        section = gsel.build_section()
        rule = (
            "allow hl_zygote hl_zygote capability "
            "{ chown dac_override dac_read_search fowner setgid setuid sys_admin setpcap }"
        )
        self.assertIn(rule, section)
        # Only one capability rule for hl_zygote on self
        cap_lines = [
            l for l in section
            if l.startswith("allow hl_zygote hl_zygote capability ")
        ]
        self.assertEqual(cap_lines, [rule])
        # getcap must not appear in the capability class (it belongs to process class)
        self.assertNotIn("getcap", rule)
        # setpcap is now allowed for zygote (capget/capset in forkSystemServer)
        self.assertIn("setpcap", rule)

    def test_heartbeat_write_rule_present(self):
        section = gsel.build_section()
        self.assertIn(
            "allow hl_heartbeat shell_data_file file { read write open getattr create unlink rename }",
            section,
        )

    def test_process_rules_allow_signull_for_liveness_checks(self):
        section = gsel.build_section()
        for src, dst in (
            ("hl_launcher", "hl_servicemanager"),
            ("hl_launcher", "hl_hwservicemanager"),
            ("hl_launcher", "hl_surfaceflinger"),
            ("hl_sh", "hl_bootanim"),
        ):
            self.assertIn(
                f"allow {src} {dst} process "
                "{ signal signull getsched getpgid setpgid share getattr }",
                section,
            )
        for line in section:
            if line.startswith("allow ") and " process { " in line and "signal " in line:
                self.assertIn("signull", line)

    def test_zygote_process_getcap_setcap_rule_present_and_narrow(self):
        section = gsel.build_section()
        # hl_zygote has two process rules: fork + getcap+setcap+setcurrent
        fork_rule = (
            "allow hl_zygote hl_zygote process "
            "{ fork sigchld signal signull getsched setsched getpgid setpgid share getattr }"
        )
        cap_rule = (
            "allow hl_zygote hl_zygote process "
            "{ getcap setcap setcurrent }"
        )
        self.assertIn(fork_rule, section)
        self.assertIn(cap_rule, section)
        # Only hl_zygote has getcap/setcap on process self
        getcap_lines = [l for l in section if l.startswith("allow hl_zygote hl_zygote process ") and "getcap" in l]
        self.assertEqual(getcap_lines, [cap_rule])
        setcap_lines = [l for l in section if l.startswith("allow hl_zygote hl_zygote process ") and "setcap" in l]
        self.assertEqual(setcap_lines, [cap_rule])
        # setcurrent should be in the cap rule
        setcurrent_lines = [l for l in section if l.startswith("allow hl_zygote hl_zygote process ") and "setcurrent" in l]
        self.assertEqual(setcurrent_lines, [cap_rule])

    def test_postinstall_pivot_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher postinstall_mnt_dir dir { getattr mounton open read search }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if " postinstall_mnt_dir " in line],
            [rule],
        )

    def test_launcher_binderfs_rules_present_and_narrow(self):
        section = gsel.build_section()
        dir_rule = "allow hl_launcher binderfs dir { search getattr open read mounton }"
        chr_rule = "allow hl_launcher binderfs chr_file { getattr open read write ioctl map }"
        self.assertIn(dir_rule, section)
        self.assertIn(chr_rule, section)
        self.assertEqual(
            [line for line in section if " binderfs " in line],
            [
                "allow hl_launcher binderfs filesystem { mount unmount }",
                dir_rule,
                chr_rule,
            ],
        )

    def test_rootfs_mounton_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher rootfs dir { search getattr mounton }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_launcher rootfs dir ")],
            [rule],
        )
        # Only hl_launcher has rootfs dir mounton; hl_zygote was added separately.
        mounton_lines = [line for line in section if " rootfs dir " in line and " mounton " in line]
        self.assertEqual(
            [l for l in mounton_lines if "hl_launcher" in l],
            [rule],
        )

    def test_zygote_rootfs_mounton_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_zygote rootfs dir { search getattr mounton }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_zygote rootfs dir ")],
            [rule],
        )
        self.assertEqual(
            [line for line in section if " rootfs dir " in line and " mounton " in line and "hl_zygote" in line],
            [rule],
        )
        # hl_zygote must have no other mounton rule anywhere.
        zygote_mounton = [line for line in section if line.startswith("allow hl_zygote ") and " mounton " in line]
        self.assertEqual(zygote_mounton, [rule])

    def test_proc_mounton_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher proc dir { search getattr mounton }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_launcher proc dir ")],
            [rule],
        )
        self.assertEqual(
            [line for line in section if " proc dir " in line and " mounton " in line],
            [rule],
        )

    def test_launcher_guest_enter_exec_has_execute_no_trans_and_narrow(self):
        section = gsel.build_section()
        rule = (
            "allow hl_launcher hl_guest_enter_exec file "
            "{ getattr open read execute map entrypoint execute_no_trans }"
        )
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_launcher hl_guest_enter_exec ")],
            [rule],
        )
        self.assertNotIn(
            "allow hl_launcher hl_guest_enter_exec file { getattr open read execute map entrypoint }",
            section,
        )

    def test_launcher_vold_exec_access_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher vold_exec file { getattr execute }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_launcher vold_exec ")],
            [rule],
        )

    def test_launcher_heartbeat_exec_access_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher hl_heartbeat_exec file { getattr open read execute map }"
        self.assertIn(rule, section)
        self.assertEqual(
            [line for line in section if line.startswith("allow hl_launcher hl_heartbeat_exec ")],
            [rule],
        )
        self.assertNotIn(
            "allow hl_launcher hl_heartbeat_exec file { getattr execute }",
            section,
        )
        self.assertNotIn(
            "allow hl_launcher hl_heartbeat_exec file { getattr open read execute map entrypoint }",
            section,
        )
        self.assertNotIn(
            "allow hl_launcher hl_heartbeat_exec file { getattr open read execute map entrypoint execute_no_trans }",
            section,
        )
        self.assertIn(
            "allow hl_heartbeat hl_heartbeat_exec file "
            "{ getattr open read execute map entrypoint execute_no_trans }",
            section,
        )

    def test_launcher_socket_device_mounton_rule_present_and_narrow(self):
        section = gsel.build_section()
        rule = "allow hl_launcher socket_device dir { search getattr mounton }"
        relabel_rule = "allow hl_launcher socket_device dir { relabelto }"
        tmpfs_rule = "allow hl_launcher tmpfs dir { relabelfrom setattr }"
        self.assertIn(rule, section)
        self.assertIn(relabel_rule, section)
        self.assertIn(tmpfs_rule, section)
        self.assertEqual(
            [line for line in section if " socket_device dir " in line and " mounton " in line],
            [rule],
        )
        self.assertEqual(
            [line for line in section if " socket_device dir " in line and " relabelto " in line],
            [relabel_rule],
        )
        self.assertEqual(
            [line for line in section if " tmpfs dir " in line and " relabelfrom " in line],
            [tmpfs_rule],
        )

    def test_launcher_binder_bind_mounton_rules_present_and_narrow(self):
        section = gsel.build_section()
        expected = [
            "allow hl_launcher binder_device chr_file { mounton }",
            "allow hl_launcher hwbinder_device chr_file { mounton }",
            "allow hl_launcher vndbinder_device chr_file { mounton }",
        ]
        self.assertEqual(
            [line for line in section if " chr_file " in line and "mounton" in line],
            expected,
        )
        for rule in expected:
            dev = rule.split()[2]
            self.assertIn(
                f"allow hl_launcher {dev} chr_file {{ getattr open read write ioctl map }}",
                section,
            )

    def test_validator_rejects_unknown_class_as_type_and_forbidden_target(self):
        bad = ["allow hl_launcher chr_file file { read }"]
        errors = gsel.validate(bad, gsel.load_host_policy())
        self.assertTrue(any("unknown target type 'chr_file'" in e for e in errors), errors)

        bad2 = ["type hl_launcher domain", "enforce hl_launcher",
                "allow hl_launcher vold_device chr_file { read }"]
        errors2 = gsel.validate(bad2, gsel.load_host_policy())
        self.assertTrue(any("forbidden target type 'vold_device'" in e for e in errors2), errors2)

    def test_validator_syntax_constraints(self):
        errors = gsel.validate([
            "type hl_x domain",
            "allow hl_x system_file file { read write open getattr map execute append unlink rename create setattr lock relabelfrom relabelto * }",
        ], gsel.load_host_policy())
        self.assertTrue(any("brace content exceeds 100" in e for e in errors), errors)
        self.assertTrue(any("wildcard" in e for e in errors), errors)
        self.assertTrue(any("domains without enforce" in e for e in errors), errors)


class BinderfsPremountFlowTests(unittest.TestCase):
    def test_guest_heartbeat_paths_match_across_switch_and_inner(self):
        switch_text = (ROOT / "runtime" / "switch.sh").read_text(encoding="utf-8")
        inner_text = (ROOT / "runtime" / "inner.sh").read_text(encoding="utf-8")
        host_path = "$STAGE/data/local/tmp/honorlineage/guest_heartbeat"
        guest_path = "/data/local/tmp/honorlineage/guest_heartbeat"
        self.assertEqual(host_path, "$STAGE/data" + guest_path[len("/data"):])
        self.assertIn(f'WD_HEARTBEAT_FILE="{host_path}"', switch_text)
        self.assertIn('--heartbeat-file "$WD_HEARTBEAT_FILE"', switch_text)
        self.assertNotIn('--heartbeat-file "$STAGE/guest_heartbeat"', switch_text)
        self.assertIn(f"--heartbeat-file {guest_path}", inner_text)
        self.assertNotIn(
            "data/local/tmp/honorlineage/data/local/tmp/honorlineage",
            switch_text + inner_text,
        )

    def test_startup_liveness_failure_never_waits_on_live_daemon(self):
        text = (ROOT / "runtime" / "inner.sh").read_text(encoding="utf-8")
        self.assertIn("wait_dead_child() {", text)
        self.assertIn("/^State:/{print $2; exit}", text)
        self.assertIn("''|Z|X|x) wait \"$_wpid\" ;;", text)
        self.assertIn(
            'if wait_dead_child "$SM_PID"; then SM_RC=0; else SM_RC=$?; fi', text
        )
        self.assertIn(
            'if wait_dead_child "$HWM_PID"; then HWM_RC=0; else HWM_RC=$?; fi', text
        )
        self.assertNotIn('if wait "$SM_PID"', text)
        self.assertNotIn('if wait "$HWM_PID"', text)
        self.assertIn("liveness check failed while pid $SM_PID is still live", text)
        self.assertIn("liveness check failed while pid $HWM_PID is still live", text)

    def test_inner_mounts_before_transition_and_verifies_after_pivot(self):
        text = (ROOT / "runtime" / "inner.sh").read_text()
        mount = text.index(
            '"$BB" mount -t binder -o fscontext=u:object_r:binderfs:s0 binder "$BINDERFS_PRE"'
        )
        transition = text.index('exec "$HELPER_PRE" inner /system/bin/sh')
        pivot = text.index("pivot_root . postinstall")
        post_verify = text.index('_binderfs_mounted /hl_binderfs')
        self.assertLess(mount, transition)
        self.assertLess(transition, pivot)
        self.assertLess(pivot, post_verify)
        self.assertNotIn(
            'mount -t binder -o fscontext=u:object_r:binderfs:s0 binder /hl_binderfs',
            text,
        )
        self.assertIn("[ ! -c /hl_binderfs/binder-control ]", text)
        self.assertIn("_binderfs_label_ok /hl_binderfs", text)

    def test_inner_checks_and_logs_each_private_binder_node_label_before_bind(self):
        text = (ROOT / "runtime" / "inner.sh").read_text()
        label_check = text.index('if ! _node_label=$(/system/bin/ls -Z "/hl_binderfs/$_node"')
        bind = text.index('mount --bind "/hl_binderfs/$_node" "/dev/$_node"')
        self.assertLess(label_check, bind)
        self.assertIn('binder) _node_type="binder_device"', text)
        self.assertIn('hwbinder) _node_type="hwbinder_device"', text)
        self.assertIn('vndbinder) _node_type="vndbinder_device"', text)
        self.assertIn('echo "[inner] BinderFS node $_node ls -Z: $_node_label"', text)
        self.assertIn('*"u:object_r:${_node_type}:s0"*', text)

    def test_symlinked_dev_binder_bind_check_is_symlink_aware_and_fail_closed(self):
        text = (ROOT / "runtime" / "inner.sh").read_text()
        helper = text.index("_binder_bind_visible()")
        self.assertIn('_bv_target=$("$BB" readlink -f "/dev/$_bv_node"', text)
        self.assertIn('_bv_target="/dev/$_bv_node"', text)
        self.assertIn("if ($5 != t) next", text)
        self.assertIn('if ($4 != node) next', text)
        self.assertIn('if (index($0, " - binder ") == 0) next', text)
        self.assertLess(helper, text.index('_binder_bind_visible "$_node"'))
        self.assertNotIn(
            'awk -v t="/dev/$_node" \'$5 == t {found=1} END {exit !found}\'',
            text,
        )
        self.assertIn("/dev/*) ;;\n    *)", text)

    def test_prepare_drops_obsolete_binderfs_staging_bind(self):
        text = (ROOT / "runtime" / "prepare.sh").read_text()
        self.assertNotIn("hl_binderfs_mnt", text)
        self.assertIn('assert_inside_rootfs "$ROOTFS/hl_binderfs"', text)
        self.assertIn('[ -d "$ROOTFS/hl_binderfs" ]', text)


if __name__ == "__main__":
    unittest.main()
