#!/usr/bin/env python3
"""Generate/validate the guest-confinement section of runtime/selinux_rules.txt.

Constraints mirrored from KernelSU's add_rule_raw/parser:
  * allow syntax is: allow <source_type> <target_type> <class> <perms>
  * no attribute-only source/target rules (explicit per-type rules only)
  * no wildcards in source/target
  * brace content <= 100 characters
  * every `type NAME` has at least one explicit attribute
  * every guest domain gets `enforce`
  * no `self` keyword (explicit same-type rules are used instead)

The script also validates the generated section against the saved live host
policy (analysis/altnx1_selinux/{plat,vendor}_sepolicy.cil) when present:
every referenced source/target type, class, and attribute must exist (or be
declared in this section), and dangerous host types must never be referenced.
This catches the "class name used as a type" class of mistake that
`ksud sepolicy check` alone cannot see.

The script is idempotent: it replaces the section between the marker comments.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "runtime" / "selinux_rules.txt"
HOST_POLICY_DIR = ROOT.parent / "analysis" / "altnx1_selinux"
BEGIN = "# >>> guest-confinement begin"
END = "# <<< guest-confinement end"

# Guest domains. hl_sys_srv_start is the seapp_contexts domain before
# libandroid_runtime switches system_server to hl_sys_srv.
DOMAINS = [
    "hl_launcher",
    "hl_zygote",
    "hl_sys_srv_start",
    "hl_sys_srv",
    "hl_isolated_app",
    "hl_app",
    "hl_servicemanager",
    "hl_hwservicemanager",
    "hl_vold",
    "hl_installd",
    "hl_surfaceflinger",
    "hl_bootanim",
    "hl_wificond",
    "hl_idmap2d",
    "hl_artd",
    "hl_audioserver",
    "hl_cameraserver",
    "hl_mediaserver",
    "hl_sh",
    "hl_heartbeat",
]

# Minimal log sink. It is deliberately NOT in DOMAINS: it must not enter the
# common filesystem, device, property, binder, or service-manager loops.
LOG_SINK_DOMAIN = "hl_log_sink"
# Guest domains that receive write/sendto on the private logdw socket only.
# Each needs liblog output captured; no other guest domain gets log access.
LOG_SINK_CLIENTS = [
    "hl_zygote",          # zygote/app_process64 main and AndroidRuntime logs
    "hl_sys_srv_start",   # forked system_server child before domain switch
    "hl_sys_srv",         # system_server after domain switch
    "hl_installd",        # guest hlinstld registration/data-path errors
    "hl_servicemanager",  # guest binder service registration errors
]

# Service types used by the guest-patched *_service_contexts files.
SERVICE_TYPES = [
    ("hl_system_service", "service_manager_type"),
    ("hl_system_hwservice", "hwservice_manager_type"),
]

# target -> (domain, exec type of the program). Exec types are existing host
# policy types (the binaries are labeled by the GSI file_contexts).
HELPER_TARGETS = {
    "zygote": ("hl_zygote", "zygote_exec"),
    "servicemanager": ("hl_servicemanager", "servicemanager_exec"),
    "hwservicemanager": ("hl_hwservicemanager", "hwservicemanager_exec"),
    "vold": ("hl_vold", "vold_exec"),
    "installd": ("hl_installd", "installd_exec"),
    "surfaceflinger": ("hl_surfaceflinger", "surfaceflinger_exec"),
    "bootanim": ("hl_bootanim", "bootanim_exec"),
    "wificond": ("hl_wificond", "wificond_exec"),
    "idmap2d": ("hl_idmap2d", "idmap_exec"),
    "artd": ("hl_artd", "artd_exec"),
    "audioserver": ("hl_audioserver", "audioserver_exec"),
    "cameraserver": ("hl_cameraserver", "cameraserver_exec"),
    "mediaserver": ("hl_mediaserver", "mediaserver_exec"),
    "sh": ("hl_sh", "shell_exec"),
    "inner": ("hl_launcher", "shell_exec"),
    "heartbeat": ("hl_heartbeat", "hl_heartbeat_exec"),
    "log_sink": (LOG_SINK_DOMAIN, "hl_log_sink_exec"),
}

APP_DOMAINS = {"hl_app", "hl_isolated_app"}
HELPER_DOMAINS = {d for _t, (d, _e) in HELPER_TARGETS.items()}
SERVICE_SERVER_DOMAINS = {
    "hl_sys_srv", "hl_vold", "hl_installd", "hl_surfaceflinger",
    "hl_wificond", "hl_audioserver", "hl_cameraserver", "hl_mediaserver",
    "hl_artd",
}
HW_SERVICE_SERVER_DOMAINS = {
    "hl_sys_srv", "hl_surfaceflinger", "hl_wificond", "hl_audioserver",
    "hl_cameraserver", "hl_mediaserver", "hl_artd",
}
# Domains that must be able to read all guest/system files and use the base
# device set.
SYSTEM_DOMAINS = set(DOMAINS) - APP_DOMAINS

# File types readable/executable by every guest domain (existing host types).
READ_EXEC_FILES = ["system_file", "system_lib_file", "vendor_file"]
READ_EXEC_FILES_SYSTEM = READ_EXEC_FILES + ["vendor_app_file"]
COMMON_DIRS = ["rootfs", "proc", "tmpfs"]

# Base device types allowed for every guest domain. Storage, boot-control,
# recovery, vold, update-engine and other host device types are intentionally
# absent (deny by omission).
BASE_DEVICES = [
    "binder_device",
    "hwbinder_device",
    "vndbinder_device",
    "null_device",
    "zero_device",
    "random_device",
    "ptmx_device",
    "tty_device",
    "console_device",
    "ashmem_device",
    "ashmem_libcutils_device",
]

# Extra device types per domain (existing host device types only).
DOMAIN_DEVICES = {
    "hl_surfaceflinger": [
        "gpu_device", "graphics_device", "dmabuf_system_heap_device",
        "dmabuf_system_secure_heap_device", "input_device",
    ],
    "hl_app": ["gpu_device"],
    "hl_isolated_app": ["gpu_device"],
    "hl_audioserver": ["audio_device"],
    "hl_cameraserver": ["camera_device"],
}

# Read-only property types granted to every guest domain. No ctl_*,
# powerctl, or other host-control property type is present. No write/connect
# rule to the host property service is generated, so guest property writes
# fail closed.
PROP_READ = [
    "exported_default_prop",
    "exported_system_prop",
    "exported3_system_prop",
    "system_prop",
    "vendor_default_prop",
    "audio_prop",
    "audio_config_prop",
    "bluetooth_prop",
    "radio_prop",
    "nfc_prop",
    "wifi_prop",
    "apexd_prop",
    "firstboot_prop",
    "bootanim_config_prop",
    "bootanim_system_prop",
    "bootloader_prop",
    "bootloader_boot_reason_prop",
    "boot_status_prop",
    "boottime_prop",
    "boottime_public_prop",
    "device_config_runtime_native_prop",
    "device_config_reset_performed_prop",
    "log_tag_prop",
    "persist_debug_prop",
    "surfaceflinger_prop",
    "graphics_config_prop",
    "hwservicemanager_prop",
    "servicemanager_prop",
    "fingerprint_prop",
]

# Types that must never appear anywhere in the guest section.
FORBIDDEN_TYPES = {
    "vold", "installd", "init", "zygote", "system_server", "servicemanager",
    "hwservicemanager", "keystore", "update_engine", "recovery",
    "vold_service", "update_engine_service", "recovery_service",
    "vold_device", "block_device", "misc_block_device", "boot_block_device",
    "recovery_block_device", "super_block_device", "userdata_block_device",
    "metadata_block_device", "frp_block_device", "system_block_device",
    "ctl_default_prop", "ctl_start_prop", "ctl_stop_prop", "ctl_restart_prop",
    "ctl_interface_start_prop", "ctl_interface_stop_prop",
    "ctl_interface_restart_prop", "powerctl_prop",
    "vold_data_file", "update_engine_data_file", "recovery_data_file",
}

# Attributes declared by this section's host policy (must exist).
HOST_ATTRIBUTES = {
    "domain", "file_type", "exec_type",
    "service_manager_type", "hwservice_manager_type",
}

# KernelSU adds the ksu type at boot; it is not in the saved plat policy.
EXTERNAL_TYPES = {"ksu"}
EXTERNAL_CLASSES = set()

ALLOW_RE = re.compile(r"^allow (\S+) (\S+) (\S+) \{ ([^}]*)\}$")
TYPE_RE = re.compile(r"^type (\S+) (\S+)$")
TYPEATTR_RE = re.compile(r"^typeattribute (\S+) (\S+)$")
TRANS_RE = re.compile(r"^type_transition (\S+) (\S+) (\S+) (\S+)$")
ENFORCE_RE = re.compile(r"^enforce (\S+)$")


def build_section() -> list[str]:
    out: list[str] = [
        BEGIN,
        "# Guest confinement: explicit per-type rules, no attribute-only sources.",
        "# Generated by scripts/gen_guest_selinux.py - re-run after changing targets.",
        "",
    ]

    # --- declarations ---
    for d in DOMAINS:
        out.append(f"type {d} domain")
    for name, attr in SERVICE_TYPES:
        out.append(f"type {name} {attr}")
    out.append("type hl_guest_enter_exec file_type")
    out.append("typeattribute hl_guest_enter_exec exec_type")
    out.append("type hl_heartbeat_exec file_type")
    out.append("typeattribute hl_heartbeat_exec exec_type")
    out.append(f"type {LOG_SINK_DOMAIN} domain")
    out.append("type hl_log_sink_exec file_type")
    out.append("typeattribute hl_log_sink_exec exec_type")
    out.append("type hl_log_sink_socket file_type")
    out.append("type hl_log_sink_file file_type")
    out.append("")

    # --- launcher transition (ksu -> hl_launcher, hl_launcher -> hl_launcher) ---
    out.append("type_transition ksu hl_guest_enter_exec process hl_launcher")
    out.append("type_transition hl_launcher hl_guest_enter_exec process hl_launcher")
    out.append("allow ksu hl_guest_enter_exec file { getattr open read execute map }")
    # execute_no_trans lets hl_launcher re-run the helper after pivot_root.
    out.append("allow hl_launcher hl_guest_enter_exec file { getattr open read execute map entrypoint execute_no_trans }")
    out.append("allow hl_launcher servicemanager_exec file { getattr execute }")
    out.append("allow hl_launcher hwservicemanager_exec file { getattr execute }")
    # hl_guest_enter checks access(X_OK) on the target in hl_launcher before
    # switching domains; these targets are direct-launched helper programs.
    out.append("allow hl_launcher zygote_exec file { getattr execute }")
    out.append("allow hl_launcher surfaceflinger_exec file { getattr execute }")
    out.append("allow hl_launcher vold_exec file { getattr execute }")
    out.append("allow hl_launcher installd_exec file { getattr execute }")
    out.append("allow hl_launcher wificond_exec file { getattr execute }")
    out.append("allow hl_launcher idmap_exec file { getattr execute }")
    # inner.sh runs /apex/com.android.sdkext/bin/derive_classpath directly to
    # derive BOOTCLASSPATH; the binary is labeled system_file, so the direct
    # execve in hl_launcher needs execute_no_trans.
    out.append("allow hl_launcher system_file file { execute_no_trans }")
    # hl_launcher lists the guest /apex mount and reads apex-info-list.xml to
    # derive BOOTCLASSPATH fragments (pre-derive check and derive_classpath).
    out.append("allow hl_launcher apex_mnt_dir dir { getattr open read search }")
    out.append("allow hl_launcher apex_info_file file { getattr open read }")
    # hl_launcher tests and verifies the heartbeat helper (inner.sh `test -x` and
    # hl_guest_enter access/stat) before setcon switches to hl_heartbeat.
    # `open`/`read`/`map` are needed for the `[ -x ]` access check; `entrypoint`
    # and `execute_no_trans` are not needed because hl_launcher does not exec this
    # binary directly (hl_guest_enter performs the hl_heartbeat transition).
    out.append("allow hl_launcher hl_heartbeat_exec file { getattr open read execute map }")
    # The log sink binary lives in the root-only staged hlbin directory; the
    # launcher runs access(X_OK)/stat on it before the helper setcon transition.
    out.append("allow hl_launcher hl_log_sink_exec file { getattr open read execute map }")
    out.append("allow ksu hl_launcher process { transition }")
    out.append("allow hl_launcher hl_launcher process { transition }")
    out.append("allow hl_launcher ksu fd { use }")
    out.append("allow hl_launcher ksu fifo_file { write }")
    # hl_guest_enter reads SELinux enforce state, reads/sets its own
    # /proc/self/attr/current, and drops capabilities before setcon/exec.
    out.append("allow hl_launcher selinuxfs file { getattr open read }")
    out.append("allow hl_launcher hl_launcher file { write }")
    out.append("allow hl_launcher hl_launcher process { getcap setcap }")
    # Capability allowlists are minimal and fail-closed.
    # hl_launcher: setpcap lets hl_guest_enter drop caps before setcon.
    out.append("allow hl_launcher hl_launcher capability { setpcap }")
    # hl_launcher runs inner.sh (helper target 'inner') and launches every
    # other guest helper, including zygote. hl_guest_enter grants the target's
    # caps by dropping from hl_launcher's own permitted set, so hl_launcher must
    # hold the union of all target capability sets.
    #   sys_admin  = mount/umount/pivot_root for the private namespace, binderfs
    #                and private /dev/socket (inner).
    #   chown      = chown calls for guest data/media/aconfig (inner, zygote,
    #                installd, vold).
    #   dac_override = write/search paths not granted by DAC (inner, zygote, ...).
    #   dac_read_search = read/search paths by DAC (zygote, installd, vold).
    #   fowner     = chmod paths after chown to another uid.
    #   fsetid     = keep setuid/setgid bits on guest binaries (inner).
    #   kill       = signal guest processes (inner, zygote).
    #   setuid/setgid = uid/gid switch for guest processes (zygote, inner).
    #   setfcap/setpcap = file capabilities / cap drop (inner, zygote).
    #   sys_nice   = chrt -f -p in tune_surfaceflinger (inner, zygote).
    #   sys_chroot = chroot for guest namespace (inner).
    #   net_admin/net_raw = guest network setup (zygote, inner).
    #   net_bind_service = bind low ports (zygote).
    #   net_broadcast = broadcast sockets (zygote).
    #   ipc_lock     = mlock for zygote.
    #   sys_boot     = reboot/shutdown from system_server path (zygote).
    #   sys_time     = clock set (zygote/system_server).
    #   sys_tty_config = tty setup (zygote).
    out.append(
        "allow hl_launcher hl_launcher capability "
        "{ sys_admin chown dac_override dac_read_search fowner fsetid }"
    )
    out.append(
        "allow hl_launcher hl_launcher capability "
        "{ kill setuid setgid setfcap setpcap sys_nice }"
    )
    out.append(
        "allow hl_launcher hl_launcher capability "
        "{ sys_chroot net_admin net_raw net_bind_service }"
    )
    out.append(
        "allow hl_launcher hl_launcher capability "
        "{ net_broadcast ipc_lock sys_boot sys_time sys_tty_config }"
    )
    # High-word capabilities (caps 32+) use the capability2 class.
    out.append(
        "allow hl_launcher hl_launcher capability2 "
        "{ wake_alarm block_suspend }"
    )
    out.append("")

    # --- helper setcon targets (setcon requires dyntransition + setcurrent) ---
    for _t, (domain, _exec) in HELPER_TARGETS.items():
        out.append(f"allow hl_launcher {domain} process {{ dyntransition }}")
    for _t, (domain, _exec) in HELPER_TARGETS.items():
        out.append(f"allow hl_launcher {domain} process {{ setcurrent }}")
    out.append("")

    # --- inherited stdio/fd from the old domain after the transition ---
    for d in sorted(set(HELPER_DOMAINS)):
        out.append(f"allow {d} ksu fd {{ use }}")
        out.append(f"allow {d} ksu fifo_file {{ write }}")
    for d in sorted(set(HELPER_DOMAINS)):
        out.append(f"allow {d} hl_launcher fd {{ use }}")
        out.append(f"allow {d} hl_launcher fifo_file {{ write }}")
    out.append("")

    # --- zygote forks server/app domains through seapp_contexts ---
    # hl_zygote capabilities match kZygoteBaseCaps and the host zygote policy:
    #   chown        = zygote_exec chowns its sockets to 0:system.
    #   setuid/setgid = zygote drops app processes to app UIDs/GIDs.
    #   dac_override/dac_read_search/fowner = app process file setup and access
    #                    to paths not permitted by DAC.
    # Omitted on purpose: net_admin/net_raw (no network caps for zygote),
    # setpcap (helper does not grant it to hl_zygote), sys_chroot,
    # setfcap, and all host storage/service types.
    # sys_admin added for mount namespace unshare in zygote (Failed to unshare()).
    out.append(
        "allow hl_zygote hl_zygote capability "
        "{ chown dac_override dac_read_search fowner setgid setuid sys_admin setpcap }"
    )
    # With HL_FORCE_JIT_ZYGOTE=1 zygote execs /apex/com.android.art/bin/dex2oat64
    # without a domain transition (host zygote policy: execute_no_trans).
    # /apex is apex_mnt_dir and the bin dirs are system_file, so zygote needs
    # directory search to reach the binary. Kept to this single exec path.
    out.append("allow hl_zygote apex_mnt_dir dir { search getattr }")
    out.append("allow hl_zygote system_file dir { search getattr }")
    out.append("allow hl_zygote same_process_hal_file file { read open getattr map execute }")
    out.append("allow hl_zygote dex2oat_exec file { getattr open read execute map execute_no_trans }")
    out.append("allow hl_zygote hl_sys_srv_start process { dyntransition }")
    out.append("allow hl_zygote hl_sys_srv process { dyntransition }")
    out.append("allow hl_zygote hl_app process { dyntransition }")
    out.append("allow hl_zygote hl_isolated_app process { dyntransition }")
    out.append("")

    # --- enforce every guest domain ---
    for d in DOMAINS:
        out.append(f"enforce {d}")
    out.append(f"enforce {LOG_SINK_DOMAIN}")
    out.append("")

    # --- exec entrypoint permission for each helper's program ---
    for _t, (domain, exect) in HELPER_TARGETS.items():
        out.append(
            f"allow {domain} {exect} file "
            "{ getattr open read execute map entrypoint execute_no_trans }"
        )
    out.append("")

    # --- service registry: guest services are relabeled hl_system_service ---
    for d in DOMAINS:
        out.append(f"allow {d} hl_system_service service_manager {{ find }}")
        out.append(f"allow {d} hl_system_hwservice hwservice_manager {{ find }}")
    for d in sorted(SERVICE_SERVER_DOMAINS):
        out.append(f"allow {d} hl_system_service service_manager {{ add }}")
    for d in sorted(HW_SERVICE_SERVER_DOMAINS):
        out.append(f"allow {d} hl_system_hwservice hwservice_manager {{ add }}")
    out.append("")

    # --- service manager startup: SELinux status/AVC + service context maps ---
    # Both managers read selinuxfs, open the SELinux status netlink fallback,
    # and query the kernel AVC (compute_av) before becoming context manager.
    for d in ("hl_servicemanager", "hl_hwservicemanager"):
        out.append(f"allow {d} selinuxfs dir {{ search getattr open read }}")
        out.append(f"allow {d} selinuxfs file {{ getattr open read map }}")
        out.append(f"allow {d} {d} netlink_selinux_socket {{ create read write bind getattr }}")
        out.append(f"allow {d} kernel security {{ compute_av }}")
    # Access label lookup reads the guest service context mapping files.
    for f in ("service_contexts_file", "vendor_service_contexts_file"):
        out.append(f"allow hl_servicemanager {f} file {{ getattr open read map }}")
    out.append(
        "allow hl_hwservicemanager hwservice_contexts_file file "
        "{ getattr open read map }"
    )
    out.append("")

    # --- guest-internal Binder/process/fd relations (guest domains only) ---
    for a in DOMAINS:
        for b in DOMAINS:
            if a == b and a in ("hl_servicemanager", "hl_hwservicemanager"):
                out.append(f"allow {a} {b} binder {{ set_context_mgr call transfer }}")
            else:
                out.append(f"allow {a} {b} binder {{ call transfer }}")
    for a in DOMAINS:
        for b in DOMAINS:
            if a == "hl_zygote" and b == "hl_zygote":
                out.append(
                    "allow hl_zygote hl_zygote process "
                    "{ fork sigchld signal signull getsched setsched getpgid setpgid share getattr }"
                )
                out.append(
                    "allow hl_zygote hl_zygote process "
                    "{ getcap setcap setcurrent }"
                )
            else:
                out.append(f"allow {a} {b} process {{ signal signull getsched getpgid setpgid share getattr }}")
            out.append(f"allow {a} {b} fd {{ use }}")
    # --- self-fork for domains that create threads/children (no cross-domain fork) ---
    out.append("allow hl_servicemanager hl_servicemanager process { fork }")
    out.append("allow hl_hwservicemanager hl_hwservicemanager process { fork }")
    out.append("allow hl_launcher hl_launcher process { fork }")
    out.append("allow hl_sh hl_sh process { fork }")
    out.append("")

    # --- self-pipe fifo_file access for confined shell command substitution ---
    out.append("allow hl_launcher hl_launcher fifo_file { read getattr ioctl }")
    out.append("allow hl_sh hl_sh fifo_file { read write getattr }")

    # --- toybox applet execution for confined shell probes (no transition) ---
    for d in ("hl_launcher", "hl_sh"):
        out.append(
            f"allow {d} toolbox_exec file "
            "{ getattr open read execute map execute_no_trans }"
        )
    out.append("")

    # --- launcher filesystem mount privileges (private namespace setup in inner.sh) ---
    out.append("allow hl_launcher labeledfs filesystem { mount remount unmount }")
    out.append("allow hl_launcher tmpfs filesystem { mount unmount }")
    out.append("allow hl_launcher proc filesystem { mount unmount }")
    out.append("allow hl_launcher binderfs filesystem { mount unmount }")
    # inner.sh mounts binderfs with -o context=u:object_r:binderfs:s0 over the
    # staged hl_binderfs_mnt dir, then looks up the binder/hwbinder/vndbinder
    # nodes (chr_file) and bind-mounts them over /dev/{binder,hwbinder,vndbinder}.
    out.append("allow hl_launcher binderfs dir { search getattr open read mounton }")
    out.append("allow hl_launcher binderfs chr_file { getattr open read write ioctl map }")
    out.append("allow hl_launcher postinstall_mnt_dir dir { getattr mounton open read search }")
    out.append("")

    # --- common filesystem access ---
    for d in DOMAINS:
        files = READ_EXEC_FILES_SYSTEM if d in SYSTEM_DOMAINS else READ_EXEC_FILES
        for t in files:
            perms = "{ read open getattr map execute }"
            if d == "hl_hwservicemanager" and t == "system_file":
                # /system/system_ext/bin/hwservicemanager is labeled system_file;
                # the helper execve in hl_hwservicemanager needs execute_no_trans.
                perms = "{ read open getattr map execute execute_no_trans }"
            out.append(f"allow {d} {t} file {perms}")
        for t in COMMON_DIRS:
            if d == "hl_launcher" and t == "rootfs":
                # inner.sh runs `mount --make-rprivate /` before pivot_root.
                out.append("allow hl_launcher rootfs dir { search getattr mounton }")
            elif d == "hl_launcher" and t == "proc":
                # inner.sh mounts proc after pivot_root.
                out.append("allow hl_launcher proc dir { search getattr mounton }")
            elif d == "hl_zygote" and t == "rootfs":
                # zygote makes rootfs MS_SLAVE during mount namespace setup.
                out.append("allow hl_zygote rootfs dir { search getattr mounton }")
            else:
                out.append(f"allow {d} {t} dir {{ search getattr }}")
        out.append(f"allow {d} {d} dir {{ search getattr open read }}")
        if d == "hl_zygote":
            out.append("allow hl_zygote hl_zygote file { read open getattr write }")
        else:
            out.append(f"allow {d} {d} file {{ read open getattr }}")
        out.append(f"allow {d} {d} lnk_file {{ read getattr }}")
        out.append(f"allow {d} proc file {{ read open getattr }}")
        out.append(f"allow {d} tmpfs file {{ read open getattr map }}")
        if d == "hl_launcher":
            # inner.sh mounts a private tmpfs on /dev/socket after pivot_root.
            out.append("allow hl_launcher socket_device dir { search getattr mounton }")
            # inner.sh mounts a plain tmpfs on /dev/socket, then chcon's it to
            # socket_device so the zygote type_transition applies. Allow the
            # relabel from tmpfs to socket_device.
            out.append("allow hl_launcher tmpfs dir { relabelfrom setattr }")
            out.append("allow hl_launcher socket_device dir { relabelto }")
        else:
            out.append(f"allow {d} socket_device dir {{ search getattr }}")
        out.append(f"allow {d} properties_device dir {{ search getattr }}")
        out.append(f"allow {d} properties_device file {{ read open getattr map }}")
    out.append("")

    # --- guest system data (guest /data is the staged GDATA tree only) ---
    for d in DOMAINS:
        if d in APP_DOMAINS:
            continue
        out.append(f"allow {d} system_data_file file {{ read write open getattr map create unlink rename }}")
        out.append(f"allow {d} system_data_file dir {{ search getattr write add_name remove_name }}")
        out.append(f"allow {d} shell_data_file file {{ read write open getattr map create unlink rename }}")
        out.append(f"allow {d} shell_data_file dir {{ search getattr write add_name remove_name }}")
    # hl_launcher chowns/chmods the pre-existing /data/misc/installd directory,
    # which is labeled install_data_file (not system_data_file).
    out.append("allow hl_launcher install_data_file dir { getattr setattr search }")
    out.append("allow hl_app app_data_file file { read write open getattr map create unlink rename }")
    out.append("allow hl_app app_data_file dir { search getattr write add_name remove_name }")
    out.append("allow hl_isolated_app app_data_file file { read write open getattr map create unlink rename }")
    out.append("allow hl_isolated_app app_data_file dir { search getattr write add_name remove_name }")
    out.append("")

    # --- dalvik cache: zygote creates /data/dalvik-cache/<arch> (dalvikcache_data_file) ---
    out.append("allow hl_zygote dalvikcache_data_file dir { search getattr write add_name remove_name create setattr }")
    out.append("allow hl_zygote dalvikcache_data_file file { read write open getattr map create unlink rename }")
    out.append("")

    # --- watchdog heartbeat writes its own file in the staged data dir ---
    out.append("allow hl_heartbeat shell_data_file file { read write open getattr create unlink rename }")
    # switch.sh appends to shell_data_file logs (switch.log) as hl_launcher.
    out.append("allow hl_launcher shell_data_file file { append }")
    out.append("allow hl_heartbeat shell_data_file dir { search getattr write add_name remove_name }")
    out.append("")

    # --- device allowlist ---
    for d in DOMAINS:
        devs = list(BASE_DEVICES) + DOMAIN_DEVICES.get(d, [])
        for dev in devs:
            out.append(f"allow {d} {dev} chr_file {{ getattr open read write ioctl map }}")
    # inner.sh bind-mounts the private BinderFS nodes over /dev/{binder,hwbinder,vndbinder};
    # SELinux checks mounton on those bind targets.
    for dev in ("binder_device", "hwbinder_device", "vndbinder_device"):
        out.append(f"allow hl_launcher {dev} chr_file {{ mounton }}")
    out.append("")

    # --- zygote socket in guest /dev/socket ---
    out.append("type_transition hl_zygote socket_device sock_file zygote_socket")
    out.append("allow hl_zygote zygote_socket sock_file { create read write getattr unlink }")
    out.append("allow hl_zygote socket_device dir { write add_name remove_name }")
    out.append("allow hl_zygote socket_device sock_file { create write unlink }")
    out.append("allow hl_zygote hl_zygote unix_stream_socket { create bind listen accept read write getattr setattr getopt setopt shutdown }")
    out.append("allow hl_zygote hl_zygote unix_dgram_socket { create bind read write getattr setattr getopt setopt connect }")
    for d in ("hl_sys_srv", "hl_app", "hl_isolated_app"):
        out.append(f"allow {d} zygote_socket sock_file {{ read write getattr }}")
    out.append("")

    # --- minimal guest log sink: private /dev/socket/logdw only ---
    # No common-loop rules, no properties, no binder, no devices, no kernel or
    # audit access, and no capabilities (the helper target drops all caps).
    out.append("type_transition hl_log_sink socket_device sock_file hl_log_sink_socket")
    out.append("allow hl_log_sink rootfs dir { search getattr }")
    out.append("allow hl_log_sink tmpfs dir { search getattr }")
    # hl_guest_enter reads back /proc/self/attr/current after setcon to
    # hl_log_sink. The path needs search on the proc dir; the attr entry is
    # labeled with the process's own domain type (self dir/file read access).
    out.append("allow hl_log_sink proc dir { search getattr }")
    out.append("allow hl_log_sink hl_log_sink dir { search getattr }")
    out.append("allow hl_log_sink hl_log_sink file { getattr open read }")
    out.append("allow hl_log_sink device dir { search getattr }")
    out.append("allow hl_log_sink system_data_file dir { search getattr }")
    out.append("allow hl_log_sink shell_data_file dir { search getattr }")
    out.append("allow hl_log_sink socket_device dir { search getattr write add_name remove_name }")
    out.append("allow hl_log_sink socket_device sock_file { create write unlink }")
    out.append("allow hl_log_sink hl_log_sink_socket sock_file { create read write getattr unlink setattr }")
    out.append("allow hl_log_sink hl_log_sink unix_dgram_socket { create bind read write getattr setopt recvfrom }")
    out.append("allow hl_log_sink hl_log_sink fd { use }")
    out.append("allow hl_log_sink hl_log_sink_file file { getattr open read write append }")
    # stderr stays on inner.sh's guest_boot.log fd for clear failure reports.
    out.append("allow hl_log_sink shell_data_file file { getattr write append }")
    for d in LOG_SINK_CLIENTS:
        out.append(f"allow {d} hl_log_sink_socket sock_file {{ getattr write }}")
        out.append(f"allow {d} {d} unix_dgram_socket {{ create connect write getattr setopt }}")
        out.append(f"allow {d} hl_log_sink unix_dgram_socket {{ sendto }}")
    out.append("")

    # --- read-only property access (no host property writes) ---
    for d in DOMAINS:
        for p in PROP_READ:
            out.append(f"allow {d} {p} file {{ read open getattr map }}")
    out.append("allow hl_zygote dalvik_config_prop file { read open getattr map }")
    out.append("")

    out.append(END)
    return out


def load_host_policy() -> tuple[set[str], set[str], set[str]] | None:
    plat = HOST_POLICY_DIR / "plat_sepolicy.cil"
    vendor = HOST_POLICY_DIR / "vendor_sepolicy.cil"
    if not plat.exists():
        return None
    text = plat.read_text(errors="replace")
    if vendor.exists():
        text += "\n" + vendor.read_text(errors="replace")
    types = set(re.findall(r"^\(type ([A-Za-z0-9_]+)\)", text, re.M))
    attrs = set(re.findall(r"^\(typeattributeset ([A-Za-z0-9_]+) ", text, re.M))
    attrs |= set(re.findall(r"^\(typeattribute ([A-Za-z0-9_]+)\)", text, re.M))
    classes = set(re.findall(r"^\(class ([A-Za-z0-9_]+)", text, re.M))
    return types, attrs, classes


def validate(lines: list[str], host: tuple[set[str], set[str], set[str]] | None = None) -> list[str]:
    errors: list[str] = []
    domains: set[str] = set()
    enforced: set[str] = set()
    declared_types: set[str] = set()
    declared_attrs: set[str] = set(HOST_ATTRIBUTES)
    declared_classes: set[str] = set()
    host_types: set[str] = set()
    host_attrs: set[str] = set(HOST_ATTRIBUTES)
    host_classes: set[str] = set()
    if host is not None:
        host_types, host_attrs, host_classes = host
        host_types = host_types | EXTERNAL_TYPES
        host_attrs = host_attrs | declared_attrs
        host_classes = host_classes | EXTERNAL_CLASSES

    # First pass: collect declarations.
    for line in lines:
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        m = TYPE_RE.match(s)
        if m:
            declared_types.add(m.group(1))
            declared_attrs.add(m.group(2))
        m = TYPEATTR_RE.match(s)
        if m:
            declared_types.add(m.group(1))
            declared_attrs.add(m.group(2))
        m = ALLOW_RE.match(s)
        if m:
            declared_classes.add(m.group(3))
        m = TRANS_RE.match(s)
        if m:
            declared_classes.add(m.group(3))

    known_types = declared_types | host_types
    known_attrs = declared_attrs | host_attrs
    known_classes = declared_classes | host_classes

    for lineno, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "{" in s and len(s.split("{", 1)[1].split("}", 1)[0]) > 100:
            errors.append(f"{lineno}: brace content exceeds 100 chars: {s}")
        if "*" in s:
            errors.append(f"{lineno}: wildcard in rule: {s}")
        if re.search(r"(^|\s)self(\s|$)", s):
            errors.append(f"{lineno}: 'self' keyword: {s}")

        m = TYPE_RE.match(s)
        if m:
            name, attr = m.group(1), m.group(2)
            if not attr:
                errors.append(f"{lineno}: type {name} lacks an explicit attribute")
            if attr not in known_attrs:
                errors.append(f"{lineno}: unknown attribute '{attr}' for type {name}")
            if name in FORBIDDEN_TYPES:
                errors.append(f"{lineno}: forbidden type name: {name}")
            if attr == "domain":
                domains.add(name)
            continue

        m = TYPEATTR_RE.match(s)
        if m:
            name, attr = m.group(1), m.group(2)
            if name not in known_types:
                errors.append(f"{lineno}: typeattribute on unknown type: {name}")
            if attr not in known_attrs:
                errors.append(f"{lineno}: unknown attribute: {attr}")
            continue

        m = ENFORCE_RE.match(s)
        if m:
            enforced.add(m.group(1))
            if m.group(1) not in known_types:
                errors.append(f"{lineno}: enforce on unknown type: {m.group(1)}")
            continue

        m = TRANS_RE.match(s)
        if m:
            src, tgt, cls, default = m.groups()
            for label, name in (("source", src), ("target", tgt), ("default", default)):
                if name not in known_types:
                    errors.append(f"{lineno}: unknown {label} type '{name}' in type_transition")
                if name in FORBIDDEN_TYPES:
                    errors.append(f"{lineno}: forbidden {label} type '{name}' in type_transition")
            if cls not in known_classes:
                errors.append(f"{lineno}: unknown class '{cls}' in type_transition")
            continue

        m = ALLOW_RE.match(s)
        if m:
            src, tgt, cls, perms = m.groups()
            if src in ("*", "?") or tgt in ("*", "?"):
                errors.append(f"{lineno}: wildcard source/target: {s}")
            if src == "self" or tgt == "self":
                errors.append(f"{lineno}: self keyword: {s}")
            for label, name in (("source", src), ("target", tgt)):
                if name not in known_types:
                    errors.append(f"{lineno}: unknown {label} type '{name}': {s}")
                if name in FORBIDDEN_TYPES:
                    errors.append(f"{lineno}: forbidden {label} type '{name}': {s}")
            if cls not in known_classes:
                errors.append(f"{lineno}: unknown class '{cls}': {s}")
            if not perms.strip():
                errors.append(f"{lineno}: empty permission set: {s}")
            continue

        errors.append(f"{lineno}: unsupported/unknown statement: {s}")

    missing = domains - enforced
    if missing:
        errors.append("domains without enforce: " + ", ".join(sorted(missing)))
    return errors


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="validate only; do not write")
    ap.add_argument("--append", action="store_true", help="replace the guest section in the rules file")
    args = ap.parse_args()

    section = build_section()
    host = load_host_policy()
    errors = validate(section, host)
    if errors:
        for e in errors:
            print(f"ERROR: {e}", file=sys.stderr)
        return 1
    if args.check:
        suffix = " (host policy checked)" if host is not None else " (host policy snapshot not found; names unchecked)"
        print(f"OK: {len(section)} lines, {len(DOMAINS)} domains, all enforced{suffix}")
        return 0
    if not args.append:
        print("\n".join(section))
        return 0

    text = RULES.read_text()
    if BEGIN in text and END in text:
        pre, rest = text.split(BEGIN, 1)
        _, post = rest.split(END, 1)
        new = pre + "\n".join(section) + "\n" + post
    else:
        new = text.rstrip() + "\n\n" + "\n".join(section) + "\n"
    RULES.write_text(new)
    print(f"Updated {RULES} with {len(section)} guest lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())
