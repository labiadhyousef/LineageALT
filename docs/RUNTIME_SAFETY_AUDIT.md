# Runtime Safety Audit (PC-side, read-only review)

This audit lists the actions in `runtime/*.sh`, `runtime/hl`, and `deploy.sh`
that can hit AGENTS.md rules 4, 6, 8, 9, 19, or 21. It was produced by static
reading only; nothing was run on the phone.

Line numbers refer to the 2026-12-28 working tree (with the uncommitted
prebake + prepare-only changes).

## Current gating summary

- `runtime/switch.sh` has two modes:
  - **prepare-only** (`HL_PREPARE_ONLY=1`): runs `prepare.sh`, verifies the
    staging mount, then tears down all staging mounts/loops and exits at
    `switch.sh:292`. It makes **no** `/proc` or `/sys` writes, stops no host
    service, starts no watchdog lease, and does not apply guest policy.
    This path was verified twice (see `HANDOFF.md`, `SECURITY.md`).
  - **guest launch** (default): blocked by
    `HL_WATCHDOG_EXCEPTION_APPROVED != 1` at `switch.sh:85-95`. Before any
    run, the actions in the tables below still need the explicit per-test
    approval required by rule 6.

## 1. Writes to `/proc` or `/sys` (rule 6a)

| Site | Action | Reachable |
|---|---|---|
| `runtime/switch.sh:159-164` | `echo $$ > /sys/fs/cgroup/cgroup.procs` (escape cgroup) | prepare-only (line 164 runs before the mode branch) |
| `runtime/switch.sh:355-356` | read `/proc/sys/vm/swappiness`, `vfs_cache_pressure` backups | guest launch |
| `runtime/switch.sh:357-360` | read `/sys/touchscreen/udfp_enable` backup | guest launch |
| `runtime/switch.sh:393-394` | write `60` to `/proc/sys/vm/swappiness`, `80` to `vfs_cache_pressure` | guest launch |
| `runtime/switch.sh:160` | cgroup procs write used inside watchdog loops (lines 526, 777, 789) | guest launch |
| `runtime/return.sh:59` | cgroup procs write (escape cgroup) | return |
| `runtime/return.sh:187-196` | restore `/proc/sys/vm/swappiness`, `vfs_cache_pressure`, `/sys/touchscreen/udfp_enable` from backup | return |
| `runtime/return.sh:205-208` | `/proc/susfs_*` clear only if host SUSFS was loaded | return |
| `runtime/return.sh:217-236` | `/sys/class/hw_power/interface/*` stock charging/thermal defaults (or `hl_charge.sh reset-stock`) | return |
| `runtime/inner.sh:110-114` | `/dev/cpuctl/*` uclamp writes (guest rootfs after pivot) | guest launch |
| `runtime/inner.sh` cgroup writes in module/service loops | `/sys/fs/cgroup/cgroup.procs` | guest launch |
| `runtime/hl:87-88, 133, 163` | cgroup procs writes (helper/stage) | `hl` commands |
| `runtime/hl_charge.sh` | `/sys/class/hw_power/interface/*` writes | `hl_charge.sh` |

Notes:
- `prepare-only` only causes the cgroup escape write at `switch.sh:160`.
- The `/proc/sys/vm/*` and `/sys/class/hw_power/*` writes happen only in the
  guest-launch and return paths, both behind the rule 6 approval requirement.
- No script writes `/proc/hangdetect`, `/sys/kernel/hungtask/*`, or calls
  `setenforce`.

## 2. Mount changes (rule 6b)

| Site | Action |
|---|---|
| `runtime/prepare.sh` | bind mounts of host `/dev`, `/sys`, `/mnt`, `/vendor`, `/odm`, vendor partitions, APEX dirs, staged guest `/data`; loop mounts of staging images; `--make-rprivate` on each bind |
| `runtime/inner.sh` | `pivot_root`, private BinderFS at `/hl_binderfs` bound over `/dev/binder`, `/dev/hwbinder`, `/dev/vndbinder`, private tmpfs on `/dev/socket`, `/data_mirror`, `/storage`, `/mnt/user` binds |
| `runtime/switch.sh:60-70` | prepare-only teardown `umount -l`/`umount` of staging paths and loop detach (`$BB` busybox, no toybox LOOP_CLR_FD) |
| `runtime/switch.sh:485-495` | temporary unmount of oversized `/system/etc/hosts` bind (guest launch) |
| `runtime/return.sh:155-161` | restore `/system/etc/hosts` bind |

All mount changes require explicit rule 6 approval before a phone run. The
prepare-only teardown fix (`switch.sh:61`) is the verified one and must stay.

## 3. Host service stops/starts/kills (rule 6c, rules 8, 19, 21)

| Site | Action |
|---|---|
| `runtime/switch.sh:419-427` | `setprop ctl.stop update_engine` then `ctl.stop` for `MAGIC_BLOAT_SVCS`; `kill -9` host Zygisk/Vector/CTS daemons |
| `runtime/switch.sh:439-477` | `ctl.stop` zygote, zygote_secondary, wificond, surfaceflinger, AGPService, rendercomposer, and (per flags) audioserver/cameraserver/HwServiceHost/media; `kill -9` those processes |
| `runtime/switch.sh:513-514, 534-566` | watchdog loops that `ctl.stop`/`ctl.start` host zygote, artd, audio/camera/media, adbd |
| `runtime/switch.sh:600-640` | `ctl.stop`/`ctl.start` NFC HAL, camera provider, loc_launcher, gnss_service, and `ctl.restart vendor.qti.hardware.display.composer:629` plus a surfaceflinger/AGPService/rendercomposer stop loop (626-640) |
| `runtime/return.sh:349-361` | `ctl.start` surfaceflinger, AGPService, rendercomposer, audioserver, cameraserver, HwServiceHost, media, wificond, other stopped services, zygote |

`switch.sh` does **not** stop or restart host `netd` (rule 19). It does destroy
host netd networks (see below), which is a host network change and still needs
approval.

## 4. Host netd / DNS changes (rule 19)

| Site | Action | Status |
|---|---|---|
| `runtime/switch.sh:411-417` | `ndc network destroy <id>` for ids >= 100; `service call dnsresolver 9 i32 <id>` for ids 100..115 | guest launch; flagged in `HANDOFF.md` as needing audit/approval |

No `ctl.restart netd` / `ctl.stop netd` exists in the scripts. `netd.rc` has
`onrestart restart zygote`, so this must stay that way.

## 5. Deletions on the phone (rule 4)

All `rm -f` / `rm -rf` targets are project-owned paths under
`/data/local/tmp/honorlineage` (staging/log/backup/lock/session files, staged
guest `GDATA` tree, temp build mounts) or temporary kernelSU profile staging
in `return.sh`. None delete user storage, host partitions, or device data.
Confirmations:

- `prepare.sh` on-device rw bake blocks (`rm -rf` of build mounts, apex/system_ext
  temp images, guest module build dir) are skipped in verified PREBAKED mode
  (`PREBAKED=1`); the remaining deletions target staged guest `GDATA`.
- `switch.sh` removes staging logs, lock dir, backup markers, and watchdog
  lease/session files.
- `return.sh` removes lock dir, its own temp dir, saved backup markers, and
  prunes stale guest KSU profile copies it owns under `$STAGE`.
- `runtime/hl:130` removes own `guest_boot.log`, `installd.log`, `artd.log`.

If the user wants the rule-4 "no deletion at all" reading enforced for
project-owned files too, these cleanup lines must be changed before any phone
run. They are left as-is in this pass.

## 6. Other observations

- `runtime/switch.sh:392-394` (swappiness/cache pressure) and `411-417`
  (netd/dnsresolver) are notable only in guest-launch mode; they are not
  reached in prepare-only mode.
- `runtime/switch.sh` spells the internal flag `PREPARSE_ONLY`
  (from `HL_PREPARE_ONLY`). It is consistent in the file, and the verified
  device runs used `HL_PREPARE_ONLY=1`. Left unchanged so the verified
  script SHA is not altered.
- `HL_GUEST_SDK_FULL` defaults to `35.0` in `config.env.example`, `config.env`,
  and `runtime/hl:81`. `runtime/switch.sh` / `prepare.sh` default it to empty
  when run directly; `prepare.sh` then dies if the sanitized build.prop has no
  `sdk_full`. Aligned with the API 35 GSI when launched through `hl`/config.
- Screen lock: no script sets `HL_ALLOW_LOCKED=1`; the switch gate keeps the
  host lock requirement.

## Result

No new behavior changes were made by this audit. Prepare-only remains the only
phone exercise safe to repeat without further per-command approval. Every
guest-launch, return, and helper action in sections 1–4 still requires the
exact command, risk, and recovery to be shown and an explicit "yes" (rule 6),
plus the watchdog exception approval (rule 18) before host zygote/system_server
stops. Guest confinement (rule 22) remains the open prerequisite before the
first guest boot.

## 7. PC-side updates after the audit (2026-12-28, not phone-verified)

- `runtime/inner.sh` now re-execs through the pre-pivot staged helper path
  `$STAGE/data/local/hlbin/hl_guest_enter` (was `/data/local/hlbin/...`, which
  does not exist before `pivot_root`), then sets `/data/local/hlbin/...` after
  pivot and fails closed if the helper is missing.
- The host `property_service` bind to `.prop_bridge` was removed. Guest
  property reads use the read-only property allowlist; guest property writes
  fail closed (no `property_socket`/host `init` connectto rules). The staged
  `.prop_bridge` file was removed from `runtime/prepare.sh`.
- Long-running watchers (`bootanim`, audio/camera/media fallback, app-storage
  loop, module `service.d`, `boot-completed`) now run via
  `hl_guest_enter sh` in the unprivileged `hl_sh` domain. Guest-side
  `setprop ctl.*` calls were removed. Module `service.sh`/`post-fs-data.sh`
  already used the helper.
- The guest heartbeat path was fixed: guest
  `/data/local/tmp/honorlineage/guest_heartbeat` is host
  `$STAGE/data/local/tmp/honorlineage/guest_heartbeat`; `prepare.sh` creates
  the directory (`shell_data_file`), and `switch.sh:117` watches that file.
- `runtime/selinux_rules.txt` is regenerated by `scripts/gen_guest_selinux.py`
  with host-policy name validation. The remaining rule-6 actions in sections
  1-3 above are unchanged and still need explicit per-test approval before a
  guest-launch run. Prepare-only mode remains free of those actions except the
  cgroup escape write at `switch.sh`.
