# Watchdog exception approval package (AGENTS.md rules 8 and 18)

Status: **approval package; feed self-test passed (2026-12-28).**
`HL_WATCHDOG_EXCEPTION_APPROVED` is still `0`; `runtime/switch.sh:85-113`
refuses to stop host `zygote`/`system_server` until the user approves this
exception and sets the flag explicitly. The single approved feed self-test
(`hl_wd --feed-once --feed-cmd /data/local/tmp/honorlineage/out/hl_rt_kick`)
returned exit 0 on 2026-12-28. Evidence is in
`evidence/watchdog/2026-12-28_feed_once/`: same boot ID and increasing uptime
(no reboot), 0 SIGBUS and 0 fatal-signal lines in dmesg/logcat before and
after, and no `watchdog_failure` or `watchdog_active` marker created. No guest
launch or host service stop was run.

## What the exception is

Honor's kernel watchdog can reset the phone if host `zygote`/`system_server`
stops and no heartbeat arrives. The proposed exception is a separate host
helper, `out/hl_wd`, which:

- feeds the Honor watchdog through an operator-supplied command
  (`HL_WD_FEED_CMD`), currently planned as a single
  `/dev/RT_Monitor` ioctl `0x8004700a` (`AEEIOCTL_RT_MON_Kick`), the same
  operation recovered read-only from the phone's own
  `libhangdetect_exceptionlog.so` (`native/hl_rt_kick.c`);
- feeds only while a lease file exists and the guest heartbeat is healthy;
- stops feeding and runs recovery once, then exits, if the guest dies, hangs,
  or the feed fails.

It never writes `/proc/hangdetect` or `/sys/kernel/hungtask/*` and never
changes SELinux mode. The feed itself is the rule-18 exception and needs the
user's explicit approval before it is used on the phone.

## Gate order before any host change

`runtime/switch.sh:85-113` runs before `escape_cgroup`, staging mounts, property
writes, `netd` changes, or host service stops. It fails closed unless all of
these pass:

- `HL_WATCHDOG_EXCEPTION_APPROVED=1`;
- `HL_WD_FEED_CMD` is not empty;
- `out/hl_wd` is executable;
- `runtime/hl_wd_recover.sh` is executable;
- `$STAGE/host_backup/watchdog_failure` does not exist, unless
  `HL_WD_RESET_FAILURE=1` is set. With `HL_WD_RESET_FAILURE=1` the script
  clears the marker before any host change and logs it.

`wd_lease_start` still rechecks the failure marker, runs the feed self-test
(`hl_wd --feed-once --feed-cmd "$HL_WD_FEED_CMD"`), creates
`$STAGE/host_backup/watchdog_active`, and only then starts `hl_wd`. `hl_wd`
refuses to start if the lease file is missing.

## Death and hang detection

`hl_wd` (`native/hl_wd.c`) checks all of these on every loop:

| Condition | Detection | Result |
|---|---|---|
| Guest wrote no heartbeat yet | `start-deadline-ms` (default 120000) since `hl_wd` start | `RECOVER` |
| Guest heartbeat stale | `max-heartbeat-age-ms` (default 30000); guest writes every 10 s | `RECOVER` |
| Heartbeat file missing after first beat | unreadable/missing file | `RECOVER` |
| Feed command failed | 3 attempts, 200 ms apart, 5 s timeout per attempt | `RECOVER` |
| Lease revoked | lease file removed (normal `return.sh` path) | clean exit, no recovery |
| `hl_wd` dies or is killed | no process left to feed | hardware watchdog is no longer fed; phone resets to stock (no auto-start) |

The guest heartbeat is written by `hl_guest_heartbeat` inside the guest,
launched by `runtime/inner.sh` in the enforcing `hl_heartbeat` domain with no
capabilities. Its parent death signal is set (`PR_SET_PDEATHSIG`), so it exits
if `inner.sh` dies. The shared path is now:

- host: `$STAGE/data/local/tmp/honorlineage/guest_heartbeat`
- guest: `/data/local/tmp/honorlineage/guest_heartbeat`
  (guest `/data` is the staged data tree `$STAGE/data`).

`runtime/prepare.sh` creates the directory with label `shell_data_file`.
`runtime/switch.sh` and `runtime/inner.sh` use the same file.

## How feeding stops

Feeding happens only in the main loop after `heartbeat_status()` returns
healthy. On any failure, `recover()` writes the status/failure markers and
exits. On normal return, `return.sh`/`switch.sh` stops the supervisor and
removes the lease file; the loop sees it and exits without recovery. Recovery
runs at most once because the failure marker is created before the recovery
command and a later start refuses to run while the marker exists unless
`HL_WD_RESET_FAILURE=1` is set after verifying the phone booted to stock.

## Recovery

`hl_wd` runs the recovery command with a 60 s outer timeout
(`--recover-timeout-ms`, default 60000). It starts the recovery child in its
own process group. If the outer timeout expires, `hl_wd` kills the entire
recovery process group with `SIGKILL`.

`runtime/hl_wd_recover.sh` (run by `hl_wd` on failure):

1. runs `HL_RETURN_INPLACE=1 /system/bin/sh runtime/return.sh` with a 45 s
   timeout (`-k 5`), capped at 50 s, so the inner timeout stays strictly under
   the 60 s outer limit;
2. if that fails or times out, logs and runs `sync; reboot` to boot stock
   MagicOS.

The phone has no boot persistence: nothing starts the guest at boot, so a
watchdog reset returns to stock.

Manual recovery if the screen is black or the phone hangs:

1. Wait for the watchdog reset, or hold Power ~10 s to force a reboot.
2. The phone boots stock MagicOS (no auto-start).
3. On the host, check `$STAGE/watchdog_recover.log`, `$STAGE/watchdog.log`,
   `$STAGE/watchdog_status`.
4. A new guest attempt is refused while `$STAGE/host_backup/watchdog_failure`
   exists. After verifying stock is healthy, set
   `HL_WD_RESET_FAILURE=1` for the next run (or remove that marker on the
   host, project-owned file).

## Before the first approved test

1. Get explicit user approval for this exception and for setting
   `HL_WATCHDOG_EXCEPTION_APPROVED=1`.
2. Done 2026-12-28: feed self-test returned exit 0; evidence in
   `evidence/watchdog/2026-12-28_feed_once/`.
3. Present the exact commands, risks, and recovery for the guest launch
   test, including the rule-6 actions in `docs/RUNTIME_SAFETY_AUDIT.md`.
4. Keep `HL_WATCHDOG_EXCEPTION_APPROVED=0` until then.
