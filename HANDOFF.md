
## Retry35 verdict (2026-12-30)

- Phase 2 single bounded launch executed. Boot_id unchanged (c5990aa1-7a44-48d1-b4db-8c40336e6a46), SELinux Enforcing, auto-return completed, 0 hl mounts, host system_server PID 20726.
- selinux_rules.txt on device SHA matches 284639f1d9f997148f0f7fd5a6610d926d453350229e1e73113b28b1d04acef0.
- Watchdog marker rotated non-destructively to watchdog_boot_id.prev_20261230-221500_18417.
- Guest progressed past dalvik-cache chown (no "Error changing dalvik-cache ownership" this run); new blocker is "pthread_create failed: clone failed: Permission denied", then Aborted (rc=134).
- audit_lost increased from ~116543 to 123317.
- Evidence saved in /tmp/lineagealt-retry35-crash/ (guest_boot.log, hl_switch.log, dmesg.txt, logcat_tail.txt, crash_*_20261230-221601.log, post_state.txt).
- Next step (Phase 1, pending approval): investigate clone/pthread permission (likely missing SELinux rule or capability for hl_zygote) before any further launch.
