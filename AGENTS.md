# AGENTS.md — HonorLineage ALT-NX1 port rules

Binding rules for all work in this project (read-only analysis, PC-side build/porting, and any later device bring-up), including commands embedded in scripts. When in doubt, stop and ask.

## Device safety (non-negotiable)

1. **Bootloader**: Keep the bootloader locked. Never flash, never `dd` a partition, never use `bootctl`, never unlock/relock.
2. **SELinux**: Do not disable SELinux. No `setenforce 0` / permissive mode, no permissive kernel command line. Current directive: no `setenforce 0` for now — first determine why the reference runtime needs it and whether targeted sepolicy rules can replace it.
3. **`/proc/hangdetect`**: Never write to `/proc/hangdetect` (including `userpet_disable`).
4. **No deletions (narrow runtime exception)**: Do not delete files on the phone except for the following allowlist, and only inside `/data/local/tmp/honorlineage/`: active run logs (`guest_boot.log`, `installd.log`, `artd.log`, `guest_logcat.log*`, `adb_watchdog.log`); ephemeral locks; PID/watchdog/session markers; stale sockets; and per-run staging files. This includes transient marker cleanup in `runtime/return.sh`. Deletion or overwrite of `crash_*` logs, user data, guest module trees or caches, or anything outside `/data/local/tmp/honorlineage/` remains strictly forbidden. Never use `rm -rf` on unquoted or unverified paths.
5. **No boot persistence**: Do not set anything to start at boot or persist across reboot.
6. **Approval gate**: Before any command that
   (a) writes to `/proc` or `/sys`,
   (b) changes mounts (`mount`, `umount`, bind, remount, namespace/mount propagation), or
   (c) stops, restarts, or kills a MagicOS service,
   show the exact command, the risk, and the recovery, then wait for an explicit "yes".
7. **Scripts are covered too**: These rules apply to commands run inside scripts (`switch.sh`, `prepare.sh`, `inner.sh`, `return.sh`, `hl`, `hl_menu.sh`, `hl_charge.sh`, etc.). Before running a script on the phone, audit it and tell the user every action in it that hits rule 6 or any other rule (including `setenforce 0`, `/proc/hangdetect` writes, and deletions outside rule 4's safe-deletion allowlist). Do not run a script that performs a prohibited action; patch it or skip it. A script run is not an approval for hidden violating commands.
8. **Current phase**: Make no changes to the phone yet. PC preparation and porting are allowed; device bring-up starts only on explicit user approval. Do not run any test that stops or kills Host `zygote` or `system_server` until the watchdog exception has been designed, shown to the user, and explicitly approved.
9. **Screen lock**: Keep the host screen lock on for now. Ask the user again before deployment; do not use `HL_ALLOW_LOCKED=1` to bypass it.
10. **Read-only probes**: Reading device state (e.g. `getprop`, `cat` of readable files, `ls`, `losetup -a`, `ps`) is allowed unless it changes state.

## Workflow rules

11. **Minimal boot first**: Small increments in order: container boot → display → touch → Wi-Fi → audio → radio/rest. Do not bundle extra features into the first milestone.
12. **Source of truth in git-tracked scripts/patches**: Keep all device-specific changes in git-tracked scripts/patches. Android version and device profile must be configuration settings, not hardcoded. Prepare changes in the working tree; do not create git commits unless the user explicitly asks.
13. **On-device files**: Project files on the phone go under `/data/local/tmp`; nothing may start at boot.
14. **Downloads**: Before downloading anything, list each item with its source and size. For GSIs, name who built it and verify checksums where published. (The five current downloads were fetched before this rule arrived; they are listed with sources/sizes/builder/checksums in the report.)
15. **Evidence after tests**: After each test, save logcat and dmesg. On failure, show the evidence before proposing or applying a fix.
16. **Checksums**: Verify published checksums for all downloaded artifacts; record computed SHA-256 where none is published.
17. **Stop and ask**: If an action conflicts with these rules or its scope is unclear, stop and ask for clarification rather than assuming.
18. **Watchdog heartbeat helper (special exception)**: A helper that feeds/satisfies Honor's watchdog instead of writing `/proc/hangdetect` is allowed only as a separately approved exception. It must fail safe and immediately stop feeding if the guest dies, hangs, or becomes unhealthy. Before approval, show exactly how death/hang is detected, how feeding stops, and how the user recovers. Do not run or test the helper on the phone until the user explicitly approves it. It must not write `/proc/hangdetect` or `/sys/kernel/hungtask/*` unless separately approved.
19. **Host `netd`**: Keep host `netd` running. Do not stop or restart it (or run commands that trigger its `onrestart` actions) unless necessity and safety are demonstrated and explicitly approved. Avoid `ctl.restart netd`; its `netd.rc` has `onrestart restart zygote`.
20. **Display/SurfaceFlinger recovery**: Before any display or SurfaceFlinger test, show the exact recovery procedure for a black/no-display state (ADB in-place restore and forced reboot to stock) and get approval. Never rely on guest UI or Termux being reachable to recover; keep host `adbd` available independently of the display.
21. **Minimal boot feature set**: Keep guest Zygisk, audio, camera, media, and GMS/microG disabled for minimal boot. With guest audio/camera/media flags at 0, leave the corresponding host services running. Do not delete pre-existing on-device files to disable features; gate them in configuration/scripts.
22. **Confinement required before first guest boot**: Confining guest zygote and guest native daemons to enforcing SELinux domains (with an isolated guest Binder registry and verified transitions) is required before the first guest boot, not only before daily use. Do not treat permissive `ksu` or the upstream broad rules as acceptable for first boot or daily use. Track this task explicitly.
