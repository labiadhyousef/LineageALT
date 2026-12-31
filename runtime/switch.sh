#!/system/bin/sh
# honorlineage switch.sh — Hardened Honor 200 Smart (ALT-NX1) host -> LineageOS 22.2 handoff.
# Device identity is derived from HL_DEVICE_* / getprop; Honor 400 opt-in assets are gated by HL_PROFILE_COMPAT_ASSETS=honor400.
# Strictly fail-closed: enforces disabled screen lock, verifies SHA-256 manifest,
# stops update_engine + host Zygisk, snapshots host credentials & KSU allowlist after
# host zygote stops, escapes cgroups for watchdogs, and suppresses host zygote respawn.
set -u

STAGE="${HL_STAGE:-/data/local/tmp/honorlineage}"
ROOTFS="$STAGE/rootfs"
OUT="$STAGE/out"
RT="$STAGE/runtime"
BACKUP="$STAGE/host_backup"
LOG="$STAGE/switch.log"
LOCK_DIR="$STAGE/.hl.lock"
BB="${BB:-/data/adb/ksu/bin/busybox}"
RP="${RP:-/data/adb/ksu/bin/resetprop}"
KSU_BIN="${KSU_BIN:-/data/adb/ksu/bin/ksud}"
HL_SELINUX_ENFORCING="${HL_SELINUX_ENFORCING:-1}"
HL_ENABLE_IMS="${HL_ENABLE_IMS:-0}"
HL_ENABLE_NFC="${HL_ENABLE_NFC:-0}"
HL_ENABLE_HNCAMERA="${HL_ENABLE_HNCAMERA:-0}"
HL_ENABLE_SUSFS="${HL_ENABLE_SUSFS:-0}"
HL_ENABLE_NYAZYGISK="${HL_ENABLE_NYAZYGISK:-0}"
HL_ENABLE_MICROG="${HL_ENABLE_MICROG:-0}"
HL_GUEST_AUDIO="${HL_GUEST_AUDIO:-0}"
HL_GUEST_CAMERA="${HL_GUEST_CAMERA:-0}"
HL_GUEST_MEDIA="${HL_GUEST_MEDIA:-0}"
HL_GMS_MODE="${HL_GMS_MODE:-none}"
HL_WATCHDOG_EXCEPTION_APPROVED="${HL_WATCHDOG_EXCEPTION_APPROVED:-0}"
HL_GUEST_API="${HL_GUEST_API:-35}"
HL_GUEST_SDK_FULL="${HL_GUEST_SDK_FULL:-}"
HL_DEVICE_BRAND="${HL_DEVICE_BRAND:-HONOR}"
HL_DEVICE_MODEL="${HL_DEVICE_MODEL:-ALT_NX1}"
HL_DEVICE_NAME="${HL_DEVICE_NAME:-HNALT-Q1}"
HL_PROFILE_COMPAT_ASSETS="${HL_PROFILE_COMPAT_ASSETS:-none}"
export HL_ENABLE_IMS HL_ENABLE_NFC HL_ENABLE_HNCAMERA HL_ENABLE_SUSFS HL_ENABLE_NYAZYGISK \
  HL_ENABLE_MICROG HL_GUEST_AUDIO HL_GUEST_CAMERA HL_GUEST_MEDIA HL_GMS_MODE \
  HL_GUEST_API HL_GUEST_SDK_FULL HL_DEVICE_BRAND HL_DEVICE_MODEL HL_DEVICE_NAME HL_PROFILE_COMPAT_ASSETS
PREPARE_ONLY="${HL_PREPARE_ONLY:-0}"
[ -x "$BB" ] || BB=$(command -v busybox 2>/dev/null || echo busybox)
[ -x "$RP" ] || RP=$(command -v resetprop 2>/dev/null || echo "")

say() { echo "[$(date '+%H:%M:%S')] [switch] $*" | tee -a "$LOG"; }
die() { echo "[$(date '+%H:%M:%S')] [switch] FATAL: $*" | tee -a "$LOG" >&2; exit 1; }
RUN_STAMP=$(date +%Y%m%d-%H%M%S 2>/dev/null) || RUN_STAMP=""
[ -n "$RUN_STAMP" ] || die "cannot create unique run paths"
RUN_ID="${RUN_STAMP}_$$"
LOCK_BOOT_ID=""
WD_STATE_CREATED=0
WD_PID=""
ROTATE_SEQUENCE=0
rotate_to_prev() {
  local _rotate_src="$1" _rotate_ts _rotate_dst
  [ -e "$_rotate_src" ] || [ -L "$_rotate_src" ] || return 0
  _rotate_ts=$(date +%Y%m%d-%H%M%S 2>/dev/null) || { say "ERROR: cannot timestamp prior path: $_rotate_src"; return 1; }
  [ -n "$_rotate_ts" ] || { say "ERROR: empty timestamp for prior path: $_rotate_src"; return 1; }
  ROTATE_SEQUENCE=$((ROTATE_SEQUENCE + 1))
  _rotate_ts="${_rotate_ts}-${ROTATE_SEQUENCE}"
  _rotate_dst="${_rotate_src}.prev_${_rotate_ts}_$$"
  if [ -e "$_rotate_dst" ] || [ -L "$_rotate_dst" ]; then
    say "ERROR: refusing prior-path suffix collision: $_rotate_dst"
    return 1
  fi
  if ! mv "$_rotate_src" "$_rotate_dst" 2>/dev/null; then
    say "ERROR: failed to preserve prior path: $_rotate_src -> $_rotate_dst"
    return 1
  fi
  say "Preserved prior path: $_rotate_dst"
}
release_lock() {
  local _lock_pid _lock_boot
  [ -d "$LOCK_DIR" ] || return 0
  [ ! -L "$LOCK_DIR" ] || { say "ERROR: refusing symlink lock path: $LOCK_DIR"; return 1; }
  _lock_pid=$(cat "$LOCK_DIR/pid" 2>/dev/null || echo "")
  _lock_boot=$(cat "$LOCK_DIR/boot_id" 2>/dev/null || echo "")
  if [ "$_lock_pid" != "$$" ] || [ -z "$LOCK_BOOT_ID" ] || [ "$_lock_boot" != "$LOCK_BOOT_ID" ]; then
    say "ERROR: refusing to rotate lock with unverified owner: $LOCK_DIR"
    return 1
  fi
  rotate_to_prev "$LOCK_DIR"
}
mkdir -p "$STAGE/state" || die "failed to create $STAGE/state"
chown 0:0 "$STAGE/state" 2>/dev/null || true
chmod 0700 "$STAGE/state" || die "failed to chmod $STAGE/state"
selinux_fail() {
  say "FATAL: $*"
  trap - EXIT
  release_lock || say "FATAL: could not preserve owned lock directory"
  say "Refusing to launch unconfined guest; attempting in-place recovery to MagicOS..."
  HL_RETURN_INPLACE=1 /system/bin/sh "$RT/return.sh" >>"$LOG" 2>&1 || true
  exit 1
}

prepare_only_teardown() {
  [ "${PREP_ONLY_TEARDOWN_DONE:-0}" = "1" ] && return 0
  PREP_ONLY_TEARDOWN_DONE=1
  local leftovers=0 p
  say "prepare-only teardown: unmounting/detaching staging (host services untouched)"
  for p in $($BB awk -v root="$ROOTFS" '$5 == root || index($5, root "/") == 1 {print $5}' /proc/self/mountinfo 2>/dev/null | awk '{print length($0), $0}' | sort -rn | cut -d' ' -f2-); do
    "$BB" umount -l "$p" 2>/dev/null || "$BB" umount "$p" 2>/dev/null || true
  done
  for l in $($BB losetup -a 2>/dev/null | grep 'honorlineage/' | cut -d: -f1); do
    "$BB" losetup -d "$l" 2>/dev/null || true
  done
  if $BB awk -v root="$ROOTFS" '$5 == root || index($5, root "/") == 1 {found=1} END{exit !found}' /proc/self/mountinfo 2>/dev/null; then
    say "PREPARE_ONLY TEARDOWN: WARNING staging mount(s) remain"
    leftovers=1
  fi
  if $BB losetup -a 2>/dev/null | grep -q 'honorlineage/'; then
    say "PREPARE_ONLY TEARDOWN: WARNING staging loop(s) remain"
    leftovers=1
  fi
  if [ "$leftovers" = 0 ]; then
    say "PREPARE_ONLY TEARDOWN: clean (no staging mounts/loops)"
    return 0
  fi
  return 1
}

# Fail closed until the fail-safe watchdog exception is designed, shown, and approved.
# Stopping host zygote/system_server without that helper can trip Honor's kernel watchdog.
# The prepare-only mount test does not stop host services or start the lease, so it skips this gate.
if [ "$PREPARE_ONLY" != "1" ]; then
  if [ "$HL_WATCHDOG_EXCEPTION_APPROVED" != "1" ]; then
    echo "[switch] BLOCKED: host zygote/system_server stop is not approved yet (AGENTS.md rules 8 and 18)." >&2
    exit 1
  fi
  if [ "$HL_WATCHDOG_EXCEPTION_APPROVED" = "1" ]; then
    if [ -z "${HL_WD_FEED_CMD:-}" ]; then
      echo "[switch] BLOCKED: HL_WD_FEED_CMD is not set; refusing to stop host zygote/system_server." >&2
      exit 1
    fi
    if [ ! -x "$STAGE/out/hl_wd" ]; then
      echo "[switch] BLOCKED: $STAGE/out/hl_wd missing; refusing to continue." >&2
      exit 1
    fi
  fi
  # Validate watchdog recovery state before any host state change (rules 6 and 18).
  if [ ! -x "$RT/hl_wd_recover.sh" ]; then
    echo "[switch] BLOCKED: $RT/hl_wd_recover.sh missing/not executable; refusing to continue." >&2
    exit 1
  fi
  if [ -f "$BACKUP/watchdog_failure" ]; then
    if [ "${HL_WD_RESET_FAILURE:-0}" != "1" ]; then
      echo "[switch] BLOCKED: watchdog failure marker exists; verify stock then set HL_WD_RESET_FAILURE=1" >&2
      exit 1
    fi
    echo "[switch] prior watchdog failure marker will be preserved after HL_WD_RESET_FAILURE=1" >&2
  fi
fi

WD_LEASE_STARTED=0
WD_PRELAUNCH=0
WD_STATE_CREATED=0
WD_PID=""
WD_ACTIVE_FILE="$BACKUP/watchdog_active"
WD_PID_FILE="$BACKUP/watchdog.pid"
WD_BOOT_FILE="$BACKUP/watchdog_boot_id"
WD_FAILURE_FILE="$BACKUP/watchdog_failure"
WD_HEARTBEAT_FILE="$STAGE/data/local/tmp/honorlineage/guest_heartbeat"
prepare_watchdog_state() {
  local _cur_boot _old_boot _old_pid _path
  if [ -L "$WD_FAILURE_FILE" ]; then
    say "ERROR: watchdog failure marker is a symlink; preserving it"
    return 1
  fi
  if [ -f "$WD_FAILURE_FILE" ]; then
    [ "${HL_WD_RESET_FAILURE:-0}" = "1" ] || { say "ERROR: watchdog failure marker exists; preserving it"; return 1; }
    rotate_to_prev "$WD_FAILURE_FILE" || return 1
  fi
  if [ -e "$WD_ACTIVE_FILE" ] || [ -L "$WD_ACTIVE_FILE" ] || \
     [ -e "$WD_PID_FILE" ] || [ -L "$WD_PID_FILE" ] || \
     [ -e "$WD_BOOT_FILE" ] || [ -L "$WD_BOOT_FILE" ]; then
    for _path in "$WD_ACTIVE_FILE" "$WD_PID_FILE" "$WD_BOOT_FILE"; do
      if [ -L "$_path" ] || { [ -e "$_path" ] && [ ! -f "$_path" ]; }; then
        say "ERROR: watchdog state path has uncertain type; preserving $_path"
        return 1
      fi
    done
    _old_pid=$(cat "$WD_PID_FILE" 2>/dev/null || echo "")
    _old_boot=$(cat "$WD_BOOT_FILE" 2>/dev/null || echo "")
    _cur_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
    case "$_old_pid" in ''|*[!0-9]*) say "ERROR: watchdog owner is uncertain; preserving state"; return 1 ;; esac
    [ -n "$_cur_boot" ] || { say "ERROR: current boot id unavailable; watchdog owner is uncertain"; return 1; }
    if [ -z "$_old_boot" ] && kill -0 "$_old_pid" 2>/dev/null; then
      say "ERROR: watchdog boot owner is missing and pid $_old_pid is live; preserving state"
      return 1
    fi
    if [ "$_old_boot" = "$_cur_boot" ] && kill -0 "$_old_pid" 2>/dev/null; then
      say "ERROR: watchdog process $_old_pid is still live; preserving state"
      return 1
    fi
    for _path in "$WD_ACTIVE_FILE" "$WD_PID_FILE" "$WD_BOOT_FILE"; do
      rotate_to_prev "$_path" || return 1
    done
  fi
  if [ -L "$WD_HEARTBEAT_FILE" ] || { [ -e "$WD_HEARTBEAT_FILE" ] && [ ! -f "$WD_HEARTBEAT_FILE" ]; }; then
    say "ERROR: guest heartbeat path has uncertain type; preserving $WD_HEARTBEAT_FILE"
    return 1
  fi
  if [ -f "$WD_HEARTBEAT_FILE" ]; then
    rotate_to_prev "$WD_HEARTBEAT_FILE" || return 1
  fi
}
wd_lease_start() {
  prepare_watchdog_state || return 1
  if ! "$STAGE/out/hl_wd" --feed-once --feed-cmd "$HL_WD_FEED_CMD" >>"$LOG" 2>&1; then
    echo "[switch] FATAL: watchdog feed self-test failed; refusing to stop host services" >&2
    return 1
  fi
  _wd_boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
  [ -n "$_wd_boot" ] || { echo "[switch] FATAL: current boot id unavailable for watchdog lease" >&2; return 1; }
  printf '%s\n' "$_wd_boot" > "$WD_BOOT_FILE" || {
    echo "[switch] FATAL: cannot record watchdog boot owner" >&2
    return 1
  }
  if ! : > "$WD_ACTIVE_FILE"; then
    rotate_to_prev "$WD_BOOT_FILE" || say "FATAL: could not preserve partial watchdog boot marker"
    echo "[switch] FATAL: cannot create watchdog lease file" >&2
    return 1
  fi
  WD_STATE_CREATED=1
  setsid "$STAGE/out/hl_wd" \
    --feed-cmd "$HL_WD_FEED_CMD" \
    --heartbeat-file "$WD_HEARTBEAT_FILE" \
    --lease-file "$WD_ACTIVE_FILE" \
    --failure-file "$WD_FAILURE_FILE" \
    --status-file "$STAGE/watchdog_status" \
    --recover-cmd "$RT/hl_wd_recover.sh" \
    --feed-interval-ms "${HL_WD_FEED_INTERVAL_MS:-5000}" \
    --start-deadline-ms "${HL_WD_START_DEADLINE_MS:-120000}" \
    --max-heartbeat-age-ms "${HL_WD_MAX_HB_AGE_MS:-30000}" \
    --feed-fail-retries 3 >>"$STAGE/watchdog.log" 2>&1 &
  WD_PID=$!
  echo "$WD_PID" > "$WD_PID_FILE"
  sleep 1
  if ! kill -0 "$WD_PID" 2>/dev/null; then
    echo "[switch] FATAL: hl_wd exited during lease startup" >&2
    return 1
  fi
  WD_LEASE_STARTED=1
  echo "[switch] watchdog lease active (pid $WD_PID)"
  return 0
}
wd_lease_stop() {
  [ "$WD_STATE_CREATED" = "1" ] || return 0
  _pid="$WD_PID"
  if [ -n "$_pid" ]; then
    kill "$_pid" 2>/dev/null || true
    i=0
    while kill -0 "$_pid" 2>/dev/null && [ $i -lt 30 ]; do sleep 0.1; i=$((i+1)); done
    kill -9 "$_pid" 2>/dev/null || true
    wait "$_pid" 2>/dev/null || true
    kill -0 "$_pid" 2>/dev/null && { echo "[switch] FATAL: watchdog $_pid remains live; preserving lease state" >&2; return 1; }
  fi
  rotate_to_prev "$WD_ACTIVE_FILE" || return 1
  rotate_to_prev "$WD_PID_FILE" || return 1
  rotate_to_prev "$WD_BOOT_FILE" || return 1
  WD_STATE_CREATED=0
}
wd_lease_recover() {
  [ "$WD_LEASE_STARTED" = "1" ] || return 0
  WD_LEASE_STARTED=0
  rotate_to_prev "$WD_ACTIVE_FILE" || return 1
  if [ -x "$RT/hl_wd_recover.sh" ]; then
    "$RT/hl_wd_recover.sh" >>"$LOG" 2>&1 || true
  else
    echo "[switch] FATAL: hl_wd_recover.sh missing" >&2
  fi
}

escape_cgroup() {
  echo $$ > /sys/fs/cgroup/cgroup.procs 2>/dev/null || echo $$ > /dev/cpuset/cgroup.procs 2>/dev/null || true
}

trap '' HUP
escape_cgroup

[ "$(id -u)" = "0" ] || die "root required"
[ -x "$RP" ] || die "resetprop required (never use persistent setprop for rescue/props)"

mkdir -p "$BACKUP"

acquire_lock() {
  local tries=0 lpid="" lboot="" cboot=""
  cboot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
  [ -n "$cboot" ] || die "cannot verify current boot id for lock ownership"
  while ! mkdir "$LOCK_DIR" 2>/dev/null; do
    [ -d "$LOCK_DIR" ] && [ ! -L "$LOCK_DIR" ] || die "lock path has uncertain type; preserving $LOCK_DIR"
    lpid=$(cat "$LOCK_DIR/pid" 2>/dev/null || echo "")
    lboot=$(cat "$LOCK_DIR/boot_id" 2>/dev/null || echo "")
    if [ -n "$lpid" ] && [ -n "$lboot" ]; then
      case "$lpid" in *[!0-9]*) die "cannot verify lock owner pid; preserving $LOCK_DIR" ;; esac
      if [ "$lboot" != "$cboot" ] || ! kill -0 "$lpid" 2>/dev/null; then
        rotate_to_prev "$LOCK_DIR" || die "failed to preserve verified stale lock $LOCK_DIR"
        continue
      fi
    fi
    tries=$((tries + 1))
    [ "$tries" -ge 30 ] && die "timed out waiting for $LOCK_DIR; owner could not be proven stale (pid=${lpid:-unknown})"
    sleep 0.5
  done
  LOCK_BOOT_ID="$cboot"
  printf '%s\n' "$$" > "$LOCK_DIR/pid" 2>/dev/null || true
  printf '%s\n' "$cboot" > "$LOCK_DIR/boot_id" 2>/dev/null || true
  trap switch_exit_cleanup EXIT
}
switch_exit_cleanup() {
  local _switch_rc=$?
  trap - EXIT
  if [ "${WD_LEASE_STARTED:-0}" = "1" ] && [ "${WD_PRELAUNCH:-0}" = "1" ]; then
    echo "[switch] lease active before guest launch; recovering" >&2
    wd_lease_recover || say "FATAL: watchdog lease recovery failed"
  fi
  release_lock || say "ERROR: lock directory was not rotated because ownership could not be verified"
  exit "$_switch_rc"
}
acquire_lock

if [ "$PREPARE_ONLY" != "1" ]; then
  prepare_watchdog_state || die "watchdog state preflight failed; no host service changes made"
fi

CUR_BOOT_ID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo "")
OLD_BOOT_ID=$(cat "$BACKUP/boot_id" 2>/dev/null || echo "")
if [ -n "$CUR_BOOT_ID" ] && [ "$CUR_BOOT_ID" != "$OLD_BOOT_ID" ]; then
  for _marker in "$BACKUP/session_active" "$BACKUP/susfs_loaded_by_hl" "$BACKUP/planned_exit"; do
    if [ -e "$_marker" ] || [ -L "$_marker" ]; then
      [ -n "$OLD_BOOT_ID" ] || die "cannot prove marker predates this boot; preserving $_marker"
      say "Preserving marker from prior boot ($OLD_BOOT_ID -> $CUR_BOOT_ID): $_marker"
      rotate_to_prev "$_marker" || die "failed to preserve stale marker $_marker"
    fi
  done
fi

# 1. Strict screen-lock check: refuse if ANY PIN/pattern/password is enrolled!
# (Accepts both None and Swipe where CredentialType is NONE and PasswordHandleCount is 0.)
# During direct Guest-to-Guest reload (HL_FROM_RELOAD=1) host system_server is already down.
if [ "${HL_ALLOW_LOCKED:-0}" != "1" ] && ! { [ "${HL_FROM_RELOAD:-0}" = "1" ] && [ -f "$BACKUP/snap/data/system/locksettings.db" ]; }; then
  LS_DUMP=$(dumpsys lock_settings 2>/dev/null || true)
  if printf '%s\n' "$LS_DUMP" | grep -E 'CredentialType:' | grep -vq 'CredentialType: NONE'; then
    die "Host screen lock credential is STILL SET! Set MagicOS screen lock to None/Swipe first. (Override: HL_ALLOW_LOCKED=1)"
  fi
  if printf '%s\n' "$LS_DUMP" | grep -q 'PasswordHandleCount:' && ! printf '%s\n' "$LS_DUMP" | grep -q 'PasswordHandleCount: 0'; then
    die "Host PasswordHandleCount is non-zero! Remove screen lock first. (Override: HL_ALLOW_LOCKED=1)"
  fi
  if ls /data/system_de/0/spblob/*.pwd >/dev/null 2>&1; then
    die "Found enrolled password blob in /data/system_de/0/spblob/*.pwd. Remove screen lock first! (Override: HL_ALLOW_LOCKED=1)"
  fi
fi

# 2. SELinux must already be Enforcing; this port never changes the enforcement mode.
ORIG_SE=$(getenforce 2>/dev/null || echo "")
[ "$ORIG_SE" = "Enforcing" ] || die "SELinux must already be Enforcing (got '${ORIG_SE:-unknown}'); refusing to change mode (AGENTS.md rule 2)"
echo "$ORIG_SE" > "$BACKUP/orig_selinux"

if [ "$HL_SELINUX_ENFORCING" = "1" ]; then
  [ -x "$KSU_BIN" ] || die "SELinux policy enforcement requested but $KSU_BIN is missing/not executable"
  [ -f "$RT/selinux_rules.txt" ] || die "missing SELinux policy file $RT/selinux_rules.txt"
  if ! "$KSU_BIN" sepolicy check "$RT/selinux_rules.txt" >>"$LOG" 2>&1; then
    die "SELinux policy preflight failed for $RT/selinux_rules.txt"
  fi
  say "SELinux policy preflight passed (strict parse)"
fi

# 2b. Honor kernel watchdogs stay armed. Never write /proc/hangdetect or /sys/kernel/hungtask/*.
# A separately approved fail-safe heartbeat helper must be in use before host framework stop.

# 3. Run prepare.sh, verify, then tear down all staging mounts/loops.
say "Running prepare.sh..."
if [ "$PREPARE_ONLY" = "1" ]; then
  PREP_LOG="$STAGE/prepare_only.log"
  : > "$PREP_LOG"
  PREP_ONLY_TEARDOWN_DONE=0
  prepare_only_on_exit() {
    local rc=$?
    if [ "${PREP_ONLY_TEARDOWN_DONE:-0}" != "1" ]; then
      prepare_only_teardown || true
    fi
    release_lock || say "ERROR: could not preserve owned lock directory"
    exit "$rc"
  }
  trap prepare_only_on_exit EXIT
  cat > "$STAGE/prepare_only_inner.sh" <<'INNER'
#!/system/bin/sh
set -u
PREP_SH=$1
PREP_LOG=$2
ROOTFS=$3
BB=$4
BACKUP=$5
/system/bin/sh "$PREP_SH" >>"$PREP_LOG" 2>&1
rc=$?
[ "$rc" -eq 0 ] || exit "$rc"
if ! grep -q " $ROOTFS " /proc/self/mountinfo; then
  echo "[switch] FATAL: prepare-only: staging rootfs not mounted after prepare.sh"
  exit 1
fi
if [ ! -x "$ROOTFS/system/bin/sh" ]; then
  echo "[switch] FATAL: prepare-only: staging rootfs missing system/bin/sh"
  exit 1
fi
if ! grep -q 'hl_loop_fix' "$PREP_LOG"; then
  echo "[switch] WARN: prepare-only log does not show hl_loop_fix; see $PREP_LOG"
fi
if ! getprop init.svc.zygote | grep -q running && ! "$BB" pidof zygote >/dev/null 2>&1 && ! "$BB" pidof zygote64 >/dev/null 2>&1; then
  echo "[switch] FATAL: prepare-only: host zygote not running (unexpected)"
  exit 1
fi
if ! getprop init.svc.system_server | grep -q running && ! "$BB" pidof system_server >/dev/null 2>&1; then
  echo "[switch] FATAL: prepare-only: host system_server not running (unexpected)"
  exit 1
fi
if [ "$(getenforce)" != "Enforcing" ]; then
  echo "[switch] FATAL: prepare-only: host SELinux is not Enforcing (unexpected)"
  exit 1
fi
if [ -f "$BACKUP/watchdog_active" ] || [ -f "$BACKUP/session_active" ]; then
  echo "[switch] FATAL: prepare-only: unexpected lease/session file"
  exit 1
fi
echo "PREPARE_ONLY SUCCESS: GSI staged/mounted (staging rootfs=$ROOTFS; log=$PREP_LOG)."
echo "PREPARE_ONLY: no host service stop, no watchdog lease, no guest policy apply, no guest launch."
exit 0
INNER
  chmod 755 "$STAGE/prepare_only_inner.sh"
  if ! sh -n "$STAGE/prepare_only_inner.sh"; then
    echo "[switch] FATAL: generated prepare-only helper syntax error" >&2
    exit 1
  fi
  if ! /system/bin/sh "$STAGE/prepare_only_inner.sh" \
        "$RT/prepare.sh" "$PREP_LOG" "$ROOTFS" "$BB" "$BACKUP"; then
    prepare_only_teardown || true
    die "prepare.sh failed or verification failed (prepare-only; see $PREP_LOG)"
  fi
  prepare_only_teardown || die "prepare-only: staging mounts/loops not cleaned up after test"
  say "PREPARE_ONLY: teardown complete; staging mounts/loops verified clean."
  exit 0
fi

# Normal path: prepare.sh MUST run and leave a usable staged rootfs before any host change.
if ! /system/bin/sh "$RT/prepare.sh" >>"$LOG" 2>&1; then
  die "prepare.sh failed; refusing to stop host services"
fi
if ! "$BB" awk -v root="$ROOTFS" '$5 == root {found=1} END{exit !found}' /proc/self/mountinfo 2>/dev/null; then
  die "prepare.sh did not mount staging rootfs at $ROOTFS; refusing to stop host services"
fi
[ -x "$ROOTFS/system/bin/sh" ] || die "staging rootfs missing executable system/bin/sh; refusing to stop host services"
[ -d "$ROOTFS/postinstall" ] || die "staging rootfs missing postinstall; refusing to stop host services"
if [ -n "$(ls -A "$ROOTFS/postinstall" 2>/dev/null)" ]; then
  die "staging rootfs postinstall is not empty; refusing to stop host services"
fi
say "prepare.sh complete: staging rootfs mounted and verified"

# 4. Backup host persistent_properties & KernelSU allowlist before touching anything
mkdir -p "$BACKUP/snap"
if [ ! -f "$BACKUP/session_active" ] && ! { [ "${HL_FROM_RELOAD:-0}" = "1" ] && [ -f "$BACKUP/snap/data/system/locksettings.db" ]; }; then
  for p in /data/property/persistent_properties /data/adb/ksu/.allowlist; do
    if [ -e "$p" ]; then
      mkdir -p "$BACKUP/snap$(dirname "$p")"
      cp -a "$p" "$BACKUP/snap$p" || die "backup failed for $p"
    fi
  done
  cat /proc/sys/kernel/random/boot_id > "$BACKUP/boot_id"
  pidof vold > "$BACKUP/host_vold.pid" 2>/dev/null || true
fi

# 5. Memory-only RescueParty, telephony 5G default_network, SF frame pacing & privapp props (NEVER persistent!)
save_orig_prop() {
  local key="$1" fname="$2" val=""
  [ -f "$BACKUP/$fname" ] && return 0
  val=$(getprop "$key" 2>/dev/null || echo "")
  if [ -n "$val" ]; then
    printf '%s\n' "$val" > "$BACKUP/$fname"
  else
    printf 'UNSET\n' > "$BACKUP/$fname"
  fi
}
save_orig_prop ro.telephony.default_network orig_default_network
save_orig_prop ro.surface_flinger.set_touch_timer_ms orig_sf_touch_timer
save_orig_prop ro.surface_flinger.set_idle_timer_ms orig_sf_idle_timer
save_orig_prop debug.sf.disable_client_composition_cache orig_sf_disable_ccc
save_orig_prop ro.surface_flinger.uclamp.min orig_sf_uclamp_min
save_orig_prop dalvik.vm.dex2oat-flags orig_dex2oat_flags
save_orig_prop dalvik.vm.usap_pool_enabled orig_usap_pool
save_orig_prop dalvik.vm.madvise.odexfile.size orig_madvise_odex
save_orig_prop dalvik.vm.madvise.vdexfile.size orig_madvise_vdex
save_orig_prop log.tag.APM_AudioPolicyManager orig_log_apm
save_orig_prop log.tag.SDM orig_log_sdm
save_orig_prop log.tag.CLSTC orig_log_clstc
save_orig_prop log.tag.gsl orig_log_gsl
save_orig_prop log.tag.AGM orig_log_agm
save_orig_prop log.tag.PAL orig_log_pal
save_orig_prop log.tag.ALS_UD_ALGO orig_log_als_ud
save_orig_prop log.tag.sensors-hal orig_log_sensors_hal
save_orig_prop ro.product.brand_for_attestation orig_att_brand
save_orig_prop ro.product.device_for_attestation orig_att_device
save_orig_prop ro.product.name_for_attestation orig_att_name
save_orig_prop ro.product.manufacturer_for_attestation orig_att_manufacturer
save_orig_prop ro.product.model_for_attestation orig_att_model
[ -f "$BACKUP/orig_vm_swappiness" ] || cat /proc/sys/vm/swappiness > "$BACKUP/orig_vm_swappiness" 2>/dev/null || true
[ -f "$BACKUP/orig_vm_vfs_cache_pressure" ] || cat /proc/sys/vm/vfs_cache_pressure > "$BACKUP/orig_vm_vfs_cache_pressure" 2>/dev/null || true
if [ ! -f "$BACKUP/orig_udfp_enable" ] && [ -r /sys/touchscreen/udfp_enable ]; then
  _orig_udfp=$(awk '{print $NF}' /sys/touchscreen/udfp_enable 2>/dev/null | tr -dc '0-9')
  [ -n "$_orig_udfp" ] && printf '%s\n' "$_orig_udfp" > "$BACKUP/orig_udfp_enable"
fi

"$RP" -n persist.sys.disable_rescue true 2>/dev/null || true
"$RP" sys.rescue_boot_count 0 2>/dev/null || true
"$RP" ro.control_privapp_permissions log 2>/dev/null || true
"$RP" -n qemu.hw.mainkeys 0 2>/dev/null || true
"$RP" -n ro.telephony.default_network "33,33" 2>/dev/null || true
"$RP" -n ro.surface_flinger.set_touch_timer_ms 1500 2>/dev/null || true
"$RP" -n ro.surface_flinger.set_idle_timer_ms 2000 2>/dev/null || true
"$RP" -n debug.sf.disable_client_composition_cache 0 2>/dev/null || true
"$RP" -n ro.surface_flinger.uclamp.min 200 2>/dev/null || true
"$RP" -n dalvik.vm.dex2oat-flags "" 2>/dev/null || true
"$RP" -n dalvik.vm.usap_pool_enabled true 2>/dev/null || true
"$RP" -n dalvik.vm.madvise.odexfile.size 104857600 2>/dev/null || true
"$RP" -n dalvik.vm.madvise.vdexfile.size 104857600 2>/dev/null || true
"$RP" -n log.tag.APM_AudioPolicyManager W 2>/dev/null || true
"$RP" -n log.tag.SDM W 2>/dev/null || true
"$RP" -n log.tag.CLSTC E 2>/dev/null || true
"$RP" -n log.tag.gsl W 2>/dev/null || true
"$RP" -n log.tag.AGM W 2>/dev/null || true
"$RP" -n log.tag.PAL W 2>/dev/null || true
"$RP" -n log.tag.ALS_UD_ALGO W 2>/dev/null || true
"$RP" -n log.tag.sensors-hal W 2>/dev/null || true
_att_brand=$(getprop ro.product.brand 2>/dev/null); [ -n "$_att_brand" ] || _att_brand="$HL_DEVICE_BRAND"
_att_device=$(getprop ro.product.device 2>/dev/null); [ -n "$_att_device" ] || _att_device="$HL_DEVICE_NAME"
_att_name=$(getprop ro.product.name 2>/dev/null); [ -n "$_att_name" ] || _att_name="$HL_DEVICE_MODEL"
_att_mfr=$(getprop ro.product.manufacturer 2>/dev/null); [ -n "$_att_mfr" ] || _att_mfr="$HL_DEVICE_BRAND"
_att_model=$(getprop ro.product.model 2>/dev/null); [ -n "$_att_model" ] || _att_model="$HL_DEVICE_MODEL"
"$RP" -n ro.product.brand_for_attestation "$_att_brand" 2>/dev/null || true
"$RP" -n ro.product.device_for_attestation "$_att_device" 2>/dev/null || true
"$RP" -n ro.product.name_for_attestation "$_att_name" 2>/dev/null || true
"$RP" -n ro.product.manufacturer_for_attestation "$_att_mfr" 2>/dev/null || true
"$RP" -n ro.product.model_for_attestation "$_att_model" 2>/dev/null || true
echo 60 > /proc/sys/vm/swappiness 2>/dev/null || true
echo 80 > /proc/sys/vm/vfs_cache_pressure 2>/dev/null || true
"$RP" audio.offload.disable 1 2>/dev/null || true
"$RP" audio.deep_buffer.media false 2>/dev/null || true
if [ "${HL_ENABLE_IMS:-0}" = "1" ]; then
  "$RP" -n persist.dbg.ims_volte_enable 1 2>/dev/null || true
  "$RP" -n persist.dbg.volte_avail_ovr 1 2>/dev/null || true
  "$RP" -n persist.dbg.vt_avail_ovr 1 2>/dev/null || true
  "$RP" -n persist.dbg.wfc_avail_ovr 1 2>/dev/null || true
fi
if [ "${HL_ENABLE_HNCAMERA:-0}" = "1" ]; then
  "$RP" -n persist.vendor.camera.privapp.list "com.hihonor.camera,com.hihonor.cameraextension" 2>/dev/null || true
fi
if [ "${HL_GMS_MODE:-}" = "gapps" ]; then
  "$RP" -n ro.com.google.gmsversion 16_202505 2>/dev/null || true
  "$RP" -n ro.opa.eligible_device true 2>/dev/null || true
fi

# 6. Clear host netd networks (>=100) while host system_server is still alive
for id in $(timeout 8 dumpsys netd 2>/dev/null | awk '$2=="PHYSICAL"||$2=="VIRTUAL"{if($1~/^[0-9]+$/)print $1}'); do
  [ "$id" -ge 100 ] 2>/dev/null && timeout 3 ndc network destroy "$id" >/dev/null 2>&1 || true
done
for id in $(seq 100 115); do
  timeout 2 service call dnsresolver 9 i32 "$id" >/dev/null 2>&1 || true
done

# 7. Stop update_engine, host Zygisk/Vector/CtS daemons & MagicOS-only bloat/telemetry daemons
setprop ctl.stop update_engine 2>/dev/null || true
MAGIC_BLOAT_SVCS="dubaid hiview distributedfiledaemon distributedfileservice hwpged powerlogd emcomd iGraphicsservice qsguard hisecd traced traced_probes incidentd artd inotifywait bms_behavior vendor.honor.hwhiview hwhiview-hal-1-0 virtualcamera-hal-service face_hal vendor.qcc-vendor qccsyshal@1.2-service vendor.qwesd vendor.qcrild3 vendor.ss_ramdump storage_info tui_comm-1-0 ot-daemon aoservice hw_diag_server mdlogserviceaidl distributed_net aiservice hwupdate-hal-1-0 kds-hal-1-0"
for svc in $MAGIC_BLOAT_SVCS; do
  setprop ctl.stop "$svc" 2>/dev/null || true
done
for p in $(ps -A -o PID,ARGS 2>/dev/null | grep -E 'zygisk-ptrace|zygiskd|zygisk-ns|nyazygiskd|vectord|cts_daemon' | grep -v grep | awk '{print $1}'); do
  kill -9 "$p" 2>/dev/null || true
done

# 8. Start the watchdog lease BEFORE stopping host zygote/system_server.
if ! wd_lease_start; then
  wd_lease_stop || true
  WD_PRELAUNCH=0
  exit 1
fi
WD_PRELAUNCH=1

# 8b. Stop host zygote, surfaceflinger, Honor display helpers (AGPService/rendercomposer), wificond
say "Stopping host framework (guest_audio=$HL_GUEST_AUDIO guest_camera=$HL_GUEST_CAMERA guest_media=$HL_GUEST_MEDIA)..."
setprop ctl.stop zygote 2>/dev/null || true
setprop ctl.stop zygote_secondary 2>/dev/null || true
setprop ctl.stop wificond 2>/dev/null || true
setprop ctl.stop surfaceflinger 2>/dev/null || true
setprop ctl.stop AGPService 2>/dev/null || true
setprop ctl.stop rendercomposer 2>/dev/null || true
if [ "$HL_GUEST_AUDIO" = "1" ]; then
  setprop ctl.stop audioserver 2>/dev/null || true
fi
if [ "$HL_GUEST_CAMERA" = "1" ]; then
  setprop ctl.stop cameraserver 2>/dev/null || true
  setprop ctl.stop HwServiceHost 2>/dev/null || true
fi
if [ "$HL_GUEST_MEDIA" = "1" ]; then
  setprop ctl.stop media 2>/dev/null || true
fi
sleep 2
kill -9 $(pidof surfaceflinger bootanimation zygote64 system_server wificond artd) 2>/dev/null || true
if [ "$HL_GUEST_AUDIO" = "1" ]; then
  kill -9 $(pidof audioserver) 2>/dev/null || true
  # Honor's audioserver.rc stops vendor.audio-hal when init.svc.audioserver=stopped; restart HAL for guest audioserver!
  setprop ctl.start vendor.audio-hal 2>/dev/null || true
fi
if [ "$HL_GUEST_CAMERA" = "1" ]; then
  kill -9 $(pidof cameraserver) 2>/dev/null || true
  [ -n "$(pidof HwServiceHost 2>/dev/null)" ] && kill -9 $(pidof HwServiceHost) 2>/dev/null || true
  [ "$(getprop init.svc.vendor.camera-provider 2>/dev/null)" != "running" ] && setprop ctl.start vendor.camera-provider 2>/dev/null || true
fi
if [ "$HL_GUEST_MEDIA" = "1" ]; then
  kill -9 $(pidof mediaserver) 2>/dev/null || true
fi

# Temporarily unmount oversized host bind-mounts on /system/etc/hosts (e.g. Re-Malwack 87MB hosts)
# so netd doesn't burn CPU parsing millions of lines per DNS lookup; return.sh restores it.
HOSTS_SZ=$(stat -c %s /system/etc/hosts 2>/dev/null || echo 0)
if [ "$HOSTS_SZ" -gt 1048576 ] 2>/dev/null; then
  HOSTS_ROOT=$(awk '$5 == "/system/etc/hosts" {print $4; exit}' /proc/1/mountinfo 2>/dev/null || true)
  HOSTS_SRC=""
  case "$HOSTS_ROOT" in
    /adb/*) [ -f "/data$HOSTS_ROOT" ] && HOSTS_SRC="/data$HOSTS_ROOT" ;;
    /*) [ -f "$HOSTS_ROOT" ] && HOSTS_SRC="$HOSTS_ROOT" ;;
  esac
  if [ -n "$HOSTS_SRC" ]; then
    echo "$HOSTS_SRC" > "$BACKUP/orig_hosts_bind_src"
    "$BB" mount --make-private /system/etc/hosts 2>/dev/null || true
    "$BB" umount /system/etc/hosts 2>/dev/null || true
    say "Temporarily unmounted oversized /system/etc/hosts ($HOSTS_SZ B <- $HOSTS_SRC)"
  fi
fi

# Host netd stays running for the guest session (AGENTS.md rule 19). Do not stop,
# start, or restart it here; netd.rc's onrestart action would restart host zygote.

# 9. Snapshot host credential state AFTER host system_server is down (SQLite quiescent)
if [ ! -f "$BACKUP/session_active" ]; then
  if [ "${HL_FROM_RELOAD:-0}" = "1" ] && [ -f "$BACKUP/snap/data/system/locksettings.db" ]; then
    say "Reusing existing host credential snapshot for direct Guest-to-Guest reload."
  else
    say "Snapshotting quiescent host credential state..."
    for p in /data/system/locksettings.db /data/system/locksettings.db-wal /data/system/locksettings.db-shm \
             /data/system_de/0/spblob /data/misc/gatekeeper /data/misc/keystore; do
      if [ -e "$p" ]; then
        mkdir -p "$BACKUP/snap$(dirname "$p")"
        cp -a "$p" "$BACKUP/snap$p" || {
          say "ERROR: credential backup failed for $p; restarting host zygote!"
          setprop ctl.start surfaceflinger 2>/dev/null || true
          setprop ctl.start zygote 2>/dev/null || true
          exit 1
        }
      fi
    done
  fi
  touch "$BACKUP/session_active"
fi

# 10. Start root-cgroup watchdogs: host zygote suppressor, Honor USB ADB keepalive, RescueParty reset
(
  trap - EXIT
  escape_cgroup
  setsid /system/bin/sh -c '
    # hl_watchdogs
    last_usb_toggle=0
    wd_iter=0
    while [ -f "'"$BACKUP"'/session_active" ]; do
      "'"$RP"'" sys.rescue_boot_count 0 2>/dev/null || true
      if [ "$(getprop init.svc.zygote)" = "running" ]; then
        setprop ctl.stop zygote 2>/dev/null || true
      fi
      if [ "$(getprop init.svc.artd)" = "running" ]; then
        setprop ctl.stop artd 2>/dev/null || true
      fi
      if [ "'"$HL_GUEST_AUDIO"'" = "1" ]; then
        if [ "$(getprop init.svc.audioserver)" = "running" ]; then
          setprop ctl.stop audioserver 2>/dev/null || true
        fi
        if [ "$(getprop init.svc.vendor.audio-hal)" = "stopped" ]; then
          setprop ctl.start vendor.audio-hal 2>/dev/null || true
        fi
      fi
      if [ "'"$HL_GUEST_CAMERA"'" = "1" ]; then
        if [ "$(getprop init.svc.cameraserver)" = "running" ]; then
          setprop ctl.stop cameraserver 2>/dev/null || true
        fi
        if [ "$(getprop init.svc.HwServiceHost)" = "running" ]; then
          setprop ctl.stop HwServiceHost 2>/dev/null || true
        fi
      fi
      if [ "'"$HL_GUEST_MEDIA"'" = "1" ] && [ "$(getprop init.svc.media)" = "running" ]; then
        setprop ctl.stop media 2>/dev/null || true
      fi
      for _bsvc in bms_behavior dubaid hiview distributedfiledaemon distributedfileservice hwpged powerlogd emcomd iGraphicsservice qsguard hisecd traced traced_probes incidentd vendor.honor.hwhiview hwhiview-hal-1-0 face_hal vendor.qcc-vendor qccsyshal@1.2-service vendor.qwesd aoservice hw_diag_server mdlogserviceaidl distributed_net aiservice hwupdate-hal-1-0 kds-hal-1-0; do
        if [ "$(getprop "init.svc.$_bsvc" 2>/dev/null)" = "running" ]; then
          setprop ctl.stop "$_bsvc" 2>/dev/null || true
        fi
      done
      if [ "$(getprop init.svc.adbd)" != "running" ]; then
        setprop ctl.start adbd 2>/dev/null || true
      fi
      cfg=$(getprop sys.usb.config 2>/dev/null)
      st=$(getprop sys.usb.state 2>/dev/null)
      case "$cfg" in
        *adb*) ;;
        *)
          setprop sys.usb.config adb 2>/dev/null || true
          echo "[$(date "+%H:%M:%S")] restored sys.usb.config=adb (was: $cfg)" >> "'"$STAGE"'/adb_watchdog.log"
          ;;
      esac
      case "$st" in
        *adb*|"") ;;
        *)
          now=$(date +%s 2>/dev/null || echo 0)
          if [ $((now - last_usb_toggle)) -gt 20 ]; then
            last_usb_toggle=$now
            echo "[$(date "+%H:%M:%S")] usb.state lost adb ($st), toggling gadget" >> "'"$STAGE"'/adb_watchdog.log"
            setprop sys.usb.config none 2>/dev/null || true
            sleep 1
            setprop sys.usb.config adb 2>/dev/null || true
            sleep 1
            setprop ctl.start adbd 2>/dev/null || true
          fi
          ;;
      esac
      wd_iter=$((wd_iter + 1))
      if [ "$wd_iter" -lt 15 ]; then
        sleep 3
      else
        sleep 30
      fi
    done
  ' </dev/null >/dev/null 2>&1 &
)

# 11. Refresh ST54L NFC HAL (prevents futex deadlock), camera provider (picks up privapp prop), & Qualcomm display composer
if [ -n "$(getprop init.svc.nfc_hal_service 2>/dev/null)" ]; then
  setprop ctl.stop nfc_hal_service 2>/dev/null || true
  kill -9 $(pidof android.hardware.nfc@1.2-service.st) 2>/dev/null || true
  setprop ctl.start nfc_hal_service 2>/dev/null || true
fi
if [ "$HL_GUEST_CAMERA" = "1" ] && [ -n "$(getprop init.svc.vendor.camera-provider 2>/dev/null)" ]; then
  setprop ctl.stop vendor.camera-provider 2>/dev/null || true
  i=0
  while [ $i -lt 10 ]; do
    [ "$(getprop init.svc.vendor.camera-provider 2>/dev/null)" = "stopped" ] && ! pidof vendor.camera-provider >/dev/null 2>&1 && break
    sleep 0.2
    i=$((i + 1))
  done
  setprop ctl.start vendor.camera-provider 2>/dev/null || true
fi

# Refresh Qualcomm GNSS & loc_launcher after netd restart so xtra-daemon/gnss_service bind fresh sockets & network handles.
if [ -n "$(getprop init.svc.gnss_service 2>/dev/null)" ]; then
  setprop ctl.stop loc_launcher 2>/dev/null || true
  setprop ctl.stop gnss_service 2>/dev/null || true
  sleep 0.5
  setprop ctl.start gnss_service 2>/dev/null || true
  sleep 0.5
  setprop ctl.start loc_launcher 2>/dev/null || true
fi

# Restart Qualcomm display composer so guest SurfaceFlinger gets a fresh client.
# Honor's surfaceflinger.rc is marked `critical` and has `onrestart restart AGPService`:
# ALWAYS call ctl.stop surfaceflinger FIRST (marks SVC_DISABLED so init won't count
# critical crashes or respawn it), and only kill -9 if a stale PID lingers.
setprop ctl.restart vendor.qti.hardware.display.composer 2>/dev/null || true
i=0
while [ $i -lt 15 ]; do
  setprop ctl.stop surfaceflinger 2>/dev/null || true
  setprop ctl.stop AGPService 2>/dev/null || true
  setprop ctl.stop rendercomposer 2>/dev/null || true
  sleep 0.25
  if [ "$(getprop init.svc.surfaceflinger 2>/dev/null)" = "stopped" ] && ! pidof surfaceflinger >/dev/null 2>&1; then
    break
  fi
  i=$((i + 1))
done
for p in $(pidof surfaceflinger 2>/dev/null); do
  kill -9 "$p" 2>/dev/null || true
done

# 12. Sync ro.build.version.sdk_full in memory (host netd stays running) & launch guest
_g_sdk_full=$(sed -n 's/^ro\.build\.version\.sdk_full=//p' "$STAGE/rootfs/system/build.prop" 2>/dev/null | tail -n 1)
if [ -n "$_g_sdk_full" ] && [ "${_g_sdk_full%%.*}" = "$(getprop ro.build.version.sdk 2>/dev/null)" ]; then
  [ -f "$BACKUP/orig_sdk_full" ] || getprop ro.build.version.sdk_full > "$BACKUP/orig_sdk_full" 2>/dev/null || true
  "$RP" -n ro.build.version.sdk_full "$_g_sdk_full" 2>/dev/null || true
  say "Synced memory-only ro.build.version.sdk_full=$_g_sdk_full"
fi

export HL_FORCE_JIT_ZYGOTE=0

# Restore Guest (uid >= 15000) KernelSU Next root profiles (pruned by Host packages.list on MagicOS boot)
restore_guest_ksu_profiles() {
  local ksud="${KSU_BIN:-/data/adb/ksu/bin/ksud}"
  [ -x "$ksud" ] || ksud="/data/adb/ksud"
  local plist="$STAGE/data/system/packages.list"
  local pdir="$STAGE/guest_ksu_profiles"
  local cnt=0 f="" pkg="" uid="" tmp="" seq=0
  [ -x "$ksud" ] && [ -r "$plist" ] || return 0
  if [ -d "$pdir" ]; then
    for f in "$pdir"/*.json; do
      [ -f "$f" ] || continue
      pkg=$(sed -n 's/.*"key":[[:space:]]*"\([^"]*\)".*/\1/p' "$f" | head -n 1)
      [ -n "$pkg" ] || continue
      uid=$(awk -v p="$pkg" '$1==p{print $2; exit}' "$plist" 2>/dev/null)
      case "$uid" in
        ''|*[!0-9]*) continue ;;
      esac
      [ "$uid" -ge 15000 ] || continue
      if "$ksud" profile get --uid "$uid" "$pkg" 2>/dev/null | grep -q '"allow_su":[[:space:]]*true'; then
        continue
      fi
      seq=$((seq + 1))
      tmp="/data/local/tmp/.hl_restore_ksu_${uid}_${RUN_ID}_${seq}.json"
      [ ! -e "$tmp" ] && [ ! -L "$tmp" ] || { say "ERROR: profile input path collision: $tmp"; continue; }
      awk -v u="$uid" '!done && /"uid":[[:space:]]*[0-9]+/ { sub(/"uid":[[:space:]]*[0-9]+/, "\"uid\": " u); done=1 } { print }' "$f" > "$tmp"
      if "$ksud" profile set "$tmp" >/dev/null 2>&1; then
        cnt=$((cnt + 1))
      else
        say "WARN: failed to restore guest KSU profile for $pkg (uid=$uid)"
      fi
    done
  fi
  # Always guarantee HonorBypassTile has allow_su=true if installed in Guest
  uid=$(awk '$1=="dev.honorlineage.bypasscharge"{print $2; exit}' "$plist" 2>/dev/null)
  if [ -n "$uid" ] && [ "$uid" -ge 15000 ] 2>/dev/null; then
    if ! "$ksud" profile get --uid "$uid" "dev.honorlineage.bypasscharge" 2>/dev/null | grep -q '"allow_su":[[:space:]]*true'; then
      seq=$((seq + 1))
      tmp="/data/local/tmp/.hl_restore_ksu_${uid}_${RUN_ID}_${seq}.json"
      [ ! -e "$tmp" ] && [ ! -L "$tmp" ] || { say "ERROR: profile input path collision: $tmp"; return; }
      printf '{"key":"dev.honorlineage.bypasscharge","uid":%s,"stored":true,"allow_su":true,"root":{"use_default":true,"uid":0,"gid":0,"groups":[],"capabilities":[],"selinux_domain":"u:r:ksu:s0","namespace":"inherited","flags":["NO_NEW_PRIVS"]}}\n' "$uid" > "$tmp"
      if "$ksud" profile set "$tmp" >/dev/null 2>&1; then
        cnt=$((cnt + 1))
      fi
    fi
  fi
  [ "$cnt" -gt 0 ] && say "Restored $cnt guest KSU root profile(s)"
}
restore_guest_ksu_profiles

say "Launching guest LineageOS 23.2 container (inner.sh, HL_FORCE_JIT_ZYGOTE=$HL_FORCE_JIT_ZYGOTE)..."
# Normalize memory-only boot reason props so apps never see honorlineage-return
for br_prop in sys.boot.reason sys.boot.reason.last vendor.boot.reason persist.sys.boot.reason.history; do
  case "$(getprop "$br_prop" 2>/dev/null)" in
    *honorlineage*) "$RP" -n "$br_prop" "reboot,userrequested" 2>/dev/null || true ;;
  esac
done

# Apply targeted SELinux policy rules while keeping the existing enforcement mode.
if [ "$HL_SELINUX_ENFORCING" = "1" ]; then
  [ -x "$KSU_BIN" ] || selinux_fail "ksud missing/not executable at policy apply"
  [ -f "$RT/selinux_rules.txt" ] || selinux_fail "missing $RT/selinux_rules.txt at policy apply"
  if ! "$KSU_BIN" sepolicy apply "$RT/selinux_rules.txt" >>"$LOG" 2>&1; then
    selinux_fail "ksud sepolicy apply failed; refusing to launch unconfined guest"
  fi
  say "Applied SELinux policy rules from $RT/selinux_rules.txt"
  _hl_helper="$STAGE/data/local/hlbin/hl_guest_enter"
  [ -f "$_hl_helper" ] || selinux_fail "missing guest helper $_hl_helper"
  if ! chcon u:object_r:hl_guest_enter_exec:s0 "$_hl_helper" >>"$LOG" 2>&1; then
    selinux_fail "chcon hl_guest_enter_exec failed for $_hl_helper"
  fi
  _hl_label=$(ls -Zd "$_hl_helper" 2>&1 || true)
  case "$_hl_label" in
    *u:object_r:hl_guest_enter_exec:s0*) ;;
    *) selinux_fail "helper label readback failed: $_hl_label" ;;
  esac
  if ! "$_hl_helper" --verify >>"$LOG" 2>&1; then
    selinux_fail "hl_guest_enter --verify failed after policy apply"
  fi
  _hl_sink="$STAGE/data/local/hlbin/hl_log_sink"
  [ -f "$_hl_sink" ] || selinux_fail "missing guest log sink $_hl_sink"
  if ! chcon u:object_r:hl_log_sink_exec:s0 "$_hl_sink" >>"$LOG" 2>&1; then
    selinux_fail "chcon hl_log_sink_exec failed for $_hl_sink"
  fi
  if ! _hl_sink_label=$(ls -Zd "$_hl_sink" 2>&1); then
    selinux_fail "log sink label readback failed: $_hl_sink_label"
  fi
  case "$_hl_sink_label" in
    *u:object_r:hl_log_sink_exec:s0*) ;;
    *) selinux_fail "log sink label readback mismatch: $_hl_sink_label" ;;
  esac
  say "Verified hl_guest_enter transition (hl_launcher enforcing)"
else
  say "WARN: HL_SELINUX_ENFORCING=0; guest policy/transition checks skipped"
fi
export HL_SELINUX_ENFORCING HL_ENABLE_SUSFS HL_ENABLE_NYAZYGISK

# Optionally load embedded SUSFS Guard LKM into memory for the guest session only
# (never touches ksud feature save or susfs autoload; rules disarmed in return.sh without unloading LKM).
if [ "$HL_ENABLE_SUSFS" = "1" ]; then
  _susfs_ksud="$KSU_BIN"
  [ -x "$_susfs_ksud" ] || _susfs_ksud="/data/adb/ksud"
  if [ ! -e /proc/susfs_hide_mounts ] && [ -x "$_susfs_ksud" ]; then
    _kver=$(uname -r 2>/dev/null || echo "")
    _kmaj_min=$(printf '%s' "$_kver" | sed -n 's/^\([0-9]*\.[0-9]*\)\..*/\1/p')
    _kand=$(printf '%s' "$_kver" | sed -n 's/.*-\(android[0-9]*\)-.*/\1/p')
    if [ -n "$_kand" ] && [ -n "$_kmaj_min" ]; then
      _susfs_kmi="${_kand}-${_kmaj_min}"
    else
      _susfs_kmi="android13-5.15"
    fi
    if "$_susfs_ksud" susfs load --kmi "$_susfs_kmi" >>"$LOG" 2>&1 && [ -e /proc/susfs_hide_mounts ]; then
      printf '1\n' > "$BACKUP/susfs_loaded_by_hl"
      say "Loaded SUSFS Guard LKM ($_susfs_kmi) for guest session"
    else
      say "WARN: SUSFS Guard LKM ($_susfs_kmi) failed to load; continuing without SUSFS"
    fi
  elif [ -e /proc/susfs_hide_mounts ]; then
    say "SUSFS Guard LKM already loaded in kernel"
  fi
fi

# Reset stale Host sys.boot_completed=1 so Guest bootanimation & watchers wait for Guest boot
"$RP" -n sys.boot_completed 0 2>/dev/null || true

cp -f "$RT/inner.sh" "$STAGE/data/inner.sh"
chmod 700 "$STAGE/data/inner.sh"
# Existing captures are preserved; rotate prior switch artifacts before new ones are created.
for _prior_path in "$BACKUP/planned_exit" "$STAGE/guest_logcat.log"* "$STAGE/data/guest_android_logcat.log" "$STAGE/adb_watchdog.log"; do
  rotate_to_prev "$_prior_path" || die "failed to preserve prior switch artifact $_prior_path"
done
_hl_sink_log="$STAGE/data/guest_android_logcat.log"
: > "$_hl_sink_log" || selinux_fail "cannot create guest log file $_hl_sink_log"
chown 0:0 "$_hl_sink_log" || selinux_fail "chown guest log file failed: $_hl_sink_log"
chmod 0600 "$_hl_sink_log" || selinux_fail "chmod guest log file failed: $_hl_sink_log"
if ! chcon u:object_r:hl_log_sink_file:s0 "$_hl_sink_log" >>"$LOG" 2>&1; then
  selinux_fail "chcon hl_log_sink_file failed for $_hl_sink_log"
fi
if ! _hl_sink_log_label=$(ls -Zd "$_hl_sink_log" 2>&1); then
  selinux_fail "guest log file label readback failed: $_hl_sink_log_label"
fi
case "$_hl_sink_log_label" in
  *u:object_r:hl_log_sink_file:s0*) ;;
  *) selinux_fail "guest log file label readback mismatch: $_hl_sink_log_label" ;;
esac
if [ "${HL_DEBUG_LOGCAT:-0}" = "1" ]; then
  (
    trap - EXIT
    escape_cgroup
    setsid /system/bin/sh -c '
      # hl_logcat
      exec /system/bin/logcat -v threadtime -f "'"$STAGE"'/guest_logcat.log" -r 4096 -n 2
    ' </dev/null >/dev/null 2>&1 &
  )
fi
export STAGE
WD_PRELAUNCH=0
_auto_ret="${HL_AUTO_RETURN:-1}"
(
  trap - EXIT
  escape_cgroup
  setsid /system/bin/sh -c '
    # hl_session
    /system/bin/unshare -m /system/bin/sh "'"$STAGE"'/data/inner.sh" </dev/null >"'"$STAGE"'/guest_boot.log" 2>&1
    rc=$?
    if [ -f "'"$BACKUP"'/planned_exit" ]; then
      echo "[$(date "+%H:%M:%S")] [failsafe] planned exit (rc=$rc); skipping failsafe" >> "'"$LOG"'"
      exit 0
    fi
    echo "[$(date "+%H:%M:%S")] [failsafe] inner.sh exited (rc=$rc)" >> "'"$LOG"'"
    if [ -f "'"$BACKUP"'/session_active" ]; then
      _cap_ts=$(date "+%Y%m%d-%H%M%S")
      dmesg | tail -n 120 > "'"$STAGE"'/crash_dmesg_${_cap_ts}.log" 2>&1 || true
      logcat -d -t 250 > "'"$STAGE"'/crash_logcat_tail_${_cap_ts}.log" 2>&1 || true
      echo "[$(date "+%H:%M:%S")] [failsafe] New crash captures: $STAGE/crash_dmesg_${_cap_ts}.log $STAGE/crash_logcat_tail_${_cap_ts}.log" >> "'"$LOG"'"
      setprop sys.usb.config adb 2>/dev/null || true
      setprop ctl.start adbd 2>/dev/null || true
      sleep 3
      if [ -f "'"$BACKUP"'/session_active" ] && [ "'"$_auto_ret"'" = "1" ]; then
        echo "[$(date "+%H:%M:%S")] [failsafe] Auto-returning to MagicOS 10 in-place..." >> "'"$LOG"'"
        HL_RETURN_INPLACE=1 /system/bin/sh "'"$RT"'/return.sh" >> "'"$LOG"'" 2>&1
      fi
    fi
  ' </dev/null >/dev/null 2>&1 &
)
say "Guest container launched. Logs: $STAGE/guest_boot.log"
