#!/system/bin/sh
# honorlineage inner.sh — Runs inside isolated mount namespace (unshare -m),
# pivots root into LineageOS 23.2 ext4 GSI, and launches guest daemons + zygote64.
set -u

STAGE="${HL_STAGE:-${STAGE:-/data/local/tmp/honorlineage}}"
ROOTFS="$STAGE/rootfs"
BB="${BB:-$STAGE/data/local/hlbin/busybox}"
HL_ENABLE_NYAZYGISK="${HL_ENABLE_NYAZYGISK:-0}"
HL_ENABLE_SUSFS="${HL_ENABLE_SUSFS:-0}"
HL_GUEST_AUDIO="${HL_GUEST_AUDIO:-0}"
HL_GUEST_CAMERA="${HL_GUEST_CAMERA:-0}"
HL_GUEST_MEDIA="${HL_GUEST_MEDIA:-0}"
HL_GUEST_API="${HL_GUEST_API:-35}"
export HL_ENABLE_NYAZYGISK HL_ENABLE_SUSFS HL_GUEST_AUDIO HL_GUEST_CAMERA HL_GUEST_MEDIA HL_GUEST_API

INNER_STAMP=$(date +%Y%m%d-%H%M%S 2>/dev/null) || INNER_STAMP=""
[ -n "$INNER_STAMP" ] || { echo "[inner] FATAL: cannot create unique run paths" >&2; exit 1; }
INNER_RUN_ID="${INNER_STAMP}_$$"
inner_die() { echo "[inner] FATAL: $*" >&2; exit 1; }
rotate_to_prev() {
  local _rotate_src="$1" _rotate_ts _rotate_dst
  [ -e "$_rotate_src" ] || [ -L "$_rotate_src" ] || return 0
  _rotate_ts=$(date +%Y%m%d-%H%M%S 2>/dev/null) || { echo "[inner] ERROR: cannot timestamp prior path: $_rotate_src" >&2; return 1; }
  [ -n "$_rotate_ts" ] || { echo "[inner] ERROR: empty timestamp for prior path: $_rotate_src" >&2; return 1; }
  _rotate_ts="${_rotate_ts}_$$"
  _rotate_dst="${_rotate_src}.prev_${_rotate_ts}"
  if [ -e "$_rotate_dst" ] || [ -L "$_rotate_dst" ]; then
    echo "[inner] ERROR: refusing prior-path suffix collision: $_rotate_dst" >&2
    return 1
  fi
  if ! mv "$_rotate_src" "$_rotate_dst" 2>/dev/null; then
    echo "[inner] ERROR: failed to preserve prior path: $_rotate_src -> $_rotate_dst" >&2
    return 1
  fi
}
rotate_stale_socket() {
  local _socket_path="$1" _socket_state
  [ -e "$_socket_path" ] || [ -L "$_socket_path" ] || return 0
  [ ! -L "$_socket_path" ] && [ -S "$_socket_path" ] || inner_die "socket path has uncertain type: $_socket_path"
  _socket_state=$("$BB" awk -v p="$_socket_path" 'NR > 1 && $NF == p { found=1 } END { if (found) print "bound"; else print "unbound" }' /proc/net/unix 2>/dev/null) || inner_die "cannot verify socket ownership: $_socket_path"
  [ "$_socket_state" = "unbound" ] || inner_die "socket is still bound or ownership is uncertain: $_socket_path"
  rotate_to_prev "$_socket_path" || inner_die "failed to preserve stale socket $_socket_path"
}

_ns_self=$(readlink /proc/self/ns/mnt 2>/dev/null || true)
_ns_init=$(readlink /proc/1/ns/mnt 2>/dev/null || true)
if [ -n "$_ns_self" ] && [ -n "$_ns_init" ] && [ "$_ns_self" = "$_ns_init" ]; then
  echo "[inner] FATAL: refusing to run in Host PID 1 mount namespace (use switch.sh / unshare -m)" >&2
  exit 1
fi

# Shared BinderFS checks. Before pivot_root the staged guest data is at
# $STAGE/data, not at /data.
HELPER_PRE="$STAGE/data/local/hlbin/hl_guest_enter"
BINDERFS_PRE="$ROOTFS/hl_binderfs"
_self=$(readlink -f "$0" 2>/dev/null || echo "$0")
_binderfs_mounted() {
  "$BB" awk -v t="$1" '$5 == t {found=1} END {exit !found}' /proc/self/mountinfo 2>/dev/null
}
_binderfs_nodes_present() {
  [ -c "$1/binder-control" ] || return 1
  for _bf_node in binder hwbinder vndbinder; do
    [ -e "$1/$_bf_node" ] || return 1
  done
  return 0
}
_binderfs_label_ok() {
  _bf_label=$(/system/bin/ls -Zd "$1" 2>/dev/null || true)
  case "$_bf_label" in
    u:object_r:binderfs:s0\ *) return 0 ;;
    *) return 1 ;;
  esac
}
# Verify a private BinderFS node bind. /dev/binder* may be symlinks (for
# example /dev/binder -> /dev/binderfs/binder). mount(2) follows the symlink,
# so mountinfo shows the resolved target path, not /dev/<node>. Fail closed
# unless a binderfs bind of /<node> is visible at that resolved target.
_binder_bind_visible() {
  _bv_node="$1"
  _bv_target=$("$BB" readlink -f "/dev/$_bv_node" 2>/dev/null || true)
  [ -n "$_bv_target" ] || _bv_target="/dev/$_bv_node"
  case "$_bv_target" in
    /dev/*) ;;
    *)
      echo "[inner] FATAL: /dev/$_bv_node resolves outside /dev: $_bv_target; refusing guest boot" >&2
      return 1
      ;;
  esac
  "$BB" awk -v t="$_bv_target" -v node="/$_bv_node" '
    {
      if ($5 != t) next
      if ($4 != node) next
      if (index($0, " - binder ") == 0) next
      found=1
    }
    END { exit !found }
  ' /proc/self/mountinfo 2>/dev/null
}

# Never run guest work in ksu or another permissive domain. Mount the private
# BinderFS while still in the caller's KernelSU domain, before the helper
# transition to hl_launcher. This kernel leaves a binderfs mounted from
# hl_launcher with an unlabeled root; the transition inherits this mount.
_cur_dom=$(cat /proc/self/attr/current 2>/dev/null || true)
case "$_cur_dom" in
  *u:r:hl_launcher:s0*) ;;
  *)
    if [ ! -x "$HELPER_PRE" ] || [ ! -r "$_self" ]; then
      echo "[inner] FATAL: not in hl_launcher and pre-pivot helper unavailable; refusing unconfined guest" >&2
      exit 1
    fi
    if [ ! -x "$BB" ] || ! "$BB" true >/dev/null 2>&1; then
      echo "[inner] FATAL: pre-transition BusyBox not executable: $BB" >&2
      exit 1
    fi
    if [ ! -d "$BINDERFS_PRE" ]; then
      echo "[inner] FATAL: pre-transition BinderFS target missing: $BINDERFS_PRE" >&2
      exit 1
    fi
    if _binderfs_mounted "$BINDERFS_PRE"; then
      echo "[inner] FATAL: pre-transition BinderFS target already mounted: $BINDERFS_PRE" >&2
      exit 1
    fi
    if ! "$BB" mount --make-rprivate /; then
      echo "[inner] FATAL: mount --make-rprivate / failed before BinderFS mount" >&2
      exit 1
    fi
    echo "[inner] Mounting private BinderFS before domain transition..."
    if ! "$BB" mount -t binder -o fscontext=u:object_r:binderfs:s0 binder "$BINDERFS_PRE" 2>&1; then
      echo "[inner] FATAL: pre-transition BinderFS mount failed; refusing guest boot" >&2
      exit 1
    fi
    if ! _binderfs_mounted "$BINDERFS_PRE"; then
      echo "[inner] FATAL: pre-transition BinderFS mount not visible at $BINDERFS_PRE; refusing guest boot" >&2
      exit 1
    fi
    if ! _binderfs_nodes_present "$BINDERFS_PRE"; then
      echo "[inner] FATAL: pre-transition BinderFS nodes/control missing under $BINDERFS_PRE; refusing guest boot" >&2
      exit 1
    fi
    if ! _binderfs_label_ok "$BINDERFS_PRE"; then
      echo "[inner] FATAL: pre-transition BinderFS root label is not binderfs: $(_bf_label); refusing guest boot" >&2
      exit 1
    fi
    exec "$HELPER_PRE" inner /system/bin/sh "$_self" "$@"
    ;;
esac
[ -x "$HELPER_PRE" ] || { echo "[inner] FATAL: pre-pivot guest helper missing; refusing unconfined guest" >&2; exit 1; }

# Fail closed unless the staged absolute BusyBox actually runs in this domain.
if [ ! -x "$BB" ] || ! "$BB" true >/dev/null 2>&1; then
  echo "[inner] FATAL: pre-pivot BusyBox not executable in confined domain: $BB" >&2
  exit 1
fi
if ! "$BB" mount --help >/dev/null 2>&1 || ! "$BB" pivot_root --help >/dev/null 2>&1; then
  echo "[inner] FATAL: pre-pivot BusyBox missing mount/pivot_root: $BB" >&2
  exit 1
fi
if ! _binderfs_mounted "$BINDERFS_PRE"; then
  echo "[inner] FATAL: pre-transition BinderFS mount missing after domain transition; refusing pivot" >&2
  exit 1
fi
if ! _binderfs_nodes_present "$BINDERFS_PRE"; then
  echo "[inner] FATAL: pre-transition BinderFS nodes/control missing after domain transition; refusing pivot" >&2
  exit 1
fi
if ! _binderfs_label_ok "$BINDERFS_PRE"; then
  echo "[inner] FATAL: pre-transition BinderFS root label is not binderfs after domain transition: $(_bf_label); refusing pivot" >&2
  exit 1
fi

echo "[inner] Pivoting root to $ROOTFS..."
if ! "$BB" awk -v root="$ROOTFS" '$5 == root {found=1} END{exit !found}' /proc/self/mountinfo 2>/dev/null; then
  echo "[inner] FATAL: $ROOTFS is not a mountpoint (prepare.sh not run?); refusing pivot" >&2
  exit 1
fi
[ -x "$ROOTFS/system/bin/sh" ] || { echo "[inner] FATAL: $ROOTFS/system/bin/sh missing; refusing pivot" >&2; exit 1; }
if [ ! -d "$ROOTFS/postinstall" ]; then
  echo "[inner] FATAL: $ROOTFS/postinstall missing; refusing pivot" >&2
  exit 1
fi
if [ -n "$(ls -A "$ROOTFS/postinstall" 2>/dev/null)" ]; then
  echo "[inner] FATAL: $ROOTFS/postinstall is not empty; refusing pivot" >&2
  exit 1
fi
cd "$ROOTFS" || exit 1
if ! "$BB" mount --make-rprivate /; then
  echo "[inner] FATAL: mount --make-rprivate / failed; refusing pivot" >&2
  exit 1
fi
if ! "$BB" pivot_root . postinstall; then
  if ! "$BB" mount --bind . .; then
    echo "[inner] FATAL: bind mount fallback failed; refusing pivot" >&2
    exit 1
  fi
  "$BB" pivot_root . postinstall || { echo "[inner] FATAL: pivot_root failed" >&2; exit 1; }
fi
# After pivot_root, /data is guest /data; switch BB to staged /data/local/hlbin/busybox
cd / || true
HELPER=/data/local/hlbin/hl_guest_enter
[ -x "$HELPER" ] || { echo "[inner] FATAL: guest helper missing after pivot; refusing unconfined guest" >&2; exit 1; }
BB=/data/local/hlbin/busybox
[ -x "$BB" ] || BB=$(command -v busybox 2>/dev/null || echo busybox)
"$BB" umount -l /postinstall 2>/dev/null || true
"$BB" mount -t proc proc /proc
# Remount any long-path /system bind mounts RO now that pivot_root shortened mount paths (avoids BusyBox 512B /proc/mounts truncation)
for _rwm in $("$BB" awk '$5 ~ /^\/(system|vendor|product|odm|system_ext)(\/|$)/ && $6 ~ /(^|,)rw(,|$)/ {print $5}' /proc/self/mountinfo 2>/dev/null); do
  "$BB" mount -o remount,ro,bind "$_rwm" 2>/dev/null || true
done

# 2b. Private BinderFS + private /dev/socket. The guest must not share the host
# Binder registry or host /dev/socket. BinderFS was mounted before the domain
# transition; verify it here without mounting from hl_launcher after pivot.
if ! _binderfs_mounted /hl_binderfs; then
  echo "[inner] FATAL: pre-transition private BinderFS mount missing at /hl_binderfs; refusing guest boot" >&2
  exit 1
fi
if ! _binderfs_label_ok /hl_binderfs; then
  echo "[inner] FATAL: private BinderFS root label is not binderfs: $(_bf_label); refusing guest boot" >&2
  exit 1
fi
if [ ! -c /hl_binderfs/binder-control ]; then
  echo "[inner] FATAL: private BinderFS /hl_binderfs/binder-control missing; refusing guest boot" >&2
  exit 1
fi
for _node in binder hwbinder vndbinder; do
  if [ ! -e "/hl_binderfs/$_node" ]; then
    echo "[inner] FATAL: private BinderFS node /hl_binderfs/$_node missing; refusing guest boot" >&2
    exit 1
  fi
  case "$_node" in
    binder) _node_type="binder_device" ;;
    hwbinder) _node_type="hwbinder_device" ;;
    vndbinder) _node_type="vndbinder_device" ;;
    *) inner_die "unknown private BinderFS node: $_node" ;;
  esac
  if ! _node_label=$(/system/bin/ls -Z "/hl_binderfs/$_node" 2>&1); then
    inner_die "cannot read SELinux label for private BinderFS node $_node: $_node_label"
  fi
  echo "[inner] BinderFS node $_node ls -Z: $_node_label"
  case "$_node_label" in
    *"u:object_r:${_node_type}:s0"*) ;;
    *) inner_die "unexpected SELinux label for private BinderFS node $_node (expected $_node_type)" ;;
  esac
  if ! "$BB" mount --bind "/hl_binderfs/$_node" "/dev/$_node"; then
    echo "[inner] FATAL: failed to bind private BinderFS $_node over /dev/$_node; refusing guest boot" >&2
    exit 1
  fi
  if ! _binder_bind_visible "$_node"; then
    echo "[inner] FATAL: private BinderFS bind for /dev/$_node not mounted at resolved target; refusing guest boot" >&2
    exit 1
  fi
done
# Do NOT expose the host property_service socket to the guest. Guest property
# reads use the shared property area (/dev/__properties__, read-only allowlist
# in runtime/selinux_rules.txt). Guest property writes fail closed: the guest
# policy has no property_socket access and no host init connectto rule.
"$BB" mount -t tmpfs tmpfs /dev/socket 2>&1 || {
  echo "[inner] FATAL: private /dev/socket tmpfs mount failed; refusing guest boot" >&2
  exit 1
}
mkdir -p /dev/socket
chmod 0755 /dev/socket 2>/dev/null || true
chcon u:object_r:socket_device:s0 /dev/socket 2>&1 || true
unset LD_PRELOAD LD_LIBRARY_PATH PREFIX TERMUX_VERSION TERMUX_APK_RELEASE TERMUX_APP_PID TERMUX_IS_DEBUGGABLE_BUILD TERMUX_MAIN_PACKAGE_FORMAT
export PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/apex/com.android.virt/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
export HOME=/
export SHELL=/system/bin/sh
export TMPDIR=/data/local/tmp
export ANDROID_BOOTLOGO=1
export ANDROID_ROOT=/system
export ANDROID_ASSETS=/system/app
export ANDROID_DATA=/data
export ANDROID_STORAGE=/storage
export ANDROID_ART_ROOT=/apex/com.android.art
export ANDROID_I18N_ROOT=/apex/com.android.i18n
export ANDROID_TZDATA_ROOT=/apex/com.android.tzdata
export EXTERNAL_STORAGE=/sdcard
export ASEC_MOUNTPOINT=/mnt/asec
export CUST_POLICY_DIRS="/system:/vendor:/odm:/product_h:/cust:/version:/preas"

# WALT uclamp tuning for fluid app switching without sacrificing idle battery
echo 15 > /dev/cpuctl/top-app/cpu.uclamp.min 2>/dev/null || true
echo 1  > /dev/cpuctl/top-app/cpu.uclamp.latency_sensitive 2>/dev/null || true
echo 1  > /dev/cpuctl/foreground/cpu.uclamp.latency_sensitive 2>/dev/null || true
echo 50 > /dev/cpuctl/background/cpu.uclamp.max 2>/dev/null || true
echo 60 > /dev/cpuctl/system-background/cpu.uclamp.max 2>/dev/null || true

# Honor 400 opt-in double-tap wake / optical UDFPS touches (not default on ALT-NX1).
if [ "${HL_PROFILE_COMPAT_ASSETS:-none}" = "honor400" ]; then
# Ensure Honor 400 hardware double-tap wake gesture is enabled (0x0001 = double-tap only; single-tap off)
if [ -w /sys/touchscreen/easy_wakeup_gesture ]; then
  _ewg=$(cat /sys/touchscreen/easy_wakeup_gesture 2>/dev/null || true)
  case "$_ewg" in
    0x0001|0x1|1) ;;
    *) echo 1 > /sys/touchscreen/easy_wakeup_gesture 2>/dev/null || true ;;
  esac
fi
# Enable screen-off optical UDFPS zone monitoring in Honor 400 touch IC (pairs with key 705 WAKEUP)
if [ -w /sys/touchscreen/udfp_enable ]; then
  echo 1 > /sys/touchscreen/udfp_enable 2>/dev/null || true
fi
fi

# 1. /data_mirror & emulated storage propagation (same layout as AOSP init.rc)
"$BB" mount --bind /data/user/0 /data/data 2>/dev/null || true
"$BB" mount -t tmpfs tmpfs /data_mirror 2>/dev/null || true
mkdir -p /data_mirror/data_de/null/0 /data_mirror/data_ce/null/0 \
         /data_mirror/cur_profiles /data_mirror/ref_profiles
chmod -R 777 /data_mirror 2>/dev/null || true
"$BB" mount --bind /data/user_de/0 /data_mirror/data_de/null/0 2>/dev/null || true
"$BB" mount --bind /data/user/0    /data_mirror/data_ce/null/0 2>/dev/null || true
mkdir -p /data/misc/profiles/cur /data/misc/profiles/ref
"$BB" mount --bind /data/misc/profiles/cur /data_mirror/cur_profiles 2>/dev/null || true
"$BB" mount --bind /data/misc/profiles/ref /data_mirror/ref_profiles 2>/dev/null || true

mkdir -p /data/media/0/Android /data/media/0/Download /data/media/0/DCIM /data/media/0/Pictures /data/media/0/Documents /data/media/0/Movies/Recordings
chown -R 1023:1023 /data/media 2>/dev/null || true
chmod -R 777 /data/media 2>/dev/null || true
chcon u:object_r:media_userdir_file:s0 /data/media 2>/dev/null || true
chcon -R u:object_r:media_rw_data_file:s0 /data/media/0 2>/dev/null || true
"$BB" mount -t tmpfs tmpfs /storage 2>/dev/null || true
mkdir -p /storage/emulated/0
"$BB" mount --bind /data/media/0 /storage/emulated/0 2>/dev/null || true

mkdir -p /mnt/user/0
"$BB" mount -t tmpfs tmpfs /mnt/user/0 2>/dev/null || true
mkdir -p /mnt/user/0/emulated
"$BB" mount --bind /data/media/0 /mnt/user/0/emulated 2>/dev/null || true
if "$BB" mount --make-shared /mnt 2>/dev/null; then
  for d in installer androidwritable; do
    mkdir -p "/mnt/$d"
    "$BB" mount --bind /mnt/user "/mnt/$d" 2>/dev/null && "$BB" mount --make-slave "/mnt/$d" 2>/dev/null || true
  done
fi

# 2. aconfig feature flags in isolated /metadata
if [ -x /system/bin/aconfigd-system ]; then
  timeout 30 /system/bin/aconfigd-system platform-init >/data/aconfigd.log 2>&1 || true
  chown -R 1000:1000 /metadata/aconfig 2>/dev/null || true
fi

# 3. Start guest core native daemons (gvld, surfaceflinger, bootanimation, wificond, idmap2d)
tune_surfaceflinger() {
  local pid="${1:-$SF_PID}"
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null || pid=$(pidof surfaceflinger 2>/dev/null | "$BB" awk '{print $1}')
  [ -n "$pid" ] || return 0
  for tid in /proc/"$pid"/task/*; do
    tid=${tid##*/}
    [ -n "$tid" ] || continue
    echo "$tid" > /dev/cpuset/top-app/tasks 2>/dev/null || true
    echo "$tid" > /dev/cpuctl/top-app/tasks 2>/dev/null || true
  done
  chrt -f -p "$pid" 2 2>/dev/null || true
}
wait_dead_child() {
  # Reap only a gone or zombie child; never block in wait on a live daemon
  # when a kill -0 liveness probe fails (for example, a missing SELinux
  # signull permission). Return 125 when the pid still appears live.
  local _wpid="$1" _wstate=""
  _wstate=$("$BB" awk '/^State:/{print $2; exit}' "/proc/$_wpid/status" 2>/dev/null || true)
  case "$_wstate" in
    ''|Z|X|x) wait "$_wpid" ;;
    *) return 125 ;;
  esac
}
echo "[inner] Starting guest heartbeat for the watchdog lease (fail-safe)..."
# Retry20 diagnostic: capture the guest-time view right before the heartbeat check.
echo "[inner] DIAG selinux: $(cat /proc/self/attr/current 2>/dev/null || true)"
echo "[inner] DIAG id:"
id 2>&1 || true
echo "[inner] DIAG dirs:"
ls -ld /data /data/local /data/local/hlbin 2>&1 || true
echo "[inner] DIAG heartbeat file:"
ls -la /data/local/hlbin/hl_guest_heartbeat 2>&1 || true
echo "[inner] DIAG ls hlbin:"
ls -laZ /data/local/hlbin/ 2>&1 || true
echo "[inner] DIAG stat heartbeat:"
stat /data/local/hlbin/hl_guest_heartbeat 2>&1 || true
echo "[inner] DIAG mountinfo:"
grep -E ' /data|hlbin' /proc/self/mountinfo 2>&1 || true
[ -x /data/local/hlbin/hl_guest_heartbeat ] || {
  echo "[inner] FATAL: hl_guest_heartbeat missing; refusing guest boot" >&2
  exit 1
}
# The heartbeat file path is inside the staged guest data tree. Host hl_wd
# watches the same file at $STAGE/data/local/tmp/honorlineage/guest_heartbeat.
"$HELPER" heartbeat /data/local/hlbin/hl_guest_heartbeat \
  --heartbeat-file /data/local/tmp/honorlineage/guest_heartbeat --parent-pid $$ --interval-ms 10000 \
  >/data/guest_heartbeat.log 2>&1 &

# Start minimal guest log sink on private /dev/socket/logdw.
if [ -x /data/local/hlbin/hl_log_sink ]; then
  echo "[inner] Starting guest log sink (hl_log_sink, private /dev/socket/logdw)..."
  "$HELPER" log_sink /data/local/hlbin/hl_log_sink \
    --socket /dev/socket/logdw --output /data/guest_android_logcat.log --max-bytes 16777216 &
  LOG_SINK_PID=$!
  sleep 0.2
  if kill -0 "$LOG_SINK_PID" 2>/dev/null; then
    echo "[inner] hl_log_sink alive pid=$LOG_SINK_PID output=/data/guest_android_logcat.log cap=16777216"
  else
    echo "[inner] ERROR: hl_log_sink exited during startup (pid=$LOG_SINK_PID); guest log capture unavailable" >&2
  fi
else
  echo "[inner] ERROR: /data/local/hlbin/hl_log_sink missing; guest log capture unavailable" >&2
fi

echo "[inner] Starting guest servicemanager/hwservicemanager (private binder)..."
"$HELPER" servicemanager /system/bin/servicemanager >/data/servicemanager.log 2>&1 &
SM_PID=$!
sleep 1
if kill -0 "$SM_PID" 2>/dev/null; then
  echo "[inner] servicemanager pid=$SM_PID"
else
  if wait_dead_child "$SM_PID"; then SM_RC=0; else SM_RC=$?; fi
  if [ "$SM_RC" = "125" ]; then
    echo "[inner] FATAL: servicemanager liveness check failed while pid $SM_PID is still live"
  else
    echo "[inner] FATAL: servicemanager exited during startup (rc=$SM_RC)"
  fi
  echo "[inner] servicemanager.log tail (last 20 lines):"
  if [ -f /data/servicemanager.log ]; then
    "$BB" tail -n 20 /data/servicemanager.log
  else
    echo "[inner] servicemanager.log is missing"
  fi
  exit 1
fi
"$HELPER" hwservicemanager /system/system_ext/bin/hwservicemanager >/data/hwservicemanager.log 2>&1 &
HWM_PID=$!
sleep 1
if kill -0 "$HWM_PID" 2>/dev/null; then
  echo "[inner] hwservicemanager pid=$HWM_PID"
else
  if wait_dead_child "$HWM_PID"; then HWM_RC=0; else HWM_RC=$?; fi
  if [ "$HWM_RC" = "125" ]; then
    echo "[inner] FATAL: hwservicemanager liveness check failed while pid $HWM_PID is still live"
  else
    echo "[inner] FATAL: hwservicemanager exited during startup (rc=$HWM_RC)"
  fi
  echo "[inner] hwservicemanager.log tail (last 20 lines):"
  if [ -f /data/hwservicemanager.log ]; then
    "$BB" tail -n 20 /data/hwservicemanager.log
  else
    echo "[inner] hwservicemanager.log is missing"
  fi
  exit 1
fi

echo "[inner] Starting guest surfaceflinger..."
"$HELPER" surfaceflinger /system/bin/surfaceflinger >/dev/null 2>&1 &
SF_PID=$!
sleep 1
tune_surfaceflinger "$SF_PID"

echo "[inner] Starting guest bootanimation..."
"$HELPER" bootanim /system/bin/bootanimation >/data/anim.log 2>&1 &
BOOTANIM_PID=$!
"$HELPER" sh /system/bin/sh -c '
  i=0
  while [ $i -lt 90 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    kill -0 "'"$BOOTANIM_PID"'" 2>/dev/null || break
    sleep 1
    i=$((i + 1))
  done
  sleep 1
  kill -9 "'"$BOOTANIM_PID"'" 2>/dev/null || true
' </dev/null >/dev/null 2>&1 &

echo "[inner] Starting guest vold (gvld)..."
"$HELPER" vold /system/bin/vold \
  --blkid_context=u:r:blkid:s0 \
  --blkid_untrusted_context=u:r:blkid_untrusted:s0 \
  --fsck_context=u:r:fsck:s0 \
  --fsck_untrusted_context=u:r:fsck_untrusted:s0 >/data/vold.log 2>&1 &
sleep 1

if [ -x /system/bin/installd ]; then
  echo "[inner] Starting guest installd (hlinstld)..."
  mkdir -p /data/misc/installd && chown 0:0 /data/misc/installd && chmod 0700 /data/misc/installd 2>/dev/null || true
  "$HELPER" installd /system/bin/installd >/data/installd.log 2>&1 &
  HLINST_PID=$!
  _hlinst_ok=0
  i=0
  while [ $i -lt 50 ]; do
    if kill -0 "$HLINST_PID" 2>/dev/null; then
      echo "[inner] hlinstld alive pid=$HLINST_PID"
      _hlinst_ok=1
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
  if [ "$_hlinst_ok" != "1" ]; then
    echo "[inner] FATAL: hlinstld failed to register within 5s (pid=$HLINST_PID)"
    exit 1
  fi
fi

echo "[inner] Starting guest wificond & idmap2d..."
"$HELPER" wificond /system/bin/wificond >/data/wificond.log 2>&1 &
"$HELPER" idmap2d /system/bin/idmap2d >/data/idmap2d.log 2>&1 &

if [ "$HL_GUEST_AUDIO" = "1" ] && [ -x /system/bin/audioserver ]; then
  echo "[inner] Starting guest audioserver..."
  "$HELPER" audioserver /system/bin/audioserver >/data/audioserver.log 2>&1 &
  AS_PID=$!
  "$HELPER" sh /system/bin/sh -c '
    i=0
    while [ $i -lt 60 ]; do
      p=$(dumpsys --pid media.audio_policy 2>/dev/null | tr -dc 0-9)
      if [ "$p" = "'"$AS_PID"'" ]; then
        echo "[inner] audioserver pid='"$AS_PID"' registered" >> /data/audioserver.log
        exit 0
      fi
      sleep 1
      i=$((i + 1))
    done
    echo "[inner] WARN: guest audioserver failed to register media.audio_policy in 60s" >> /data/audioserver.log
    kill -9 "'"$AS_PID"'" 2>/dev/null || true
  ' </dev/null >/dev/null 2>&1 &
fi

if [ "$HL_GUEST_CAMERA" = "1" ] && [ -x /system/bin/cameraserver ]; then
  echo "[inner] Starting guest cameraserver..."
  "$HELPER" cameraserver /system/bin/cameraserver >/data/cameraserver.log 2>&1 &
  CS_PID=$!
  "$HELPER" sh /system/bin/sh -c '
    i=0
    while [ $i -lt 45 ]; do
      p=$(dumpsys --pid media.camera 2>/dev/null | tr -dc 0-9)
      [ "$p" = "'"$CS_PID"'" ] && exit 0
      sleep 1
      i=$((i + 1))
    done
    echo "[inner] WARN: guest cameraserver failed to register media.camera in 45s" >> /data/cameraserver.log
    kill -9 "'"$CS_PID"'" 2>/dev/null || true
  ' </dev/null >/dev/null 2>&1 &
fi

if [ "$HL_GUEST_MEDIA" = "1" ] && [ -x /system/bin/mediaserver64 ]; then
  echo "[inner] Starting guest mediaserver64..."
  "$HELPER" mediaserver /system/bin/mediaserver64 >/data/mediaserver.log 2>&1 &
  MS_PID=$!
  "$HELPER" sh /system/bin/sh -c '
    i=0
    while [ $i -lt 45 ]; do
      p=$(dumpsys --pid media.player 2>/dev/null | tr -dc 0-9)
      [ "$p" = "'"$MS_PID"'" ] && exit 0
      sleep 1
      i=$((i + 1))
    done
    echo "[inner] WARN: guest mediaserver64 failed to register media.player in 45s" >> /data/mediaserver.log
    kill -9 "'"$MS_PID"'" 2>/dev/null || true
  ' </dev/null >/dev/null 2>&1 &
fi
sleep 1

# 4. Derive guest BOOTCLASSPATH / SYSTEMSERVERCLASSPATH dynamically
if [ -x /apex/com.android.sdkext/bin/derive_classpath ]; then
  echo "[inner] pre-derive: apex-info-list=$( [ -f /apex/apex-info-list.xml ] && echo present || echo missing )"
  for _f in /apex/*/etc/classpaths/bootclasspath.pb /apex/*/etc/classpaths/systemserverclasspath.pb; do
    [ -e "$_f" ] && echo "[inner] pre-derive: fragment=$_f"
  done
  /apex/com.android.sdkext/bin/derive_classpath /data/local/tmp/classpath.rc 2>/data/local/tmp/honorlineage/derive_classpath.log
  _dc_rc=$?
  echo "[inner] derive_classpath exit=$_dc_rc; log=/data/local/tmp/honorlineage/derive_classpath.log"
  if [ -s /data/local/tmp/classpath.rc ]; then
    echo "[inner] classpath.rc lines=$(wc -l < /data/local/tmp/classpath.rc)"
    _n=0
    while IFS= read -r _line; do
      [ "$_n" -lt 40 ] && echo "[inner] classpath.rc[$((_n+1))]: $_line"
      _n=$((_n + 1))
    done < /data/local/tmp/classpath.rc
    while read -r kw var val; do
      [ "$kw" = "export" ] && [ -n "$var" ] && export "$var=$val"
    done < /data/local/tmp/classpath.rc
  else
    echo "[inner] classpath.rc empty or missing"
  fi
fi

# Fallback: parse /init.environ.rc if BOOTCLASSPATH is still empty
if [ -z "${BOOTCLASSPATH:-}" ] && [ -f /init.environ.rc ]; then
  while read -r kw var val; do
    [ "$kw" = "export" ] && [ -n "$var" ] && export "$var=$val"
  done < /init.environ.rc
fi

echo "[inner] BOOTCLASSPATH length=${#BOOTCLASSPATH} SYSTEMSERVERCLASSPATH length=${#SYSTEMSERVERCLASSPATH}"
echo "[inner] BOOTCLASSPATH=$BOOTCLASSPATH"
if [ -x /apex/com.android.art/bin/artd ]; then
  echo "[inner] Starting supervised guest artd (with guest classpath)..."
  (
    trap 'exit 0' TERM INT
    while true; do
      "$HELPER" artd /apex/com.android.art/bin/artd >>/data/artd.log 2>&1
      rc=$?
      [ "$rc" -eq 143 ] || [ "$rc" -eq 137 ] && exit 0
      echo "[artd-sup] artd exited rc=$rc; respawning in 1s" >>/data/artd.log
      sleep 1
    done
  ) </dev/null >/dev/null 2>&1 &
fi
rotate_stale_socket /dev/socket/zygote
rotate_stale_socket /dev/socket/usap_pool_primary

if [ -x /data/local/tmp/app_storage_loop.sh ]; then
  # The helper owns its lock lifecycle and validates pid + boot_id before
  # rotating stale state under /data/local/tmp/honorlineage/app_storage_state.
  "$HELPER" sh /system/bin/sh /data/local/tmp/app_storage_loop.sh </dev/null >/data/app_storage.log 2>&1 &
fi

# Guest KernelSU Next module lifecycle hooks (post-fs-data -> service -> boot-completed)
GMOD_LOG="/data/guest_modules.log"
: > "$GMOD_LOG" 2>/dev/null || true
for _d in /data/adb/modules/*; do
  [ -d "$_d" ] || continue
  _id=$(basename "$_d")
  [ "$_id" = "hl_metamodule" ] && continue
  [ "$_id" = "zygisksu" ] && continue
  [ -f "$_d/disable" ] && continue
  [ -f "$_d/remove" ] && continue
  if [ -f "$_d/post-fs-data.sh" ]; then
    echo "[inner] post-fs-data: $_id" >> "$GMOD_LOG"
    MODDIR="$_d" timeout 15 "$HELPER" sh /system/bin/sh "$_d/post-fs-data.sh" >> "$GMOD_LOG" 2>&1 || true
  fi
done
for _s in /data/adb/post-fs-data.d/*.sh; do
  [ -x "$_s" ] && timeout 15 "$HELPER" sh /system/bin/sh "$_s" >> "$GMOD_LOG" 2>&1 || true
done
for _d in /data/adb/modules/*; do
  [ -d "$_d" ] || continue
  _id=$(basename "$_d")
  [ "$_id" = "hl_metamodule" ] && continue
  [ "$_id" = "zygisksu" ] && continue
  [ -f "$_d/disable" ] && continue
  [ -f "$_d/remove" ] && continue
  if [ -f "$_d/service.sh" ]; then
    echo "[inner] service: $_id" >> "$GMOD_LOG"
    setsid env MODDIR="$_d" "$HELPER" sh /system/bin/sh "$_d/service.sh" >> "$GMOD_LOG" 2>&1 </dev/null &
  fi
done
for _s in /data/adb/service.d/*.sh; do
  [ -x "$_s" ] || continue
  setsid "$HELPER" sh /system/bin/sh "$_s" >> "$GMOD_LOG" 2>&1 </dev/null &
done
# Boot-completed hooks run in the unprivileged hl_sh domain (no CAP_SYS_ADMIN).
setsid "$HELPER" sh /system/bin/sh -c '
  _i=0
  while [ "$_i" -lt 90 ]; do
    [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] && break
    sleep 1
    _i=$((_i + 1))
  done
  [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ] || exit 0
  for _d in /data/adb/modules/*; do
    [ -d "$_d" ] || continue
    _id=$(basename "$_d")
    [ "$_id" = "hl_metamodule" ] && continue
    [ "$_id" = "zygisksu" ] && continue
    [ -f "$_d/disable" ] && continue
    [ -f "$_d/remove" ] && continue
    if [ -f "$_d/boot-completed.sh" ]; then
      echo "[inner] boot-completed: $_id" >> /data/guest_modules.log
      MODDIR="$_d" timeout 30 /system/bin/sh "$_d/boot-completed.sh" >> /data/guest_modules.log 2>&1 || true
    fi
  done
  for _s in /data/adb/boot-completed.d/*.sh; do
    [ -x "$_s" ] && timeout 30 /system/bin/sh "$_s" >> /data/guest_modules.log 2>&1 || true
  done
' </dev/null >/dev/null 2>&1 &

# Start Guest-Native NyaZygisk daemon (isolated in Guest mount namespace; never touches Host PID 1)
GZYG="/data/adb/modules/zygisksu"
ZYG_WORK="/data/system_de/0/.nz_${INNER_RUN_ID}"
_zyg_sock_ready() {
  if [ -f "$ZYG_WORK/.salt" ] && "$BB" awk '$4=="00010000" && $5=="0001" && $NF ~ /^@[0-9a-f]{32}$/{f=1} END{exit !f}' /proc/net/unix 2>/dev/null; then
    return 0
  fi
  grep -q "@nz_cp64_" /proc/net/unix 2>/dev/null && return 0
  [ -S "$ZYG_WORK/cp64.sock" ] && return 0
  return 1
}
if [ "$HL_ENABLE_NYAZYGISK" = "1" ] && [ -d "$GZYG" ] && [ ! -f "$GZYG/disable" ] && [ ! -f "$GZYG/remove" ] \
   && [ -x "$GZYG/bin/zygiskd64" ] && [ -x "$GZYG/bin/zygisk-ptrace64" ] && [ -f "$GZYG/lib64/libzygisk.so" ]; then
  [ ! -e "$ZYG_WORK" ] && [ ! -L "$ZYG_WORK" ] || inner_die "Zygisk work path collision: $ZYG_WORK"
  mkdir -p "$ZYG_WORK/lib64" 2>/dev/null || true
  chmod 0550 "$ZYG_WORK" "$ZYG_WORK/lib64" 2>/dev/null || true
  chown 1000:1000 "$ZYG_WORK" "$ZYG_WORK/lib64" 2>/dev/null || true
  chcon u:object_r:system_file:s0 "$ZYG_WORK" "$ZYG_WORK/lib64" 2>/dev/null || true
  cp -f "$GZYG/lib64/libzygisk.so" "$ZYG_WORK/lib64/libzygisk.so.new" && \
    chmod 0644 "$ZYG_WORK/lib64/libzygisk.so.new" && \
    chown 1000:1000 "$ZYG_WORK/lib64/libzygisk.so.new" && \
    chcon u:object_r:system_file:s0 "$ZYG_WORK/lib64/libzygisk.so.new" && \
    mv -f "$ZYG_WORK/lib64/libzygisk.so.new" "$ZYG_WORK/lib64/libzygisk.so"
  # Zygisk is disabled for minimal boot (HL_ENABLE_NYAZYGISK=0). If enabled, the
  # daemon runs in the unprivileged hl_sh domain and fails closed unless policy
  # explicitly allows it.
  setsid "$HELPER" sh /system/bin/sh -c 'exec env HL_GUEST_MODE=1 TMP_PATH="'"$ZYG_WORK"'" "'"$GZYG"'/bin/zygiskd64" --workdir "'"$ZYG_WORK"'"' >/data/nyazygisk_daemon.log 2>&1 </dev/null &
  _zw=0
  while [ "$_zw" -lt 30 ]; do
    _zyg_sock_ready && break
    sleep 0.1
    _zw=$((_zw + 1))
  done
  if _zyg_sock_ready; then
    export HL_ZYGISK_PTRACE="$GZYG/bin/zygisk-ptrace64"
    _zver=$(grep -m1 '^version=' "$GZYG/module.prop" 2>/dev/null | cut -d= -f2- | tr -d '\r')
    _zvcode=$(grep -m1 '^versionCode=' "$GZYG/module.prop" 2>/dev/null | cut -d= -f2- | tr -d '\r')
    [ -n "$_zver" ] || _zver="v2.7.2-hl-guest"
    [ -n "$_zvcode" ] || _zvcode="508"
    _mods_json="["
    _mods_cnt=0
    for _d in /data/adb/modules/*; do
      [ -d "$_d" ] || continue
      [ -f "$_d/disable" ] && continue
      [ -f "$_d/remove" ] && continue
      [ -f "$_d/zygisk/arm64-v8a.so" ] || continue
      _mname=$(basename "$_d")
      _mname=$(printf '%s' "$_mname" | sed 's/\\/\\\\/g; s/"/\\"/g')
      [ "$_mods_cnt" -gt 0 ] && _mods_json="${_mods_json},"
      _mods_json="${_mods_json}{\"name\":\"${_mname}\",\"type\":\"zygisk\",\"target\":\"zygote\",\"companion\":false}"
      _mods_cnt=$((_mods_cnt + 1))
    done
    _mods_json="${_mods_json}]"
    cat > "$ZYG_WORK/module.prop" <<EOF
version=${_zver}
versionCode=${_zvcode}
monitor_status=running
zygote_64_status=injected
daemon_64_status=running
root_implementation=KernelSU
modules_count=${_mods_cnt}
modules_list=${_mods_json}
device_kernel=$(uname -r 2>/dev/null || echo unknown)
device_sdk=$(getprop ro.build.version.sdk 2>/dev/null || echo 35)
device_abi=$(getprop ro.product.cpu.abi 2>/dev/null || echo arm64-v8a)
EOF
    chmod 0644 "$ZYG_WORK/module.prop" 2>/dev/null || true
    chcon u:object_r:system_file:s0 "$ZYG_WORK/module.prop" 2>/dev/null || true
    echo "[inner] Guest NyaZygisk ready (salted-32hex, modules=$_mods_cnt)"
  else
    echo "[inner] WARN: Guest NyaZygisk socket not ready in 3s; launching zygote without Zygisk"
  fi
elif [ "$HL_ENABLE_NYAZYGISK" != "1" ]; then
  echo "[inner] Guest Zygisk disabled by config (HL_ENABLE_NYAZYGISK=$HL_ENABLE_NYAZYGISK)"
fi

# Configure Guest-only SUSFS Guard LKM rules in guest mount namespace (no prop spoofing, no Host changes)
if [ "$HL_ENABLE_SUSFS" = "1" ] && [ -w /proc/susfs_hide_mounts ]; then
  echo 0 > /proc/susfs_enable_log 2>/dev/null || true
  echo 1 > /proc/susfs_avc_spoof 2>/dev/null || true
  echo "set kernelsu susfs_guard_lkm" > /proc/susfs_hide_modules 2>/dev/null || true
  echo "add /data/adb" > /proc/susfs_path 2>/dev/null || true
  echo "set /data/adb/ /vendor/etc/media_codecs_crow_v0.xml /system/system_ext /system/product/apex /metadata /data_mirror /mnt/pass_through" > /proc/susfs_hide_mounts 2>/dev/null || true
  [ -x /data/local/hlbin/susfs_ctl ] && /data/local/hlbin/susfs_ctl 1 2>/dev/null || true
  echo "[inner] SUSFS Guard configured (avc_spoof=1, hide_modules, sus_path=/data/adb, hide_mounts=7)"
fi

# Dynamically ensure KSU Next root profile for HonorBypassTile (no hardcoded UID)
_tile_pkg="dev.honorlineage.bypasscharge"
_ksud_bin="/data/adb/ksu/bin/ksud"
[ -x "$_ksud_bin" ] || _ksud_bin="/data/adb/ksud"
if [ -r /data/system/packages.list ] && [ -x "$_ksud_bin" ]; then
  _tile_uid=$("$BB" awk -v p="$_tile_pkg" '$1==p{print $2; exit}' /data/system/packages.list 2>/dev/null)
  if [ -n "$_tile_uid" ]; then
    if ! "$_ksud_bin" profile get --uid "$_tile_uid" "$_tile_pkg" 2>/dev/null | grep -q '"allow_su":[[:space:]]*true'; then
      _tile_prof="/data/local/tmp/.hl_tile_ksu_${_tile_uid}_${INNER_RUN_ID}.json"
      [ ! -e "$_tile_prof" ] && [ ! -L "$_tile_prof" ] || inner_die "profile input path collision: $_tile_prof"
      printf '{"key":"%s","uid":%s,"stored":true,"allow_su":true,"root":{"use_default":true,"uid":0,"gid":0,"groups":[],"capabilities":[],"selinux_domain":"u:r:ksu:s0","namespace":"inherited","flags":["NO_NEW_PRIVS"]}}\n' "$_tile_pkg" "$_tile_uid" > "$_tile_prof"
      if "$_ksud_bin" profile set "$_tile_prof" >/dev/null 2>&1; then
        echo "[inner] Granted KSU root profile for $_tile_pkg (uid=$_tile_uid)"
      else
        echo "[inner] WARN: failed to grant KSU root profile for $_tile_pkg (uid=$_tile_uid)"
      fi
    fi
  fi
fi

# Use GSI's precompiled AOT boot image unless framework_patched.jar is bound (HL_ENABLE_HNCAMERA=1)
export HL_FORCE_JIT_ZYGOTE="${HL_FORCE_JIT_ZYGOTE:-0}"
echo "[inner] Leaving SELinux mode unchanged ($(getenforce 2>/dev/null || echo unknown))"
echo "[inner] Launching /data/local/hlbin/zygote_exec as child (HL_FORCE_JIT_ZYGOTE=$HL_FORCE_JIT_ZYGOTE)..."
# CRITICAL: Do NOT `exec` while inner.sh is the setsid session leader (pid == sid),
# otherwise ZygoteInit.main() -> Os.setpgid(0, 0) fails with EPERM!
# Run the helper as a child so zygote_exec is not the session leader, and let the
# helper perform the fail-closed ksu/launcher -> hl_zygote transition.
"$HELPER" zygote /data/local/hlbin/zygote_exec
echo "[inner] zygote_exec exited with rc=$?"
