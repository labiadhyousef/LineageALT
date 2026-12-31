#!/usr/bin/env bash
# HonorLineage ALT-NX1 PC-side pre-bake for read-only GSI staging images.
#
# Builds the four ext4 staging images from the vanilla GSI plus the current
# patched artifacts, using 4096-byte blocks and e2fsck -n verification on this
# PC. The phone is only used as a read-only source of host inputs (properties,
# host SELinux signer, /apex list, guest KSU modules).
#
# Usage:
#   scripts/prebuild_images.sh --system
#   scripts/prebuild_images.sh --apex
#   scripts/prebuild_images.sh --system-ext
#   scripts/prebuild_images.sh --guest-mods
#   scripts/prebuild_images.sh --all
#
# Outputs land in ../prebake/ (system.raw, apex.raw, system_ext.raw,
# guest_mods.raw) plus prebake/*.sha256.

set -euo pipefail

BASE="$(cd "$(dirname "$0")/../.." && pwd)"
ALT="$BASE/LineageALT"
GSI="$BASE/gsi/LineageOS-22.2-20260105-VANILLA-EXT4-GSI.img"
PRE="$BASE/prebake"
OUT="$ALT/out"
HOST="$PRE/host"
WORK="$PRE/work"
MNT="$PRE/mnt"
LABELS="$PRE/labels.tsv"
EA_CMDS="$PRE/ea_commands.tsv"
SYSTEM_OK="$PRE/system.raw.ok"
FUSE_LOG="$PRE/fuse2fs.log"

mkdir -p "$PRE" "$HOST" "$WORK" "$MNT"
: > "$FUSE_LOG"

MODE="all"
for arg in "$@"; do
  case "$arg" in
    --system) MODE="system" ;;
    --apex) MODE="apex" ;;
    --system-ext) MODE="system-ext" ;;
    --guest-mods) MODE="guest-mods" ;;
    --all) MODE="all" ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

die() { echo "ERROR: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "missing required tool: $1"; }

for t in cp truncate e2fsck resize2fs dumpe2fs fuse2fs fusermount debugfs mke2fs unzip awk sed grep sha256sum adb; do
  need "$t"
done

FUSEPID=""
cleanup() {
  fusermount -u "${SRC_MNT:-/nonexistent}" 2>/dev/null || true
  fusermount -u "${PAY_MNT:-/nonexistent}" 2>/dev/null || true
  [ -n "${SRC_PID:-}" ] && kill "$SRC_PID" 2>/dev/null || true
  [ -n "${PAY_PID:-}" ] && kill "$PAY_PID" 2>/dev/null || true
  if [ -n "$FUSEPID" ] && kill -0 "$FUSEPID" 2>/dev/null; then
    sync
    fusermount -u "$MNT" 2>/dev/null || true
    wait "$FUSEPID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

source "$ALT/config.env"

pull_host_inputs() {
  [ -s "$HOST/plat_mac_permissions_host.xml" ] || \
    adb shell 'su -c "cat /system/etc/selinux/plat_mac_permissions.xml"' > "$HOST/plat_mac_permissions_host.xml" \
    || adb shell 'cat /system/etc/selinux/plat_mac_permissions.xml' > "$HOST/plat_mac_permissions_host.xml"
  [ -s "$HOST/apex-info-list.xml" ] || \
    adb shell 'su -c "cat /apex/apex-info-list.xml"' > "$HOST/apex-info-list.xml" \
    || adb shell 'cat /apex/apex-info-list.xml' > "$HOST/apex-info-list.xml"
  [ -s "$HOST/apex_list.txt" ] || adb shell 'ls -1 /apex' > "$HOST/apex_list.txt"
  if [ ! -d "$HOST/modules/Re-Malwack" ] && [ ! -d "$HOST/modules" ]; then
    adb pull /data/adb/modules "$HOST/modules" >/dev/null
  elif [ ! -d "$HOST/modules" ]; then
    adb pull /data/adb/modules "$HOST/modules" >/dev/null
  fi
}

host_prop() {
  adb shell "getprop $1" 2>/dev/null | tr -d '\r'
}

HOST_NS_SIGNER="$(grep -o '<signer signature="[0-9a-fA-F]*"><seinfo value="network_stack"/></signer>' \
  "$HOST/plat_mac_permissions_host.xml" 2>/dev/null | head -n 1 || true)"

# ---------------------------------------------------------------- helpers

mount_rw() {
  local img="$1" mnt="$2"
  mkdir -p "$mnt"
  fusermount -u "$mnt" 2>/dev/null || true
  fuse2fs -o fakeroot,umask=022 "$img" "$mnt" >>"$FUSE_LOG" 2>&1 &
  FUSEPID=$!
  sleep 3
  mountpoint -q "$mnt" || die "fuse2fs rw mount failed for $img (see $FUSE_LOG)"
}

umount_mnt() {
  sync
  if mountpoint -q "$MNT"; then
    fusermount -u "$MNT" 2>/dev/null || true
  fi
  if [ -n "$FUSEPID" ]; then
    wait "$FUSEPID" 2>/dev/null || true
    FUSEPID=""
  fi
  sleep 1
  if mountpoint -q "$MNT"; then die "failed to unmount $MNT"; fi
  return 0
}

umount_target_quiet() {
  sync
  mountpoint -q "$MNT" 2>/dev/null && fusermount -u "$MNT" 2>/dev/null || true
  [ -n "${FUSEPID:-}" ] && wait "$FUSEPID" 2>/dev/null || true
  FUSEPID=""
  sleep 1
  return 0
}

mark_label() {
  # $1 = absolute path inside the image, $2 = SELinux label
  printf '%s\t%s\n' "$1" "$2" >> "$LABELS"
}

apply_labels() {
  local img="$1"
  : > "$EA_CMDS"
  if [ -s "$LABELS" ]; then
    while IFS=$'\t' read -r p l; do
      [ -n "${p:-}" ] || continue
      printf 'ea_set %s security.selinux %s\n' "$p" "$l" >> "$EA_CMDS"
    done < "$LABELS"
    debugfs -w -f "$EA_CMDS" "$img" >/dev/null || die "debugfs ea_set failed for $img"
  fi
  # Verify every label for small manifests; large manifests are applied and
  # checked with e2fsck instead (per-label debugfs calls would be slow).
  local n=0
  [ -s "$LABELS" ] && n="$(wc -l < "$LABELS")"
  if [ "$n" -le 200 ] && [ -s "$LABELS" ]; then
    while IFS=$'\t' read -r p l; do
      [ -n "${p:-}" ] || continue
      got="$(debugfs -R "ea_get $p security.selinux" "$img" 2>/dev/null | sed -n 's/.*= "\(.*\)"/\1/p' | tail -n 1)"
      [ "$got" = "$l" ] || die "label mismatch for $p: expected '$l', got '${got:-none}'"
    done < "$LABELS"
  fi
}

verify_image() {
  local img="$1"
  local bs blocks free
  bs="$(dumpe2fs -h "$img" 2>/dev/null | awk '/Block size:/ {print $3}')"
  blocks="$(dumpe2fs -h "$img" 2>/dev/null | awk '/Block count:/ {print $3}')"
  free="$(dumpe2fs -h "$img" 2>/dev/null | awk '/Free blocks:/ {print $3}')"
  [ "$bs" = "4096" ] || die "$img block size is '$bs', expected 4096"
  e2fsck -fn "$img" >/tmp/kilo/e2fsck_verify.log 2>&1 || die "e2fsck -n failed for $img (see /tmp/kilo/e2fsck_verify.log)"
  printf 'VERIFIED %s size=%s blocks=%s free=%s blocksize=%s sha256=%s\n' \
    "$img" "$(stat -c %s "$img")" "$blocks" "$free" "$bs" "$(sha256sum "$img" | awk '{print $1}')"
}

bake_copy() {
  # $1 source, $2 destination relative to image root, $3 mode, $4 label
  local src="$1" dst="$2" mode="$3" label="$4"
  [ -f "$src" ] || die "missing patched source: $src"
  [ -e "$MNT/$dst" ] || die "missing target in image: $MNT/$dst"
  cp -f "$src" "$MNT/$dst" || die "copy failed: $src -> $dst"
  chown 0:0 "$MNT/$dst" 2>/dev/null || true
  chmod "$mode" "$MNT/$dst" || die "chmod failed: $MNT/$dst"
  mark_label "/$dst" "$label"
}

# ---------------------------------------------------------------- system.raw

build_system_raw() {
  echo "==> Building system.raw (baked GSI, 4096 blocks)"
  [ -f "$GSI" ] || die "missing GSI: $GSI"
  [ -f "$OUT/manifest.sha256" ] || die "missing $OUT/manifest.sha256; run build.sh first"
  (cd "$OUT" && sha256sum -c manifest.sha256 >/dev/null) || die "out/manifest.sha256 verification failed"

  pull_host_inputs
  HOST_NS_SIGNER="$(grep -o '<signer signature="[0-9a-fA-F]*"><seinfo value="network_stack"/></signer>' \
    "$HOST/plat_mac_permissions_host.xml" 2>/dev/null | head -n 1 || true)"
  [ -n "$HOST_NS_SIGNER" ] || die "could not extract network_stack signer from host plat_mac_permissions.xml"

  rm -f "$PRE/system.raw"
  cp --reflink=auto "$GSI" "$PRE/system.raw" || die "copying GSI failed"
  truncate -s +512M "$PRE/system.raw"
  e2fsck -fy "$PRE/system.raw" >/dev/null 2>&1 || true
  resize2fs "$PRE/system.raw" >/dev/null
  dumpe2fs -h "$PRE/system.raw" 2>/dev/null | grep -E 'Block size|Block count|Free blocks' >&2

  : > "$LABELS"
  mkdir -p "$WORK/gen"
  rm -rf "$WORK/gen"; mkdir -p "$WORK/gen"

  mount_rw "$PRE/system.raw" "$MNT"

  # Top-level host-bind targets and guest mount points.
  for d in product_h cust version preas hl_binderfs system/product/apex; do
    mkdir -p "$MNT/$d"
    chown 0:0 "$MNT/$d" 2>/dev/null || true
    chmod 0755 "$MNT/$d"
    mark_label "/$d" "u:object_r:system_file:s0"
  done

  # Free the precompiled services OAT before replacing large jars.
  for f in system/framework/oat/arm64/services.art system/framework/oat/arm64/services.odex system/framework/oat/arm64/services.vdex; do
    if [ -f "$MNT/$f" ]; then
      truncate -s 0 "$MNT/$f"
      chown 0:0 "$MNT/$f" 2>/dev/null || true
      chmod 0444 "$MNT/$f"
      mark_label "/$f" "u:object_r:system_file:s0"
    fi
  done

  # Sanitized /system/build.prop (inject sdk_full when configured).
  awk -v fp="$(host_prop ro.build.fingerprint)" \
      -v desc="$(host_prop ro.build.description)" \
      -v disp="$(host_prop ro.build.display.id)" \
      -v sp="$(host_prop ro.build.version.security_patch)" \
      -v usr="$(host_prop ro.build.user)" \
      -v hst="$(host_prop ro.build.host)" \
      -v brd="$(host_prop ro.product.brand)" \
      -v mdl="$(host_prop ro.product.model)" \
      -v dev="$(host_prop ro.product.device)" '
    /^#.*(phh|treble|GSI|lineage)/ { next }
    /^ro\.lineage\./ { next }
    /^persist\.sys\.phh\./ { next }
    /^ro\.build\.type=/ { print "ro.build.type=user"; next }
    /^ro\.system\.build\.type=/ { print "ro.system.build.type=user"; next }
    /^ro\.build\.flavor=/ { print "ro.build.flavor=magic-user"; next }
    /^ro\.product\.system\.name=/ { print "ro.product.system.name=" mdl; next }
    /^ro\.product\.system\.brand=/ { print "ro.product.system.brand=" brd; next }
    /^ro\.product\.system\.manufacturer=/ { print "ro.product.system.manufacturer=" brd; next }
    /^ro\.product\.system\.device=/ { print "ro.product.system.device=" dev; next }
    /^ro\.product\.system\.model=/ { print "ro.product.system.model=" mdl; next }
    sp != "" && /^ro\.build\.version\.security_patch=/ { print "ro.build.version.security_patch=" sp; next }
    /^ro\.build\.user=/ { print "ro.build.user=" usr; next }
    /^ro\.build\.host=/ { print "ro.build.host=" hst; next }
    fp != "" && /^ro\.build\.fingerprint=/ { print "ro.build.fingerprint=" fp; next }
    fp != "" && /^ro\.system\.build\.fingerprint=/ { print "ro.system.build.fingerprint=" fp; next }
    desc != "" && /^ro\.build\.description=/ { print "ro.build.description=" desc; next }
    disp != "" && /^ro\.build\.display\.id=/ { print "ro.build.display.id=" disp; next }
    { print }
  ' "$MNT/system/build.prop" > "$WORK/gen/build_prop_clean"

  if [ -n "${HL_GUEST_SDK_FULL:-}" ]; then
    awk -v v="$HL_GUEST_SDK_FULL" '
      /^ro\.build\.version\.sdk_full=/ { print "ro.build.version.sdk_full=" v; seen=1; next }
      { print }
      END { if (!seen) print "ro.build.version.sdk_full=" v }
    ' "$WORK/gen/build_prop_clean" > "$WORK/gen/build_prop_clean.sdk" \
      && mv -f "$WORK/gen/build_prop_clean.sdk" "$WORK/gen/build_prop_clean"
  fi
  [ -s "$WORK/gen/build_prop_clean" ] || die "sanitized /system/build.prop is empty"

  # Sanitized /system/product/etc/build.prop.
  awk -v fp="$(host_prop ro.build.fingerprint)" \
      -v brd="$(host_prop ro.product.brand)" \
      -v mdl="$(host_prop ro.product.model)" \
      -v dev="$(host_prop ro.product.device)" '
    /^#.*GSI/ { next }
    /^ro\.control_privapp_permissions=disable$/ { next }
    /^ro\.product\.product\.brand=/ { print "ro.product.product.brand=" brd; next }
    /^ro\.product\.product\.device=/ { print "ro.product.product.device=" dev; next }
    /^ro\.product\.product\.manufacturer=/ { print "ro.product.product.manufacturer=" brd; next }
    /^ro\.product\.product\.model=/ { print "ro.product.product.model=" mdl; next }
    /^ro\.product\.product\.name=/ { print "ro.product.product.name=" mdl; next }
    /^ro\.product\.build\.type=/ { print "ro.product.build.type=user"; next }
    /^ro\.product\.build\.flavor=/ { print "ro.product.build.flavor=magic-user"; next }
    fp != "" && /^ro\.product\.build\.fingerprint=/ { print "ro.product.build.fingerprint=" fp; next }
    /^ro\.build\.type=/ { print "ro.build.type=user"; next }
    /^ro\.build\.flavor=/ { print "ro.build.flavor=magic-user"; next }
    { print }
  ' "$MNT/system/product/etc/build.prop" > "$WORK/gen/product_build_prop_clean"
  [ -s "$WORK/gen/product_build_prop_clean" ] || die "sanitized product build.prop is empty"

  # Merged plat_mac_permissions.xml with the host network_stack signer.
  if grep -Fq "$HOST_NS_SIGNER" "$MNT/system/etc/selinux/plat_mac_permissions.xml" 2>/dev/null; then
    cp -f "$MNT/system/etc/selinux/plat_mac_permissions.xml" "$WORK/gen/plat_mac_permissions_merged.xml"
  else
    sed 's|</policy>||' "$MNT/system/etc/selinux/plat_mac_permissions.xml" > "$WORK/gen/plat_mac_permissions_merged.xml"
    printf '%s</policy>\n' "$HOST_NS_SIGNER" >> "$WORK/gen/plat_mac_permissions_merged.xml"
  fi
  grep -Fq '</policy>' "$WORK/gen/plat_mac_permissions_merged.xml" || die "merged mac permissions lacks </policy>"

  # Patched /system files.
  bake_copy "$OUT/services_patched.jar" system/framework/services.jar 0644 u:object_r:system_file:s0
  [ -f "$OUT/libstagefright_patched.so" ] && \
    bake_copy "$OUT/libstagefright_patched.so" system/lib64/libstagefright.so 0644 u:object_r:system_lib_file:s0
  [ -f "$OUT/service.incremental_patched.so" ] && \
    bake_copy "$OUT/service.incremental_patched.so" system/lib64/service.incremental.so 0644 u:object_r:system_lib_file:s0
  [ -f "$OUT/libandroid_runtime_patched.so" ] && \
    bake_copy "$OUT/libandroid_runtime_patched.so" system/lib64/libandroid_runtime.so 0644 u:object_r:system_lib_file:s0
  [ -f "$OUT/vold_patched" ] && \
    bake_copy "$OUT/vold_patched" system/bin/vold 0755 u:object_r:vold_exec:s0
  [ -f "$OUT/installd_patched" ] && \
    bake_copy "$OUT/installd_patched" system/bin/installd 0755 u:object_r:installd_exec:s0

  # Camera-disabled branch: original cameraserver + patched framework/libcamera.
  if [ "${HL_GUEST_CAMERA:-0}" = "0" ]; then
    mark_label "/system/bin/cameraserver" "u:object_r:cameraserver_exec:s0"
    [ -f "$OUT/framework_patched.jar" ] && \
      bake_copy "$OUT/framework_patched.jar" system/framework/framework.jar 0644 u:object_r:system_file:s0
    [ -f "$OUT/libcamera_client_patched.so" ] && \
      bake_copy "$OUT/libcamera_client_patched.so" system/lib64/libcamera_client.so 0644 u:object_r:system_lib_file:s0
  else
    [ -f "$MNT/system/bin/cameraserver" ] && mark_label "/system/bin/cameraserver" "u:object_r:cameraserver_exec:s0"
    [ -f "$MNT/system/framework/framework.jar" ] && \
      bake_copy "$MNT/system/framework/framework.jar" system/framework/framework.jar 0644 u:object_r:system_file:s0
    [ -f "$MNT/system/lib64/libcamera_client.so" ] && \
      bake_copy "$MNT/system/lib64/libcamera_client.so" system/lib64/libcamera_client.so 0644 u:object_r:system_lib_file:s0
  fi

  # SELinux policy context files.
  bake_copy "$OUT/plat_service_contexts_patched" system/etc/selinux/plat_service_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/plat_hwservice_contexts_patched" system/etc/selinux/plat_hwservice_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/plat_seapp_contexts_patched" system/etc/selinux/plat_seapp_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/system_ext_service_contexts_patched" system/system_ext/etc/selinux/system_ext_service_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/system_ext_hwservice_contexts_patched" system/system_ext/etc/selinux/system_ext_hwservice_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/system_ext_seapp_contexts_patched" system/system_ext/etc/selinux/system_ext_seapp_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/product_service_contexts_patched" system/product/etc/selinux/product_service_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/product_hwservice_contexts_patched" system/product/etc/selinux/product_hwservice_contexts 0644 u:object_r:service_contexts_file:s0
  bake_copy "$OUT/product_seapp_contexts_patched" system/product/etc/selinux/product_seapp_contexts 0644 u:object_r:service_contexts_file:s0

  # Empty *_contexts files used by the guest policy.
  for spec in \
    "hl_empty_service_contexts:u:object_r:service_contexts_file:s0" \
    "hl_empty_hwservice_contexts:u:object_r:hwservice_contexts_file:s0" \
    "hl_empty_seapp_contexts:u:object_r:seapp_contexts_file:s0"; do
    f="${spec%%:*}"; label="${spec#*:}"
    : > "$MNT/system/etc/selinux/$f"
    chown 0:0 "$MNT/system/etc/selinux/$f" 2>/dev/null || true
    chmod 0644 "$MNT/system/etc/selinux/$f"
    mark_label "/system/etc/selinux/$f" "$label"
  done

  # Merged host SELinux mac permissions.
  bake_copy "$WORK/gen/plat_mac_permissions_merged.xml" system/etc/selinux/plat_mac_permissions.xml 0644 u:object_r:system_file:s0

  # build.props.
  bake_copy "$WORK/gen/build_prop_clean" system/build.prop 0644 u:object_r:system_file:s0
  bake_copy "$WORK/gen/product_build_prop_clean" system/product/etc/build.prop 0600 u:object_r:system_file:s0

  umount_mnt
  e2fsck -fy "$PRE/system.raw" >/dev/null 2>&1 || true
  apply_labels "$PRE/system.raw"
  e2fsck -fn "$PRE/system.raw" >/dev/null || die "final e2fsck -n failed for system.raw"
  verify_image "$PRE/system.raw" | tee "$PRE/system.raw.verify.txt"
  sha256sum "$PRE/system.raw" > "$PRE/system.raw.sha256"
  printf 'ok %s blocksize=4096\n' "$(awk '{print $1}' "$PRE/system.raw.sha256")" > "$SYSTEM_OK"
}

# ---------------------------------------------------------------- PC pre-bake builders

SRC_MNT="$PRE/mnt_src"
SRC_PID=""
PAY_MNT="$PRE/mnt_pay"
PAY_PID=""

RO_LAST_PID=""
mount_ro_at() {
  local img="$1" mnt="$2"
  mkdir -p "$mnt"
  fusermount -u "$mnt" 2>/dev/null || true
  fuse2fs -o ro,fakeroot "$img" "$mnt" >>"$FUSE_LOG" 2>&1 &
  RO_LAST_PID=$!
  sleep 3
  mountpoint -q "$mnt" || { echo "ERROR: ro mount failed: $img" >&2; tail -20 "$FUSE_LOG" >&2; exit 1; }
}

umount_ro_at() {
  local mnt="$1" pid="${2:-}"
  sync
  mountpoint -q "$mnt" 2>/dev/null && fusermount -u "$mnt" 2>/dev/null || true
  [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  sleep 1
  if mountpoint -q "$mnt" 2>/dev/null; then
    die "failed to unmount $mnt"
  fi
  return 0
}

umount_ro_quiet() {
  local mnt="$1" pid="${2:-}"
  mountpoint -q "$mnt" 2>/dev/null && fusermount -u "$mnt" 2>/dev/null || true
  [ -n "$pid" ] && wait "$pid" 2>/dev/null || true
  return 0
}

add_label_if_exists() {
  # $1 absolute image path, $2 label
  [ -e "$WORK/apex_build$1" ] && printf '%s\t%s\n' "$1" "$2" >> "$WORK/apex.labels"
  return 0
}

GSI_APEX_LIST="art i18n runtime sdkext conscrypt tzdata nfcservices crashrecovery extservices permission wifi appsearch mediaprovider adservices rkpd healthfitness ondevicepersonalization configinfrastructure bt telephonycore media media.swcodec resolv ipsec os.statsd scheduling profiling uprobestats"

build_apex() {
  echo "==> Building apex.raw (GSI APEX payloads + host stubs)"
  [ -f "$SYSTEM_OK" ] || die "missing $SYSTEM_OK; run --system first"
  pull_host_inputs
  umount_target_quiet

  mount_ro_at "$PRE/system.raw" "$SRC_MNT"
  SRC_PID="$RO_LAST_PID"
  [ -d "$SRC_MNT/system/apex" ] || die "baked system.raw has no /system/apex"
  echo "    source apex entries: $(ls "$SRC_MNT/system/apex" | wc -l)"
  rm -rf "$WORK/apex_build" "$WORK/apex_x"
  mkdir -p "$WORK/apex_build" "$WORK/apex_x"

  local name full src payload
  for name in $GSI_APEX_LIST; do
    full="com.android.$name"
    echo "    APEX $full"
    src="$SRC_MNT/system/apex/$full.capex"
    [ -f "$src" ] || src="$SRC_MNT/system/apex/$full.apex"
    [ -f "$src" ] || { echo "WARN: GSI APEX $full not found; skipping" >&2; continue; }
    rm -rf "$WORK/apex_x"; mkdir -p "$WORK/apex_x"
    if unzip -o -q "$src" 'original_apex' -d "$WORK/apex_x" 2>/dev/null; then
      unzip -o -q "$WORK/apex_x/original_apex" 'apex_payload.img' -d "$WORK/apex_x" \
        || die "unzip apex_payload.img from $src failed"
    else
      unzip -o -q "$src" 'apex_payload.img' -d "$WORK/apex_x" \
        || die "unzip apex_payload.img from $src failed"
    fi
    payload="$WORK/apex_x/apex_payload.img"
    [ -f "$payload" ] || die "no apex_payload.img for $full"
    echo "    extracting $full ($(stat -c %s "$payload") bytes)"
    mount_ro_at "$payload" "$PAY_MNT"
    PAY_PID="$RO_LAST_PID"
    mkdir -p "$WORK/apex_build/$full"
    cp -a "$PAY_MNT/." "$WORK/apex_build/$full/" || die "copy APEX $full failed"
    rm -f "$WORK/apex_build/$full/.hl_ready" "$WORK/apex_build/$full/.hl_se_v1" "$WORK/apex_build/$full/.hl_se_v2"
    umount_ro_at "$PAY_MNT" "$PAY_PID"
    PAY_PID=""
  done
  umount_ro_at "$SRC_MNT" "$SRC_PID"
  SRC_PID=""

  # Host /apex stub dirs (non-GSI, non-versioned, non-Honor/performance).
  local base skip
  while IFS= read -r base; do
    [ -n "$base" ] || continue
    [ "$base" = "apex-info-list.xml" ] && continue
    case "$base" in *@*|*hihonor*|*qperformance*|*uxperformance*) continue ;; esac
    skip=0
    for name in $GSI_APEX_LIST; do
      if [ "$base" = "com.android.$name" ]; then skip=1; break; fi
    done
    [ "$skip" = 1 ] && continue
    mkdir -p "$WORK/apex_build/$base"
  done < "$HOST/apex_list.txt"

  awk '/<apex-info / && /com\.hihonor\.|com\.android\.(q|ux)performance/ {if ($0 ~ /\/>|<\/apex-info>/) next; skip=1; next} skip && /<\/apex-info>/ {skip=0; next} !skip {print}' \
    "$HOST/apex-info-list.xml" > "$WORK/apex_build/apex-info-list.xml" \
    || die "filter apex-info-list.xml failed"
  chown 0:0 "$WORK/apex_build/apex-info-list.xml" 2>/dev/null || true
  chmod 0644 "$WORK/apex_build/apex-info-list.xml"

  # Default labels: everything system_file; lib/lib64 subtrees system_lib_file.
  : > "$WORK/apex.labels"
  ( cd "$WORK/apex_build" && find . -mindepth 0 -printf '%P\n' ) | while IFS= read -r rel; do
    [ -n "$rel" ] || rel="."
    p="/${rel#./}"
    [ "$p" = "/." ] && p="/"
    label="u:object_r:system_file:s0"
    case "$p" in
      /lib|/lib64|*/lib|*/lib64|*/lib/*|*/lib64/*) label="u:object_r:system_lib_file:s0" ;;
    esac
    printf '%s\t%s\n' "$p" "$label"
  done > "$WORK/apex.labels"

  # fix_apex_selinux-equivalent overrides.
  add_label_if_exists "/com.android.runtime/bin/crash_dump32" "u:object_r:crash_dump_exec:s0"
  add_label_if_exists "/com.android.runtime/bin/crash_dump64" "u:object_r:crash_dump_exec:s0"
  add_label_if_exists "/com.android.runtime/bin/linker" "u:object_r:system_linker_exec:s0"
  add_label_if_exists "/com.android.runtime/bin/linker64" "u:object_r:system_linker_exec:s0"
  add_label_if_exists "/com.android.runtime/bin/linkerconfig" "u:object_r:linkerconfig_exec:s0"
  add_label_if_exists "/com.android.art/bin/art_boot" "u:object_r:art_boot_exec:s0"
  add_label_if_exists "/com.android.art/bin/art_exec" "u:object_r:art_exec_exec:s0"
  add_label_if_exists "/com.android.art/bin/artd" "u:object_r:artd_exec:s0"
  add_label_if_exists "/com.android.art/bin/dex2oat" "u:object_r:dex2oat_exec:s0"
  add_label_if_exists "/com.android.art/bin/dex2oat64" "u:object_r:dex2oat_exec:s0"
  add_label_if_exists "/com.android.art/bin/dexopt_chroot_setup" "u:object_r:dexopt_chroot_setup_exec:s0"
  add_label_if_exists "/com.android.art/bin/dexoptanalyzer" "u:object_r:dexoptanalyzer_exec:s0"
  add_label_if_exists "/com.android.art/bin/odrefresh" "u:object_r:odrefresh_exec:s0"
  add_label_if_exists "/com.android.art/bin/profman" "u:object_r:profman_exec:s0"
  [ -e "$WORK/apex_build/sharedlibs" ] && printf '/sharedlibs\t%s\n' "u:object_r:apex_mnt_dir:s0" >> "$WORK/apex.labels"
  printf '/apex-info-list.xml\t%s\n' "u:object_r:apex_info_file:s0" >> "$WORK/apex.labels"
  printf '/\t%s\n' "u:object_r:apex_mnt_dir:s0" >> "$WORK/apex.labels"

  echo "    APEX build tree: $(du -sh "$WORK/apex_build" | awk '{print $1}')"
  local mb img_mb
  mb="$(du -sm "$WORK/apex_build" | awk '{print $1+0}')"
  img_mb=$((mb + 768))
  [ "$img_mb" -lt 1024 ] && img_mb=1024
  rm -f "$PRE/apex.raw"
  dd if=/dev/zero of="$PRE/apex.raw" bs=1M count=0 seek="$img_mb" 2>/dev/null || die "dd apex.raw failed"
  mke2fs -t ext4 -b 4096 -m 0 -O ^has_journal -F "$PRE/apex.raw" >/dev/null || die "mke2fs apex.raw failed"
  mount_rw "$PRE/apex.raw" "$MNT"
  cp -a --no-preserve=ownership --no-preserve=xattr "$WORK/apex_build/." "$MNT/" || die "copy apex build tree failed"
  chown -R 0:0 "$MNT" 2>/dev/null || true
  umount_mnt
  LABELS="$WORK/apex.labels" apply_labels "$PRE/apex.raw"
  e2fsck -fn "$PRE/apex.raw" >/tmp/kilo/e2fsck_apex.log 2>&1 || die "e2fsck -n failed for apex.raw (see /tmp/kilo/e2fsck_apex.log)"
  verify_image "$PRE/apex.raw" | tee "$PRE/apex.raw.verify.txt"
  sha256sum "$PRE/apex.raw" > "$PRE/apex.raw.sha256"
}

build_system_ext() {
  echo "==> Building system_ext.raw"
  [ -f "$SYSTEM_OK" ] || die "missing $SYSTEM_OK; run --system first"
  pull_host_inputs
  umount_target_quiet

  mount_ro_at "$PRE/system.raw" "$SRC_MNT"
  SRC_PID="$RO_LAST_PID"
  local orig_mb img_mb
  orig_mb="$(du -sm "$SRC_MNT/system/system_ext" | awk '{print $1+0}')"
  img_mb=$((orig_mb + 1024))
  [ "$img_mb" -lt 1536 ] && img_mb=1536

  rm -rf "$WORK/system_ext_build"
  mkdir -p "$WORK/system_ext_build"
  cp -a "$SRC_MNT/system/system_ext/." "$WORK/system_ext_build/" || die "copy system_ext tree failed"

  awk -v fp="$(host_prop ro.build.fingerprint)" \
      -v brd="$(host_prop ro.product.brand)" \
      -v mdl="$(host_prop ro.product.model)" \
      -v dev="$(host_prop ro.product.device)" '
    /^#.*GSI/ { next }
    /^ro\.control_privapp_permissions=disable$/ { next }
    /^ro\.product\.system_ext\.brand=/ { print "ro.product.system_ext.brand=" brd; next }
    /^ro\.product\.system_ext\.device=/ { print "ro.product.system_ext.device=" dev; next }
    /^ro\.product\.system_ext\.manufacturer=/ { print "ro.product.system_ext.manufacturer=" brd; next }
    /^ro\.product\.system_ext\.model=/ { print "ro.product.system_ext.model=" mdl; next }
    /^ro\.product\.system_ext\.name=/ { print "ro.product.system_ext.name=" mdl; next }
    /^ro\.system_ext\.build\.type=/ { print "ro.system_ext.build.type=user"; next }
    /^ro\.system_ext\.build\.flavor=/ { print "ro.system_ext.build.flavor=magic-user"; next }
    fp != "" && /^ro\.system_ext\.build\.fingerprint=/ { print "ro.system_ext.build.fingerprint=" fp; next }
    { print }
  ' "$WORK/system_ext_build/etc/build.prop" > "$WORK/system_ext_build/etc/build.prop.new" \
    && mv -f "$WORK/system_ext_build/etc/build.prop.new" "$WORK/system_ext_build/etc/build.prop" \
    || die "sanitize system_ext build.prop failed"
  chown 0:0 "$WORK/system_ext_build/etc/build.prop" 2>/dev/null || true
  chmod 0600 "$WORK/system_ext_build/etc/build.prop"
  mkdir -p "$WORK/system_ext_build/apex"
  chown 0:0 "$WORK/system_ext_build/apex" 2>/dev/null || true
  chmod 0755 "$WORK/system_ext_build/apex"

  : > "$WORK/system_ext.labels"
  ( cd "$WORK/system_ext_build" && find . -mindepth 0 -printf '%P\n' ) | while IFS= read -r rel; do
    if [ -z "$rel" ]; then p="/"; else p="/${rel#./}"; fi
    label="u:object_r:system_file:s0"
    case "$p" in
      /lib|/lib64|*/lib|*/lib64|*/lib/*|*/lib64/*) label="u:object_r:system_lib_file:s0" ;;
    esac
    printf '%s\t%s\n' "$p" "$label"
  done > "$WORK/system_ext.labels"

  rm -f "$PRE/system_ext.raw"
  dd if=/dev/zero of="$PRE/system_ext.raw" bs=1M count=0 seek="$img_mb" 2>/dev/null || die "dd system_ext.raw failed"
  mke2fs -t ext4 -b 4096 -m 0 -O ^has_journal -F "$PRE/system_ext.raw" >/dev/null || die "mke2fs system_ext.raw failed"
  mount_rw "$PRE/system_ext.raw" "$MNT"
  cp -a --no-preserve=ownership --no-preserve=xattr "$WORK/system_ext_build/." "$MNT/" || die "copy system_ext build tree failed"
  chown -R 0:0 "$MNT" 2>/dev/null || true
  umount_mnt
  LABELS="$WORK/system_ext.labels" apply_labels "$PRE/system_ext.raw"
  e2fsck -fn "$PRE/system_ext.raw" >/tmp/kilo/e2fsck_sext.log 2>&1 || die "e2fsck -n failed for system_ext.raw (see /tmp/kilo/e2fsck_sext.log)"
  verify_image "$PRE/system_ext.raw" | tee "$PRE/system_ext.raw.verify.txt"
  sha256sum "$PRE/system_ext.raw" > "$PRE/system_ext.raw.sha256"

  umount_ro_quiet "$SRC_MNT" "$SRC_PID"
  SRC_PID=""
}

build_guest_mods() {
  echo "==> Building guest_mods.raw"
  [ -d "$HOST/modules" ] || die "missing $HOST/modules; pull host KSU modules"
  pull_host_inputs
  umount_target_quiet

  rm -rf "$WORK/gmod_build"
  mkdir -p "$WORK/gmod_build/system"
  local mod mid
  for mod in "$HOST/modules"/*; do
    [ -d "$mod/system" ] || continue
    mid="$(basename "$mod")"
    [ "$mid" = "hl_metamodule" ] && continue
    [ -f "$mod/disable" ] && continue
    [ -f "$mod/remove" ] && continue
    cp -a "$mod/system/." "$WORK/gmod_build/system/" || die "copy guest module $mid failed"
  done

  local mb img_mb
  mb="$(du -sm "$WORK/gmod_build" | awk '{print $1+0}')"
  img_mb=$((mb + 64))
  [ "$img_mb" -lt 64 ] && img_mb=64
  rm -f "$PRE/guest_mods.raw"
  dd if=/dev/zero of="$PRE/guest_mods.raw" bs=1M count=0 seek="$img_mb" 2>/dev/null || die "dd guest_mods.raw failed"
  mke2fs -t ext4 -b 4096 -m 0 -O ^has_journal -F "$PRE/guest_mods.raw" >/dev/null || die "mke2fs guest_mods.raw failed"
  mount_rw "$PRE/guest_mods.raw" "$MNT"
  cp -a --no-preserve=ownership --no-preserve=xattr "$WORK/gmod_build/." "$MNT/" || die "copy guest_mods build tree failed"

  : > "$WORK/gmod.labels"
  printf '/\tu:object_r:system_file:s0\n' >> "$WORK/gmod.labels"
  chown 0:0 "$MNT" 2>/dev/null || true
  chmod 0755 "$MNT"
  local p rel label
  while IFS= read -r -d '' p; do
    rel="${p#$MNT}"
    [ "$rel" = "/" ] && continue
    chown 0:0 "$p" 2>/dev/null || true
    if [ -d "$p" ] && [ ! -L "$p" ]; then
      chmod 0755 "$p"
      label="u:object_r:system_file:s0"
    elif [ -L "$p" ]; then
      label="u:object_r:system_file:s0"
    else
      case "$rel" in
        */bin/*|*/xbin/*) chmod 0755 "$p" ;;
        *) chmod 0644 "$p" ;;
      esac
      case "$rel" in
        */etc/font_fallback.xml) label="u:object_r:system_font_fallback_file:s0" ;;
        *.so) label="u:object_r:system_lib_file:s0" ;;
        *) label="u:object_r:system_file:s0" ;;
      esac
    fi
    printf '%s\t%s\n' "$rel" "$label" >> "$WORK/gmod.labels"
  done < <(find "$MNT" -mindepth 1 -print0)
  umount_mnt
  LABELS="$WORK/gmod.labels" apply_labels "$PRE/guest_mods.raw"
  e2fsck -fn "$PRE/guest_mods.raw" >/tmp/kilo/e2fsck_gmod.log 2>&1 || die "e2fsck -n failed for guest_mods.raw (see /tmp/kilo/e2fsck_gmod.log)"
  verify_image "$PRE/guest_mods.raw" | tee "$PRE/guest_mods.raw.verify.txt"
  sha256sum "$PRE/guest_mods.raw" > "$PRE/guest_mods.raw.sha256"
}

# ---------------------------------------------------------------- stubs

case "$MODE" in
  system) build_system_raw ;;
  apex) build_apex ;;
  system-ext) build_system_ext ;;
  guest-mods) build_guest_mods ;;
  all)
    [ -f "$SYSTEM_OK" ] || build_system_raw
    build_apex
    build_system_ext
    build_guest_mods
    ;;
esac