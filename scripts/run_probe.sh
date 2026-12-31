#!/system/bin/sh
# ALT-NX1 private BinderFS / independent guest Binder context manager probe.
# PC-reviewed. Run only with explicit user approval. No boot persistence.
#
# Outer invocation counts binder mounts in the real mount namespace, re-execs
# this script inside `unshare -m` under a toybox timeout, then checks that the
# real mount namespace did not change.
# Inner invocation runs in the fresh mount namespace, makes /dev private
# there, mounts a private binderfs instance at /dev/hl_binder_probe/mnt, and
# runs the hl_binder helpers staged under /dev/hl_binder_probe.

set -u
PATH=/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin
export PATH

BASE=/dev/hl_binder_probe
MNT=$BASE/mnt
LOGS=$BASE/logs
SCRATCH=$BASE/scratch
DEVICE=$MNT/binder

count_binder_mounts() {
    awk -F' - ' '
        {
            split($2, a, " ")
            if (a[1] == "binder") n++
        }
        END { print n + 0 }
    ' /proc/self/mountinfo
}

# ---------------- outer invocation (real mount namespace) ----------------

if [ "${1:-}" != "--inner" ]; then
    if [ "$#" -ne 0 ]; then
        echo "Usage: $0"
        exit 2
    fi
    [ -x /system/bin/unshare ] || { echo "FAIL: /system/bin/unshare unavailable"; exit 2; }
    [ -x /system/bin/sh ] || { echo "FAIL: /system/bin/sh unavailable"; exit 2; }
    [ -d "$BASE" ] || { echo "FAIL: $BASE missing; run staging first"; exit 2; }

    before_mounts=$(count_binder_mounts)
    echo "REAL_NS_BINDER_MOUNTS before=$before_mounts"

    /system/bin/toybox timeout -s TERM -k 2 30 /system/bin/unshare -m /system/bin/sh "$0" --inner
    inner_rc=$?

    after_mounts=$(count_binder_mounts)
    echo "REAL_NS_BINDER_MOUNTS after=$after_mounts"
    echo "INNER_EXIT=$inner_rc"

    if [ "$inner_rc" -eq 0 ] && [ "$before_mounts" -eq "$after_mounts" ]; then
        echo "RESULT=PASS_HOST_UNCHANGED"
        exit 0
    fi
    if [ "$before_mounts" -ne "$after_mounts" ]; then
        echo "RESULT=FAIL_REAL_NAMESPACE_BINDER_MOUNTS_CHANGED"
    else
        echo "RESULT=FAIL"
    fi
    exit 1
fi

# ---------------- inner invocation (fresh mount namespace) ----------------

inner_fail() {
    echo "FAIL: $*"
}

capture_evidence() {
    logcat -b all -d > "$LOGS/logcat.txt" 2>&1 || echo "WARN logcat capture failed"
    dmesg > "$LOGS/dmesg.txt" 2>&1 || echo "WARN dmesg capture failed"
    if awk '
        /avc:/ &&
        (/scontext=u:r:hl_binder:s0/ ||
         /tcontext=u:object_r:hl_binder_exec:s0/ ||
         /path="\/dev\/hl_binder_probe\//) {
            print
            found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$LOGS/logcat.txt" "$LOGS/dmesg.txt" > "$LOGS/probe-avc.txt" 2>/dev/null; then
        echo "Probe AVCs:"
        cat "$LOGS/probe-avc.txt"
    else
        echo "No hl_binder AVC captured"
    fi
}

check_helper() {
    hp=$1
    if [ ! -f "$hp" ]; then
        echo "FAIL helper missing: $hp"
        return 1
    fi
    if [ ! -x "$hp" ]; then
        echo "FAIL helper not executable: $hp"
        return 1
    fi
    hlbl=$(ls -Z "$hp" 2>/dev/null || true)
    case "$hlbl" in
        *u:object_r:hl_binder_exec:s0*)
            echo "PASS helper label $hp"
            return 0
            ;;
        *)
            echo "FAIL helper label $hp: $hlbl"
            return 1
            ;;
    esac
}

host_nodes() {
    for hn in /dev/binder /dev/hwbinder /dev/vndbinder; do
        if [ -e "$hn" ]; then
            ls -l "$hn" 2>&1 || true
        else
            echo "$hn MISSING"
        fi
    done
}

host_binder_mounts() {
    awk -F' - ' '
        {
            split($2, a, " ")
            if (a[1] == "binder") print $1
        }
    ' /proc/self/mountinfo | sort
}

MGR_A_PID=""
cleanup_mgr_a() {
    if [ -n "$MGR_A_PID" ]; then
        kill "$MGR_A_PID" 2>/dev/null || true
        sleep 1
        if kill -0 "$MGR_A_PID" 2>/dev/null; then
            kill -9 "$MGR_A_PID" 2>/dev/null || true
        fi
        wait "$MGR_A_PID" 2>/dev/null || true
        MGR_A_PID=""
    fi
}

self_ns=$(readlink /proc/self/ns/mnt 2>/dev/null || true)
init_ns=$(readlink /proc/1/ns/mnt 2>/dev/null || true)
if [ -n "$self_ns" ] && [ "$self_ns" = "$init_ns" ]; then
    inner_fail "refusing to run inner body in the init mount namespace; use the outer invocation"
    exit 2
fi

[ "$(id -u)" -eq 0 ] || { inner_fail "not uid 0"; exit 2; }

helpers_ok=1
for h in hl_binder_mgr_a hl_binder_mgr_b hl_binder_client; do
    check_helper "$BASE/$h" || helpers_ok=0
done
[ "$helpers_ok" -eq 1 ] || exit 2

host_mode=$(getenforce 2>/dev/null || echo unknown)
echo "HOST_SELINUX=$host_mode"
[ "$host_mode" = "Enforcing" ] || { inner_fail "host SELinux is not Enforcing"; exit 2; }

mkdir -p "$MNT" "$LOGS" "$SCRATCH" || { inner_fail "cannot create probe directories"; exit 2; }

host_nodes_before=$(host_nodes)
host_mounts_before=$(host_binder_mounts)

mount_private_ok=0
if mount -o private none /dev; then
    echo "DEV_PRIVATE_OK"
    mount_private_ok=1
else
    inner_fail "mount -o private none /dev failed"
fi

mount_ok=0
if [ "$mount_private_ok" -eq 1 ]; then
    if mount -t binder binder "$MNT"; then
        mount_ok=1
        echo "BINDERFS_MOUNTED=$MNT"
    else
        inner_fail "mount -t binder at $MNT failed"
    fi
fi

device_ok=0
if [ "$mount_ok" -eq 1 ]; then
    if [ -c "$DEVICE" ]; then
        device_ok=1
    else
        inner_fail "$DEVICE is not a character device"
    fi
fi

NAME="hl.probe.$$"

run_inner() {
    "$BASE/hl_binder_mgr_a" "$DEVICE" &
    MGR_A_PID=$!
    sleep 1
    if ! kill -0 "$MGR_A_PID" 2>/dev/null; then
        echo "FAIL mgr_a exited before ready"
        cleanup_mgr_a
        return 1
    fi

    mgr_a_dom=$(cat "/proc/$MGR_A_PID/attr/current" 2>/dev/null || true)
    echo "MGR_A_READY domain=$mgr_a_dom"
    if [ "$mgr_a_dom" != "u:r:hl_binder:s0" ]; then
        echo "FAIL mgr_a domain=$mgr_a_dom expected u:r:hl_binder:s0"
        cleanup_mgr_a
        return 1
    fi

    b_out=$(/system/bin/toybox timeout -s TERM -k 1 5 "$BASE/hl_binder_mgr_b" "$DEVICE" 2>&1)
    b_rc=$?
    printf '%s\n' "$b_out"
    if [ "$b_rc" -ne 0 ]; then
        echo "FAIL mgr_b exit status $b_rc"
        cleanup_mgr_a
        return 1
    fi
    case "$b_out" in
        *"MGR_B_EBUSY errno=16"*) ;;
        *)
            echo "FAIL mgr_b did not report MGR_B_EBUSY errno=16"
            cleanup_mgr_a
            return 1
            ;;
    esac

    add_out=$(/system/bin/toybox timeout -s TERM -k 1 5 "$BASE/hl_binder_client" "$DEVICE" add "$NAME" 0x12345678 2>&1)
    add_rc=$?
    printf '%s\n' "$add_out"
    if [ "$add_rc" -ne 0 ]; then
        echo "FAIL client add exit status $add_rc"
        cleanup_mgr_a
        return 1
    fi
    case "$add_out" in
        *"PASS add name=$NAME token=0x12345678"*) ;;
        *)
            echo "FAIL client missing PASS add"
            cleanup_mgr_a
            return 1
            ;;
    esac

    find_out=$(/system/bin/toybox timeout -s TERM -k 1 5 "$BASE/hl_binder_client" "$DEVICE" find "$NAME" 2>&1)
    find_rc=$?
    printf '%s\n' "$find_out"
    if [ "$find_rc" -ne 0 ]; then
        echo "FAIL client find exit status $find_rc"
        cleanup_mgr_a
        return 1
    fi
    case "$find_out" in
        *"PASS find name=$NAME token=0x12345678"*) ;;
        *)
            echo "FAIL client missing PASS find"
            cleanup_mgr_a
            return 1
            ;;
    esac

    call_out=$(/system/bin/toybox timeout -s TERM -k 1 5 "$BASE/hl_binder_client" "$DEVICE" call 0x12345678 2>&1)
    call_rc=$?
    printf '%s\n' "$call_out"
    if [ "$call_rc" -ne 0 ]; then
        echo "FAIL client call exit status $call_rc"
        cleanup_mgr_a
        return 1
    fi
    case "$call_out" in
        *"PASS call token=0x12345678 result=0x5a78062a"*) ;;
        *)
            echo "FAIL client missing PASS call"
            cleanup_mgr_a
            return 1
            ;;
    esac

    absent_out=$(/system/bin/toybox timeout -s TERM -k 1 5 "$BASE/hl_binder_client" "$DEVICE" find activity 2>&1)
    absent_rc=$?
    printf '%s\n' "$absent_out"
    if [ "$absent_rc" -ne 0 ]; then
        echo "FAIL client absent find exit status $absent_rc"
        cleanup_mgr_a
        return 1
    fi
    case "$absent_out" in
        *"NOT_FOUND name=activity"*) ;;
        *)
            echo "FAIL client missing NOT_FOUND name=activity"
            cleanup_mgr_a
            return 1
            ;;
    esac

    cleanup_mgr_a
    return 0
}

probe_ok=0
if [ "$device_ok" -eq 1 ]; then
    probe_out=$(run_inner)
    probe_out_rc=$?
    printf '%s\n' "$probe_out"
    if [ "$probe_out_rc" -eq 0 ]; then
        case "$probe_out" in
            *"MGR_A_READY device=$DEVICE"*)
                probe_ok=1
                ;;
            *)
                echo "FAIL missing MGR_A_READY device=$DEVICE"
                ;;
        esac
    fi
fi

umount_ok=0
if [ "$mount_ok" -eq 1 ]; then
    if umount "$MNT"; then
        umount_ok=1
        echo "UMOUNT_OK"
    else
        umount_rc=$?
        echo "FAIL umount $MNT rc=$umount_rc"
    fi
else
    echo "FAIL binderfs was not mounted"
fi

host_nodes_after=$(host_nodes)
host_mounts_after=$(host_binder_mounts)
host_ok=0
if [ "$host_nodes_before" = "$host_nodes_after" ] && [ "$host_mounts_before" = "$host_mounts_after" ]; then
    host_ok=1
    echo "HOST_STATE_UNCHANGED"
else
    echo "FAIL host binder nodes or mounts changed"
fi

capture_evidence

if [ "$probe_ok" -eq 1 ] && [ "$umount_ok" -eq 1 ] && [ "$host_ok" -eq 1 ]; then
    exit 0
fi
exit 1
