#!/system/bin/sh
# Manual, one-invocation SELinux canary. Do not add retry logic.
# KernelSU Next v3.4.2 sepolicy statement syntax; run only after review.

set -u
PATH=/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin
export PATH

KSUD=/data/adb/ksu/bin/ksud
RUN_DIR=/dev/hl_probe_once
RULES="$RUN_DIR/rules"
CHECK_LOG="$RUN_DIR/check.log"
APPLY_LOG="$RUN_DIR/apply.log"
RULES_TEXT='type hl_probe domain
type hl_probe_exec file_type
typeattribute hl_probe_exec exec_type
type_transition ksu hl_probe_exec process hl_probe
allow ksu hl_probe process { transition }
allow hl_probe ksu fd { use }
allow ksu hl_probe_exec file { getattr open read execute map }
allow hl_probe hl_probe_exec file { getattr open read execute map entrypoint }
allow hl_probe binder_device chr_file { getattr open read write ioctl map }
allow hl_probe servicemanager binder { call transfer }
allow servicemanager hl_probe binder { transfer }
enforce hl_probe'

say() {
    printf '%s\n' "$*"
}

capture_logs() {
    logcat -b all -d > "$RUN_DIR/logcat.txt" 2>&1 || say 'WARN: logcat capture failed'
    dmesg > "$RUN_DIR/dmesg.txt" 2>&1 || say 'WARN: dmesg capture failed'
}

report_probe_avcs() {
    awk '
        /avc:/ &&
        (/scontext=u:r:hl_probe:s0/ ||
         /tcontext=u:object_r:hl_probe_exec:s0/ ||
         /path="\/dev\/hl_probe_once\//) {
            print
            found = 1
        }
        END { exit found ? 0 : 1 }
    ' "$RUN_DIR/logcat.txt" "$RUN_DIR/dmesg.txt" > "$RUN_DIR/probe-avc.txt"
    if [ -s "$RUN_DIR/probe-avc.txt" ]; then
        say 'Relevant probe AVCs (their scontext identifies the real domain):'
        cat "$RUN_DIR/probe-avc.txt"
    else
        say 'No probe AVC identifying a domain was captured; domain remains unverified.'
    fi
}

stop() {
    code=$1
    shift
    say "FAIL: $*"
    capture_logs
    report_probe_avcs
    say "Temporary evidence directory: $RUN_DIR"
    exit "$code"
}

check_all_rules() {
    check_total=0
    check_failures=0
    while IFS= read -r rule || [ -n "$rule" ]; do
        [ -n "$rule" ] || continue
        check_total=$((check_total + 1))
        if check_output=$("$KSUD" sepolicy check "$rule" 2>&1); then
            say "PASS statement $check_total: $rule"
            [ -z "$check_output" ] || say "$check_output"
        else
            check_rc=$?
            check_failures=$((check_failures + 1))
            say "FAIL statement $check_total (ksud exit $check_rc): $rule"
            [ -z "$check_output" ] || say "$check_output"
        fi
    done <<EOF
$RULES_TEXT
EOF
    say "Checked $check_total statements; failures: $check_failures."
    [ "$check_failures" -eq 0 ]
}

case "${1:-}" in
    --check-only)
        [ "$#" -eq 1 ] || { say 'Usage: hl_probe_once.sh [--check-only]'; exit 2; }
        [ -x "$KSUD" ] || { say "ksud is not executable at $KSUD"; exit 2; }
        if check_all_rules; then
            say 'CHECK ONLY: all statements passed; no policy was applied.'
            exit 0
        else
            say 'CHECK ONLY: one or more statements failed; no policy was applied.'
            exit 20
        fi
        ;;
    '') ;;
    *) say 'Usage: hl_probe_once.sh [--check-only]'; exit 2 ;;
esac

if [ -e "$RUN_DIR" ]; then
    say "FAIL: $RUN_DIR already exists; refusing a second invocation in this boot"
    exit 2
fi
if ! mkdir "$RUN_DIR"; then
    say "FAIL: cannot create $RUN_DIR"
    exit 2
fi

[ -x "$KSUD" ] || stop 2 "ksud is not executable at $KSUD"
[ -x /system/bin/service ] || stop 2 'service is unavailable'

MODE=$(getenforce 2>&1) || stop 2 'getenforce failed'
say "Host SELinux mode: $MODE"
[ "$MODE" = Enforcing ] || stop 2 'host SELinux is not enforcing'

if ! printf '%s\n' "$RULES_TEXT" > "$RULES"; then
    stop 2 'could not write the temporary policy file'
fi

# Preflight all statements and report every failure before applying any rule.
if check_all_rules > "$CHECK_LOG" 2>&1; then
    cat "$CHECK_LOG"
else
    check_rc=$?
    cat "$CHECK_LOG"
    stop 20 "KernelSU rejected one or more statements (check exit $check_rc)"
fi

# Exactly one live policy application. On failure, stop; never retry.
if "$KSUD" sepolicy apply "$RULES" > "$APPLY_LOG" 2>&1; then
    apply_rc=0
else
    apply_rc=$?
fi
if ! printf '%s\n' "$apply_rc" > "$RUN_DIR/apply.exit"; then
    cat "$APPLY_LOG"
    stop 21 'could not record ksud apply exit status; probe not started'
fi
say "ksud sepolicy apply exit status: $apply_rc"
say 'ksud sepolicy apply output:'
cat "$APPLY_LOG"
[ "$apply_rc" -eq 0 ] || stop 21 'ksud policy application failed; probe not started'
say 'ksud accepted the complete policy file; checking the live transition next.'

# Stage only the service lookup utility on /dev.
cp /system/bin/service "$RUN_DIR/service" || stop 22 'copying service failed'
chmod 0755 "$RUN_DIR/service" || stop 22 'chmod failed'
chcon u:object_r:hl_probe_exec:s0 "$RUN_DIR/service" ||
    stop 22 'setting hl_probe_exec labels failed'

if ! ls -Zd "$RUN_DIR/service" > "$RUN_DIR/labels.txt" 2>&1; then
    stop 22 'could not read back executable labels'
fi
cat "$RUN_DIR/labels.txt"
grep -Fq 'u:object_r:hl_probe_exec:s0' "$RUN_DIR/labels.txt" ||
    stop 22 'service executable is not labeled hl_probe_exec'

say 'Attempting one bounded vold lookup from the hl_probe-labeled executable.'
# Toybox timeout sends TERM after 3 seconds and KILL 1 second later if needed.
# The timeout wrapper stays in ksu; exec of the labeled service binary still
# triggers the ksu -> hl_probe transition. Output is discarded by the wrapper.
/system/bin/toybox timeout -s TERM -k 1 3 \
    "$RUN_DIR/service" check vold >/dev/null 2>&1
service_rc=$?
say "service check exit status: $service_rc"
capture_logs

if ! awk '
    /avc:/ && /denied/ && /find/ && /permissive=0/ &&
    /scontext=u:r:hl_probe:s0/ && /tcontext=u:object_r:vold_service:s0/ {
        print
        found = 1
    }
    END { exit found ? 0 : 1 }
' "$RUN_DIR/logcat.txt" "$RUN_DIR/dmesg.txt" > "$RUN_DIR/vold-denial.txt"; then
    stop 25 'no enforcing hl_probe -> vold_service find denial was captured'
fi

say 'Observed enforcing denial for hl_probe -> vold_service:'
cat "$RUN_DIR/vold-denial.txt"
say "PASS: runtime transition and vold lookup denial verified. Evidence: $RUN_DIR"
