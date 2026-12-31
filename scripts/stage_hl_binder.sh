#!/system/bin/sh
# Stage helper binaries and apply the hl_binder policy. Run on phone only after approval.
set -u
PATH=/system/bin:/system/xbin:/vendor/bin:/data/adb/ksu/bin
export PATH

KSUD=/data/adb/ksu/bin/ksud
SRC=/data/local/tmp/hl_binder_probe
RUN_DIR=/dev/hl_binder_probe
RULES="$RUN_DIR/rules"

RULES_TEXT='type hl_binder domain
type hl_binder_exec file_type
typeattribute hl_binder_exec exec_type
type_transition ksu hl_binder_exec process hl_binder
allow ksu hl_binder process { transition }
allow hl_binder ksu fd { use }
allow hl_binder ksu fifo_file { write }
allow ksu hl_binder_exec file { getattr open read execute map }
allow hl_binder hl_binder_exec file { getattr open read execute map entrypoint }
allow hl_binder binder_device chr_file { open read write ioctl map }
allow hl_binder hl_binder binder { set_context_mgr call transfer }
allow hl_binder hl_binder process { getsched }
allow hl_binder hl_binder unix_dgram_socket { create }
enforce hl_binder'

say() {
    printf '%s\n' "$*"
}

[ -x "$KSUD" ] || { say "FAIL: ksud is not executable at $KSUD"; exit 2; }

MODE=$(getenforce 2>&1) || { say 'FAIL: getenforce failed'; exit 2; }
say "Host SELinux mode: $MODE"
[ "$MODE" = Enforcing ] || { say 'FAIL: host SELinux is not enforcing'; exit 2; }

if [ -e "$RUN_DIR" ]; then
    # A failed preflight leaves only the directory and rules file, with no helpers.
    if [ -e "$RUN_DIR/hl_binder_mgr_a" ] || [ -e "$RUN_DIR/hl_binder_mgr_b" ] ||
       [ -e "$RUN_DIR/hl_binder_client" ]; then
        say "FAIL: $RUN_DIR already contains staged helpers; refusing a second staging in this boot"
        exit 2
    fi
    say "NOTE: reusing incomplete $RUN_DIR from a failed preflight"
else
    mkdir "$RUN_DIR" || { say "FAIL: cannot create $RUN_DIR"; exit 2; }
fi

if ! printf '%s\n' "$RULES_TEXT" > "$RULES"; then
    say 'FAIL: could not write the temporary policy file'
    exit 2
fi

# Preflight every statement before applying any rule.
failures=0
total=0
while IFS= read -r rule || [ -n "$rule" ]; do
    [ -n "$rule" ] || continue
    total=$((total + 1))
    if out=$("$KSUD" sepolicy check "$rule" 2>&1); then
        say "PASS statement $total: $rule"
        [ -z "$out" ] || say "$out"
    else
        rc=$?
        failures=$((failures + 1))
        say "FAIL statement $total (ksud exit $rc): $rule"
        [ -z "$out" ] || say "$out"
    fi
done <<EOF
$RULES_TEXT
EOF

say "Checked $total statements; failures: $failures."
[ "$failures" -eq 0 ] || { say 'FAIL: one or more statements failed; no policy applied.'; exit 20; }

# Apply exactly once. Do not retry on failure.
if "$KSUD" sepolicy apply "$RULES"; then
    apply_rc=0
else
    apply_rc=$?
fi
say "ksud sepolicy apply exit status: $apply_rc"
[ "$apply_rc" -eq 0 ] || { say 'FAIL: ksud policy application failed; binaries not staged'; exit 21; }

# Stage copies under /dev and label them hl_binder_exec.
for b in hl_binder_mgr_a hl_binder_mgr_b hl_binder_client; do
    cp "$SRC/$b" "$RUN_DIR/$b" || { say "FAIL: cp $b failed"; exit 22; }
    chmod 0755 "$RUN_DIR/$b" || { say "FAIL: chmod $b failed"; exit 22; }
    chcon u:object_r:hl_binder_exec:s0 "$RUN_DIR/$b" ||
        { say "FAIL: chcon $b failed"; exit 22; }
done

for b in hl_binder_mgr_a hl_binder_mgr_b hl_binder_client; do
    if label=$(ls -Zd "$RUN_DIR/$b" 2>&1); then
        say "$label"
    else
        say "FAIL: could not read label for $b"
        exit 22
    fi
    case "$label" in
        *u:object_r:hl_binder_exec:s0*) ;;
        *) say "FAIL: $b is not labeled hl_binder_exec"; exit 22 ;;
    esac
done

say 'STAGE_OK: policy applied and helper binaries labeled hl_binder_exec.'
say "Helper paths for the run step: $RUN_DIR/hl_binder_mgr_a, $RUN_DIR/hl_binder_mgr_b, $RUN_DIR/hl_binder_client"
