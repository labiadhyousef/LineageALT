#!/system/bin/sh
# Fail-safe recovery for hl_wd. Tries an in-place return, then falls back to a
# normal reboot to stock MagicOS. The supervisor runs this once; it never loops.
STAGE="${HL_STAGE:-/data/local/tmp/honorlineage}"
RT="$STAGE/runtime"
LOG="$STAGE/watchdog_recover.log"
RETURN_TIMEOUT="${HL_WD_RETURN_TIMEOUT:-45}"
case "$RETURN_TIMEOUT" in
  ''|*[!0-9]*) RETURN_TIMEOUT=45 ;;
esac
[ "$RETURN_TIMEOUT" -lt 1 ] && RETURN_TIMEOUT=1
# Keep the inner timeout strictly below the supervisor's 60 s outer limit.
[ "$RETURN_TIMEOUT" -ge 50 ] && RETURN_TIMEOUT=50
TIMEOUT_BIN="${HL_WD_TIMEOUT_BIN:-timeout}"
SH_BIN="${HL_WD_SH_BIN:-/system/bin/sh}"
REBOOT_BIN="${HL_WD_REBOOT_BIN:-reboot}"
echo "[$(date "+%H:%M:%S")] hl_wd recovery start (return timeout ${RETURN_TIMEOUT}s)" >> "$LOG" 2>/dev/null
if HL_RETURN_INPLACE=1 "$TIMEOUT_BIN" -k 5 "$RETURN_TIMEOUT" "$SH_BIN" "$RT/return.sh" >> "$LOG" 2>&1; then
  echo "[$(date "+%H:%M:%S")] hl_wd recovery: return ok" >> "$LOG" 2>/dev/null
  exit 0
fi
echo "[$(date "+%H:%M:%S")] hl_wd recovery: return failed; rebooting to stock" >> "$LOG" 2>/dev/null
sync
"$REBOOT_BIN"
