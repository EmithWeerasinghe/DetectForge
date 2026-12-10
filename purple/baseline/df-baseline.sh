#!/usr/bin/env bash
# DetectForge benign baseline driver — Linux (HT-12, PLAN.md §16.4).
#
# Generates a DETERMINISTIC, purely benign background workload on the isolated
# df-lin-ep VM for a fixed duration (default 4 h). It is the baseline counterpart
# to the per-scenario wrappers (df-run.sh): it embeds NO per-run marker and
# replicates NONE of the W/L adversary scenarios, so every alert that fires during
# the window is a candidate FALSE POSITIVE for human review (baseline alerts have
# no associated run — PLAN §16.4). Its purpose is false-positive / actionability
# scoring of the live ruleset against ordinary admin + user activity.
#
# SAFETY: read-mostly. The only writes are a temp file under /tmp that is created,
# read and removed within the same cycle. No persistence, no setuid, no group or
# membership change, no failed-logon burst, no log clearing, no network egress
# (loopback only; the isolation check refuses to run if a default route exists).
#
# Usage:   ./df-baseline.sh                       # 4 h, 60 s cycle
#          DF_BASELINE_SECONDS=14400 DF_BASELINE_INTERVAL=60 ./df-baseline.sh
# Env:     DF_BASELINE_SECONDS  total run length  (default 14400 = 4 h)
#          DF_BASELINE_INTERVAL seconds per cycle (default 60)
#          DF_BASELINE_LOG      action log path   (default ./df-baseline-activity.log)
#
# Determinism: the action for cycle N is N mod 8 (a fixed rotation). Same inputs ->
# same ordered sequence of actions. The script prints its own SHA-256 at start, which
# the operator records as the "activity script hash" alongside the baseline duration
# and the archives.json event count (PLAN §16.4).
set -u

DURATION="${DF_BASELINE_SECONDS:-14400}"
INTERVAL="${DF_BASELINE_INTERVAL:-60}"
LOG="${DF_BASELINE_LOG:-./df-baseline-activity.log}"
START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
START_EPOCH="$(date -u +%s)"
END_EPOCH=$((START_EPOCH + DURATION))
SELF_SHA="$(sha256sum "$0" 2>/dev/null | awk '{print $1}')"

# --- isolation check (read-only; PLAN §8.1): refuse if a default route exists ---
if ip route show default 2>/dev/null | grep -q .; then
  echo "df-baseline: REFUSING — a default route exists (VM is not isolated)." >&2
  echo "df-baseline: bring eth0 (NAT) down first:  sudo ip link set eth0 down" >&2
  exit 3
fi

log() { printf '%s cycle=%s action=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" >> "$LOG"; }

echo "df-baseline (Linux): start_utc=$START_UTC duration_s=$DURATION interval_s=$INTERVAL"
echo "df-baseline: activity_script_sha256=$SELF_SHA"
echo "df-baseline: log=$LOG  (every alert in this window is human-reviewed — PLAN §16.4)"
printf '# df-baseline start_utc=%s duration_s=%s interval_s=%s sha256=%s\n' \
  "$START_UTC" "$DURATION" "$INTERVAL" "$SELF_SHA" >> "$LOG"

cycle=0
while [ "$(date -u +%s)" -lt "$END_EPOCH" ]; do
  case $((cycle % 8)) in
    0) id >/dev/null 2>&1; whoami >/dev/null 2>&1; log "$cycle" "id+whoami" ;;
    1) uptime >/dev/null 2>&1; free -m >/dev/null 2>&1; log "$cycle" "uptime+free" ;;
    2) df -h >/dev/null 2>&1; ls -la "$HOME" >/dev/null 2>&1; log "$cycle" "df+ls-home" ;;
    3) cat /etc/hostname >/dev/null 2>&1; hostnamectl >/dev/null 2>&1; log "$cycle" "hostname" ;;
    4) ps -eo pid,comm 2>/dev/null | head -n 20 >/dev/null 2>&1; log "$cycle" "ps-list" ;;
    5) f="/tmp/df-baseline-work.$$"; printf 'routine\n' > "$f" 2>/dev/null; \
       cat "$f" >/dev/null 2>&1; rm -f "$f"; log "$cycle" "tmpfile-rw" ;;
    6) journalctl -n 5 --no-pager >/dev/null 2>&1; log "$cycle" "journal-read" ;;
    7) systemctl is-active ssh >/dev/null 2>&1; systemctl is-active apache2 >/dev/null 2>&1; \
       log "$cycle" "service-status-read" ;;
  esac
  cycle=$((cycle + 1))
  # sleep only if there is time left for a full interval
  remaining=$((END_EPOCH - $(date -u +%s)))
  [ "$remaining" -le 0 ] && break
  [ "$remaining" -lt "$INTERVAL" ] && sleep "$remaining" || sleep "$INTERVAL"
done

END_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "df-baseline (Linux): done end_utc=$END_UTC cycles=$cycle"
printf '# df-baseline end_utc=%s cycles=%s\n' "$END_UTC" "$cycle" >> "$LOG"
