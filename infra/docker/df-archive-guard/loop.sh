#!/bin/sh
# df-archive-guard background loop (PLAN.md §16.5, rev 3.4 V2).
# Every DF_GUARD_INTERVAL seconds: refresh the heartbeat, and while logall_json=yes,
# enforce marker expiry and the archive soft stop. On a trip it writes the emergency-stop
# signal FIRST, then disables archiving and restarts (crash-safe order, see guardlib.sh) —
# then the HOST controller performs the campaign-stop duties (export, manifest, marker
# cleanup, report).
set -u

GUARD_DIR="$(dirname "$0")"
. "$GUARD_DIR/guardlib.sh"
INTERVAL="${DF_GUARD_INTERVAL:-60}"

while true; do
  write_heartbeat
  if logall_is_on; then
    if ! marker_valid; then
      echo "df-archive-guard: marker missing/expired while logging -> emergency off"
      guard_emergency "marker_missing_or_expired"
    elif archive_over_soft_stop; then
      echo "df-archive-guard: archive soft stop reached -> emergency off"
      guard_emergency "size_soft_stop"
    fi
  fi
  sleep "$INTERVAL"
done
