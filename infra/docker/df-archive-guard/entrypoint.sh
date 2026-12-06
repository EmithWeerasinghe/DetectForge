#!/bin/sh
# df-archive-guard entrypoint wrapper (PLAN.md §16.5, rev 3.4 V2).
# Runs the guard's start-time decision, launches the 60 s loop, then execs the image's
# real entrypoint. WAZUH_ENTRYPOINT is confirmed against the pulled image at HT-01
# (docker inspect --format '{{json .Config.Entrypoint}}'); default /init is a placeholder.
set -eu

GUARD_DIR="$(dirname "$0")"
. "$GUARD_DIR/guardlib.sh"

# Start-time decision: logall_json=no unless a valid, unexpired marker exists AND there
# is no unacknowledged emergency-stop signal. Covers every container start (stack-up,
# Docker restart policy, host reboot, crash recovery).
if marker_valid && ! signal_present; then
  echo "df-archive-guard: valid marker, no unacked signal -> leaving logall_json as set"
else
  set_logall_off
  echo "df-archive-guard: no valid marker or unacked signal -> logall_json=no"
fi

write_heartbeat
# Background loop (heartbeat + soft-stop/expiry enforcement).
"$GUARD_DIR/loop.sh" &

echo "df-archive-guard: handing off to WAZUH_ENTRYPOINT=${WAZUH_ENTRYPOINT:-/init}"
exec ${WAZUH_ENTRYPOINT:-/init}
