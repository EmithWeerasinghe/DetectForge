#!/bin/sh
# df-archive-guard entrypoint wrapper (PLAN.md §16.5, rev 3.4 V2).
# Runs the guard's start-time decision, launches the 60 s loop, then execs the image's
# real entrypoint. WAZUH_ENTRYPOINT is confirmed against the pulled image at HT-01
# (docker inspect --format '{{json .Config.Entrypoint}}'); default /init is a placeholder.
set -eu

GUARD_DIR="$(dirname "$0")"
. "$GUARD_DIR/guardlib.sh"

# Enrollment hardening (PLAN §8.1: "No open enrollment"). The image ships
# <use_password>no</use_password>; with authd.pass mounted we require a password so a
# 1515 enrollment without it is rejected (SEC-1 test 4). Idempotent; distinct from the
# guard's emergency scope. authd.pass is provided from WAZUH_AUTHD_PASS at stack-up.
AUTHD_PASS_FILE="${AUTHD_PASS_FILE:-/var/ossec/etc/authd.pass}"
if [ -s "$AUTHD_PASS_FILE" ] && grep -q '<use_password>no</use_password>' "$OSSEC_CONF" 2>/dev/null; then
  sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|g' "$OSSEC_CONF"
  echo "df-archive-guard: enabled authd use_password=yes (enrollment password required)"
fi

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
