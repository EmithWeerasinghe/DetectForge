#!/bin/sh
# df-archive-guard shared functions (PLAN.md §16.5, rev 3.4 V2).
# CONTAINER-LOCAL ACTIONS ONLY: disable logall_json, restart the manager, write the
# emergency-stop signal, write the heartbeat. It NEVER runs a host Make target, exports
# evidence, deletes markers or writes reports — those are the host controller's duties.
#
# POSIX sh (BusyBox/dash compatible). No jq.

OSSEC_CONF="${OSSEC_CONF:-/var/ossec/etc/ossec.conf}"
ARCHIVE_DIR="${ARCHIVE_DIR:-/var/ossec/logs/archives}"
DF_MARKER="${DF_MARKER:-/df-state/campaign.active}"
DF_SIGNAL="${DF_SIGNAL:-/df-state/emergency-stop.json}"
DF_HEARTBEAT="${DF_HEARTBEAT:-/df-state/guard.heartbeat}"
DF_ARCHIVE_SOFT_STOP_BYTES="${DF_ARCHIVE_SOFT_STOP_BYTES:-2147483648}"

now_epoch() { date -u +%s; }

write_heartbeat() {
  mkdir -p "$(dirname "$DF_HEARTBEAT")" 2>/dev/null || true
  now_epoch > "$DF_HEARTBEAT"
}

# Marker is JSON written by the host controller; it carries "expiry_epoch": <n>.
marker_valid() {
  [ -f "$DF_MARKER" ] || return 1
  exp=$(grep -o '"expiry_epoch"[ ]*:[ ]*[0-9]*' "$DF_MARKER" 2>/dev/null | grep -o '[0-9]*$')
  [ -n "$exp" ] || return 1
  [ "$(now_epoch)" -lt "$exp" ]
}

signal_present() { [ -f "$DF_SIGNAL" ]; }

logall_is_on() { grep -q '<logall_json>yes</logall_json>' "$OSSEC_CONF" 2>/dev/null; }

set_logall_off() {
  # Replace an existing yes; if the tag is absent entirely, the manager template
  # already ships it as 'no', so nothing to do.
  if grep -q '<logall_json>yes</logall_json>' "$OSSEC_CONF" 2>/dev/null; then
    sed -i 's|<logall_json>yes</logall_json>|<logall_json>no</logall_json>|g' "$OSSEC_CONF"
  fi
}

archive_bytes() {
  [ -d "$ARCHIVE_DIR" ] || { echo 0; return; }
  du -s -k "$ARCHIVE_DIR" 2>/dev/null | awk '{print $1 * 1024}'
}

archive_over_soft_stop() {
  b=$(archive_bytes)
  [ "${b:-0}" -ge "$DF_ARCHIVE_SOFT_STOP_BYTES" ]
}

restart_manager() { /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true; }

write_signal() {
  reason="$1"
  mkdir -p "$(dirname "$DF_SIGNAL")" 2>/dev/null || true
  cid=$(grep -o '"campaign_id"[ ]*:[ ]*"[^"]*"' "$DF_MARKER" 2>/dev/null | sed 's/.*"\([^"]*\)"$/\1/')
  cat > "$DF_SIGNAL" <<EOF
{
  "campaign_id": "${cid:-unknown}",
  "reason": "${reason}",
  "utc_epoch": $(now_epoch),
  "archive_bytes": $(archive_bytes)
}
EOF
}

# Emergency stop. Order matters for crash-safety: persist emergency-stop.json FIRST, then
# disable archiving and restart. During a size_soft_stop trip the campaign.active marker is
# still valid (the soft stop is unrelated to expiry), so the entrypoint only forces
# logall_json=no when it sees an unacknowledged signal. Writing the signal before the
# off+restart guarantees that a container restart at ANY point after this call boots with
# the signal present and archiving off — it can never race a still-valid marker back into a
# logging state. The host controller acts on the signal (export, manifest, cleanup, report).
guard_emergency() {
  write_signal "$1"
  set_logall_off
  restart_manager
}
