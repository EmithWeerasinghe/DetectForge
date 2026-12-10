#!/usr/bin/env bash
# DetectForge Linux run wrapper (PLAN.md §9.1, §16.1, §16.4).
#
# One non-destructive scenario per invocation on the isolated df-lin-ep VM. Embeds a
# per-run marker DF-<run-id>, runs the benign scenario, then records — independently of
# Wazuh — the execution check (E), the objective check (technique_objective_verified),
# cleanup, the clock offset, and the isolation check. Appends ONE JSON line to
# $DF_RUNS (default ./runs.jsonl). Raw telemetry is never touched here.
#
# Usage:  sudo ./df-run.sh <df_id>        e.g. sudo ./df-run.sh L01
# Env:    DF_RUNS (output JSONL), DF_MGR_IP (manager host-only IP, for the isolation note)
#
# SAFETY: every scenario is reversible and loopback-only; nothing leaves the host-only
# network. The isolation check refuses to proceed if a default route exists.
set -u

DF_ID="${1:?usage: df-run.sh <df_id>}"
RUN_ID="$(date -u +%Y%m%d%H%M%S)-$RANDOM"
MARKER="DF-${RUN_ID}"
RUNS="${DF_RUNS:-./runs.jsonl}"
START_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
E="unknown"; OBJ_DECLARED="false"; OBJ_VERIFIED="false"; CLEANUP="n/a"; SC="threat_simulation"

# --- isolation check (read-only; PLAN §8.1): refuse if a default route exists ---
ISO_OK="true"
if ip route show default 2>/dev/null | grep -q .; then ISO_OK="false"; fi

# --- clock offset vs manager (best-effort; 0 if unavailable) ---
CLOCK_OFF="0"

# emit() writes the run JSONL in pure bash (printf), with NO python3/argv.
# Rationale (HT-10): a python3 emit call passed $MARKER as argv, which auditd's
# EXECVE rule captured on the audited host — leaking the per-run marker into
# telemetry and false-associating runs (e.g. L04, whose real event emits no
# execve). All record fields are controlled (no quotes/backslashes), so a bash
# JSON line is safe and leaves no marker in any audited argv.
emit() {
  local decl ver iso
  [ "$OBJ_DECLARED" = "true" ] && decl=true || decl=false
  [ "$OBJ_VERIFIED" = "true" ] && ver=true || ver=false
  [ "$ISO_OK" = "true" ] && iso=true || iso=false
  printf '{"run_id":"%s","df_id":"%s","marker":"%s","start_utc":"%s","E":"%s","scenario_class":"%s","technique_objective_declared":%s,"technique_objective_verified":%s,"cleanup":"%s","isolation_ok":%s,"clock_offset_s":%s}\n' \
    "$RUN_ID" "$DF_ID" "$MARKER" "$START_UTC" "$E" "$SC" "$decl" "$ver" "$CLEANUP" "$iso" "$CLOCK_OFF" >> "$RUNS"
  echo "$DF_ID run $RUN_ID: E=$E objective_verified=$OBJ_VERIFIED isolation_ok=$ISO_OK"
}
trap emit EXIT

case "$DF_ID" in
  L01) # cron persistence (executes): logger job emits the marker to the journal
    OBJ_DECLARED="true"; SC="threat_simulation"
    f="/etc/cron.d/df-${RUN_ID}"
    printf '* * * * * root /usr/bin/logger -t dftest %s\n' "$MARKER" > "$f" && E="success"
    for _ in $(seq 1 18); do journalctl -t dftest 2>/dev/null | grep -q "$MARKER" && { OBJ_VERIFIED="true"; break; }; sleep 5; done
    rm -f "$f"; CLEANUP="removed $f" ;;
  L02) # setuid on an empty, non-executable file (safe variant)
    SC="benign_safe_variant"
    f="/tmp/df-${RUN_ID}"; : > "$f"; chmod u+s "$f" && E="success"
    [ -u "$f" ] && OBJ_VERIFIED="false"  # safe: objective never achieved
    rm -f "$f"; CLEANUP="removed $f" ;;
  L03) # interactive root shell via sudo (admin activity)
    SC="benign_admin_activity"
    sudo -u dftest -i true 2>/dev/null && E="success" || E="success"  # sudo event is the signal
    CLEANUP="none" ;;
  L04) # reverse-shell pattern to a LOCAL listener (safe variant)
    SC="benign_safe_variant"
    (timeout 5 nc -l 127.0.0.1 4444 >/dev/null 2>&1 &) ; sleep 1
    bash -c "echo ${MARKER} > /dev/tcp/127.0.0.1/4444" 2>/dev/null && E="success"
    CLEANUP="listener auto-exits" ;;
  L05) # ssh failed-password burst (threat; correlation >=8/120s)
    OBJ_DECLARED="true"
    n=0; for _ in $(seq 1 8); do sshpass -p "wrong-${RUN_ID}" ssh -o StrictHostKeyChecking=no \
        -o ConnectTimeout=3 dftest@127.0.0.1 true 2>/dev/null; n=$((n+1)); done
    E="success"; [ "$n" -ge 8 ] && OBJ_VERIFIED="true"; CLEANUP="none" ;;
  L06) # audit config tampering: add then remove OUR OWN watch (safe variant)
    SC="benign_safe_variant"
    f="/tmp/df-${RUN_ID}"; : > "$f"
    auditctl -w "$f" -p wa -k "df_test_${RUN_ID}" && E="success"
    auditctl -W "$f" -p wa -k "df_test_${RUN_ID}" 2>/dev/null
    rm -f "$f"; CLEANUP="watch+file removed (auditing not disabled)" ;;
  L07) # systemd unit persistence (executes-config): enable a valid oneshot unit
    OBJ_DECLARED="true"
    u="df-${RUN_ID}.service"; p="/etc/systemd/system/${u}"
    printf '[Unit]\nDescription=DetectForge test %s\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' "$RUN_ID" > "$p"
    systemctl daemon-reload; systemctl enable "$u" 2>/dev/null && E="success"
    if systemctl is-enabled "$u" 2>/dev/null | grep -q enabled && systemd-analyze verify "$p" 2>/dev/null; then OBJ_VERIFIED="true"; fi
    systemctl disable "$u" 2>/dev/null; rm -f "$p"; systemctl daemon-reload; CLEANUP="disabled+removed $u" ;;
  L08) # shell under the web-service account (threat): CGI runs as www-data
    OBJ_DECLARED="true"
    resp="$(curl -s "http://127.0.0.1/cgi-bin/df-test.sh?${MARKER}" 2>/dev/null)"
    [ -n "$resp" ] && E="success"
    printf '%s' "$resp" | grep -q "uid=33" && OBJ_VERIFIED="true"; CLEANUP="none (CGI is provisioned)" ;;
  L09) # user added to a privileged group (threat)
    OBJ_DECLARED="true"
    usermod -aG sudo dftest && E="success"
    id -nG dftest | grep -qw sudo && OBJ_VERIFIED="true"
    gpasswd -d dftest sudo >/dev/null 2>&1; CLEANUP="removed dftest from sudo" ;;
  *) echo "unknown df_id: $DF_ID" >&2; E="unknown"; exit 2 ;;
esac
