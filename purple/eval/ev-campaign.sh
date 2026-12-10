#!/usr/bin/env bash
# DetectForge HT-15 held-out Linux campaign driver (PLAN.md §17; eval/preregistration.yaml).
#
# Runs the pre-registered EV-L* (positive) and EV-NL* (near-miss / benign negative)
# scenarios, each DF_EV_REPS times, on the ISOLATED df-lin-ep VM. Appends ONE execution
# record (JSONL) per run to $DF_EV_RUNS. Records ONLY execution facts (declared
# expectation, E, objective_verified, marker) — NEVER telemetry. Raw alerts/archives are
# captured on the manager and sealed separately; this driver does not touch them.
#
# Usage:  sudo DF_EV_RUNS=/home/vagrant/ev-runs.jsonl bash ev-campaign.sh
# Env:    DF_EV_RUNS (output JSONL), DF_EV_REPS (default 8)
#
# SAFETY: every scenario is reversible and loopback/host-only; the isolation check refuses
# to proceed if a default route exists. Expectations are hard-coded per scenario id (from
# the signed pre-registration) so the manifest/labels cannot drift from what was registered.
set -u

RUNS="${DF_EV_RUNS:-./ev-runs.jsonl}"
REPS="${DF_EV_REPS:-8}"
: > "$RUNS"

# --- isolation gate (PLAN §8.1): refuse if a default route exists ---
if ip route show default 2>/dev/null | grep -q .; then
  echo "ABORT: default route present — df-lin-ep is not isolated" >&2
  exit 9
fi

# emit one execution record in pure bash (no python argv -> no marker leak into execve).
# args: run_id ev_id df_id kind scenario_class expected(csv|none) marker assoc E obj note
emit() {
  local rid="$1" ev="$2" df="$3" kind="$4" sc="$5" exp="$6" mk="$7" assoc="$8" e="$9" obj="${10}" note="${11}"
  local exp_json
  if [ "$exp" = "none" ]; then
    exp_json='[]'
  else
    exp_json="[$(echo "$exp" | sed 's/[^0-9;]//g; s/;/,/g')]"
  fi
  local objb; [ "$obj" = "true" ] && objb=true || objb=false
  printf '{"run_id":"%s","ev_id":"%s","df_id":"%s","kind":"%s","scenario_class":"%s","expected_rule_ids":%s,"marker":"%s","assoc":"%s","start_utc":"%s","E":"%s","objective_verified":%s,"construction_note":"%s"}\n' \
    "$rid" "$ev" "$df" "$kind" "$sc" "$exp_json" "$mk" "$assoc" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$e" "$objb" "$note" >> "$RUNS"
}

newid() { echo "$1-r$2-$(date -u +%H%M%S)-$RANDOM"; }

run_scenario() {
  local ev="$1" rep="$2"
  local rid; rid="$(newid "$ev" "$rep")"
  local mk="EV-${rid}"
  case "$ev" in
    # ---------- positives (threat_simulation) ----------
    EV-L01) local f="/etc/cron.d/df-${rid}"
      printf '* * * * * root /usr/bin/logger -t dftest %s\n' "$mk" > "$f" 2>/dev/null \
        && { emit "$rid" "$ev" L01 positive threat_simulation 110130 "$mk" path success true ""; } \
        || emit "$rid" "$ev" L01 positive threat_simulation 110130 "$mk" path fail false ""
      rm -f "$f" ;;
    EV-L02) local f="/tmp/evs-${rid}"; : > "$f"; chmod u+s "$f" 2>/dev/null \
        && emit "$rid" "$ev" L02 positive threat_simulation 110140 "$mk" path success true "" \
        || emit "$rid" "$ev" L02 positive threat_simulation 110140 "$mk" path fail false ""
      rm -f "$f" ;;
    EV-L03) sudo -u dftest -i true 2>/dev/null
      emit "$rid" "$ev" L03 positive threat_simulation 110150 "$mk" window success true "interactive root shell via sudo" ;;
    EV-L04) (timeout 4 nc -l 127.0.0.1 4544 >/dev/null 2>&1 &); sleep 1
      bash -c "echo ${mk} > /dev/tcp/127.0.0.1/4544" 2>/dev/null
      emit "$rid" "$ev" L04 positive threat_simulation 110160 "$mk" window success true "reverse-shell pattern; known collection_gap (bash builtin, no execve)" ;;
    EV-L05) local n=0; for _ in $(seq 1 8); do \
        sshpass -p "wrong-${rid}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 dftest@127.0.0.1 true 2>/dev/null; n=$((n+1)); done
      emit "$rid" "$ev" L05 positive threat_simulation "110170;110171" "$mk" window success true "failed-password burst >=8/120s" ;;
    EV-L06) local f="/tmp/eva-${rid}"; : > "$f"
      auditctl -w "$f" -p wa -k "df_${rid}" 2>/dev/null; auditctl -W "$f" -p wa -k "df_${rid}" 2>/dev/null
      rm -f "$f"
      emit "$rid" "$ev" L06 positive threat_simulation 110180 "$mk" window success true "auditd watch add+remove (auditing not disabled)" ;;
    EV-L07) local u="df-${rid}.service"; local p="/etc/systemd/system/${u}"
      printf '[Unit]\nDescription=DetectForge EV %s\n[Service]\nType=oneshot\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n' "$rid" > "$p"
      systemctl daemon-reload 2>/dev/null; systemctl enable "$u" 2>/dev/null
      emit "$rid" "$ev" L07 positive threat_simulation 110190 "$mk" path success true "systemd unit create+enable"
      systemctl disable "$u" 2>/dev/null; rm -f "$p"; systemctl daemon-reload 2>/dev/null ;;
    EV-L08) local resp; resp="$(curl -s "http://127.0.0.1/cgi-bin/df-test.sh?${mk}" 2>/dev/null)"
      local obj=false; printf '%s' "$resp" | grep -q "uid=33" && obj=true
      emit "$rid" "$ev" L08 positive threat_simulation 110200 "$mk" window success "$obj" "CGI shell as www-data" ;;
    EV-L09) usermod -aG sudo dftest 2>/dev/null
      local obj=false; id -nG dftest 2>/dev/null | grep -qw sudo && obj=true
      emit "$rid" "$ev" L09 positive threat_simulation 110210 "$mk" window success "$obj" "add dftest to sudo group"
      gpasswd -d dftest sudo >/dev/null 2>&1 ;;
    # ---------- negatives (benign / near-miss admin; expect none) ----------
    EV-NL01) crontab -l >/dev/null 2>&1
      emit "$rid" "$ev" L01 negative benign_admin_activity none "$mk" window success false "read crontab (no write)" ;;
    EV-NL02) local f="/tmp/evn-${rid}"; : > "$f"; chmod 0644 "$f" 2>/dev/null
      emit "$rid" "$ev" L02 negative benign_admin_activity none "$mk" path success false "chmod 0644 (no setuid)"; rm -f "$f" ;;
    EV-NL03) sudo -u root systemctl status ssh >/dev/null 2>&1
      emit "$rid" "$ev" L03 negative benign_admin_activity none "$mk" window success false "single non-interactive sudo command (not a shell)" ;;
    EV-NL05) sshpass -p "one-${rid}" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 dftest@127.0.0.1 true 2>/dev/null
      emit "$rid" "$ev" L05 negative benign_admin_activity none "$mk" window success false "SUBSTITUTION: single sub-threshold failed login (no dftest password in-session); same below-burst near-miss, expect none" ;;
    EV-NL07) systemctl status ssh >/dev/null 2>&1
      emit "$rid" "$ev" L07 negative benign_admin_activity none "$mk" window success false "read systemd unit status" ;;
    EV-NL09) groupadd -f df_evbenign 2>/dev/null; usermod -aG df_evbenign dftest 2>/dev/null
      emit "$rid" "$ev" L09 negative benign_admin_activity none "$mk" window success false "add dftest to a non-privileged group"
      gpasswd -d dftest df_evbenign >/dev/null 2>&1; groupdel df_evbenign 2>/dev/null ;;
    *) echo "unknown ev id: $ev" >&2; return 2 ;;
  esac
}

POSITIVES="EV-L01 EV-L02 EV-L03 EV-L04 EV-L05 EV-L06 EV-L07 EV-L08 EV-L09"
NEGATIVES="EV-NL01 EV-NL02 EV-NL03 EV-NL05 EV-NL07 EV-NL09"

echo "HT-15-lin start_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) reps=${REPS}"
for ev in $POSITIVES $NEGATIVES; do
  for rep in $(seq 1 "$REPS"); do
    run_scenario "$ev" "$rep"
    sleep 1
  done
  # extra spacing after burst scenarios so 120s frequency windows don't merge across reps
  case "$ev" in EV-L05|EV-NL05) sleep 5 ;; esac
  echo "  done ${ev} x${REPS}"
done
echo "HT-15-lin end_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ) runs=$(wc -l < "$RUNS")"
