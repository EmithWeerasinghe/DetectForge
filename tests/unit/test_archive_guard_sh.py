"""Shell-level tests for df-archive-guard ordering (PLAN.md §16.5, rev 3.4a Part 1).

The emergency stop must persist emergency-stop.json BEFORE it disables logall_json and
restarts the manager, so a container restart during a size_soft_stop trip cannot race a
still-valid campaign.active marker back into a logging state at entrypoint boot.

We source the real guardlib.sh under POSIX sh and override the two later steps
(set_logall_off, restart_manager) to record whether the signal file already exists at the
moment they run. Correct ordering => both observe the signal present.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
GUARDLIB = REAL_ROOT / "infra" / "docker" / "df-archive-guard" / "guardlib.sh"
SH = shutil.which("sh") or shutil.which("bash")


@unittest.skipUnless(SH, "POSIX sh/bash not available on PATH")
class GuardEmergencyOrderTests(unittest.TestCase):
    def _run_emergency(self, reason: str) -> tuple[Path, str]:
        tmp = Path(tempfile.mkdtemp())
        state = tmp / "df-state"
        state.mkdir()
        conf = tmp / "ossec.conf"
        conf.write_text("<ossec_config><logall_json>yes</logall_json></ossec_config>\n")
        marker = state / "campaign.active"
        marker.write_text('{"campaign_id": "c-1", "expiry_epoch": 9999999999}\n')
        order = tmp / "order.log"
        # Override the two post-signal steps to record ordering, then call the REAL
        # guard_emergency. set_logall_off still flips the tag so we can assert the
        # final state, but it first records whether the signal already exists.
        script = f"""
set -u
export OSSEC_CONF="{conf.as_posix()}"
export DF_MARKER="{marker.as_posix()}"
export DF_SIGNAL="{(state / "emergency-stop.json").as_posix()}"
export DF_HEARTBEAT="{(state / "guard.heartbeat").as_posix()}"
export ARCHIVE_DIR="{(tmp / "archives").as_posix()}"
. "{GUARDLIB.as_posix()}"

ORDER="{order.as_posix()}"
: > "$ORDER"

# Shadow restart_manager (no real wazuh-control here) and record signal presence.
restart_manager() {{
  if [ -f "$DF_SIGNAL" ]; then echo "restart:signal_present" >> "$ORDER";
  else echo "restart:RACE_no_signal" >> "$ORDER"; fi
}}

# Shadow set_logall_off: record signal presence on entry, then do the real tag flip.
set_logall_off() {{
  if [ -f "$DF_SIGNAL" ]; then echo "logall_off:signal_present" >> "$ORDER";
  else echo "logall_off:RACE_no_signal" >> "$ORDER"; fi
  sed -i 's|<logall_json>yes</logall_json>|<logall_json>no</logall_json>|g' "$OSSEC_CONF"
}}

guard_emergency "{reason}"
echo "signal_written:$([ -f "$DF_SIGNAL" ] && echo yes || echo no)" >> "$ORDER"
"""
        res = subprocess.run([SH, "-c", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr)
        return conf, order.read_text()

    def test_signal_persisted_before_logall_off_and_restart(self):
        conf, log = self._run_emergency("size_soft_stop")
        lines = [ln for ln in log.splitlines() if ln]
        # Neither later step may run before the signal exists.
        self.assertNotIn("logall_off:RACE_no_signal", lines, log)
        self.assertNotIn("restart:RACE_no_signal", lines, log)
        self.assertIn("logall_off:signal_present", lines, log)
        self.assertIn("restart:signal_present", lines, log)
        self.assertIn("signal_written:yes", lines, log)
        # And archiving ended up disabled.
        self.assertIn("<logall_json>no</logall_json>", conf.read_text())


if __name__ == "__main__":
    unittest.main()
