"""Campaign controller tests (PLAN.md §16.5, rev 3.4 V2) with a fake ManagerIO."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.campaign.controller import (  # noqa: E402
    RECOVERED_INCOMPLETE,
    STOPPED_EMERGENCY,
    STOPPED_NORMAL,
    CampaignController,
    has_nonfinal_journal,
)


class FakeIO:
    def __init__(self, *, signal=None, hb_age=0.0, healthy=True, verify=True, export_raises=False):
        self.signal = signal
        self.hb_age = hb_age
        self.healthy = healthy
        self.verify = verify
        self.export_raises = export_raises
        self.calls: list = []

    def read_signal(self):
        return self.signal

    def heartbeat_age_s(self):
        return self.hb_age

    def container_healthy(self):
        return self.healthy

    def set_logall_off(self):
        self.calls.append("logall_off")

    def delete_marker(self):
        self.calls.append("delete_marker")

    def ack_signal(self, name):
        self.calls.append(("ack", name))

    def export_window(self, cid, dest):
        self.calls.append("export")
        if self.export_raises:
            raise RuntimeError("export boom")
        return ["ossec-archive-06.json"]

    def build_and_verify_manifest(self, dest, files):
        self.calls.append("manifest")
        return self.verify

    def prune(self):
        self.calls.append("prune")


class ControllerFixture(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def make(self, io):
        return CampaignController(
            campaign_id="c-1",
            os_name="linux",
            journal_dir=self.tmp / "campaigns" / "c-1",
            evidence_raw_dir=self.tmp / "evraw" / "c-1",
            reports_dir=self.tmp / "reports",
            io=io,
        )


class PollTests(ControllerFixture):
    def test_signal(self):
        c = self.make(FakeIO(signal={"reason": "size_soft_stop"}))
        r = c.poll()
        self.assertEqual(r[0], "emergency-signal")

    def test_stale_heartbeat(self):
        self.assertEqual(self.make(FakeIO(hb_age=999)).poll()[0], "stale-heartbeat")
        self.assertEqual(self.make(FakeIO(hb_age=None)).poll()[0], "stale-heartbeat")

    def test_unhealthy(self):
        self.assertEqual(self.make(FakeIO(healthy=False)).poll()[0], "unhealthy-container")

    def test_all_clear(self):
        self.assertIsNone(self.make(FakeIO()).poll())


class StopRoutineTests(ControllerFixture):
    def test_normal_stop_order_and_state(self):
        io = FakeIO()
        c = self.make(io)
        c.start()
        rep = c.run_stop_routine("manual", emergency=False)
        self.assertEqual(rep.final_state, STOPPED_NORMAL)
        self.assertEqual(io.calls, ["logall_off", "export", "manifest", "delete_marker", "prune"])
        self.assertEqual(c.read_journal()["state"], STOPPED_NORMAL)
        report = json.loads((self.tmp / "reports" / "c-1.json").read_text())
        self.assertTrue(report["runs_usable"])

    def test_emergency_with_signal_acks(self):
        io = FakeIO()
        rep = self.make(io).run_stop_routine(
            "size_soft_stop", emergency=True, signal_name="emergency-stop.json"
        )
        self.assertEqual(rep.final_state, STOPPED_EMERGENCY)
        self.assertTrue(any(isinstance(x, tuple) and x[0] == "ack" for x in io.calls))

    def test_manifest_failure_incomplete(self):
        rep = self.make(FakeIO(verify=False)).run_stop_routine("manual", emergency=False)
        self.assertEqual(rep.final_state, RECOVERED_INCOMPLETE)
        self.assertFalse(rep.ok)

    def test_export_exception_incomplete(self):
        io = FakeIO(export_raises=True)
        rep = self.make(io).run_stop_routine("manual", emergency=False)
        self.assertEqual(rep.final_state, RECOVERED_INCOMPLETE)
        # cleanup still runs after an export failure
        self.assertIn("delete_marker", io.calls)
        self.assertIn("prune", io.calls)


class RecoverTests(ControllerFixture):
    def test_recover_nonfinal_journal(self):
        c = self.make(FakeIO())
        c.start()  # RUNNING
        rep = c.recover()
        self.assertIsNotNone(rep)
        self.assertIn(rep.final_state, (STOPPED_EMERGENCY, RECOVERED_INCOMPLETE))

    def test_no_recover_when_final_and_no_signal(self):
        c = self.make(FakeIO())
        c.start()
        c.run_stop_routine("manual", emergency=False)  # -> final
        self.assertIsNone(c.recover())

    def test_recover_on_unacked_signal_even_if_final(self):
        c = self.make(FakeIO(signal={"reason": "x"}))
        c.start()
        c.run_stop_routine("manual", emergency=False)
        self.assertIsNotNone(c.recover())


class JournalScanTests(ControllerFixture):
    def test_has_nonfinal(self):
        root = self.tmp / "campaigns"
        self.assertFalse(has_nonfinal_journal(root))
        c = self.make(FakeIO())
        c.start()  # writes RUNNING journal under root/c-1
        self.assertTrue(has_nonfinal_journal(root))
        c.run_stop_routine("manual", emergency=False)
        self.assertFalse(has_nonfinal_journal(root))

    def test_unreadable_journal_is_nonfinal(self):
        root = self.tmp / "campaigns"
        (root / "bad").mkdir(parents=True)
        (root / "bad" / "state.json").write_text("{not json", encoding="utf-8")
        self.assertTrue(has_nonfinal_journal(root))


if __name__ == "__main__":
    unittest.main()
