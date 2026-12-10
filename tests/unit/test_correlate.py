"""Unit tests for the evidence-chain correlation (PLAN §16.1-16.2)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "metrics"))

import correlate as C  # noqa: E402


def sysmon_event(cmdline="x", image="C:\\Windows\\powershell.exe", decoder="windows_eventchannel"):
    return {
        "decoder": {"name": decoder},
        "data": {"win": {"eventdata": {"commandLine": cmdline, "image": image}}},
    }


W01_SPEC = {
    "rule_ids": [110000],
    "expected_decoder": "windows_eventchannel",
    "required_fields": ["win.eventdata.image", "win.eventdata.commandLine"],
    "marker_location": "win.eventdata.commandLine",
    "association": "marker",
    "replayable": False,
}

W11_SPEC = {
    "rule_ids": [110100, 110101],
    "expected_decoder": "windows_eventchannel",
    "required_fields": ["win.system.eventID", "win.eventdata.targetUserName"],
    "marker_location": "none",
    "association": "window_attributes",
    "attributes": {"win.eventdata.targetUserName": "dftest", "win.system.eventID": "4625"},
    "replayable": False,
}


class AssociationTests(unittest.TestCase):
    def test_marker_unique(self):
        evs = [sysmon_event("enc DF-R1 payload"), sysmon_event("unrelated")]
        cand, amb = C.associate(evs, W01_SPEC, "DF-R1")
        self.assertIsNotNone(cand)
        self.assertFalse(amb)

    def test_marker_zero(self):
        cand, amb = C.associate([sysmon_event("nope")], W01_SPEC, "DF-R1")
        self.assertIsNone(cand)
        self.assertFalse(amb)

    def test_marker_multiple_same_run_is_not_ambiguous(self):
        # The per-run marker is globally unique, so multiple records carrying it (auditd
        # emits several per action) are ONE logical hit, not ambiguous. Earliest wins.
        evs = [
            dict(sysmon_event("DF-R1 a"), timestamp="2026-12-10T09:00:05Z"),
            dict(sysmon_event("DF-R1 b"), timestamp="2026-12-10T09:00:02Z"),
        ]
        cand, amb = C.associate(evs, W01_SPEC, "DF-R1")
        self.assertFalse(amb)
        self.assertEqual(C._get(cand, "win.eventdata.commandLine"), "DF-R1 b")  # earliest

    def test_window_attributes_ambiguous(self):
        # Weak association: non-unique attributes with >=2 candidates IS ambiguous.
        a = {
            "data": {
                "win": {"system": {"eventID": "4625"}, "eventdata": {"targetUserName": "dftest"}}
            }
        }
        cand, amb = C.associate([a, dict(a)], W11_SPEC, "DF-R9")
        self.assertIsNone(cand)
        self.assertTrue(amb)

    def test_window_attributes_match(self):
        a = {
            "data": {
                "win": {"system": {"eventID": "4625"}, "eventdata": {"targetUserName": "dftest"}}
            }
        }
        cand, amb = C.associate([a], W11_SPEC, "DF-R9")
        self.assertIsNotNone(cand)
        self.assertFalse(amb)

    def test_window_attributes_miss(self):
        a = {
            "data": {
                "win": {"system": {"eventID": "4624"}, "eventdata": {"targetUserName": "dftest"}}
            }
        }
        cand, _ = C.associate([a], W11_SPEC, "DF-R9")
        self.assertIsNone(cand)


class StageTests(unittest.TestCase):
    def test_decoding_ok(self):
        ev = sysmon_event("DF-R1 enc")
        self.assertEqual(C.decoding_stage(ev, W01_SPEC), "decoded")

    def test_decoding_wrong_decoder(self):
        ev = sysmon_event("DF-R1", decoder="json")
        self.assertEqual(C.decoding_stage(ev, W01_SPEC), "not_decoded")

    def test_decoding_missing_field(self):
        ev = {
            "decoder": {"name": "windows_eventchannel"},
            "data": {"win": {"eventdata": {"image": "x"}}},
        }
        self.assertEqual(C.decoding_stage(ev, W01_SPEC), "not_decoded")

    def test_detection_alerted(self):
        alert = {
            "rule": {"id": "110000"},
            "data": {"win": {"eventdata": {"commandLine": "DF-R1 enc"}}},
        }
        d, cand = C.detection_stage([alert], W01_SPEC, "DF-R1")
        self.assertEqual(d, "alerted")
        self.assertIsNotNone(cand)

    def test_detection_wrong_rule_ignored(self):
        alert = {
            "rule": {"id": "92057"},
            "data": {"win": {"eventdata": {"commandLine": "DF-R1 enc"}}},
        }
        d, _ = C.detection_stage([alert], W01_SPEC, "DF-R1")
        self.assertEqual(d, "not_alerted")


class ClassifyTests(unittest.TestCase):
    def test_detected(self):
        self.assertEqual(
            C.classify("success", "ingested", "decoded", "not_replayable", "alerted"), C.DETECTED
        )

    def test_collection_gap(self):
        self.assertEqual(
            C.classify("success", "not_ingested", "not_decoded", "not_replayable", "not_alerted"),
            C.COLLECTION_GAP,
        )

    def test_decoding_gap(self):
        self.assertEqual(
            C.classify("success", "ingested", "not_decoded", "not_replayable", "not_alerted"),
            C.DECODING_GAP,
        )

    def test_logic_gap(self):
        self.assertEqual(
            C.classify("success", "ingested", "decoded", "rule_no_match", "not_alerted"),
            C.LOGIC_GAP,
        )

    def test_runtime_gap(self):
        self.assertEqual(
            C.classify("success", "ingested", "decoded", "rule_matches", "not_alerted"),
            C.RUNTIME_GAP,
        )

    def test_unattributed_not_replayable(self):
        self.assertEqual(
            C.classify("success", "ingested", "decoded", "not_replayable", "not_alerted"),
            C.UNATTRIBUTED,
        )

    def test_unverifiable_ambiguous(self):
        self.assertEqual(
            C.classify("success", "ambiguous", "not_decoded", "not_replayable", "not_alerted"),
            C.UNVERIFIABLE,
        )

    def test_not_classified_when_execution_failed(self):
        self.assertEqual(
            C.classify("failed", "ingested", "decoded", "rule_matches", "not_alerted"),
            C.NOT_CLASSIFIED,
        )


class EvidenceChainTests(unittest.TestCase):
    def _run(self, **kw):
        base = {
            "run_id": "R1",
            "df_id": "W01",
            "E": "success",
            "scenario_class": "threat_simulation",
            "technique_objective_declared": True,
            "technique_objective_verified": True,
            "start_utc": "2026-12-10T09:38:18Z",
            "marker": "DF-R1",
        }
        base.update(kw)
        return base

    def test_windows_alerted_is_detected_not_replayable(self):
        arch = [sysmon_event("DF-R1 enc")]
        alert = {
            "rule": {"id": "110000"},
            "timestamp": "2026-12-10T09:38:20Z",
            "data": {"win": {"eventdata": {"commandLine": "DF-R1 enc"}}},
        }
        res = C.evidence_chain(self._run(), arch, [alert], W01_SPEC)
        self.assertEqual(res.R, "not_replayable")  # G1: Windows not replayable
        self.assertEqual(res.D, "alerted")
        self.assertEqual(res.gap_class, C.DETECTED)
        self.assertEqual(res.latency_s, 2.0)
        self.assertEqual(res.matched_rule_id, "110000")

    def test_not_ingested_is_collection_gap(self):
        res = C.evidence_chain(self._run(), [], [], W01_SPEC)
        self.assertEqual(res.I, "not_ingested")
        self.assertEqual(res.gap_class, C.COLLECTION_GAP)

    def test_clock_offset_excludes_latency(self):
        arch = [sysmon_event("DF-R1 enc")]
        alert = {
            "rule": {"id": "110000"},
            "timestamp": "2026-12-10T09:38:25Z",
            "data": {"win": {"eventdata": {"commandLine": "DF-R1 enc"}}},
        }
        res = C.evidence_chain(self._run(clock_offset_s=5), arch, [alert], W01_SPEC)
        self.assertIsNone(res.latency_s)
        self.assertTrue(res.latency_excluded)

    def test_linux_replayable_uses_supplied_r(self):
        spec = {
            "rule_ids": [110130],
            "expected_decoder": "auditd",
            "required_fields": ["audit.key"],
            "marker_location": "full_log",
            "association": "marker",
            "replayable": True,
        }
        arch = [
            {
                "decoder": {"name": "auditd"},
                "full_log": "... key df_cron DF-R1 ...",
                "data": {"audit": {"key": "df_cron"}},
            }
        ]
        run = self._run(df_id="L01", marker="DF-R1")
        res = C.evidence_chain(run, arch, [], spec, replay_r="rule_matches")
        self.assertEqual(res.R, "rule_matches")
        self.assertEqual(res.gap_class, C.RUNTIME_GAP)  # matched but not alerted

    def test_ts_parser_handles_wazuh_offset(self):
        self.assertIsNotNone(C._parse_ts("2026-12-10T09:38:18.728+0530"))

    def test_window_excludes_out_of_window_event(self):
        # A matching event 10 min after the run start is not this run's (HT-11 windowing).
        spec = dict(W01_SPEC, ingestion_window_s=60, detection_window_s=120)
        arch = [dict(sysmon_event("DF-R1 enc"), timestamp="2026-12-10T09:48:30Z")]
        res = C.evidence_chain(self._run(), arch, [], spec)
        self.assertEqual(res.I, "not_ingested")

    def test_window_includes_in_window_event(self):
        spec = dict(W01_SPEC, ingestion_window_s=60)
        arch = [dict(sysmon_event("DF-R1 enc"), timestamp="2026-12-10T09:38:40Z")]
        res = C.evidence_chain(self._run(), arch, [], spec)
        self.assertEqual(res.I, "ingested")

    def test_marker_token_overrides_run_id(self):
        # W01: the plaintext run_id is absent from telemetry; the base64 marker_token is
        # the only per-run token on the command line, so correlate must search for it.
        arch = [sysmon_event("ZgBvAG8AYgBhAHIA==")]
        run = self._run(run_id="R1", marker_token="ZgBvAG8AYgBhAHIA==")
        res = C.evidence_chain(run, arch, [], W01_SPEC)
        self.assertEqual(res.I, "ingested")
        # Without the token, the bare run_id "R1" is not in the base64 -> not ingested.
        res2 = C.evidence_chain(self._run(run_id="R1"), arch, [], W01_SPEC)
        self.assertEqual(res2.I, "not_ingested")


if __name__ == "__main__":
    unittest.main()
