"""Compiler unit, golden and determinism tests (PLAN.md §5, §12, §13.5).

Runnable under pytest and plain unittest. The golden fixture
tests/golden/detectforge_rules.xml locks the emitted XML; regenerate it with
`python -m detectforge.compile` and copy build/wazuh/detectforge_rules.xml over it
when a rule legitimately changes (reviewed in the diff).
"""

from __future__ import annotations

import sys
import unittest
import xml.dom.minidom as minidom
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.compile.compiler import (  # noqa: E402
    SIGMA_DIR,
    compile_all,
    compile_rule,
    emit_rule,
)

GOLDEN = REAL_ROOT / "tests" / "golden" / "detectforge_rules.xml"


class CompileAllTests(unittest.TestCase):
    def setUp(self):
        self.xml = compile_all()

    def test_deterministic(self):
        self.assertEqual(self.xml, compile_all())

    def test_well_formed_xml(self):
        # Strip the leading comment; the <group> is the single root element.
        root = self.xml.split("-->", 1)[1]
        minidom.parseString(root)  # raises on malformed XML

    def test_all_22_rules_present(self):
        paths = sorted(SIGMA_DIR.rglob("*.yml"))
        self.assertEqual(len(paths), 22)
        for df in [f"W{n:02d}" for n in range(1, 14)] + [f"L{n:02d}" for n in range(1, 10)]:
            self.assertIn(f"detectforge,{df},", self.xml, f"{df} missing from output")

    def test_rule_count_with_siblings(self):
        # 22 base + 6 extra (W08, W09, W13, L06 siblings; W11, L05 frequency) = 28.
        self.assertEqual(self.xml.count("<rule id="), 28)

    def test_ids_in_block_and_unique(self):
        import re

        ids = [int(m) for m in re.findall(r'<rule id="(\d+)"', self.xml)]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule ids")
        for rid in ids:
            self.assertTrue(110000 <= rid <= 110299, f"id {rid} outside DetectForge block")

    def test_matches_golden(self):
        self.assertEqual(
            self.xml,
            GOLDEN.read_text("utf-8"),
            "output drifted from the golden fixture; regenerate it if the change is intended",
        )


class SpecificEmissionTests(unittest.TestCase):
    def _compile(self, name: str):
        return compile_rule(SIGMA_DIR / name)

    def test_w01_anchor_image_and_level(self):
        # G1 (2026-12-10): W01 is anchored under the built-in Sysmon EID1 base group via
        # <if_group>sysmon_event1</if_group> (the base guarantees the Sysmon channel + EID1,
        # so no explicit eventID/channel match is emitted) and bumped to level 13 to win the
        # one-alert-per-event contest against built-in 92057. Literal backslashes in the
        # win.eventdata.image pcre2 are emitted as \x5c (analysisd rejects \\ on that field
        # under a child anchor); verified firing live on df-win-ep.
        xml = emit_rule(self._compile("windows/W01-encoded-powershell.yml"))
        self.assertIn('<rule id="110000" level="13">', xml)
        self.assertIn("<if_group>sysmon_event1</if_group>", xml)
        self.assertIn('name="win.eventdata.image"', xml)
        # HT-11: literal backslash -> \x5c+ (one or more), matching the eventchannel
        # decoder's DOUBLED backslashes mid-string as well as end-anchored.
        self.assertIn(r"\x5c+powershell\.exe", xml)
        self.assertNotIn(r"\\powershell", xml)  # backslash escaped as \x5c+, not \\
        self.assertNotIn('name="win.system.eventID"', xml)  # guaranteed by the base group

    def test_w11_correlation_sibling(self):
        cr = self._compile("windows/W11-failed-logon-burst.yml")
        xml = emit_rule(cr)
        # frequency/timeframe are rule ATTRIBUTES (analysisd rejects them as children).
        self.assertIn('<rule id="110101" level="8" frequency="8" timeframe="120">', xml)
        self.assertIn("<same_field>win.eventdata.targetUserName</same_field>", xml)
        self.assertIn("<if_matched_sid>110100</if_matched_sid>", xml)
        # Base selection is level 2: quiet (below the default alert-log threshold 3)
        # but non-zero so Wazuh still counts it for the frequency sibling (G3 finding).
        self.assertIn('<rule id="110100" level="2">', xml)

    def test_w08_two_sibling_rules(self):
        cr = self._compile("windows/W08-event-log-cleared.yml")
        self.assertEqual(len(cr.terms), 2)
        xml = emit_rule(cr)
        self.assertIn('<rule id="110070"', xml)
        self.assertIn('<rule id="110071"', xml)

    def test_w08_per_term_anchors_by_eventid(self):
        # HT-11: each provider sibling anchors under its own built-in, keyed by EventID.
        xml = emit_rule(self._compile("windows/W08-event-log-cleared.yml"))
        # 1102 (Security log clear) -> 60117; 104 (System log clear) -> 63104.
        sec = xml[xml.index('id="110070"') : xml.index('id="110071"')]
        sysm = xml[xml.index('id="110071"') :]
        self.assertIn("<if_sid>60117</if_sid>", sec)
        self.assertIn(r"(?i)^1102$", sec)
        self.assertIn("<if_sid>63104</if_sid>", sysm)
        self.assertIn(r"(?i)^104$", sysm)

    def test_w13_per_term_anchors_mixed_group_and_sid(self):
        # HT-11: EID1 (sc.exe) rides sysmon_event1; 7045 sits under if_sid 61138.
        xml = emit_rule(self._compile("windows/W13-service-created-sc.yml"))
        sc = xml[xml.index('id="110120"') : xml.index('id="110121"')]
        svc = xml[xml.index('id="110121"') :]
        self.assertIn("<if_group>sysmon_event1</if_group>", sc)
        self.assertIn("<if_sid>61138</if_sid>", svc)

    def test_wazuh_anchor_and_anchors_mutually_exclusive(self):
        from detectforge.compile.compiler import MetadataError, _validate_metadata

        meta = {
            "df_id": "W99",
            "wazuh_rule_id": 110999,
            "attack": {"scored": "T1070.001"},
            "validation": "lab",
            "mapping_confidence": "observed",
            "wazuh_anchor": {"if_sid": "100"},
            "wazuh_anchors": {"by_event_id": {"104": {"if_sid": "63104"}}},
        }
        doc = {
            "title": "x",
            "id": "1",
            "status": "test",
            "level": "high",
            "logsource": {},
            "detection": {},
        }
        with self.assertRaises(MetadataError):
            _validate_metadata("W99", doc, meta)

    def test_l04_fulllog_pcre2(self):
        xml = emit_rule(self._compile("linux/L04-reverse-shell-pattern.yml"))
        # Full-log PCRE2 match is <match type="pcre2">, not a bare <pcre2> (analysisd).
        self.assertIn('<match type="pcre2">', xml)
        self.assertNotIn("<pcre2>", xml)
        self.assertIn("/dev/", xml)

    def test_contains_all_two_fields(self):
        # W10 regsvr32 uses contains|all -> two ANDed field matchers in one rule.
        xml = emit_rule(self._compile("windows/W10-regsvr32-scriptlet-url.yml"))
        self.assertEqual(xml.count('name="win.eventdata.commandLine"'), 2)

    def test_source_hash_in_info(self):
        xml = emit_rule(self._compile("windows/W07-schtasks-create.yml"))
        self.assertIn("src_sha256:", xml)
        self.assertIn("df_id:W07", xml)


if __name__ == "__main__":
    unittest.main()
