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

    def test_w01_image_and_eventid(self):
        xml = emit_rule(self._compile("windows/W01-encoded-powershell.yml"))
        self.assertIn('name="win.eventdata.image"', xml)
        self.assertIn("powershell", xml)
        self.assertIn('name="win.system.eventID" type="pcre2">(?i)^1$', xml)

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
