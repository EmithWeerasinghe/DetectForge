"""Fail-closed compiler tests (PLAN.md §12).

Every construct outside the supported subset must raise a CompileError and emit
nothing. Each test builds a minimal Sigma rule, writes it to a temp file, and
asserts the right error is raised during compile or emit.
"""

from __future__ import annotations

import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.compile.compiler import compile_rule, emit_rule  # noqa: E402
from detectforge.compile.errors import (  # noqa: E402
    MetadataError,
    UnknownLogsource,
    UnmappedField,
    UnsupportedSigmaFeature,
)

# A valid DetectForge metadata block for df_id W01 (registry base 110000).
META = textwrap.dedent(
    """\
    level: medium
    detectforge:
        df_id: W01
        wazuh_rule_id: 110000
        attack:
            scored: T1059.001
        mapping_confidence: observed
        validation: lab
    """
)


def _compile_and_emit(body: str, meta: str = META):
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "rule.yml"
        path.write_text(body + meta, encoding="utf-8")
        cr = compile_rule(path)
        return emit_rule(cr)


class FailClosedTests(unittest.TestCase):
    def test_unknown_logsource(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: solaris
                category: bsm
            detection:
                sel:
                    Image|endswith: '\\x'
                condition: sel
            """
        )
        with self.assertRaises(UnknownLogsource):
            _compile_and_emit(body)

    def test_unmapped_field(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    NoSuchField: 'value'
                condition: sel
            """
        )
        with self.assertRaises(UnmappedField):
            _compile_and_emit(body)

    def test_keyword_match_rejected(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                keywords:
                    - 'mimikatz'
                condition: keywords
            """
        )
        with self.assertRaises(UnsupportedSigmaFeature):
            _compile_and_emit(body)

    def test_cidr_modifier_rejected(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: security
            detection:
                sel:
                    EventID: 4625
                    IpAddress|cidr: '10.0.0.0/8'
                condition: sel
            """
        )
        with self.assertRaises(UnsupportedSigmaFeature):
            _compile_and_emit(body)

    def test_sibling_explosion_rejected(self):
        # Four cross-field OR branches -> 4 sibling rules > MAX_SIBLINGS (3).
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                a:
                    Image|endswith: '\\a.exe'
                b:
                    ParentImage|endswith: '\\b.exe'
                c:
                    CommandLine|contains: 'c'
                d:
                    OriginalFileName|endswith: 'd'
                condition: a or b or c or d
            """
        )
        with self.assertRaises(UnsupportedSigmaFeature):
            _compile_and_emit(body)

    def test_negated_multifield_group_rejected(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image|endswith: '\\x.exe'
                filter:
                    ParentImage|endswith: '\\p.exe'
                    CommandLine|contains: 'q'
                condition: sel and not filter
            """
        )
        with self.assertRaises(UnsupportedSigmaFeature):
            _compile_and_emit(body)

    def test_missing_df_block(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image|endswith: '\\x.exe'
                condition: sel
            level: medium
            """
        )
        with self.assertRaises(MetadataError):
            _compile_and_emit(body, meta="")

    def test_registry_mismatch(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image|endswith: '\\x.exe'
                condition: sel
            """
        )
        bad_meta = META.replace("wazuh_rule_id: 110000", "wazuh_rule_id: 110099")
        with self.assertRaises(MetadataError):
            _compile_and_emit(body, meta=bad_meta)

    def test_bad_df_id(self):
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                category: process_creation
            detection:
                sel:
                    Image|endswith: '\\x.exe'
                condition: sel
            """
        )
        bad_meta = META.replace("df_id: W01", "df_id: ZZ9")
        with self.assertRaises(MetadataError):
            _compile_and_emit(body, meta=bad_meta)

    def test_security_requires_eventid(self):
        # windows|security anchor is event_id: from_detection; omitting EventID fails.
        body = textwrap.dedent(
            """\
            title: x
            id: 11110001-1111-4111-8111-111111110001
            status: test
            logsource:
                product: windows
                service: security
            detection:
                sel:
                    TargetUserName: 'dftest'
                condition: sel
            """
        )
        with self.assertRaises(UnsupportedSigmaFeature):
            _compile_and_emit(body)


if __name__ == "__main__":
    unittest.main()
