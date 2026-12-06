"""Gate evaluation (PLAN.md §13.1). Pure decision logic; no I/O.

A gate replays a real lab sample through logtest and checks that it decodes with
the expected decoder and fires the expected DetectForge rule id. These helpers
turn observed LogtestResults into per-source PASS/FAIL verdicts. The live runner
(HT-08) supplies the samples and expectations and writes the evidence.
"""

from __future__ import annotations

from dataclasses import dataclass

from detectforge.gates.logtest import LogtestResult


@dataclass(frozen=True)
class SampleExpectation:
    source: str  # logical event source, e.g. "auditd", "auth.log", "windows_eventchannel"
    expected_decoder: str
    expected_rule_id: int


@dataclass(frozen=True)
class SampleOutcome:
    source: str
    expected_rule_id: int
    observed: LogtestResult
    decoder_ok: bool
    rule_ok: bool

    @property
    def passed(self) -> bool:
        return self.decoder_ok and self.rule_ok


def evaluate_sample(exp: SampleExpectation, observed: LogtestResult) -> SampleOutcome:
    decoder_ok = observed.decoder == exp.expected_decoder
    rule_ok = observed.matched and observed.rule_id == exp.expected_rule_id
    return SampleOutcome(exp.source, exp.expected_rule_id, observed, decoder_ok, rule_ok)


def source_verdict(outcomes: list[SampleOutcome]) -> dict:
    """Per-source verdict (PLAN §13.1): a source PASSES only if every sample passes.

    A failed source does not block the build: its rules are later labelled
    `replay: unproven` and moved to tier-B integration validation. This function
    only reports; it never fabricates a pass.
    """
    by_source: dict[str, list[SampleOutcome]] = {}
    for o in outcomes:
        by_source.setdefault(o.source, []).append(o)
    verdict = {}
    for source, items in sorted(by_source.items()):
        passed = all(i.passed for i in items)
        verdict[source] = {
            "passed": passed,
            "samples": len(items),
            "failures": [
                {
                    "expected_rule_id": i.expected_rule_id,
                    "observed_rule_id": i.observed.rule_id,
                    "observed_decoder": i.observed.decoder,
                }
                for i in items
                if not i.passed
            ],
        }
    return verdict
