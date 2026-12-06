"""Parsing of Wazuh logtest API responses (PLAN.md §13.1, §13.3).

Pure functions over the JSON the manager returns from `PUT /logtest`. Kept
separate from any HTTP so they are fully unit-testable offline. The live client
(HT-08 / Phase 3) feeds real responses through parse_logtest_response.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class LogtestResult:
    matched: bool  # did any rule fire?
    rule_id: int | None  # the matched rule id, if any
    level: int | None
    decoder: str | None  # decoder.name of the decoded event
    token: str | None  # session token the API assigned/echoed


def parse_logtest_response(resp: dict) -> LogtestResult:
    """Extract the decision from a logtest response body.

    The 4.x shape is {"data": {"token": ..., "output": {"rule": {...},
    "decoder": {...}, ...}, "messages": [...]}}. A response with no "rule"
    object means no rule matched (a decoding-only result).
    """
    data = resp.get("data") or {}
    token = data.get("token")
    output = data.get("output") or {}
    decoder = (output.get("decoder") or {}).get("name")
    rule = output.get("rule")
    if not rule:
        return LogtestResult(False, None, None, decoder, token)
    raw_id = rule.get("id")
    rule_id = int(raw_id) if raw_id is not None else None
    level = rule.get("level")
    level = int(level) if level is not None else None
    return LogtestResult(True, rule_id, level, decoder, token)


# Session-close classification for G3 / the leak check (PLAN §13.3).
CONFIRMED_CLOSED = "confirmed_closed"
CLEANUP_UNVERIFIED = "cleanup_unverified"


def classify_delete_response(status: int, body: dict, token: str) -> str:
    """Classify a DELETE /logtest/sessions/{token} outcome.

    confirmed_closed ONLY when the body reports success for THIS token
    (error == 0 and the token appears in an affected-items / message field).
    HTTP 200 alone is never enough (PLAN §13.3).
    """
    if status != 200:
        return CLEANUP_UNVERIFIED
    if body.get("error", 1) != 0:
        return CLEANUP_UNVERIFIED
    data = body.get("data") or {}
    affected = data.get("affected_items") or []
    messages = (
        " ".join(data.get("messages") or [])
        + " "
        + " ".join(
            body.get("message", [])
            if isinstance(body.get("message"), list)
            else [str(body.get("message", ""))]
        )
    )
    if token in affected or token in messages:
        return CONFIRMED_CLOSED
    return CLEANUP_UNVERIFIED
