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

    confirmed_closed ONLY when the body reports a genuine close for THIS token.
    HTTP 200 alone is never enough (PLAN §13.3).

    Measured on the live 4.14.11 manager (G3, 2026-12-07; evidence in
    docs/evidence/gates/G2-G3-linux.md). The DELETE endpoint does NOT use the
    affected_items / total_affected_items envelope the plan hypothesised. Its
    bodies are, however, NOT identical, so a real close is distinguishable:

      active token closed  -> HTTP 200, error:0, data.codemsg:0,
                              data.messages:["INFO: (7206): The session
                              '<token>' was closed successfully"]
      already-deleted      -> HTTP 200, error:0, data.codemsg:-1,
                              data.messages:["ERROR: (7004): No session found
                              for token '<token>'"]
      unknown/malformed    -> HTTP 400, error:7000, "(7309): ... not a valid token"

    The distinguishing signal is data.codemsg (0 == closed, -1 == not found)
    together with the INFO-vs-ERROR message that names the token. Keying on
    "token appears in a message" alone is WRONG: the token also appears in the
    "No session found for token '<token>'" ERROR body, so a not-found session
    would be mis-confirmed. confirmed_closed therefore requires codemsg == 0 and
    a success message naming the token. The affected_items path is retained as a
    forward-compatible fallback for envelopes that omit codemsg.
    """
    if status != 200:
        return CLEANUP_UNVERIFIED
    if body.get("error", 1) != 0:
        return CLEANUP_UNVERIFIED
    data = body.get("data") or {}
    messages = data.get("messages") or []
    codemsg = data.get("codemsg")

    # 4.14.11 native shape: a genuine close is codemsg == 0 AND an INFO success
    # message that names this token. An ERROR / "No session found" message is a
    # not-found session even though it also names the token.
    success_message = any(
        (token in m) and ("closed successfully" in m) and not m.strip().upper().startswith("ERROR")
        for m in messages
    )
    if codemsg == 0 and success_message:
        return CONFIRMED_CLOSED
    if codemsg is not None:
        # codemsg present but not a confirmed success (e.g. -1 not found) -> fail closed.
        return CLEANUP_UNVERIFIED

    # Fallback (no codemsg field): confirm only via an explicit affected-items
    # entry naming the token. Messages alone are never sufficient here either.
    affected = data.get("affected_items") or []
    if token in affected:
        return CONFIRMED_CLOSED
    return CLEANUP_UNVERIFIED
