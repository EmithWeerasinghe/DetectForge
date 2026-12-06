"""Logtest session handling and the leak check (PLAN.md §13.3).

A LogtestSession is one scenario. It opens a session on the first event (no token),
reuses the returned token for every later event, and deletes it in __exit__ (even on
error). A returned token that differs from the one sent fails the scenario (Wazuh
silently makes a new session for an invalid token). Every opened token is recorded;
the suite's leak check fails if any token is not body-confirmed closed.

Transport is injected (a Protocol), so the logic is fully testable against a mock
API offline; the real HTTP client (WazuhLogtestClient) runs in CI / at HT-09.
"""

from __future__ import annotations

from typing import Protocol

from detectforge.gates.logtest import (
    CLEANUP_UNVERIFIED,
    CONFIRMED_CLOSED,
    LogtestResult,
    classify_delete_response,
    parse_logtest_response,
)


class LogtestError(Exception):
    """Base class for replay-session failures."""


class TokenMismatch(LogtestError):
    """The API returned a token different from the one sent (session leaked/evicted)."""


class SessionLeak(LogtestError):
    """One or more sessions were not confirmed closed after the suite."""


class LogtestTransport(Protocol):
    def logtest(self, log: str, log_format: str, location: str, token: str | None) -> dict: ...

    def delete_session(self, token: str) -> tuple[int, dict]: ...


class LeakTracker:
    """Records every opened token and its cleanup status (PLAN §13.3 leak check)."""

    def __init__(self) -> None:
        self.status: dict[str, str] = {}

    def record(self, token: str, status: str) -> None:
        self.status[token] = status

    @property
    def unverified(self) -> list[str]:
        return [t for t, s in self.status.items() if s != CONFIRMED_CLOSED]

    def assert_no_leaks(self) -> None:
        if self.unverified:
            raise SessionLeak(
                f"{len(self.unverified)} session(s) not confirmed closed: {self.unverified}"
            )

    def summary(self) -> dict:
        return {
            "total": len(self.status),
            "confirmed_closed": sum(1 for s in self.status.values() if s == CONFIRMED_CLOSED),
            "cleanup_unverified": len(self.unverified),
            "tokens": dict(sorted(self.status.items())),
        }


class LogtestSession:
    """Context manager for one scenario's logtest session."""

    def __init__(self, transport: LogtestTransport, tracker: LeakTracker | None = None) -> None:
        self._t = transport
        self._tracker = tracker
        self.token: str | None = None
        self.cleanup_status: str | None = None

    def __enter__(self) -> LogtestSession:
        return self

    def send(self, log: str, log_format: str, location: str) -> LogtestResult:
        resp = self._t.logtest(log, log_format, location, self.token)
        result = parse_logtest_response(resp)
        if self.token is None:
            self.token = result.token
        elif result.token != self.token:
            raise TokenMismatch(
                f"sent token {self.token!r} but API returned {result.token!r}; "
                "scenario failed (no continuation on a fresh session)"
            )
        return result

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self.token is not None:
            try:
                status, body = self._t.delete_session(self.token)
                self.cleanup_status = classify_delete_response(status, body, self.token)
            except Exception:
                self.cleanup_status = CLEANUP_UNVERIFIED
            if self._tracker is not None:
                self._tracker.record(self.token, self.cleanup_status)
        return False  # never suppress exceptions (assertion errors must propagate)
