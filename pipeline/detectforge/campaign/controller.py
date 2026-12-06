"""Host-side campaign controller (PLAN.md §16.5, rev 3.4 V2).

Separation of duties:
  - The in-container `df-archive-guard` may ONLY disable logall_json, restart the
    manager, write an emergency-stop signal, and write a heartbeat. It never runs a
    host Make target, exports evidence, deletes markers or writes reports.
  - THIS host controller owns every campaign-stop responsibility: ensure archiving
    is off, export the window, build and verify the manifest, delete the marker,
    acknowledge the signal, prune, and write the final report.

The orchestration here is pure (journal = JSON files; manager interaction is injected
via a ManagerIO), so it is unit-tested with a fake. DockerManagerIO (real, via
`docker compose exec`) is authored in docker_io.py and exercised at bring-up.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

STARTED = "started"
RUNNING = "running"
STOPPING = "stopping"
STOPPED_NORMAL = "stopped_normal"
STOPPED_EMERGENCY = "stopped_emergency"
RECOVERED_INCOMPLETE = "recovered_incomplete"
FINAL_STATES = frozenset({STOPPED_NORMAL, STOPPED_EMERGENCY, RECOVERED_INCOMPLETE})


def _utc() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class ManagerIO(Protocol):
    """Everything the controller needs from the running manager container."""

    def read_signal(self) -> dict | None: ...
    def heartbeat_age_s(self) -> float | None: ...
    def container_healthy(self) -> bool: ...
    def set_logall_off(self) -> None: ...
    def delete_marker(self) -> None: ...
    def ack_signal(self, acked_name: str) -> None: ...
    def export_window(self, campaign_id: str, dest: Path) -> list[str]: ...
    def build_and_verify_manifest(self, dest: Path, files: list[str]) -> bool: ...
    def prune(self) -> None: ...


@dataclass
class StopReport:
    campaign_id: str
    reason: str
    emergency: bool
    steps: list[tuple[str, bool, str]] = field(default_factory=list)
    final_state: str = ""

    def step(self, name: str, ok: bool, detail: str = "") -> None:
        self.steps.append((name, ok, detail))

    @property
    def ok(self) -> bool:
        return self.final_state == STOPPED_NORMAL


class CampaignController:
    def __init__(
        self,
        campaign_id: str,
        os_name: str,
        journal_dir: Path,
        evidence_raw_dir: Path,
        reports_dir: Path,
        io: ManagerIO,
        heartbeat_max_age_s: int = 180,
    ):
        self.id = campaign_id
        self.os_name = os_name
        self.journal_dir = journal_dir
        self.evidence_raw_dir = evidence_raw_dir
        self.reports_dir = reports_dir
        self.io = io
        self.heartbeat_max_age_s = heartbeat_max_age_s

    # --- journal ---
    @property
    def _journal(self) -> Path:
        return self.journal_dir / "state.json"

    def read_journal(self) -> dict | None:
        if not self._journal.exists():
            return None
        return json.loads(self._journal.read_text(encoding="utf-8"))

    def _write_journal(self, state: str, **extra) -> None:
        self.journal_dir.mkdir(parents=True, exist_ok=True)
        base = self.read_journal() or {
            "campaign_id": self.id,
            "os": self.os_name,
            "started_utc": _utc(),
        }
        base.update({"state": state, "updated_utc": _utc(), **extra})
        self._journal.write_text(json.dumps(base, indent=2) + "\n", encoding="utf-8")

    def start(self) -> None:
        self._write_journal(RUNNING, started_utc=_utc())

    # --- polling ---
    def poll(self) -> tuple[str, dict | None] | None:
        """Return (reason, signal) if the campaign must stop, else None."""
        sig = self.io.read_signal()
        if sig is not None:
            return ("emergency-signal", sig)
        age = self.io.heartbeat_age_s()
        if age is None or age > self.heartbeat_max_age_s:
            return ("stale-heartbeat", None)  # guard failure
        if not self.io.container_healthy():
            return ("unhealthy-container", None)
        return None

    # --- stop routine (normal, emergency or recovery) ---
    def run_stop_routine(
        self, reason: str, *, emergency: bool, signal_name: str | None = None
    ) -> StopReport:
        rep = StopReport(self.id, reason, emergency)
        self._write_journal(STOPPING, stop_reason=reason)

        # 1. archiving off
        try:
            self.io.set_logall_off()
            rep.step("logall-off", True)
        except Exception as e:  # noqa: BLE001 - record and continue cleanup
            rep.step("logall-off", False, str(e))

        # 2-3. export + verify (failure -> recovered_incomplete, runs excluded)
        complete = True
        try:
            files = self.io.export_window(self.id, self.evidence_raw_dir)
            rep.step("export-window", True, f"{len(files)} file(s)")
            verified = self.io.build_and_verify_manifest(self.evidence_raw_dir, files)
            rep.step("manifest-verify", verified)
            complete = verified
        except Exception as e:  # noqa: BLE001
            rep.step("export-window", False, str(e))
            complete = False

        # 4. delete marker
        try:
            self.io.delete_marker()
            rep.step("delete-marker", True)
        except Exception as e:  # noqa: BLE001
            rep.step("delete-marker", False, str(e))

        # 5. acknowledge signal
        if signal_name:
            try:
                self.io.ack_signal(f"emergency-stop.acked-{_utc()}.json")
                rep.step("ack-signal", True)
            except Exception as e:  # noqa: BLE001
                rep.step("ack-signal", False, str(e))

        # 6. prune
        try:
            self.io.prune()
            rep.step("prune", True)
        except Exception as e:  # noqa: BLE001
            rep.step("prune", False, str(e))

        # 7. final state + report
        if not complete:
            rep.final_state = RECOVERED_INCOMPLETE
        elif emergency:
            rep.final_state = STOPPED_EMERGENCY
        else:
            rep.final_state = STOPPED_NORMAL
        self._write_journal(rep.final_state, stop_reason=reason)
        self._write_report(rep)
        return rep

    def _write_report(self, rep: StopReport) -> None:
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        out = self.reports_dir / f"{self.id}.json"
        out.write_text(
            json.dumps(
                {
                    "campaign_id": rep.campaign_id,
                    "reason": rep.reason,
                    "emergency": rep.emergency,
                    "final_state": rep.final_state,
                    "runs_usable": rep.final_state in (STOPPED_NORMAL, STOPPED_EMERGENCY),
                    "steps": [{"name": n, "ok": ok, "detail": d} for n, ok, d in rep.steps],
                    "generated_utc": _utc(),
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    def recover(self) -> StopReport | None:
        """Run the stop routine for a non-final journal or an unacknowledged signal."""
        j = self.read_journal()
        sig = self.io.read_signal()
        if (j is None or j.get("state") in FINAL_STATES) and sig is None:
            return None
        reason = "recover:" + (j.get("state") if j else "unacked-signal")
        return self.run_stop_routine(
            reason, emergency=True, signal_name=("emergency-stop.json" if sig else None)
        )


def has_nonfinal_journal(campaigns_root: Path) -> bool:
    """True if any campaign journal under campaigns_root is not in a final state."""
    if not campaigns_root.exists():
        return False
    for state_file in campaigns_root.glob("*/state.json"):
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return True  # unreadable journal is treated as non-final (fail-closed)
        if data.get("state") not in FINAL_STATES:
            return True
    return False
