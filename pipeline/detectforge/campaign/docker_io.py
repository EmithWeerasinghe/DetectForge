"""Real ManagerIO over `docker compose exec` (PLAN.md §16.5, rev 3.4 V2).

The guard-interaction methods (signal, heartbeat, health, logall-off, marker, ack) are
authored here and exercised at bring-up (HT-08). The evidence operations
(export_window / build_and_verify_manifest) and prune are DELEGATED to the Phase-4
evidence module and the archives pruner; until those land they raise NotImplementedError,
which the controller turns into `recovered_incomplete` rather than a fabricated result.
A container never runs a host Make target — the host runs `docker compose exec` here.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]


class DockerManagerIO:
    def __init__(
        self,
        env_files: list[Path] | None = None,
        compose_file: Path | None = None,
        service: str = "wazuh.manager",
    ):
        self.compose_file = compose_file or (REPO_ROOT / "infra" / "docker" / "compose.yml")
        self.env_files = env_files or [
            REPO_ROOT / ".env",
            REPO_ROOT / "infra" / "docker" / "images.env",
        ]
        self.service = service

    def _compose(self, *args: str) -> list[str]:
        cmd = ["docker", "compose"]
        for ef in self.env_files:
            cmd += ["--env-file", str(ef)]
        cmd += ["-f", str(self.compose_file), *args]
        return cmd

    def _exec(self, *cmd: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            self._compose("exec", "-T", self.service, *cmd),
            capture_output=True,
            text=True,
            timeout=60,
        )

    # --- guard-interaction methods ---
    def read_signal(self) -> dict | None:
        p = self._exec("cat", "/df-state/emergency-stop.json")
        if p.returncode != 0 or not p.stdout.strip():
            return None
        try:
            return json.loads(p.stdout)
        except json.JSONDecodeError:
            return {"reason": "unparseable-signal", "raw": p.stdout[:200]}

    def heartbeat_age_s(self) -> float | None:
        p = self._exec("cat", "/df-state/guard.heartbeat")
        if p.returncode != 0 or not p.stdout.strip():
            return None
        try:
            return max(0.0, time.time() - float(p.stdout.strip()))
        except ValueError:
            return None

    def container_healthy(self) -> bool:
        qid = subprocess.run(
            self._compose("ps", "-q", self.service), capture_output=True, text=True, timeout=30
        )
        cid = qid.stdout.strip()
        if not cid:
            return False
        insp = subprocess.run(
            ["docker", "inspect", "--format", "{{.State.Health.Status}}", cid],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return insp.stdout.strip() == "healthy"

    def set_logall_off(self) -> None:
        self._exec(
            "sh",
            "-c",
            "sed -i 's|<logall_json>yes</logall_json>|<logall_json>no</logall_json>|g' "
            "/var/ossec/etc/ossec.conf",
        )

    def delete_marker(self) -> None:
        self._exec("rm", "-f", "/df-state/campaign.active")

    def ack_signal(self, acked_name: str) -> None:
        self._exec("mv", "/df-state/emergency-stop.json", f"/df-state/{acked_name}")

    # --- delegated (Phase 4) ---
    def export_window(self, campaign_id: str, dest: Path) -> list[str]:
        raise NotImplementedError(
            "evidence export is implemented in Phase 4 (pipeline/detectforge/evidence/export.py)"
        )

    def build_and_verify_manifest(self, dest: Path, files: list[str]) -> bool:
        raise NotImplementedError("manifest build/verify is implemented in Phase 4")

    def prune(self) -> None:
        raise NotImplementedError("archive pruning over the volume is wired at bring-up (M1)")
