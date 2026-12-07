"""Deploy the compiled DetectForge ruleset to the live manager with rollback.

Flow (PLAN.md §8 "deploy: analysisd -t -> backup -> copy -> restart -> health ->
auto-rollback"):

  1. require build/wazuh/detectforge_rules.xml (run `make compile` first);
  2. back up the currently deployed copy inside the container;
  3. copy the new ruleset in and fix ownership;
  4. validate with `wazuh-analysisd -t` -- a non-zero result or any ``ERROR``
     line means the new rules are rejected; restore the backup and stop
     (the manager was never restarted, so it keeps serving the old rules);
  5. restart the manager and wait for analysisd to come back healthy;
  6. if health does not return, restore the backup, restart again and report
     ``rolled_back``.

Everything that touches Docker goes through a small injected ``runner`` so the
decision logic (:func:`analysisd_ok`, :func:`plan`) is unit-tested without a
container. The container stores /var/ossec on a named volume, so a deployed
file persists across restarts.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_SRC = REPO_ROOT / "build" / "wazuh" / "detectforge_rules.xml"
RULES_PATH = "/var/ossec/etc/rules/detectforge_rules.xml"
BACKUP_PATH = "/var/ossec/etc/rules/.detectforge_rules.xml.bak"
DEFAULT_CONTAINER = "detectforge-wazuh.manager-1"


@dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str

    @property
    def out(self) -> str:
        return (self.stdout or "") + (self.stderr or "")


Runner = Callable[[Sequence[str]], CmdResult]


def docker_runner(cmd: Sequence[str]) -> CmdResult:
    """Run a docker command directly (no shell -> no MSYS path mangling)."""
    p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=180)
    return CmdResult(p.returncode, p.stdout, p.stderr)


def analysisd_ok(result: CmdResult) -> bool:
    """True iff `wazuh-analysisd -t` accepted the configuration.

    analysisd returns non-zero on a fatal config/rule error; it also prints
    ``ERROR`` / ``Critical`` lines. Warnings (``WARNING``) are allowed.
    """
    if result.returncode != 0:
        return False
    low = result.out.lower()
    return "error:" not in low and "critical:" not in low


def analysisd_running(status_out: str) -> bool:
    return "wazuh-analysisd is running" in status_out


class DeployError(RuntimeError):
    pass


def _exec(runner: Runner, container: str, *argv: str) -> CmdResult:
    return runner(["docker", "exec", container, *argv])


def deploy(
    runner: Runner = docker_runner,
    *,
    container: str = DEFAULT_CONTAINER,
    src: Path = DEFAULT_SRC,
    health_timeout_s: int = 90,
    sleep: Callable[[float], None] = time.sleep,
) -> dict:
    """Deploy ``src`` to ``container`` with rollback. Returns a result dict.

    Raises :class:`DeployError` on an unrecoverable state (validation failed, or
    rollback itself could not restore a healthy manager).
    """
    if not src.exists():
        raise DeployError(f"compiled ruleset not found: {src} (run `make compile`)")

    # 1. Back up whatever is deployed now (first deploy: no file -> harmless).
    _exec(runner, container, "sh", "-c", f"cp -a {RULES_PATH} {BACKUP_PATH} 2>/dev/null || true")
    had_backup = _exec(runner, container, "test", "-f", BACKUP_PATH).returncode == 0

    # 2. Copy the new ruleset in and fix ownership.
    cp = runner(["docker", "cp", str(src), f"{container}:{RULES_PATH}"])
    if cp.returncode != 0:
        raise DeployError(f"docker cp failed: {cp.out.strip()}")
    _exec(runner, container, "chown", "wazuh:wazuh", RULES_PATH)

    # 3. Validate BEFORE any restart.
    test = _exec(runner, container, "/var/ossec/bin/wazuh-analysisd", "-t")
    if not analysisd_ok(test):
        _restore(runner, container, had_backup)
        return {
            "status": "rejected",
            "deployed": False,
            "reason": "analysisd -t rejected the new ruleset",
            "analysisd_test": test.out.strip()[-2000:],
        }

    # 4. Restart and wait for health.
    _exec(runner, container, "/var/ossec/bin/wazuh-control", "restart")
    if _wait_healthy(runner, container, health_timeout_s, sleep):
        return {"status": "deployed", "deployed": True, "rules_path": RULES_PATH}

    # 5. Health did not return -> roll back and restart again.
    _restore(runner, container, had_backup)
    _exec(runner, container, "/var/ossec/bin/wazuh-control", "restart")
    if not _wait_healthy(runner, container, health_timeout_s, sleep):
        raise DeployError("manager unhealthy after rollback restart -- manual intervention needed")
    return {
        "status": "rolled_back",
        "deployed": False,
        "reason": "manager did not become healthy with the new ruleset",
    }


def _restore(runner: Runner, container: str, had_backup: bool) -> None:
    if had_backup:
        _exec(runner, container, "sh", "-c", f"cp -a {BACKUP_PATH} {RULES_PATH}")
    else:
        # First-ever deploy: there was nothing before, so remove what we added.
        _exec(runner, container, "rm", "-f", RULES_PATH)


def _wait_healthy(
    runner: Runner, container: str, timeout_s: int, sleep: Callable[[float], None]
) -> bool:
    deadline = time.monotonic() + timeout_s
    while True:
        st = _exec(runner, container, "/var/ossec/bin/wazuh-control", "status")
        if analysisd_running(st.out):
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(3)
