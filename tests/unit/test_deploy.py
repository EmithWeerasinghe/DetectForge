"""Deploy-with-rollback unit tests (PLAN.md §8). The runner is mocked, so no
container is needed; the decision logic and rollback ordering are what we test."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.deploy.deploy import (  # noqa: E402
    BACKUP_PATH,
    RULES_PATH,
    CmdResult,
    DeployError,
    analysisd_ok,
    analysisd_running,
    deploy,
)


class FakeDocker:
    """Scriptable docker runner. `responses` maps a matcher to a CmdResult;
    the first matcher whose substring is in the joined command wins."""

    def __init__(self, responses):
        self.responses = responses
        self.calls: list[list[str]] = []

    def __call__(self, cmd):
        self.calls.append(list(cmd))
        joined = " ".join(cmd)
        for needle, result in self.responses:
            if needle in joined:
                return result() if callable(result) else result
        return CmdResult(0, "", "")

    def ran(self, needle: str) -> bool:
        return any(needle in " ".join(c) for c in self.calls)

    def order(self, needle: str) -> int:
        for i, c in enumerate(self.calls):
            if needle in " ".join(c):
                return i
        return -1


OK = CmdResult(0, "", "")
TEST_OK = CmdResult(0, "wazuh-analysisd: Testing rules\nCompleted.", "")
TEST_ERR = CmdResult(1, "", "ERROR: (1226): Error reading XML file 'detectforge_rules.xml'")
STATUS_UP = CmdResult(0, "wazuh-analysisd is running...\nwazuh-remoted is running...", "")
STATUS_DOWN = CmdResult(0, "wazuh-analysisd is not running...", "")


class PureLogicTests(unittest.TestCase):
    def test_analysisd_ok_true(self):
        self.assertTrue(analysisd_ok(TEST_OK))

    def test_analysisd_ok_false_on_returncode(self):
        self.assertFalse(analysisd_ok(TEST_ERR))

    def test_analysisd_ok_false_on_error_text(self):
        self.assertFalse(analysisd_ok(CmdResult(0, "", "ERROR: bad rule")))

    def test_analysisd_running(self):
        self.assertTrue(analysisd_running(STATUS_UP.out))
        self.assertFalse(analysisd_running(STATUS_DOWN.out))


class DeployFlowTests(unittest.TestCase):
    def setUp(self):
        # A real compiled ruleset is required to exist for deploy() to proceed.
        self.src = REAL_ROOT / "build" / "wazuh" / "detectforge_rules.xml"
        if not self.src.exists():
            self.skipTest("compiled ruleset not present (run `make compile`)")

    def test_missing_src_raises(self):
        with self.assertRaises(DeployError):
            deploy(FakeDocker([]), src=Path("/no/such/rules.xml"))

    def test_happy_path_deploys(self):
        fake = FakeDocker(
            [
                ("test -f", CmdResult(1, "", "")),  # no prior backup (first deploy)
                ("wazuh-analysisd -t", TEST_OK),
                ("wazuh-control status", STATUS_UP),
            ]
        )
        res = deploy(fake, src=self.src, sleep=lambda *_: None)
        self.assertEqual(res["status"], "deployed")
        self.assertTrue(fake.ran("docker cp"))
        self.assertTrue(fake.ran("chown wazuh:wazuh"))
        # validate happened before restart
        self.assertLess(fake.order("wazuh-analysisd -t"), fake.order("wazuh-control restart"))

    def test_rejected_restores_without_restart(self):
        fake = FakeDocker(
            [
                ("test -f", CmdResult(0, "", "")),  # a backup exists
                ("wazuh-analysisd -t", TEST_ERR),
                ("wazuh-control status", STATUS_UP),
            ]
        )
        res = deploy(fake, src=self.src, sleep=lambda *_: None)
        self.assertEqual(res["status"], "rejected")
        self.assertFalse(res["deployed"])
        # restored from backup, and the manager was NOT restarted
        self.assertTrue(fake.ran(f"cp -a {BACKUP_PATH} {RULES_PATH}"))
        self.assertFalse(fake.ran("wazuh-control restart"))

    def test_unhealthy_rolls_back(self):
        # Unhealthy with the NEW ruleset (first status call), healthy again after
        # the rollback restart (second status call).
        statuses = iter([STATUS_DOWN, STATUS_UP])

        fake = FakeDocker(
            [
                ("test -f", CmdResult(0, "", "")),  # backup exists
                ("wazuh-analysisd -t", TEST_OK),
                ("wazuh-control status", lambda: next(statuses)),
            ]
        )
        res = deploy(fake, src=self.src, health_timeout_s=0, sleep=lambda *_: None)
        self.assertEqual(res["status"], "rolled_back")
        self.assertTrue(fake.ran(f"cp -a {BACKUP_PATH} {RULES_PATH}"))

    def test_rollback_unhealthy_raises(self):
        # analysisd test OK but manager never healthy, even after rollback restart
        fake = FakeDocker(
            [
                ("test -f", CmdResult(0, "", "")),
                ("wazuh-analysisd -t", TEST_OK),
                ("wazuh-control status", STATUS_DOWN),
            ]
        )
        with self.assertRaises(DeployError):
            deploy(fake, src=self.src, health_timeout_s=0, sleep=lambda *_: None)


if __name__ == "__main__":
    unittest.main()
