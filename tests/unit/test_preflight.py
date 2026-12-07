"""Preflight unit tests (PLAN.md §10.2 test matrix)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.preflight.checks import (  # noqa: E402
    SystemChecks,
    preflight_campaign,
    preflight_stack_up,
    preflight_vm_up,
)
from detectforge.preflight.config import _resolve_vmx, load_dotenv  # noqa: E402
from detectforge.preflight.model import Profiles, SystemState, evaluate_memory  # noqa: E402
from detectforge.preflight.providers import (  # noqa: E402
    _parse_env_digests,
    images_env_matches_lock,
    parse_vmx_memsize,
)


def profiles(**over) -> Profiles:
    base = dict(
        host_baseline_mb=5000,
        wsl_overhead_mb=1000,
        stack_services_mb={"manager": 1000, "indexer": 2000, "dashboard": 700},
        endpoints_mb={"linux": 2048, "windows": 3584},
        safety_margin_floor_mb=1536,
        measured_p95_mb=None,
        d_free_min_gb=30,
    )
    base.update(over)
    return Profiles(**base)


def state(**over) -> SystemState:
    base = dict(physical_ram_mb=15000, free_ram_mb=8000, d_free_gb=100.0)
    base.update(over)
    return SystemState(**base)


def failed(rep, name) -> bool:
    return any((not c.ok) for c in rep.checks if c.name == name)


class SafetyMarginTests(unittest.TestCase):
    def test_floor_is_permanent(self):
        with self.assertRaises(ValueError):
            _ = profiles(safety_margin_floor_mb=1000).safety_margin_mb

    def test_default_floor(self):
        self.assertEqual(profiles().safety_margin_mb, 1536)

    def test_measurement_raises_not_lowers(self):
        self.assertEqual(profiles(measured_p95_mb=4000).safety_margin_mb, 4000)
        self.assertEqual(profiles(measured_p95_mb=500).safety_margin_mb, 1536)


class MemoryBoundaryTests(unittest.TestCase):
    def test_exactly_at_threshold_passes(self):
        # committed = 5000+1000+1000(manager) = 7000; +1536 = 8536
        r = evaluate_memory(
            profiles(),
            state(physical_ram_mb=8536, free_ram_mb=8000),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertTrue(r.ok, r.reason())

    def test_one_mb_over_fails(self):
        r = evaluate_memory(
            profiles(),
            state(physical_ram_mb=8535, free_ram_mb=8000),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertFalse(r.ok)
        self.assertFalse(r.cond_total_ok)

    def test_free_ram_floor(self):
        # starting manager 1000 + margin 1536 = 2536 required free
        ok = evaluate_memory(
            profiles(),
            state(physical_ram_mb=15000, free_ram_mb=2536),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertTrue(ok.cond_free_ok)
        bad = evaluate_memory(
            profiles(),
            state(physical_ram_mb=15000, free_ram_mb=2535),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertFalse(bad.cond_free_ok)

    def test_foreign_unreadable_refuses(self):
        r = evaluate_memory(
            profiles(),
            state(foreign_vms={"other.vmx": None}),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertFalse(r.ok)
        self.assertIn("unreadable", r.reason())

    def test_foreign_readable_counted(self):
        r = evaluate_memory(
            profiles(),
            state(physical_ram_mb=9000, foreign_vms={"other.vmx": 3000}),
            starting_stack={"manager"},
            starting_endpoints=set(),
        )
        self.assertFalse(r.cond_total_ok)  # 7000 + 3000 + 1536 > 9000


class StackUpTests(unittest.TestCase):
    def test_zero_or_one_endpoint_ok_two_refused(self):
        self.assertTrue(preflight_stack_up(profiles(), state(), SystemChecks()).ok)
        one = preflight_stack_up(profiles(), state(running_endpoints={"linux"}), SystemChecks())
        self.assertFalse(failed(one, "endpoint-count"))
        two = preflight_stack_up(
            profiles(), state(running_endpoints={"linux", "windows"}), SystemChecks()
        )
        self.assertTrue(failed(two, "endpoint-count"))

    def test_interface_missing_refuses(self):
        rep = preflight_stack_up(profiles(), state(), SystemChecks(interface_up=False))
        self.assertFalse(rep.ok)
        self.assertTrue(failed(rep, "host-only-interface"))

    def test_digest_mismatch_refuses(self):
        rep = preflight_stack_up(profiles(), state(), SystemChecks(images_locked_ok=False))
        self.assertTrue(failed(rep, "images-locked"))

    def test_low_disk_refuses(self):
        rep = preflight_stack_up(profiles(), state(d_free_gb=10.0), SystemChecks())
        self.assertTrue(failed(rep, "disk-d-free"))


class VmUpTests(unittest.TestCase):
    def test_refuses_if_any_endpoint_running(self):
        rep = preflight_vm_up(
            profiles(), state(running_endpoints={"windows"}), SystemChecks(), "linux"
        )
        self.assertTrue(failed(rep, "no-endpoint-running"))

    def test_ok_when_none_running(self):
        rep = preflight_vm_up(profiles(), state(), SystemChecks(), "linux")
        self.assertTrue(rep.ok, rep.render())


class CampaignTests(unittest.TestCase):
    def _ok_checks(self) -> SystemChecks:
        return SystemChecks()  # all env facts default True

    def test_exact_endpoint_required(self):
        wrong = preflight_campaign(
            profiles(), state(running_endpoints={"linux"}), self._ok_checks(), "windows"
        )
        self.assertTrue(failed(wrong, "exact-endpoint"))
        none = preflight_campaign(profiles(), state(), self._ok_checks(), "linux")
        self.assertTrue(failed(none, "exact-endpoint"))

    def test_pass_when_exact_and_env_ok(self):
        rep = preflight_campaign(
            profiles(), state(running_endpoints={"linux"}), self._ok_checks(), "linux"
        )
        self.assertTrue(rep.ok, rep.render())

    def test_guard_and_journal_gates(self):
        rep = preflight_campaign(
            profiles(),
            state(running_endpoints={"linux"}),
            SystemChecks(guard_heartbeat_fresh=False, no_nonfinal_journal=False),
            "linux",
        )
        self.assertTrue(failed(rep, "guard-heartbeat-fresh"))
        self.assertTrue(failed(rep, "no-nonfinal-journal"))


class VmxParseTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_vmx_memsize('memsize = "4096"'), 4096)
        self.assertEqual(parse_vmx_memsize('memsize = "3584"\nfoo = "1"'), 3584)
        self.assertIsNone(parse_vmx_memsize('displayName = "x"'))


class ImageLockCheckTests(unittest.TestCase):
    def test_env_parse(self):
        d = _parse_env_digests("A=repo/x@sha256:" + "a" * 64 + "\n# c\nB=bad\n")
        self.assertEqual(d, {"A": "sha256:" + "a" * 64})

    def test_repo_env_matches_lock(self):
        # The committed images.env and images.lock must agree (pre-pull gate).
        self.assertTrue(images_env_matches_lock())


class DotenvTests(unittest.TestCase):
    def test_sets_missing_only(self):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".env"
            p.write_text('DF_TEST_NEWVAR=hello\n# c\nDF_TEST_EXISTS="ignored"\n')
            os.environ.pop("DF_TEST_NEWVAR", None)
            os.environ["DF_TEST_EXISTS"] = "keep"
            try:
                load_dotenv(p)
                self.assertEqual(os.environ["DF_TEST_NEWVAR"], "hello")
                self.assertEqual(os.environ["DF_TEST_EXISTS"], "keep")  # existing wins
            finally:
                os.environ.pop("DF_TEST_NEWVAR", None)
                os.environ.pop("DF_TEST_EXISTS", None)


class VmxGlobResolveTests(unittest.TestCase):
    """load_endpoints resolves the Vagrant machine-id clone folder via a glob."""

    def test_plain_path_unchanged(self):
        self.assertEqual(
            _resolve_vmx("D:/x/df-win-ep/df-win-ep.vmx"), "D:/x/df-win-ep/df-win-ep.vmx"
        )

    def test_single_match_resolved(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            vm = Path(td) / "cce8-uuid" / "ubuntu-24.04-amd64.vmx"
            vm.parent.mkdir(parents=True)
            vm.write_text('memsize = "1536"\n')
            got = _resolve_vmx(str(Path(td) / "*" / "ubuntu-24.04-amd64.vmx"))
            self.assertEqual(Path(got), vm)

    def test_zero_matches_returns_pattern(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            pat = str(Path(td) / "*" / "ubuntu-24.04-amd64.vmx")
            self.assertEqual(_resolve_vmx(pat), pat)  # VM not created yet -> not running

    def test_multiple_matches_refused(self):
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            for u in ("a", "b"):
                vm = Path(td) / u / "ubuntu-24.04-amd64.vmx"
                vm.parent.mkdir(parents=True)
                vm.write_text("x")
            with self.assertRaises(ValueError):
                _resolve_vmx(str(Path(td) / "*" / "ubuntu-24.04-amd64.vmx"))


if __name__ == "__main__":
    unittest.main()
