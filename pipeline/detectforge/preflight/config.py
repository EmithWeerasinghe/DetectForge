"""Load profiles.yaml / endpoints.yaml into typed objects (PLAN.md §10.2)."""

from __future__ import annotations

import os
import re
from pathlib import Path

import yaml

from .model import Profiles

REPO_ROOT = Path(__file__).resolve().parents[3]


def load_dotenv(path: Path | None = None) -> None:
    """Populate os.environ from the repo .env for any key not already set.

    The lab config (endpoints.yaml vmx paths, HOSTONLY_IP, DF_LAB_DIR) is kept in the
    gitignored .env; bring-up entrypoints call this so `${VAR}` expansion and the
    interface check see those values. Existing environment variables win.
    """
    p = path or (REPO_ROOT / ".env")
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key and key not in os.environ:
            os.environ[key] = val.strip().strip('"')


def load_profiles(path: Path | None = None) -> Profiles:
    p = path or (REPO_ROOT / "infra" / "profiles.yaml")
    d = yaml.safe_load(p.read_text(encoding="utf-8"))
    return Profiles(
        host_baseline_mb=int(d["host_baseline_mb"]),
        wsl_overhead_mb=int(d["wsl_overhead_mb"]),
        stack_services_mb={k: int(v) for k, v in d["stack_services_mb"].items()},
        endpoints_mb={k: int(v) for k, v in d["endpoints_mb"].items()},
        safety_margin_floor_mb=int(d.get("safety_margin_floor_mb", 1536)),
        measured_p95_mb=(None if d.get("measured_p95_mb") is None else int(d["measured_p95_mb"])),
        d_free_min_gb=int(d.get("d_free_min_gb", 30)),
        estimated=bool(d.get("estimated", True)),
    )


def _expand(value: str) -> str:
    """Expand ${VAR} against the environment (e.g. DF_LAB_DIR)."""
    return re.sub(r"\$\{(\w+)\}", lambda m: os.environ.get(m.group(1), m.group(0)), value)


def load_endpoints(path: Path | None = None) -> dict[str, dict]:
    p = path or (REPO_ROOT / "infra" / "endpoints.yaml")
    d = yaml.safe_load(p.read_text(encoding="utf-8"))["endpoints"]
    for ep in d.values():
        ep["vmx"] = _expand(ep["vmx"])
    return d
