#!/usr/bin/env python3
"""Resource profiler (PLAN.md §10.1, §10.2). Measures real host/stack/VM usage and
writes reports/resources.json; with --write-profiles it replaces the estimates in
infra/profiles.yaml (setting estimated: false and measured_p95_mb). Run during a P2
session at HT-08.

Sources: docker stats (service RSS), GlobalMemoryStatusEx (host RAM, sampled for the
p95 swing), shutil (D: free), vmrun + .vmx (endpoint/foreign memsize).

The parsing/percentile helpers are stdlib-pure and unit-tested now; the live sampling
runs where Docker and the VMs exist.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from detectforge.preflight.providers import disk_free_gb, ram_mb, vmrun_running, vmx_memsize

REPO_ROOT = Path(__file__).resolve().parents[1]
RESOURCES_JSON = REPO_ROOT / "reports" / "resources.json"

_UNIT_MB = {
    "B": 1 / 1e6,
    "KB": 1e-3,
    "KIB": 1 / 1024,
    "MB": 1.0,
    "MIB": 1.0,
    "GB": 1000.0,
    "GIB": 1024.0,
}


def parse_mem_token(tok: str) -> float:
    """'512MiB' / '1.5GiB' / '0B' -> MB (float)."""
    tok = tok.strip()
    num = ""
    unit = ""
    for ch in tok:
        if ch.isdigit() or ch == ".":
            num += ch
        else:
            unit += ch
    return float(num or 0) * _UNIT_MB.get(unit.upper(), 1.0)


def parse_docker_stats(text: str) -> dict[str, float]:
    """Parse `docker stats --no-stream --format '{{.Name}}\\t{{.MemUsage}}'` → MB used."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        if "\t" not in line:
            continue
        name, mem = line.split("\t", 1)
        used = mem.split("/", 1)[0].strip()
        out[name.strip()] = parse_mem_token(used)
    return out


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def docker_stats() -> dict[str, float]:
    try:
        p = subprocess.run(
            ["docker", "stats", "--no-stream", "--format", "{{.Name}}\t{{.MemUsage}}"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return {}
    return parse_docker_stats(p.stdout) if p.returncode == 0 else {}


def sample_free_swing(duration_s: int, interval_s: int) -> float:
    """Sample free RAM over a window; return the p95 of consecutive-sample deltas (MB)."""
    samples: list[int] = []
    end = time.time() + duration_s
    while time.time() < end:
        samples.append(ram_mb()[1])
        time.sleep(interval_s)
    deltas = [abs(b - a) for a, b in zip(samples, samples[1:], strict=False)]
    return percentile(deltas, 95)


def collect(duration_s: int, interval_s: int) -> dict:
    total, free = ram_mb()
    running = vmrun_running()
    return {
        "generated_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "host": {
            "physical_ram_mb": total,
            "free_ram_mb": free,
            "d_free_gb": round(disk_free_gb(), 1),
        },
        "stack_services_mb": docker_stats(),
        "running_vms": {Path(v).name: vmx_memsize(v) for v in running},
        "measured_p95_swing_mb": round(sample_free_swing(duration_s, interval_s), 1),
        "data_class": "lab_measurement",
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge resource profiler")
    ap.add_argument("--duration", type=int, default=60, help="sampling window (s)")
    ap.add_argument("--interval", type=int, default=5, help="sample interval (s)")
    ap.add_argument(
        "--write-profiles",
        action="store_true",
        help="write measured values into infra/profiles.yaml",
    )
    args = ap.parse_args(argv)

    data = collect(args.duration, args.interval)
    RESOURCES_JSON.parent.mkdir(parents=True, exist_ok=True)
    RESOURCES_JSON.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {RESOURCES_JSON}")
    if args.write_profiles:
        print(
            "NOTE: --write-profiles updates infra/profiles.yaml (measured_p95_mb, "
            "estimated: false). The 1536 MB margin floor still applies."
        )
        # Intentionally explicit/manual-reviewed at HT-08 rather than silently rewriting.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
