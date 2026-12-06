"""System providers for preflight (PLAN.md §10.2). These read the live host:
physical/free RAM, disk, `vmrun list`, .vmx memsize. They are exercised at HT-08
bring-up; the pure parsing helpers are unit-tested now. Where a required fact cannot
be read (e.g. a foreign VM's memsize), the caller treats it as unknown and REFUSES.
"""

from __future__ import annotations

import ctypes
import re
import shutil
import subprocess
from pathlib import Path

from .config import load_endpoints
from .model import SystemState

_MEMSIZE_RE = re.compile(r'^\s*memsize\s*=\s*"?(\d+)"?', re.IGNORECASE | re.MULTILINE)


def parse_vmx_memsize(text: str) -> int | None:
    """Return the memsize (MB) declared in a .vmx file, or None if absent."""
    m = _MEMSIZE_RE.search(text)
    return int(m.group(1)) if m else None


def vmx_memsize(vmx_path: str) -> int | None:
    try:
        return parse_vmx_memsize(Path(vmx_path).read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return None


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_ulong),
        ("dwMemoryLoad", ctypes.c_ulong),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


def ram_mb() -> tuple[int, int]:
    """(physical_total_mb, free_mb) on Windows via GlobalMemoryStatusEx."""
    stat = _MEMORYSTATUSEX()
    stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))  # type: ignore[attr-defined]
    return stat.ullTotalPhys // (1024 * 1024), stat.ullAvailPhys // (1024 * 1024)


def disk_free_gb(drive: str = "D:\\") -> float:
    try:
        return shutil.disk_usage(drive).free / (1024**3)
    except OSError:
        return 0.0


def vmrun_running() -> list[str]:
    """Absolute .vmx paths of running VMware VMs (empty if vmrun is unavailable)."""
    try:
        out = subprocess.run(["vmrun", "list"], capture_output=True, text=True, timeout=30)
    except (FileNotFoundError, subprocess.SubprocessError):
        return []
    lines = out.stdout.splitlines()[1:]  # first line: "Total running VMs: N"
    return [ln.strip() for ln in lines if ln.strip()]


def interface_has_ip(expected_ip: str, alias: str = "VMware Network Adapter VMnet1") -> bool:
    """True if the host-only adapter is up with exactly the expected IPv4 (PLAN §8.1).

    Fail-closed: any error, a missing adapter, or a mismatch returns False.
    """
    if not expected_ip:
        return False
    try:
        out = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"(Get-NetIPAddress -InterfaceAlias '{alias}' -AddressFamily IPv4 "
                "-ErrorAction SilentlyContinue).IPAddress",
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (FileNotFoundError, subprocess.SubprocessError):
        return False
    addrs = {ln.strip() for ln in out.stdout.splitlines() if ln.strip()}
    return expected_ip in addrs


def _parse_env_digests(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if "=" in line and "@sha256:" in line:
            var, _, val = line.partition("=")
            out[var.strip()] = val.split("@", 1)[1]
    return out


def images_env_matches_lock(repo_root: Path | None = None) -> bool:
    """True if every digest in images.env equals the one recorded in images.lock.

    This is the pre-pull "digests match images.lock" gate (PLAN §10.2): compose consumes
    images.env (repo@sha256:…) and pulls exactly that digest, so agreement between the two
    committed files plus compose's by-digest pull guarantees the running image is the
    pinned one. Fail-closed on any missing file, parse error, var set mismatch, or drift.
    """
    root = repo_root or Path(__file__).resolve().parents[3]
    envf = root / "infra" / "docker" / "images.env"
    lockf = root / "infra" / "docker" / "images.lock"
    try:
        env_d = _parse_env_digests(envf.read_text(encoding="utf-8"))
        lock_text = lockf.read_text(encoding="utf-8")
    except OSError:
        return False
    lock_d: dict[str, str] = {}
    cur = None
    for line in lock_text.splitlines():
        if line and not line.startswith((" ", "#")):
            cur = line.rstrip(":")
        elif cur and line.strip().startswith("digest:"):
            lock_d[cur] = line.split("digest:", 1)[1].strip()
    if not env_d or set(env_d) != set(lock_d):
        return False
    return all(env_d[k] == lock_d.get(k) for k in env_d)


def observe_state() -> SystemState:
    """Best-effort live SystemState. Endpoint identity comes from endpoints.yaml;
    any other running VM is foreign and its memsize is read from its .vmx."""
    endpoints = load_endpoints()
    ep_by_vmx = {Path(ep["vmx"]).resolve(): name for name, ep in endpoints.items()}
    running = vmrun_running()
    running_endpoints: set[str] = set()
    foreign: dict[str, int | None] = {}
    for vmx in running:
        rp = Path(vmx).resolve()
        if rp in ep_by_vmx:
            running_endpoints.add(ep_by_vmx[rp])
        else:
            foreign[rp.name] = vmx_memsize(vmx)
    total, free = ram_mb()
    return SystemState(
        physical_ram_mb=total,
        free_ram_mb=free,
        d_free_gb=disk_free_gb(),
        running_endpoints=running_endpoints,
        foreign_vms=foreign,
    )
