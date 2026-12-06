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
