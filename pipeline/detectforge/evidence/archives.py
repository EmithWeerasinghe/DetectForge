"""Archive prune/offload selection (PLAN.md §16.5, rev 3.4a).

Pure selection (`plan_prune`) is unit-tested; the filesystem actions (`sha256_file`,
`offload_file`) are thin wrappers exercised at bring-up. A file is deleted ONLY if the
rotation matcher recognises it AND (it is older than retention OR it is offloaded and
its recorded hash still matches). Sidecars are deleted only after their primary; an
orphan sidecar is kept until it ages out. The current day's open file is never touched.
Pruning stays dry-run until gate M1 passes.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from .rotation import classify

REPO_ROOT = Path(__file__).resolve().parents[3]
GATE_M1_MARKER = REPO_ROOT / "docs" / "evidence" / "gates" / "archive-rotation.PASSED"
_SHA256_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")


@dataclass
class FileRec:
    name: str
    age_days: float
    is_current_day: bool
    offloaded_verified: bool = False
    offload_hash_ok: bool = False


@dataclass
class Decision:
    name: str
    delete: bool
    reason: str


def gate_m1_passed() -> bool:
    return GATE_M1_MARKER.exists()


def _primary_deletable(rec: FileRec, retention_days: float) -> bool:
    if rec.is_current_day:
        return False
    if rec.offloaded_verified and rec.offload_hash_ok:
        return True
    return rec.age_days > retention_days


def plan_prune(files: list[FileRec], retention_days: float) -> list[Decision]:
    """Decide delete/keep for each file. Pure; order-independent."""
    by_name = {f.name: f for f in files}
    cls = {f.name: classify(f.name) for f in files}

    # Which primaries will be deleted?
    primary_delete: dict[str, bool] = {}
    for f in files:
        c = cls[f.name]
        if c is not None and not c.is_sidecar:
            primary_delete[f.name] = _primary_deletable(f, retention_days)

    decisions: list[Decision] = []
    for f in files:
        c = cls[f.name]
        if c is None:
            decisions.append(
                Decision(f.name, False, "unknown-name (kept, not a Wazuh rotation file)")
            )
            continue
        if f.is_current_day:
            decisions.append(Decision(f.name, False, "current-day open file (never pruned)"))
            continue
        if not c.is_sidecar:
            d = primary_delete.get(f.name, False)
            if d:
                why = (
                    "offloaded-verified (hash matches)"
                    if (f.offloaded_verified and f.offload_hash_ok)
                    else f"older than retention ({f.age_days:.1f} > {retention_days} d)"
                )
            else:
                why = f"within retention ({f.age_days:.1f} <= {retention_days} d)"
            decisions.append(Decision(f.name, d, why))
            continue
        # sidecar: pair with whichever candidate primary exists (uncompressed OR .gz;
        # the .sum name drops the .gz, M1 finding).
        present = [p for p in (c.primary_candidates or (c.primary_name,)) if p in by_name]
        if present:
            primary = present[0]
            if primary_delete.get(primary, False):
                decisions.append(Decision(f.name, True, f"sidecar of deleted primary {primary}"))
            else:
                decisions.append(Decision(f.name, False, f"primary {primary} kept; sidecar kept"))
        else:
            # orphan sidecar: keep until it ages out
            if f.age_days > retention_days:
                decisions.append(Decision(f.name, True, "orphan sidecar older than retention"))
            else:
                decisions.append(Decision(f.name, False, "orphan sidecar within retention"))
    return decisions


# --- Filesystem helpers (exercised at bring-up / gate M1) ---


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_sidecar_hash(text: str) -> str | None:
    """Extract a sha256 hex token from a .sum sidecar (tolerant; confirmed at M1)."""
    m = _SHA256_RE.search(text)
    return m.group(1).lower() if m else None


def sidecar_matches(primary_sha: str, sidecar_text: str) -> bool:
    recorded = parse_sidecar_hash(sidecar_text)
    return recorded is not None and recorded == primary_sha.lower()
