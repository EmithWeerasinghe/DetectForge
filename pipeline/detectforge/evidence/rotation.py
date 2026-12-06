"""Wazuh archive/alert rotation-name matcher (PLAN.md §16.5, rev 3.4a).

Anchored grammar — a name is classified ONLY if it matches exactly; anything else is
unknown and KEPT by the pruner. The grammar is confirmed against real Wazuh 4.14.11
output in gate M1 (docs/evidence/gates/archive-rotation.txt) before pruning is enabled;
until then the pruner runs dry-run only.

Primary:  ossec-(archive|alerts)-DD[-NNN].(json|log)[.gz]
Sidecar:  <primary>.sum   (checksum sidecar; pruned only after its primary)

DD is exactly two digits; NNN (optional rotation counter) is exactly three digits.
Near-misses such as `ossec-archive-6.json` or `ossec-archive-06-1.json` are left
unknown (KEPT) deliberately; if real output differs, M1 reveals it and the grammar
is adjusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PRIMARY = re.compile(
    r"^ossec-(?P<kind>archive|alerts)-(?P<day>\d{2})(?:-(?P<part>\d{3}))?"
    r"\.(?P<ext>json|log)(?P<gz>\.gz)?$"
)
_SIDECAR_SUFFIX = ".sum"


@dataclass(frozen=True)
class RotationFile:
    name: str
    kind: str  # "archive" | "alerts"
    day: int
    part: int | None
    ext: str  # "json" | "log"
    compressed: bool
    is_sidecar: bool
    primary_name: str  # a sidecar's primary; a primary points to itself


def _classify_primary(name: str) -> RotationFile | None:
    m = _PRIMARY.match(name)
    if not m:
        return None
    return RotationFile(
        name=name,
        kind=m.group("kind"),
        day=int(m.group("day")),
        part=(int(m.group("part")) if m.group("part") else None),
        ext=m.group("ext"),
        compressed=bool(m.group("gz")),
        is_sidecar=False,
        primary_name=name,
    )


def classify(name: str) -> RotationFile | None:
    """Return a RotationFile for a recognised primary or sidecar, else None (keep)."""
    primary = _classify_primary(name)
    if primary is not None:
        return primary
    if name.endswith(_SIDECAR_SUFFIX):
        base = name[: -len(_SIDECAR_SUFFIX)]
        bp = _classify_primary(base)
        if bp is not None:
            return RotationFile(
                name=name,
                kind=bp.kind,
                day=bp.day,
                part=bp.part,
                ext=bp.ext,
                compressed=bp.compressed,
                is_sidecar=True,
                primary_name=base,
            )
    return None
