"""Report sanitisation (PLAN.md §9, §17 hostile-telemetry suite).

Telemetry is untrusted. Any attacker-controlled string that reaches a rendered
report is first stripped of control/ANSI sequences and length-bounded, so it
cannot move the cursor, inject terminal escapes, or smuggle hidden text. XML
escaping for emitted rules is handled in the compiler; this module covers the
human-facing report path. Nothing here ever executes or interprets input.
"""

from __future__ import annotations

import re
import unicodedata

# ANSI / VT escape sequences (CSI, OSC, and a lone ESC).
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.")


def strip_control_chars(text: str) -> str:
    """Remove ANSI escapes and C0/C1 control characters (keep normal whitespace)."""
    text = _ANSI_RE.sub("", text)
    out = []
    for ch in text:
        if ch in ("\t", "\n", " "):
            out.append(ch)
            continue
        if unicodedata.category(ch) in ("Cc", "Cf"):  # control / format (zero-width)
            continue
        out.append(ch)
    return "".join(out)


def sanitize_field(value: str, max_len: int = 2000) -> str:
    """Sanitise one report field: strip control chars, collapse newlines, bound length."""
    cleaned = strip_control_chars(str(value)).replace("\n", " ").replace("\t", " ")
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len] + "…[truncated]"
    return cleaned
