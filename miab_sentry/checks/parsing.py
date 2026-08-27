"""Shared parsing helpers.

The previous implementation had four near-identical `_parse_int` functions with
subtly different semantics. There is one here, and it distinguishes "zero" from
"could not tell", which is the distinction the whole false-OK class of bugs
turned on.
"""

from __future__ import annotations

import re
from typing import Optional

_INT_RE = re.compile(r"-?\d+")


def first_int(text: str) -> Optional[int]:
    """First integer in the text, or None if there is none."""
    m = _INT_RE.search(text or "")
    return int(m.group()) if m else None


def last_int(text: str) -> Optional[int]:
    """Integer on the last non-empty line, or None."""
    for line in reversed((text or "").splitlines()):
        if line.strip():
            m = _INT_RE.search(line)
            return int(m.group()) if m else None
    return None


def to_float(token: str) -> Optional[float]:
    """Parse a possibly percent-suffixed number.

    `pvesm status` prints values like '12.34%'; the previous parser called
    int() on that and threw, silently dropping every storage row.
    """
    if token is None:
        return None
    cleaned = str(token).strip().rstrip("%")
    try:
        return float(cleaned)
    except (TypeError, ValueError):
        return None


def to_int(token: str) -> Optional[int]:
    value = to_float(token)
    return None if value is None else int(value)


def human_bytes(n: float | int | None) -> str:
    if n is None:
        return "?"
    size = float(n)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if abs(size) < 1024 or unit == "ТБ":
            return f"{size:.0f} {unit}" if unit == "Б" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} ТБ"


def usable(result) -> bool:
    """True when a command produced output we can actually parse.

    A non-zero exit with empty stdout means the tool is missing or failed --
    the caller must report `unknown`, not a healthy zero.
    """
    return bool(result.stdout.strip()) and result.exit_code == 0
