"""Why a discovery result may be incomplete (``Profile.gaps``).

The runner returns ``""`` when a device command fails, so an empty or silent
answer where output was expected is recorded as a gap instead of being read as
"nothing there". Each gap is ``{"code": ..., "detail": ...}``; details are short
and escaped (:func:`~tlslibhunter.discovery.text.safe_text`), and
:func:`unique_gaps` keeps the first gap per code.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from tlslibhunter.discovery.text import safe_text

GAP_NO_ROOT = "no_root"
GAP_FD_VISIBILITY_INCOMPLETE = "fd_visibility_incomplete"
GAP_MAPS_UNAVAILABLE = "maps_unavailable"
GAP_SOCKET_TABLE_UNAVAILABLE = "socket_table_unavailable"
GAP_FOREGROUND_UNAVAILABLE = "foreground_unavailable"
GAP_FOREGROUND_UNVERIFIED = "foreground_unverified"

NO_ROOT_DETAIL = "no root: socket owner per PID unknown, /proc/<pid>/maps unread"
FOREGROUND_DETAIL = "resumed activity not parsable from dumpsys"
FOREGROUND_UNVERIFIED_DETAIL = "foreground host not tied to the target's task"

Gap = dict[str, str]

_PID_LINE_RE = re.compile(r"^PID (\d+)(?:\s.*)?$")
# Lines that do not show the PID's real content (``ls -l`` total, maps-script stat line).
_NON_CONTENT_PREFIXES = ("total ", "STAT ")
_MAX_LISTED_PIDS = 8


def make_gap(code: str, detail: str) -> Gap:
    return {"code": code, "detail": safe_text(detail)}


def unique_gaps(gaps: Iterable[Gap]) -> list[Gap]:
    """``gaps`` deduplicated by code (the first one wins), in order."""
    by_code: dict[str, Gap] = {}
    for gap in gaps:
        by_code.setdefault(gap["code"], gap)
    return list(by_code.values())


def _is_content(line: str) -> bool:
    stripped = line.strip()
    return bool(stripped) and not stripped.startswith(_NON_CONTENT_PREFIXES)


def silent_pids(text: str, pids: Iterable[int]) -> list[int]:
    """PIDs of a ``PID <pid>``-sectioned script output with no content lines (missing, denied or gone)."""
    answered: set[int] = set()
    current: int | None = None
    for line in text.splitlines():
        match = _PID_LINE_RE.match(line.strip())
        if match:
            current = int(match.group(1))
        elif current is not None and _is_content(line):
            answered.add(current)
    return [pid for pid in pids if pid not in answered]


def pid_list_text(pids: list[int]) -> str:
    """``"1, 2, 3"`` capped at a few PIDs (``", ... (+N)"`` for the rest)."""
    shown = ", ".join(str(pid) for pid in pids[:_MAX_LISTED_PIDS])
    rest = len(pids) - _MAX_LISTED_PIDS
    return f"{shown}, ... (+{rest})" if rest > 0 else shown


def silent_pids_gap(code: str, what: str, text: str, pids: list[int]) -> list[Gap]:
    """One gap (``code``) if any of ``pids`` produced no output, else none."""
    silent = silent_pids(text, pids)
    return [make_gap(code, f"{what} unreadable for PIDs {pid_list_text(silent)}")] if silent else []
