"""Pure parsers for UI/service hand-offs between Android apps.

``dumpsys activity oom`` prints one header line per process, optionally
followed by the binding that raised its priority (its "adj source")::

    Proc # 2: vis  F/ /BTOP LCMNFU  t: 0 19016:com.google.android.gms/u0a162 (service)
        com.google.android.gms/...LocationManagerService<=Proc{568:com.google...:search/u0a156}

Read: process 568 (the *client*) is bound to a service of process 19016 (the
*served* process). Together with the foreground package
(:func:`~tlslibhunter.utils.android_related.parse_foreground_package`) these
links tell which other apps do work on behalf of a target.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import NamedTuple

from tlslibhunter.utils.android_related import belongs_to_package, is_plausible_delegate, package_of

TOP_ACTIVITY_REASON = "top-activity"

# Discovery's view of ``dumpsys activity activities``: the resumed activity plus
# every task header (the stock grep keeps only the ResumedActivity lines).
ACTIVITIES_COMMAND = "dumpsys activity activities | grep -E 'ResumedActivity|Task\\{|TaskRecord\\{'"

# Resumed activity record and its task id: "ActivityRecord{55afb25 u0 pkg/.Act t2285}".
_RESUMED_KEYS = ("topResumedActivity=", "mResumedActivity: ", "ResumedActivity: ")
_RESUMED_TASK_RE = r"ActivityRecord\{\S+ u\d+ [A-Za-z0-9_.]+/\S+ t(\d+)\}"
# "Task{b07c6cc #2285 type=standard I=pkg/.Act U=0 ..." or "A=10187:affinity" (older: TaskRecord, A=affinity).
_TASK_HEADER_RE = re.compile(r"\b(?:Task|TaskRecord)\{\S+ #(\d+)\b([^}]*)")
_TASK_INTENT_RE = re.compile(r"(?:^|\s)I=([A-Za-z0-9_.]+)/")
_TASK_AFFINITY_RE = re.compile(r"(?:^|\s)A=(?:\d+:)?([A-Za-z0-9_.]+)")

_OOM_HEADER_RE = re.compile(r"^\s*(?:Proc|PERS)\s*#\s*\d+:.*?\s(\d+):(\S+?)/\S+\s+\(([^)]*)\)")
_ADJ_SOURCE_RE = re.compile(r"<=Proc\{(\d+):(\S+?)/[^}]*\}")


class OomProcess(NamedTuple):
    """One process header of ``dumpsys activity oom``."""

    pid: int
    process: str
    reason: str


class OomLink(NamedTuple):
    """``client`` is bound to (and raises the priority of) ``served``."""

    client_process: str
    client_pid: int
    served_process: str
    served_pid: int


def _parse_header(line: str) -> OomProcess | None:
    match = _OOM_HEADER_RE.match(line)
    if not match:
        return None
    return OomProcess(int(match.group(1)), match.group(2), match.group(3))


def parse_oom_processes(text: str) -> list[OomProcess]:
    """Process headers (pid, process name, adj reason such as ``top-activity``)."""
    headers = (_parse_header(line) for line in text.splitlines())
    return [header for header in headers if header is not None]


def _link_from(line: str, served: OomProcess | None) -> OomLink | None:
    match = _ADJ_SOURCE_RE.search(line)
    if not match or served is None or _parse_header(line):
        return None
    return OomLink(match.group(2), int(match.group(1)), served.process, served.pid)


def parse_oom_adj_sources(text: str) -> list[OomLink]:
    """``Proc{...}`` adj-source bindings, attributed to the preceding process header."""
    links: list[OomLink] = []
    current: OomProcess | None = None
    for line in text.splitlines():
        current = _parse_header(line) or current
        link = _link_from(line, current)
        if link and link not in links:
            links.append(link)
    return links


def top_activity_pids(processes: Iterable[OomProcess]) -> list[int]:
    """PIDs whose adj reason says they host the top (foreground) activity."""
    return [proc.pid for proc in processes if proc.reason == TOP_ACTIVITY_REASON]


def bound_by_target(links: Iterable[OomLink], target_package: str) -> list[str]:
    """Packages of processes the target's processes are bound to (deduplicated, in order)."""
    packages: list[str] = []
    for link in links:
        served = package_of(link.served_process)
        if belongs_to_package(link.client_process, target_package) and served not in packages:
            packages.append(served)
    return packages


def delegate_packages(
    target_package: str,
    foreground_pkg: str | None,
    oom_links: Iterable[OomLink],
    shared: Iterable[str],
) -> list[str]:
    """Non-shared packages doing work for the target: the foreground host first, then bound ones.

    The target itself, launchers and systemui are never delegates.
    """
    shared_set = frozenset(shared)
    ordered = ([foreground_pkg] if foreground_pkg else []) + bound_by_target(oom_links, target_package)
    delegates: list[str] = []
    for package in ordered:
        if package in shared_set or package in delegates:
            continue
        if is_plausible_delegate(package, target_package):
            delegates.append(package)
    return delegates


def resumed_task_id(activities_text: str) -> int | None:
    """Task id (``t<id>``) of the resumed activity, in the same key order as the foreground lookup."""
    for key in _RESUMED_KEYS:
        match = re.search(re.escape(key) + _RESUMED_TASK_RE, activities_text)
        if match:
            return int(match.group(1))
    return None


def _task_root_from(attributes: str) -> str | None:
    """Root package of a task header: ``I=<pkg>/...``, else the affinity after ``A=[<uid>:]``."""
    for pattern in (_TASK_INTENT_RE, _TASK_AFFINITY_RE):
        match = pattern.search(attributes)
        if match:
            return package_of(match.group(1))
    return None


def resumed_task_root(activities_text: str) -> str | None:
    """Package that started the resumed activity's task, or None if the task cannot be found.

    Task ids are unique across Android users, so the ``U=`` of the header needs no check.
    """
    task_id = resumed_task_id(activities_text)
    if task_id is None:
        return None
    for match in _TASK_HEADER_RE.finditer(activities_text):
        if int(match.group(1)) == task_id:
            return _task_root_from(match.group(2))
    return None
