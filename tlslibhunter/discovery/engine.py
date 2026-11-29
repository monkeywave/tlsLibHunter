"""Discovery orchestration: snapshot the device, classify processes, merge samples.

Every device access goes through an injected ``runner`` (``cmd -> stdout``,
``""`` on failure), so the whole pipeline is testable with recorded output.
:func:`make_adb_runner` builds the real runner on top of
:func:`~tlslibhunter.utils.adb.adb_shell`. Root commands use ``su -c '...'``
(as in :mod:`tlslibhunter.utils.android_process`) or, on ``su`` builds that only
accept a target user, ``su 0 sh -c '...'`` (:func:`detect_root_style`).

Evidence and ordering:

* ``discover(..., baseline=N)`` first samples an idle period; sockets whose inode
  was not seen then add ``net:new-after-baseline`` and rank their candidate
  first within its role. With root, such new sockets count on *any* remote port
  (non-loopback), not only 443/853.
* Roles: only the process named exactly like the target package is ``target``;
  its ``pkg:xyz`` processes (and other processes of the target's UID) are
  ``sibling``. Isolated processes (app id 90000-99999) and app zygotes
  (``<pkg>_zygote``) never network, so they are candidates only with sockets of
  their own (root, per PID).
* ``foreground_host`` marks a hand-off only when the resumed activity's task
  was started by the target (task root ``I=``/``A=`` in ``dumpsys activity
  activities``; also ``handoff:task_root``). When the task cannot be parsed,
  the foreground package is trusted as before and a ``foreground_unverified``
  gap is recorded.
* Empty runner output where output was expected is recorded as a gap
  (:mod:`tlslibhunter.discovery.gaps`).
* Samples are merged per process name; when a name shows up as a different
  process instance (new pid, or a new ``/proc/<pid>/stat`` starttime), the newer
  instance replaces the ``net:``/``tls_lib:`` evidence (which decides
  ``confirmed``) instead of merging it; other evidence is still merged.
"""

from __future__ import annotations

import re
import shlex
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace

from tlslibhunter.discovery import sockets
from tlslibhunter.discovery.gaps import (
    FOREGROUND_DETAIL,
    FOREGROUND_UNVERIFIED_DETAIL,
    GAP_FD_VISIBILITY_INCOMPLETE,
    GAP_FOREGROUND_UNAVAILABLE,
    GAP_FOREGROUND_UNVERIFIED,
    GAP_MAPS_UNAVAILABLE,
    GAP_NO_ROOT,
    GAP_SOCKET_TABLE_UNAVAILABLE,
    NO_ROOT_DETAIL,
    Gap,
    make_gap,
    silent_pids_gap,
    unique_gaps,
)
from tlslibhunter.discovery.handoff import (
    ACTIVITIES_COMMAND,
    OomLink,
    OomProcess,
    delegate_packages,
    parse_oom_adj_sources,
    parse_oom_processes,
    resumed_task_root,
    top_activity_pids,
)
from tlslibhunter.discovery.probe import ProbeResult, probe_package_evidence, unmapped_descriptors
from tlslibhunter.discovery.profile import (
    ROLE_DELEGATE,
    ROLE_SDK_SANDBOX,
    ROLE_SHARED_SYSTEM,
    ROLE_SIBLING,
    ROLE_TARGET,
    ROLES,
    Candidate,
    Profile,
    gate_packages_from,
)
from tlslibhunter.discovery.shared_delegates import is_shared_delegate, load_shared_delegates
from tlslibhunter.discovery.text import safe_text
from tlslibhunter.discovery.tls_libs import (
    EVIDENCE_NET,
    EVIDENCE_TLS_LIB,
    build_maps_scan_script,
    is_tls_confirmed,
    parse_maps_tls_libs,
    parse_stat_starttimes,
    tls_lib_evidence,
)
from tlslibhunter.discovery.topology import (
    SDK_SANDBOX_NAME_SUFFIX,
    is_non_networking_process,
    parse_pm_packages_uids,
    validate_package_name,
)
from tlslibhunter.discovery.uids import same_app
from tlslibhunter.utils.adb import adb_shell
from tlslibhunter.utils.android_related import (
    _PS_COMMAND,
    ProcessEntry,
    is_plausible_delegate,
    package_of,
    parse_foreground_package,
    parse_ps_output,
)

Runner = Callable[[str], str]
# Package -> evidence learned outside the snapshots (``discover --probe``).
ProbeEvidence = dict[str, list[str]]
# Called with "baseline" / "interact" when ``discover`` enters a sampling phase.
PhaseCallback = Callable[[str], None]

PM_COMMAND = "pm list packages -U"
OOM_COMMAND = "dumpsys activity oom"
ROOT_CHECK_COMMAND = "su -c id"
ROOT_STYLE_SU_C = "su-c"
ROOT_STYLE_SU_0 = "su0"
ROOT_STYLES = (ROOT_STYLE_SU_C, ROOT_STYLE_SU_0)
PHASE_BASELINE = "baseline"
PHASE_INTERACT = "interact"
FINGERPRINT_COMMAND = "getprop ro.build.fingerprint"
PROC_NET_PROTOCOLS = ("tcp", "tcp6", "udp", "udp6")
# Without root, sockets are only attributable per UID; DNS (53) and DoT (853)
# are mostly resolver traffic, so only 443 counts.
UID_ATTRIBUTED_PORTS = (443,)

EVIDENCE_UID_ATTRIBUTED = "net:uid-attributed"
EVIDENCE_FOREGROUND_HOST = "foreground_host"
EVIDENCE_HANDOFF_TASK_ROOT = "handoff:task_root"
EVIDENCE_SAME_UID = "same_uid"
EVIDENCE_OOM_BOUND_BY = "oom_bound_by:"
EVIDENCE_NEW_AFTER_BASELINE = "net:new-after-baseline"

_VERSION_CODE_RE = re.compile(r"versionCode=(\d+)")


@dataclass
class Snapshot:
    """Device state at one point in time; ``inode_map`` is None without root."""

    processes: list[ProcessEntry] = field(default_factory=list)
    package_uids: dict[str, list[int]] = field(default_factory=dict)
    sockets: list[sockets.SocketEntry] = field(default_factory=list)
    foreground_package: str | None = None
    # Package that started the resumed activity's task; None if it could not be parsed.
    foreground_task_root: str | None = None
    oom_processes: list[OomProcess] = field(default_factory=list)
    oom_links: list[OomLink] = field(default_factory=list)
    inode_map: dict[int, list[int]] | None = None
    # Device reads that came back empty (see discovery.gaps).
    gaps: list[Gap] = field(default_factory=list)

    @property
    def root(self) -> bool:
        return self.inode_map is not None


# --------------------------------------------------------------------------- device access


def as_root(cmd: str, style: str = ROOT_STYLE_SU_C) -> str:
    """Wrap ``cmd`` (which must not contain single quotes) for ``style``.

    ``su-c`` -> ``su -c '<cmd>'``; ``su0`` -> ``su 0 sh -c '<cmd>'``.
    """
    if style == ROOT_STYLE_SU_C:
        return f"su -c '{cmd}'"
    if style == ROOT_STYLE_SU_0:
        return f"su 0 sh -c '{cmd}'"
    raise ValueError(f"unknown root style: {style!r} (expected one of {ROOT_STYLES})")


def make_adb_runner(serial: str | None = None) -> Runner:
    """Runner over ``adb shell``; returns ``""`` when the command fails."""

    def run(cmd: str) -> str:
        rc, out = adb_shell(cmd, serial=serial)
        return out if rc == 0 else ""

    return run


def detect_root_style(runner: Runner) -> str | None:
    """``su-c`` if ``su -c`` grants uid 0, else ``su0`` if ``su 0 sh -c`` does, else None."""
    if "uid=0" in runner(ROOT_CHECK_COMMAND):
        return ROOT_STYLE_SU_C
    if "uid=0" in runner(as_root("id", ROOT_STYLE_SU_0)):
        return ROOT_STYLE_SU_0
    return None


def detect_root(runner: Runner) -> bool:
    """True if ``su`` grants uid 0 on the device (in any supported style)."""
    return detect_root_style(runner) is not None


def resolve_root(runner: Runner, root: bool | None, root_style: str | None) -> tuple[bool, str]:
    """``(has_root, style)``: detected when ``root`` is None, else ``root`` with ``root_style`` (default su-c)."""
    if root is None:
        detected = detect_root_style(runner)
        return detected is not None, detected or ROOT_STYLE_SU_C
    return root, root_style or ROOT_STYLE_SU_C


def _read_sockets(
    runner: Runner, root: bool, root_style: str = ROOT_STYLE_SU_C, gaps: list[Gap] | None = None
) -> list[sockets.SocketEntry]:
    """Rows of every /proc/net table; unreadable (empty) tables are added to ``gaps``."""
    entries: list[sockets.SocketEntry] = []
    unreadable: list[str] = []
    for protocol in PROC_NET_PROTOCOLS:
        cmd = f"cat /proc/net/{protocol}"
        text = runner(as_root(cmd, root_style) if root else cmd)
        if not text.strip():
            unreadable.append(f"/proc/net/{protocol}")
        entries += sockets.parse_proc_net(text, protocol)
    if unreadable and gaps is not None:
        gaps.append(make_gap(GAP_SOCKET_TABLE_UNAVAILABLE, ", ".join(unreadable) + " unreadable"))
    return entries


def tls_socket_uids(entries: Iterable[sockets.SocketEntry], ports: Iterable[int]) -> set[int]:
    """UIDs owning at least one socket to a remote port in ``ports``."""
    wanted = tuple(ports)
    return {entry.uid for entry in entries if sockets.is_remote_tls_port(entry, wanted)}


def is_new_after_baseline(entry: sockets.SocketEntry, baseline_inodes: frozenset[int] | None) -> bool:
    """True if a baseline was taken and ``entry``'s inode was not seen in it."""
    return baseline_inodes is not None and entry.inode not in baseline_inodes


def is_relevant_socket(entry: sockets.SocketEntry, baseline_inodes: frozenset[int] | None = None) -> bool:
    """A remote 443/853 socket, or (after a baseline) a new socket to any non-loopback remote port."""
    if sockets.is_remote_tls_port(entry):
        return True
    return is_new_after_baseline(entry, baseline_inodes) and sockets.is_connected_remote(entry)


def fd_scan_pids(
    processes: Iterable[ProcessEntry],
    entries: Iterable[sockets.SocketEntry],
    baseline_inodes: frozenset[int] | None = None,
) -> list[int]:
    """PIDs worth an fd scan: those whose UID owns a relevant socket (:func:`is_relevant_socket`)."""
    uids = {entry.uid for entry in entries if is_relevant_socket(entry, baseline_inodes)}
    return [proc.pid for proc in processes if proc.uid in uids]


def _scan_fds(
    runner: Runner, pids: list[int], root_style: str = ROOT_STYLE_SU_C, gaps: list[Gap] | None = None
) -> dict[int, list[int]]:
    """Socket inode -> PIDs; PIDs whose fd listing came back empty are added to ``gaps``."""
    if not pids:
        return {}
    text = runner(as_root(sockets.build_fd_scan_script(pids), root_style))
    if gaps is not None:
        gaps += silent_pids_gap(GAP_FD_VISIBILITY_INCOMPLETE, "fd listing", text, pids)
    return sockets.parse_fd_socket_listing(text)


def _read_foreground(runner: Runner, gaps: list[Gap]) -> tuple[str | None, str | None]:
    """``(foreground package, its task's root package)`` from one ``dumpsys activity activities``."""
    text = runner(ACTIVITIES_COMMAND)
    foreground = parse_foreground_package(text)
    if foreground is None:
        gaps.append(make_gap(GAP_FOREGROUND_UNAVAILABLE, FOREGROUND_DETAIL))
    return foreground, resumed_task_root(text)


def collect_snapshot(
    runner: Runner,
    root: bool,
    *,
    root_style: str = ROOT_STYLE_SU_C,
    baseline_inodes: frozenset[int] | None = None,
) -> Snapshot:
    """Read processes, package UIDs, sockets, foreground app and oom bindings once.

    ``baseline_inodes`` (root) widens the fd scan to UIDs owning sockets that are
    new since the baseline, on any remote port.
    """
    gaps: list[Gap] = [] if root else [make_gap(GAP_NO_ROOT, NO_ROOT_DETAIL)]
    processes = parse_ps_output(runner(_PS_COMMAND))
    entries = _read_sockets(runner, root, root_style, gaps)
    oom_text = runner(OOM_COMMAND)
    inode_map = None
    if root:
        inode_map = _scan_fds(runner, fd_scan_pids(processes, entries, baseline_inodes), root_style, gaps)
    package_uids = parse_pm_packages_uids(runner(PM_COMMAND))
    foreground, task_root = _read_foreground(runner, gaps)
    return Snapshot(
        processes=processes,
        package_uids=package_uids,
        sockets=entries,
        foreground_package=foreground,
        foreground_task_root=task_root,
        oom_processes=parse_oom_processes(oom_text),
        oom_links=parse_oom_adj_sources(oom_text),
        inode_map=inode_map,
        gaps=gaps,
    )


def socket_inodes(snapshot: Snapshot) -> set[int]:
    """Inodes of every live socket in ``snapshot``."""
    return {entry.inode for entry in snapshot.sockets}


# --------------------------------------------------------------------------- classification


@dataclass
class _Context:
    """Per-snapshot lookups shared by the classification helpers."""

    snapshot: Snapshot
    target_package: str
    delegates: list[str]
    packages_by_uid: dict[int, list[str]]
    sockets_by_pid: dict[int, list[sockets.SocketEntry]]
    uid_attributed: set[int]
    top_pids: list[int]
    probe_evidence: ProbeEvidence = field(default_factory=dict)
    # Socket inodes seen during ``discover --baseline``; None without a baseline.
    baseline_inodes: frozenset[int] | None = None
    # Without root: UIDs owning a UID-attributed socket that is new after the baseline.
    new_uid_attributed: set[int] = field(default_factory=set)
    # Foreground package that counts for this target (see :func:`handoff_foreground`).
    foreground_package: str | None = None


def _packages_by_uid(package_uids: dict[str, list[int]]) -> dict[int, list[str]]:
    by_uid: dict[int, list[str]] = {}
    for package, uids in package_uids.items():
        for uid in uids:
            by_uid.setdefault(uid, []).append(package)
    return by_uid


def _tls_sockets_by_pid(
    snapshot: Snapshot, baseline_inodes: frozenset[int] | None = None
) -> dict[int, list[sockets.SocketEntry]]:
    if not snapshot.root:
        return {}
    relevant = [entry for entry in snapshot.sockets if is_relevant_socket(entry, baseline_inodes)]
    return sockets.owners_by_pid(relevant, snapshot.inode_map or {})


def new_uid_attributed_uids(entries: Iterable[sockets.SocketEntry], baseline_inodes: frozenset[int] | None) -> set[int]:
    """UIDs owning a UID-attributed (port 443) socket whose inode is new after the baseline."""
    return {
        entry.uid
        for entry in entries
        if sockets.is_remote_tls_port(entry, UID_ATTRIBUTED_PORTS) and is_new_after_baseline(entry, baseline_inodes)
    }


def probe_delegates(target_package: str, probe_evidence: ProbeEvidence, known: Iterable[str]) -> list[str]:
    """Non-shared probe packages that are plausible delegates and not already in ``known``."""
    known_set = set(known)
    return [
        package
        for package in probe_evidence
        if package not in known_set
        and not is_shared_delegate(package)
        and is_plausible_delegate(package, target_package)
    ]


def is_foreground_handoff(snapshot: Snapshot, target_package: str) -> bool:
    """True if another app's resumed activity sits in a task the target started."""
    foreground = snapshot.foreground_package
    return foreground not in (None, target_package) and snapshot.foreground_task_root == target_package


def handoff_foreground(snapshot: Snapshot, target_package: str) -> str | None:
    """The foreground package as far as it concerns ``target_package``.

    The target itself always counts. Another package counts only if its task
    was started by the target (a hand-off), or, when the task root could not be
    parsed, unverified as before (see :func:`foreground_gaps`).
    """
    foreground = snapshot.foreground_package
    if foreground is None or foreground == target_package or snapshot.foreground_task_root is None:
        return foreground
    return foreground if is_foreground_handoff(snapshot, target_package) else None


def foreground_gaps(snapshot: Snapshot, target_package: str) -> list[Gap]:
    """``foreground_unverified`` when another app is in front and its task root is unknown."""
    foreground = snapshot.foreground_package
    if foreground in (None, target_package) or snapshot.foreground_task_root is not None:
        return []
    return [make_gap(GAP_FOREGROUND_UNVERIFIED, FOREGROUND_UNVERIFIED_DETAIL)]


def _build_context(
    snapshot: Snapshot,
    target_package: str,
    probe_evidence: ProbeEvidence | None = None,
    baseline_inodes: frozenset[int] | None = None,
) -> _Context:
    probe_evidence = probe_evidence or {}
    foreground = handoff_foreground(snapshot, target_package)
    delegates = delegate_packages(target_package, foreground, snapshot.oom_links, load_shared_delegates())
    delegates += probe_delegates(target_package, probe_evidence, delegates)
    uid_attributed = set() if snapshot.root else tls_socket_uids(snapshot.sockets, UID_ATTRIBUTED_PORTS)
    return _Context(
        snapshot=snapshot,
        target_package=target_package,
        delegates=delegates,
        packages_by_uid=_packages_by_uid(snapshot.package_uids),
        sockets_by_pid=_tls_sockets_by_pid(snapshot, baseline_inodes),
        uid_attributed=uid_attributed,
        top_pids=top_activity_pids(snapshot.oom_processes),
        probe_evidence=probe_evidence,
        baseline_inodes=baseline_inodes,
        new_uid_attributed=set() if snapshot.root else new_uid_attributed_uids(snapshot.sockets, baseline_inodes),
        foreground_package=foreground,
    )


def resolve_package(proc: ProcessEntry, ctx: _Context) -> str:
    """Package of ``proc``: its name prefix if installed, else the package owning its UID."""
    named = package_of(proc.name)
    if named in ctx.snapshot.package_uids:
        return named
    owners = ctx.packages_by_uid.get(proc.uid, [])
    return owners[0] if owners else named


def _target_uids(ctx: _Context) -> list[int]:
    """UIDs of the target: from ``pm``, plus those of its (networking) processes."""
    uids = list(ctx.snapshot.package_uids.get(ctx.target_package, []))
    target_procs = (
        proc
        for proc in ctx.snapshot.processes
        if package_of(proc.name) == ctx.target_package and not is_non_networking_process(proc)
    )
    return uids + [proc.uid for proc in target_procs]


def _role_of(proc: ProcessEntry, package: str, ctx: _Context) -> str | None:
    if package == ctx.target_package:
        return ROLE_TARGET if proc.name == ctx.target_package else ROLE_SIBLING
    if proc.name == ctx.target_package + SDK_SANDBOX_NAME_SUFFIX:
        return ROLE_SDK_SANDBOX
    if any(same_app(proc.uid, uid) for uid in _target_uids(ctx)):
        return ROLE_SIBLING
    if package in ctx.delegates:
        return ROLE_DELEGATE
    if is_shared_delegate(package):
        return ROLE_SHARED_SYSTEM
    return None


def _net_evidence(proc: ProcessEntry, ctx: _Context) -> list[str]:
    if not ctx.snapshot.root:
        return _uid_net_evidence(proc, ctx)
    owned = ctx.sockets_by_pid.get(proc.pid, [])
    evidence = [sockets.socket_evidence(entry) for entry in owned]
    if any(is_new_after_baseline(entry, ctx.baseline_inodes) for entry in owned):
        evidence.append(EVIDENCE_NEW_AFTER_BASELINE)
    return evidence


def _uid_net_evidence(proc: ProcessEntry, ctx: _Context) -> list[str]:
    if proc.uid not in ctx.uid_attributed:
        return []
    new = [EVIDENCE_NEW_AFTER_BASELINE] if proc.uid in ctx.new_uid_attributed else []
    return [EVIDENCE_UID_ATTRIBUTED] + new


def _is_foreground_host(proc: ProcessEntry, package: str, ctx: _Context) -> bool:
    if package != ctx.foreground_package:
        return False
    return not ctx.top_pids or proc.pid in ctx.top_pids


def _foreground_evidence(proc: ProcessEntry, package: str, ctx: _Context) -> list[str]:
    if not _is_foreground_host(proc, package, ctx):
        return []
    verified = is_foreground_handoff(ctx.snapshot, ctx.target_package)
    return [EVIDENCE_FOREGROUND_HOST] + ([EVIDENCE_HANDOFF_TASK_ROOT] if verified else [])


def _oom_evidence(proc: ProcessEntry, ctx: _Context) -> list[str]:
    related = {ctx.target_package, *ctx.delegates}
    return [
        safe_text(EVIDENCE_OOM_BOUND_BY + link.client_process)
        for link in ctx.snapshot.oom_links
        if link.served_pid == proc.pid and package_of(link.client_process) in related
    ]


def _evidence_for(proc: ProcessEntry, package: str, role: str, ctx: _Context) -> list[str]:
    evidence = _net_evidence(proc, ctx)
    evidence += _foreground_evidence(proc, package, ctx)
    evidence += _oom_evidence(proc, ctx)
    if role in (ROLE_DELEGATE, ROLE_SHARED_SYSTEM):
        evidence += ctx.probe_evidence.get(package, [])
    if role == ROLE_SIBLING and _shares_target_uid(proc, ctx):
        evidence.append(EVIDENCE_SAME_UID)
    return _unique(evidence)


def _shares_target_uid(proc: ProcessEntry, ctx: _Context) -> bool:
    return any(same_app(proc.uid, uid) for uid in _target_uids(ctx))


def _owns_sockets(proc: ProcessEntry, ctx: _Context) -> bool:
    """True if ``proc`` itself holds a relevant socket (root, PID-attributed)."""
    return ctx.snapshot.root and bool(ctx.sockets_by_pid.get(proc.pid))


def _is_skipped_non_networking(proc: ProcessEntry, ctx: _Context) -> bool:
    """Isolated processes and app zygotes are skipped unless they own sockets themselves."""
    return is_non_networking_process(proc) and not _owns_sockets(proc, ctx)


def _unique(items: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _has_net_evidence(evidence: list[str]) -> bool:
    return any(item.startswith("net:") for item in evidence)


def _is_kept(role: str, evidence: list[str]) -> bool:
    """Target-side processes always; delegates with any evidence; shared ones only with sockets."""
    if role == ROLE_DELEGATE:
        return bool(evidence)
    if role == ROLE_SHARED_SYSTEM:
        return _has_net_evidence(evidence)
    return True


def _candidate_for(proc: ProcessEntry, ctx: _Context) -> Candidate | None:
    if _is_skipped_non_networking(proc, ctx):
        return None
    package = resolve_package(proc, ctx)
    role = _role_of(proc, package, ctx)
    if role is None:
        return None
    evidence = _evidence_for(proc, package, role, ctx)
    if not _is_kept(role, evidence):
        return None
    return Candidate(
        pid=proc.pid,
        process=proc.name,
        package=package,
        uid=proc.uid,
        role=role,
        evidence=evidence,
        starttime=proc.starttime,
    )


def _sort_key(cand: Candidate) -> tuple[int, bool, str]:
    return (ROLES.index(cand.role), EVIDENCE_NEW_AFTER_BASELINE not in cand.evidence, cand.process)


def sort_candidates(candidates: Iterable[Candidate]) -> list[Candidate]:
    """Order by role (target first, shared system last), then new-after-baseline first, then process name."""
    return sorted(candidates, key=_sort_key)


def classify(
    snapshot: Snapshot,
    target_package: str,
    probe_evidence: ProbeEvidence | None = None,
    baseline_inodes: frozenset[int] | None = None,
) -> list[Candidate]:
    """Candidates for ``target_package``; unrelated processes (and VPN noise) are dropped.

    ``probe_evidence`` (package -> ``handoff:binder:`` evidence) adds those packages'
    processes as delegates (shared system ones still need a TLS socket to be kept).
    ``baseline_inodes`` adds ``net:new-after-baseline`` (and, with root, any-port sockets).
    """
    ctx = _build_context(snapshot, target_package, probe_evidence, baseline_inodes)
    candidates = (_candidate_for(proc, ctx) for proc in snapshot.processes)
    return sort_candidates(cand for cand in candidates if cand is not None)


# --------------------------------------------------------------------------- TLS library confirmation


def read_tls_libs(runner: Runner, pids: list[int], root_style: str = ROOT_STYLE_SU_C) -> dict[int, list[str]]:
    """TLS library labels mapped by each PID (one root call for all of them)."""
    if not pids:
        return {}
    return parse_maps_tls_libs(runner(as_root(build_maps_scan_script(pids), root_style)))


@dataclass
class MapsScan:
    """One root read of candidate PIDs' executable maps and ``/proc/<pid>/stat``."""

    libs: dict[int, list[str]] = field(default_factory=dict)
    starttimes: dict[int, int] = field(default_factory=dict)
    gaps: list[Gap] = field(default_factory=list)


def scan_maps_and_stat(runner: Runner, pids: list[int], root_style: str = ROOT_STYLE_SU_C) -> MapsScan:
    """TLS libraries and starttimes of ``pids``; PIDs whose maps came back empty become a gap."""
    if not pids:
        return MapsScan()
    text = runner(as_root(build_maps_scan_script(pids, with_stat=True), root_style))
    return MapsScan(
        libs=parse_maps_tls_libs(text),
        starttimes=parse_stat_starttimes(text),
        gaps=silent_pids_gap(GAP_MAPS_UNAVAILABLE, "maps", text, pids),
    )


def with_tls_lib_evidence(cand: Candidate, labels: list[str]) -> Candidate:
    """Copy of ``cand`` with ``tls_lib:`` evidence added and ``confirmed`` re-evaluated."""
    evidence = _unique(cand.evidence + tls_lib_evidence(labels))
    return replace(cand, evidence=evidence, confirmed=is_tls_confirmed(evidence))


def _confirmed_copy(cand: Candidate, scan: MapsScan) -> Candidate:
    confirmed = with_tls_lib_evidence(cand, scan.libs.get(cand.pid, []))
    return replace(confirmed, starttime=scan.starttimes.get(cand.pid, cand.starttime))


def confirm_candidates(
    runner: Runner,
    candidates: list[Candidate],
    *,
    root_style: str = ROOT_STYLE_SU_C,
    gaps: list[Gap] | None = None,
) -> list[Candidate]:
    """Add mapped-TLS-library evidence and starttimes to attributable (non-shared) candidates; needs root.

    PIDs whose maps could not be read are added to ``gaps`` (when given).
    """
    pids = [cand.pid for cand in candidates if cand.is_attributable]
    scan = scan_maps_and_stat(runner, pids, root_style)
    if gaps is not None:
        gaps += scan.gaps
    return [_confirmed_copy(cand, scan) if cand.is_attributable else cand for cand in candidates]


# --------------------------------------------------------------------------- sampling


def is_confirmation_evidence(item: str) -> bool:
    """``net:`` and ``tls_lib:`` evidence: what :func:`is_tls_confirmed` decides on."""
    return item.startswith((EVIDENCE_NET, EVIDENCE_TLS_LIB))


def carried_evidence(previous: Candidate | None, cand: Candidate) -> list[str]:
    """Evidence of ``previous`` that survives into ``cand``'s sample.

    The same process instance keeps everything; a different instance (another
    pid, or another starttime) keeps only evidence that does not confirm, so a
    socket of one instance never confirms a TLS library of another.
    """
    if previous is None:
        return []
    if previous.same_instance(cand):
        return previous.evidence
    return [item for item in previous.evidence if not is_confirmation_evidence(item)]


def merge_candidates(merged: dict[str, Candidate], sample: Iterable[Candidate]) -> dict[str, Candidate]:
    """Merge one sample into ``merged`` (keyed by process name): union evidence, latest pid wins.

    ``confirmed`` is re-derived from the union, so a socket seen in one sample and
    a TLS library seen in another still confirm the candidate, as long as both
    come from the same process instance (:func:`carried_evidence`).
    """
    for cand in sample:
        evidence = _unique(carried_evidence(merged.get(cand.process), cand) + cand.evidence)
        merged[cand.process] = replace(cand, evidence=evidence, confirmed=is_tls_confirmed(evidence))
    return merged


def sample_count(duration: float, interval: float) -> int:
    """Number of snapshots taken over ``duration`` seconds (at least one)."""
    if interval <= 0:
        return 1
    return max(1, int(duration // interval))


def collect_candidates(
    runner: Runner,
    target_package: str,
    root: bool,
    probe_evidence: ProbeEvidence | None = None,
    *,
    root_style: str = ROOT_STYLE_SU_C,
    baseline_inodes: frozenset[int] | None = None,
    gaps: list[Gap] | None = None,
) -> list[Candidate]:
    """Candidates from one snapshot; with root, TLS-library evidence is added (``confirm_candidates``).

    Gaps of the snapshot (and of the maps read) are appended to ``gaps`` when given.
    """
    snapshot = collect_snapshot(runner, root, root_style=root_style, baseline_inodes=baseline_inodes)
    if gaps is not None:
        gaps += snapshot.gaps + foreground_gaps(snapshot, target_package)
    candidates = classify(snapshot, target_package, probe_evidence, baseline_inodes)
    return confirm_candidates(runner, candidates, root_style=root_style, gaps=gaps) if root else candidates


def sample_candidates(
    runner: Runner,
    target_package: str,
    root: bool,
    samples: int,
    interval: float,
    sleep: Callable = time.sleep,
    probe_evidence: ProbeEvidence | None = None,
    *,
    root_style: str = ROOT_STYLE_SU_C,
    baseline_inodes: frozenset[int] | None = None,
    gaps: list[Gap] | None = None,
) -> list[Candidate]:
    """Take ``samples`` snapshots ``interval`` seconds apart and merge their candidates."""
    merged: dict[str, Candidate] = {}
    for index in range(samples):
        if index:
            sleep(interval)
        sample = collect_candidates(
            runner,
            target_package,
            root,
            probe_evidence,
            root_style=root_style,
            baseline_inodes=baseline_inodes,
            gaps=gaps,
        )
        merge_candidates(merged, sample)
    return sort_candidates(merged.values())


def collect_baseline_inodes(
    runner: Runner,
    root: bool,
    baseline: float,
    interval: float,
    sleep: Callable = time.sleep,
    root_style: str = ROOT_STYLE_SU_C,
) -> frozenset[int]:
    """Socket inodes seen while sampling an idle period of ``baseline`` seconds (one snapshot per interval)."""
    inodes: set[int] = set()
    for _ in range(sample_count(baseline, interval)):
        inodes |= {entry.inode for entry in _read_sockets(runner, root, root_style)}
        sleep(max(interval, 0.0))
    return frozenset(inodes)


# --------------------------------------------------------------------------- profile


def read_device_fingerprint(runner: Runner) -> str | None:
    return runner(FINGERPRINT_COMMAND).strip() or None


def version_code_command(package: str) -> str:
    """``dumpsys package <package>`` filtered to ``versionCode``; raises ValueError on a bad name."""
    return f"dumpsys package {shlex.quote(validate_package_name(package))} | grep versionCode"


def read_version_code(runner: Runner, package: str) -> int | None:
    """``versionCode`` of ``package`` from ``dumpsys package``, or None."""
    output = runner(version_code_command(package))
    match = _VERSION_CODE_RE.search(output)
    return int(match.group(1)) if match else None


def process_patterns_from(candidates: Iterable[Candidate]) -> list[str]:
    """Process names of attributable (non-shared) candidates, deduplicated in order."""
    return _unique(cand.process for cand in candidates if cand.is_attributable)


def discover(
    runner: Runner,
    target_package: str,
    duration: float = 0.0,
    interval: float = 2.0,
    *,
    target: str | None = None,
    root: bool | None = None,
    sleep: Callable = time.sleep,
    probe: ProbeResult | None = None,
    baseline: float = 0.0,
    on_phase: PhaseCallback | None = None,
    root_style: str | None = None,
) -> Profile:
    """Sample the device for ``duration`` seconds and build a capture :class:`Profile`.

    ``probe`` (from :func:`~tlslibhunter.discovery.probe.run_probe`) adds the
    packages behind the binder interfaces the target called; unmapped ones are
    listed in ``binder_descriptors``.

    With ``baseline`` > 0 the device is first sampled for ``baseline`` seconds
    while the app is idle (``on_phase("baseline")``); sockets not seen then add
    ``net:new-after-baseline``. ``on_phase("interact")`` marks the start of the
    normal sampling. ``root_style`` (``su-c``/``su0``) applies when ``root`` is
    given; otherwise root and its style are detected. Empty device reads are
    reported in ``Profile.gaps``.
    """
    validate_package_name(target_package)
    has_root, style = resolve_root(runner, root, root_style)
    baseline_inodes = None
    if baseline > 0:
        _notify(on_phase, PHASE_BASELINE)
        baseline_inodes = collect_baseline_inodes(runner, has_root, baseline, interval, sleep, style)
    _notify(on_phase, PHASE_INTERACT)
    samples = sample_count(duration, interval)
    probe_evidence = probe_package_evidence(probe) if probe else None
    gaps: list[Gap] = []
    candidates = sample_candidates(
        runner,
        target_package,
        has_root,
        samples,
        interval,
        sleep,
        probe_evidence,
        root_style=style,
        baseline_inodes=baseline_inodes,
        gaps=gaps,
    )
    return Profile(
        target=target or target_package,
        target_package=target_package,
        gate_packages=gate_packages_from(candidates, target_package),
        process_patterns=process_patterns_from(candidates),
        device_fingerprint=read_device_fingerprint(runner),
        version_code=read_version_code(runner, target_package),
        candidates=candidates,
        binder_descriptors=unmapped_descriptors(probe) if probe else [],
        gaps=unique_gaps(gaps),
    )


def _notify(on_phase: PhaseCallback | None, phase: str) -> None:
    if on_phase is not None:
        on_phase(phase)
