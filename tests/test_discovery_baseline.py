"""Tests for ``discover --baseline``: idle baseline -> interaction diff, any-port sockets with root."""

import ipaddress

import pytest

from tlslibhunter.discovery import engine
from tlslibhunter.discovery.sockets import SocketEntry, is_connected_remote
from tlslibhunter.utils.android_related import ProcessEntry

APP = "com.app"
APP_NET = "com.app:net"
APP_AUX = "com.app:aux"  # sibling without sockets; sorts before :net by name
APP_UID = 10500
TCP_HEADER = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"


def tcp_row(slot: int, remote: str, port: int, inode: int, uid: int = APP_UID, state: str = "01") -> str:
    """One /proc/net/tcp row (addresses in kernel little-endian hex)."""
    remote_hex = ipaddress.IPv4Address(remote).packed[::-1].hex().upper()
    return f"   {slot}: 0200000A:A000 {remote_hex}:{port:04X} {state} 0:0 0:0 0  {uid}  0 {inode} 1 0 0\n"


BASELINE_TCP = TCP_HEADER + tcp_row(0, "1.2.3.4", 443, 111)
INTERACT_TCP = (
    TCP_HEADER
    + tcp_row(0, "1.2.3.4", 443, 111)
    + tcp_row(1, "5.6.7.8", 443, 222)
    + tcp_row(2, "5.6.7.8", 8443, 333)
    + tcp_row(3, "127.0.0.1", 9000, 444)
)
FD_LISTING = (
    "PID 100\nlrwx 1 -> socket:[111]\nPID 101\nlrwx 1 -> socket:[222]\nlrwx 1 -> socket:[333]\nlrwx 1 -> socket:[444]\n"
)
MAPS_LISTING = (
    "PID 100\nSTAT 100 (com.app) S 1 1 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"
    "7000-8000 r-xp 00000000 fd:21 77 /system/lib64/libc.so\n"
    "PID 101\nSTAT 101 (com.app:net) S 1 1 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 6000 0 0\n"
    "7000-8000 r-xp 00000000 fd:21 77 /system/lib64/libc.so\n"
)


class PhasedRunner:
    """Fake device whose /proc/net/tcp answer depends on the discovery phase (set via ``on_phase``)."""

    def __init__(self, root: bool = True):
        self.root = root
        self.phase = None
        self.phases: list[str] = []
        self.commands: list[str] = []

    def on_phase(self, phase: str) -> None:
        self.phase = phase
        self.phases.append(phase)

    def __call__(self, cmd: str) -> str:
        self.commands.append(cmd)
        if cmd == engine.ROOT_CHECK_COMMAND:
            return "uid=0(root)" if self.root else ""
        if cmd.startswith("ps -A"):
            return "PID UID NAME\n100 10500 com.app\n101 10500 com.app:net\n102 10500 com.app:aux\n"
        if cmd.startswith("pm list packages"):
            return f"package:{APP} uid:{APP_UID}\n"
        if cmd.startswith("dumpsys activity activities"):
            return f"topResumedActivity=ActivityRecord{{abc u0 {APP}/.Main t1}}\n"
        if cmd.rstrip("'").endswith("/proc/net/tcp"):
            return INTERACT_TCP if self.phase == engine.PHASE_INTERACT else BASELINE_TCP
        if "/proc/net/" in cmd:
            return TCP_HEADER  # readable but empty tables
        if "/proc/$p/fd" in cmd:
            return FD_LISTING
        if "/proc/$p/maps" in cmd:
            return MAPS_LISTING
        return ""


def run_discover(baseline: float, root: bool = True, sleeps=None):
    runner = PhasedRunner(root=root)
    sleep = sleeps.append if sleeps is not None else (lambda _: None)
    profile = engine.discover(
        runner, APP, duration=2, interval=2, baseline=baseline, on_phase=runner.on_phase, sleep=sleep
    )
    return profile, runner


def by_name(profile):
    return {cand.process: cand for cand in profile.candidates}


class TestBaselineDiff:
    def test_phases_are_announced_in_order(self):
        _, runner = run_discover(baseline=4)
        assert runner.phases == ["baseline", "interact"]

    def test_baseline_period_is_sampled_with_injected_sleep(self):
        sleeps = []
        run_discover(baseline=4, sleeps=sleeps)
        assert sleeps == [2, 2]

    def test_new_socket_owner_gets_new_after_baseline(self):
        cands = by_name(run_discover(baseline=4)[0])
        assert engine.EVIDENCE_NEW_AFTER_BASELINE in cands[APP_NET].evidence
        assert cands[APP].evidence == ["net:tcp:443", "foreground_host"]

    def test_new_after_baseline_ranks_first_within_role(self):
        profile, _ = run_discover(baseline=4)
        # target first (role), then the sibling with a new socket before the idle one
        assert [cand.process for cand in profile.candidates] == [APP, APP_NET, APP_AUX]

    def test_without_baseline_only_interact_phase_and_name_order(self):
        profile, runner = run_discover(baseline=0)
        assert runner.phases == ["interact"]
        assert [cand.process for cand in profile.candidates] == [APP, APP_AUX, APP_NET]
        assert all(engine.EVIDENCE_NEW_AFTER_BASELINE not in cand.evidence for cand in profile.candidates)

    def test_no_root_marks_uid_attributed_sockets_new(self):
        cands = by_name(run_discover(baseline=4, root=False)[0])
        assert cands[APP].evidence[:2] == ["net:uid-attributed", engine.EVIDENCE_NEW_AFTER_BASELINE]

    def test_on_phase_is_optional(self):
        profile = engine.discover(PhasedRunner(), APP, duration=0, baseline=2, sleep=lambda _: None)
        assert profile.candidates


class TestAnyPortAfterBaseline:
    def test_port_8443_counts_with_baseline_and_root(self):
        cands = by_name(run_discover(baseline=4)[0])
        assert "net:tcp:8443" in cands[APP_NET].evidence

    def test_port_8443_ignored_without_baseline(self):
        cands = by_name(run_discover(baseline=0)[0])
        assert "net:tcp:8443" not in cands[APP_NET].evidence
        assert cands[APP_NET].evidence[0] == "net:tcp:443"

    def test_port_8443_ignored_without_root(self):
        cands = by_name(run_discover(baseline=4, root=False)[0])
        assert not any(item.startswith("net:tcp:") for cand in cands.values() for item in cand.evidence)

    def test_loopback_never_counts(self):
        cands = by_name(run_discover(baseline=4)[0])
        assert "net:tcp:9000" not in cands[APP_NET].evidence

    def test_fd_scan_includes_uid_of_new_any_port_socket_only_with_baseline(self):
        procs = [ProcessEntry(300, 10700, "com.other")]
        entry = SocketEntry("tcp", "10.0.0.2", 4000, "5.6.7.8", 8443, "01", 10700, 555)
        assert engine.fd_scan_pids(procs, [entry]) == []
        assert engine.fd_scan_pids(procs, [entry], frozenset({111})) == [300]
        assert engine.fd_scan_pids(procs, [entry], frozenset({555})) == []


class TestIsConnectedRemote:
    @pytest.mark.parametrize(
        ("remote", "port", "expected"),
        [("5.6.7.8", 8443, True), ("127.0.0.1", 8443, False), ("::1", 80, False), ("0.0.0.0", 0, False)],
    )
    def test_shapes(self, remote, port, expected):
        entry = SocketEntry("tcp", "10.0.0.2", 4000, remote, port, "01", 10500, 1)
        assert is_connected_remote(entry) is expected


class TestBaselineCli:
    def test_flag_default_and_value(self):
        from tlslibhunter.discover_cli import build_discover_parser

        assert build_discover_parser().parse_args([APP]).baseline == 0
        assert build_discover_parser().parse_args([APP, "--baseline", "5"]).baseline == 5

    def test_phase_cues_printed_to_stderr(self, capsys):
        from tlslibhunter import discover_cli

        args = discover_cli.build_discover_parser().parse_args(
            [APP, "--baseline", "4", "--duration", "2", "--interval", "0"]
        )
        assert discover_cli.run_discover(args, runner=PhasedRunner()) == 0
        err = capsys.readouterr().err
        assert "Keep the app idle for 4 s" in err
        assert err.index("Keep the app idle") < err.index("Use the app now (2 s)")
