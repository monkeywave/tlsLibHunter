"""Tests for PID-safe process identity (``/proc/<pid>/stat`` starttime) and root runner styles."""

import pytest

from tests.conftest import FixtureRunner
from tlslibhunter.discovery import engine, watch
from tlslibhunter.discovery.profile import Candidate
from tlslibhunter.discovery.tls_libs import (
    build_maps_scan_script,
    parse_maps_tls_libs,
    parse_stat_starttime,
    parse_stat_starttimes,
)
from tlslibhunter.utils.android_related import ProcessEntry

STAT_TAIL = "S 1 1 0 0 -1 4194560 0 0 0 0 5 3 0 0 20 0 12 0 {start} 1234 56"


def stat_line(pid, comm, start):
    return f"{pid} ({comm}) " + STAT_TAIL.format(start=start)


def cand(pid=1, evidence=(), starttime=None, process="com.app"):
    return Candidate(pid, process, "com.app", 10500, "target", list(evidence), starttime=starttime)


class TestStatParser:
    def test_plain_comm(self):
        assert parse_stat_starttime(stat_line(42, "com.app", 987654)) == 987654

    def test_comm_with_spaces_and_parens(self):
        assert parse_stat_starttime(stat_line(42, "evil ) 1 2 (x) y", 555)) == 555

    @pytest.mark.parametrize("text", ["", "42 (truncated", "42 (x) S 1 2"])
    def test_malformed_is_none(self, text):
        assert parse_stat_starttime(text) is None

    def test_starttimes_from_maps_script_output(self):
        text = f"PID 7\nSTAT {stat_line(7, 'a b)', 100)}\nPID 8\nSTAT \nPID 9\nSTAT {stat_line(9, 'c', 300)}\n"
        assert parse_stat_starttimes(text) == {7: 100, 9: 300}

    def test_stat_lines_never_become_tls_labels(self):
        text = f"PID 7\nSTAT {stat_line(7, 'x /libssl.so', 1)}\n"
        assert parse_maps_tls_libs(text) == {7: []}

    def test_maps_script_without_stat_is_unchanged(self):
        assert build_maps_scan_script([1]) == 'for p in 1; do echo "PID $p"; grep r-xp /proc/$p/maps 2>/dev/null; done'

    def test_maps_script_with_stat_has_no_single_quotes(self):
        script = build_maps_scan_script([1, 2], with_stat=True)
        assert "'" not in script and "/proc/$p/stat" in script


class TestConfirmSetsStarttime:
    def test_starttime_read_in_the_maps_call(self):
        maps = f"PID 1\nSTAT {stat_line(1, 'com.app', 4242)}\n7000-8000 r-xp 0 fd:21 77 /data/app/lib/libflutter.so\n"
        runner = FixtureRunner({"su -c 'for p in 1;": maps})
        (confirmed,) = engine.confirm_candidates(runner, [cand()])
        assert confirmed.starttime == 4242 and confirmed.confirmed

    def test_process_entry_starttime_defaults_to_none(self):
        assert ProcessEntry(1, 10500, "com.app").starttime is None
        assert ProcessEntry(1, 10500, "com.app", 77).starttime == 77


class TestSameInstance:
    @pytest.mark.parametrize(
        ("a", "b", "expected"),
        [
            (cand(1, starttime=10), cand(1, starttime=10), True),
            (cand(1, starttime=10), cand(1, starttime=11), False),
            (cand(1, starttime=10), cand(2, starttime=10), False),
            (cand(1), cand(1, starttime=11), True),
        ],
    )
    def test_truth_table(self, a, b, expected):
        assert a.same_instance(b) is expected


class TestMergeAcrossRestart:
    def test_tls_lib_of_old_pid_does_not_confirm_socket_of_new_pid(self):
        merged = engine.merge_candidates({}, [cand(1, ["tls_lib:conscrypt/libssl.so", "foreground_host"])])
        engine.merge_candidates(merged, [cand(2, ["net:tcp:443"])])
        result = merged["com.app"]
        assert result.evidence == ["foreground_host", "net:tcp:443"] and not result.confirmed

    def test_same_pid_new_starttime_replaces_confirmation_evidence(self):
        merged = engine.merge_candidates({}, [cand(1, ["net:tcp:443"], starttime=100)])
        engine.merge_candidates(merged, [cand(1, ["tls_lib:conscrypt/libssl.so"], starttime=200)])
        assert merged["com.app"].evidence == ["tls_lib:conscrypt/libssl.so"] and not merged["com.app"].confirmed

    def test_same_instance_still_merges_and_confirms(self):
        merged = engine.merge_candidates({}, [cand(1, ["net:tcp:443"], starttime=100)])
        engine.merge_candidates(merged, [cand(1, ["tls_lib:conscrypt/libssl.so"], starttime=100)])
        assert merged["com.app"].confirmed


class TestWatchRestart:
    def test_starttime_change_is_a_restart(self):
        events = watch.diff_candidates({"com.app": cand(1, starttime=100)}, {"com.app": cand(1, starttime=200)})
        assert [e.event for e in events] == ["process_restarted"]

    def test_unknown_starttime_is_not_a_restart(self):
        events = watch.diff_candidates({"com.app": cand(1)}, {"com.app": cand(1, starttime=200)})
        assert events == []

    def test_restart_by_starttime_resets_state(self):
        state = watch.advance_state({"com.app": cand(1, ["a"], 100)}, {"com.app": cand(1, ["b"], 200)})
        assert state["com.app"].evidence == ["b"]


class StyleRunner:
    """Answers ``id`` as root only for the given su styles."""

    def __init__(self, working=()):
        self.working = set(working)
        self.commands = []

    def __call__(self, cmd):
        self.commands.append(cmd)
        if cmd == "su -c id" and "su-c" in self.working:
            return "uid=0(root) gid=0(root)"
        if cmd == "su 0 sh -c 'id'" and "su0" in self.working:
            return "uid=0(root) gid=0(root)"
        return ""


class TestRootStyles:
    @pytest.mark.parametrize(
        ("working", "style"),
        [(("su-c", "su0"), "su-c"), (("su-c",), "su-c"), (("su0",), "su0"), ((), None)],
    )
    def test_detect_root_style(self, working, style):
        assert engine.detect_root_style(StyleRunner(working)) == style
        assert engine.detect_root(StyleRunner(working)) is (style is not None)

    def test_su_c_is_tried_first(self):
        runner = StyleRunner(("su-c",))
        engine.detect_root_style(runner)
        assert runner.commands == ["su -c id"]

    @pytest.mark.parametrize(
        ("style", "expected"),
        [("su-c", "su -c 'cat /proc/net/tcp'"), ("su0", "su 0 sh -c 'cat /proc/net/tcp'")],
    )
    def test_as_root_shapes(self, style, expected):
        assert engine.as_root("cat /proc/net/tcp", style) == expected

    def test_as_root_default_is_su_c(self):
        assert engine.as_root("id") == "su -c 'id'"

    def test_as_root_rejects_unknown_style(self):
        with pytest.raises(ValueError):
            engine.as_root("id", "sudo")

    def test_su0_style_is_threaded_through_discovery(self):
        runner = StyleRunner(("su0",))
        engine.discover(runner, "com.app", sleep=lambda _: None)
        root_cmds = [cmd for cmd in runner.commands if cmd.startswith("su ")]
        assert "su 0 sh -c 'cat /proc/net/tcp'" in root_cmds
        assert all(cmd.startswith("su 0 sh -c ") for cmd in root_cmds if cmd != "su -c id")

    def test_explicit_root_style_is_used(self):
        runner = FixtureRunner()
        engine.collect_snapshot(runner, True, root_style="su0")
        assert engine.as_root("cat /proc/net/udp6", "su0") in runner.commands

    def test_watch_threads_the_style(self, monkeypatch):
        import threading

        calls = []

        def sampler(runner, package, root, probe_evidence=None, **kwargs):
            calls.append((root, kwargs.get("root_style")))
            return []

        monkeypatch.setattr(watch, "collect_candidates", sampler)
        stop = threading.Event()
        stop.set()
        list(watch.watch(StyleRunner(("su0",)), "com.app", 0, stop))
        assert calls == [(True, "su0")]
