"""Tests for ``Profile.gaps``: empty device reads are reported instead of read as "nothing there"."""

import json

import pytest

from tests.conftest import FixtureRunner
from tlslibhunter import discover_cli
from tlslibhunter.discovery import engine, gaps
from tlslibhunter.discovery.profile import Profile

BARD = "com.google.android.apps.bard"


def blanking(runner, predicate):
    """Wrap ``runner`` so commands matching ``predicate`` come back empty (a failed read)."""

    def run(cmd):
        return "" if predicate(cmd) else runner(cmd)

    run.commands = runner.commands
    return run


def gap_codes(runner, root=None):
    return {gap["code"] for gap in engine.discover(runner, BARD, root=root, sleep=lambda _: None).gaps}


class TestGapTruthTable:
    def test_no_root(self):
        assert gaps.GAP_NO_ROOT in gap_codes(FixtureRunner(root=False))

    def test_root_has_no_no_root_gap(self):
        assert gaps.GAP_NO_ROOT not in gap_codes(FixtureRunner())

    def test_empty_fd_output(self):
        codes = gap_codes(blanking(FixtureRunner(), lambda cmd: "/proc/$p/fd" in cmd))
        assert gaps.GAP_FD_VISIBILITY_INCOMPLETE in codes

    def test_empty_maps_output(self):
        codes = gap_codes(blanking(FixtureRunner(), lambda cmd: "/proc/$p/maps" in cmd))
        assert gaps.GAP_MAPS_UNAVAILABLE in codes

    def test_unreadable_socket_table(self):
        runner = blanking(FixtureRunner(), lambda cmd: cmd.rstrip("'").endswith("/proc/net/udp6"))
        profile = engine.discover(runner, BARD, sleep=lambda _: None)
        (gap,) = [g for g in profile.gaps if g["code"] == gaps.GAP_SOCKET_TABLE_UNAVAILABLE]
        assert gap["detail"] == "/proc/net/udp6 unreadable"

    def test_foreground_unavailable(self):
        codes = gap_codes(blanking(FixtureRunner(), lambda cmd: cmd.startswith("dumpsys activity activities")))
        assert gaps.GAP_FOREGROUND_UNAVAILABLE in codes

    def test_no_root_skips_root_only_gaps(self):
        codes = gap_codes(FixtureRunner(root=False))
        assert not codes & {gaps.GAP_FD_VISIBILITY_INCOMPLETE, gaps.GAP_MAPS_UNAVAILABLE}

    def test_gaps_deduplicated_across_samples(self):
        profile = engine.discover(FixtureRunner(root=False), BARD, duration=6, interval=2, sleep=lambda _: None)
        codes = [gap["code"] for gap in profile.gaps]
        assert len(codes) == len(set(codes))


class TestGapHelpers:
    def test_silent_pids_finds_missing_and_empty_sections(self):
        text = "PID 1\nlrwx -> socket:[5]\nPID 2\ntotal 0\n"
        assert gaps.silent_pids(text, [1, 2, 3]) == [2, 3]

    def test_stat_line_alone_is_not_content(self):
        assert gaps.silent_pids("PID 7\nSTAT 7 (x) S 1\n", [7]) == [7]

    def test_detail_is_escaped_and_capped(self):
        gap = gaps.make_gap("x", "evil\x1b[31m" + "a" * 500)
        assert "\x1b" not in gap["detail"] and len(gap["detail"]) <= 120

    def test_unique_keeps_first_per_code(self):
        items = [gaps.make_gap("a", "1"), gaps.make_gap("b", "2"), gaps.make_gap("a", "3")]
        assert gaps.unique_gaps(items) == [{"code": "a", "detail": "1"}, {"code": "b", "detail": "2"}]

    def test_pid_list_is_capped(self):
        assert gaps.pid_list_text(list(range(10))) == "0, 1, 2, 3, 4, 5, 6, 7, ... (+2)"


class TestGapOutput:
    def profile(self):
        return Profile(target=BARD, target_package=BARD, gaps=[gaps.make_gap(gaps.GAP_NO_ROOT, gaps.NO_ROOT_DETAIL)])

    def test_table_prints_discovery_incomplete(self):
        text = discover_cli.format_candidate_table(self.profile())
        assert f"discovery incomplete: no_root ({gaps.NO_ROOT_DETAIL})" in text

    def test_table_escapes_gap_strings(self):
        profile = Profile(target=BARD, target_package=BARD, gaps=[{"code": "x\x1b]0;", "detail": "y"}])
        assert "\x1b" not in discover_cli.format_candidate_table(profile)

    def test_json_includes_gaps(self):
        assert json.loads(discover_cli.render_profile(self.profile(), True))["gaps"][0]["code"] == "no_root"

    @pytest.mark.parametrize("root", [True, False])
    def test_cli_json_carries_gaps(self, root, capsys):
        args = discover_cli.build_discover_parser().parse_args([BARD, "--json", "--duration", "0"])
        discover_cli.run_discover(args, runner=FixtureRunner(root=root))
        codes = {gap["code"] for gap in json.loads(capsys.readouterr().out)["gaps"]}
        assert (gaps.GAP_NO_ROOT in codes) is (not root)
