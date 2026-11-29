"""On-device findings (Pixel 5, Android 14, Chrome after a Gemini session).

* isolated renderers and the app zygote are no candidates without sockets of their own;
* only the process named like the target package has role ``target``;
* ``foreground_host`` needs the resumed task to be started by the target.
"""

import pytest

from tests.conftest import FixtureRunner, read_discovery_fixture
from tlslibhunter.discovery import engine, handoff
from tlslibhunter.discovery.gaps import GAP_FOREGROUND_UNVERIFIED
from tlslibhunter.discovery.profile import Candidate, gate_packages_from
from tlslibhunter.discovery.sockets import SocketEntry
from tlslibhunter.discovery.topology import is_app_zygote, is_non_networking_process
from tlslibhunter.utils.android_related import ProcessEntry, parse_foreground_package

CHROME = "com.android.chrome"
BARD = "com.google.android.apps.bard"
GSA = "com.google.android.googlequicksearchbox"
GSA_SEARCH = f"{GSA}:search"
SANDBOXED = f"{CHROME}:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0"
TASKS = read_discovery_fixture("dumpsys_activities_tasks.txt")
RESUMED_ONLY = read_discovery_fixture("dumpsys_activities_resumed.txt")

PROCESSES = [
    ProcessEntry(19460, 10187, CHROME),
    ProcessEntry(19578, 10187, f"{CHROME}:privileged_process0"),
    ProcessEntry(19558, 90000, SANDBOXED),
    ProcessEntry(19543, 10187, f"{CHROME}_zygote"),
    ProcessEntry(22612, 10156, GSA_SEARCH),
    ProcessEntry(11192, 10298, BARD),
]
PACKAGES = {CHROME: [10187], GSA: [10156], BARD: [10298]}
QUIC = SocketEntry("udp", "10.0.0.2", 4000, "142.250.1.1", 443, "01", 10156, 501)


def snapshot(activities=TASKS, inode_map=None, sockets=(QUIC,)):
    return engine.Snapshot(
        processes=list(PROCESSES),
        package_uids=dict(PACKAGES),
        sockets=list(sockets),
        foreground_package=parse_foreground_package(activities),
        foreground_task_root=handoff.resumed_task_root(activities),
        inode_map=inode_map,
    )


def classify(target, **kwargs):
    return {cand.process: cand for cand in engine.classify(snapshot(**kwargs), target)}


class TestNonNetworkingProcesses:
    @pytest.mark.parametrize(
        ("proc", "expected"),
        [
            (ProcessEntry(1, 90000, SANDBOXED), True),
            (ProcessEntry(1, 1099123, "x.y:iso"), True),  # user 10, isolated app id 99123
            (ProcessEntry(1, 10187, f"{CHROME}_zygote"), True),
            (ProcessEntry(1, 0, "zygote64"), False),
            (ProcessEntry(1, 10187, CHROME), False),
        ],
    )
    def test_kinds(self, proc, expected):
        assert is_non_networking_process(proc) is expected

    def test_system_zygote_is_not_app_zygote(self):
        assert not is_app_zygote(ProcessEntry(1, 0, "zygote"))

    def test_isolated_and_zygote_are_skipped(self):
        cands = classify(CHROME)
        assert SANDBOXED not in cands and f"{CHROME}_zygote" not in cands

    def test_kept_with_their_own_socket(self):
        own = SocketEntry("tcp", "10.0.0.2", 4001, "1.2.3.4", 443, "01", 90000, 777)
        cands = classify(CHROME, inode_map={777: [19558]}, sockets=(QUIC, own))
        assert cands[SANDBOXED].role == "sibling" and "net:tcp:443" in cands[SANDBOXED].evidence

    def test_no_root_uid_sockets_do_not_keep_the_zygote(self):
        chrome_socket = SocketEntry("tcp", "10.0.0.2", 4001, "1.2.3.4", 443, "01", 10187, 778)
        cands = classify(CHROME, sockets=(chrome_socket,))
        assert f"{CHROME}_zygote" not in cands and "net:uid-attributed" in cands[CHROME].evidence


class TestTargetRole:
    def test_only_main_process_is_target(self):
        cands = classify(CHROME)
        assert cands[CHROME].role == "target"
        assert cands[f"{CHROME}:privileged_process0"].role == "sibling"
        assert cands[f"{CHROME}:privileged_process0"].evidence == ["same_uid"]

    def test_target_sorted_before_siblings(self):
        assert list(classify(CHROME))[:2] == [CHROME, f"{CHROME}:privileged_process0"]

    def test_gate_packages_keep_target_first_when_only_siblings_run(self):
        cands = [
            Candidate(2, "a.a", "a.a", 10001, "delegate"),
            Candidate(1, f"{CHROME}:privileged_process0", CHROME, 10187, "sibling"),
        ]
        assert gate_packages_from(cands, CHROME) == [CHROME, "a.a"]
        assert gate_packages_from(cands) == ["a.a", CHROME]  # unchanged without target_package


class TestTaskRootParsing:
    def test_resumed_task_root_is_bard(self):
        assert handoff.resumed_task_id(TASKS) == 2285
        assert handoff.resumed_task_root(TASKS) == BARD

    def test_affinity_root_with_uid(self):
        text = TASKS.replace(" t2285}", " t2283}")
        assert handoff.resumed_task_root(text) == CHROME

    def test_old_task_record_affinity_without_uid(self):
        text = (
            "  * TaskRecord{1 #7 A=com.x.app U=10 StackId=1 sz=1}\n"
            "    ResumedActivity: ActivityRecord{2 u10 com.y/.M t7}\n"
        )
        assert handoff.resumed_task_root(text) == "com.x.app"

    def test_no_task_lines_is_unknown(self):
        assert handoff.resumed_task_root(RESUMED_ONLY) is None

    def test_command_keeps_task_headers(self):
        assert handoff.ACTIVITIES_COMMAND.startswith("dumpsys activity activities")
        assert "Task" in handoff.ACTIVITIES_COMMAND


class TestForegroundHandoff:
    def test_gemini_root_makes_gsa_a_delegate(self):
        search = classify(BARD)[GSA_SEARCH]
        assert search.role == "delegate"
        assert search.evidence == ["net:uid-attributed", "foreground_host", "handoff:task_root"]

    def test_chrome_target_gets_no_foreground_host_from_gsa(self):
        cands = classify(CHROME)
        assert GSA_SEARCH not in cands
        assert all("foreground_host" not in cand.evidence for cand in cands.values())

    def test_unparsable_task_keeps_old_behaviour_with_gap(self):
        evidence = classify(CHROME, activities=RESUMED_ONLY)[GSA_SEARCH].evidence
        assert evidence == ["net:uid-attributed", "foreground_host"]
        gaps = engine.foreground_gaps(snapshot(activities=RESUMED_ONLY), CHROME)
        assert [gap["code"] for gap in gaps] == [GAP_FOREGROUND_UNVERIFIED]

    def test_no_gap_when_task_root_known_or_target_in_front(self):
        assert engine.foreground_gaps(snapshot(), CHROME) == []
        assert engine.foreground_gaps(snapshot(activities=RESUMED_ONLY), GSA) == []

    def test_target_in_front_is_its_own_foreground_host(self):
        assert engine.handoff_foreground(snapshot(), GSA) == GSA


class TestRecordedFixtureStillWorks:
    def test_gemini_fixture_without_task_lines_keeps_foreground_host_and_reports_gap(self):
        profile = engine.discover(FixtureRunner(), BARD, sleep=lambda _: None)
        search = {cand.process: cand for cand in profile.candidates}[GSA_SEARCH]
        assert search.role == "delegate" and "foreground_host" in search.evidence
        assert GAP_FOREGROUND_UNVERIFIED in {gap["code"] for gap in profile.gaps}

    def test_runner_reads_task_headers(self):
        runner = FixtureRunner({"dumpsys activity activities": TASKS})
        snap = engine.collect_snapshot(runner, root=False)
        assert (snap.foreground_package, snap.foreground_task_root) == (GSA, BARD)
        assert handoff.ACTIVITIES_COMMAND in runner.commands
