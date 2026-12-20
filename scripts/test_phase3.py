"""Fast regressions for the Phase 3 judge. No sandbox or model required."""
from contextlib import nullcontext, redirect_stderr
import io
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

if __package__:
    from . import phase3
else:
    import phase3


def call_events(request, outcome, *lifecycle, decision="ALLOW"):
    fields = dict(request_id=request, task_id="session", subject_id="pi",
                  workspace_id="ws-test", workspace_source="managed", decision=decision)
    yield dict(type="tool_decision", **fields)
    if lifecycle:
        fields["workload_id"] = "workload-" + request
        yield dict(type="tool_execution", **fields)
        yield dict(type="workload_validating", workload_id=fields["workload_id"])
        for stage in lifecycle:
            yield dict(type="workload_" + stage, workload_id=fields["workload_id"])
    yield dict(type="tool_completed", outcome=outcome, **fields)


def successful_call(request):
    return list(call_events(request, "succeeded", "preparing", "starting", "started", "cleanup_started", "finished"))


class TraceTests(unittest.TestCase):
    def test_reject_different_bindings_across_requests(self):
        first, second = successful_call("a"), successful_call("b")
        counts = dict(attempts=2, admitted=2)
        phase3.check_trace([*first, *second], counts)
        for key in ("workspace_id", "subject_id", "task_id"):
            changed = [dict(e, **{key: "other"}) if "request_id" in e else e for e in second]
            with self.subTest(key=key), self.assertRaises(AssertionError):
                phase3.check_trace([*first, *changed], counts)

    def test_reject_identity_changes_at_execution_or_completion(self):
        good = successful_call("a")
        for stage in ("tool_execution", "tool_completed"):
            for key in ("subject_id", "task_id", "workspace_id", "request_id"):
                events = [dict(e, **{key: "other"}) if e["type"] == stage else e for e in good]
                with self.subTest(stage=stage, key=key), self.assertRaises(AssertionError):
                    phase3.check_trace(events, dict(attempts=1, admitted=1))

    def test_reject_overlapping_workloads_through_cleanup(self):
        first, second = successful_call("a"), successful_call("b")
        # Both traces look valid in isolation. Start the second Guest before
        # cleanup, during cleanup, or just before the first request completes.
        kinds = [e["type"] for e in first]
        cleanup = kinds.index("workload_cleanup_started")
        for stage in ("workload_cleanup_started", "workload_finished", "tool_completed"):
            cut = kinds.index(stage)
            events = [*first[:cut], *second[:cleanup], *first[cut:], *second[cleanup:]]
            with self.subTest(stage=stage), self.assertRaises(AssertionError):
                phase3.check_trace(events, dict(attempts=2, admitted=2))

    def test_one_pass_counts_admissions_even_before_allocation_or_start(self):
        events = [
            *call_events("a", "not_started", decision="DENY"),
            *call_events("b", "not_started"),
            *call_events("c", "runtime_failed", "rejected", "failed"),
            *call_events("d", "canceled", "preparing", "cleanup_started", "failed"),
            *call_events("e", "timed_out", "preparing", "starting", "cleanup_started", "failed"),
            *call_events("f", "command_failed", "preparing", "starting", "started", "cleanup_started", "finished"),
        ]
        completed = phase3.check_trace(iter(events), dict(attempts=6, admitted=5))
        self.assertEqual([e["request_id"] for e in completed], list("abcdef"))
        with self.assertRaises(AssertionError):
            phase3.check_trace(events, dict(attempts=6, admitted=4))

    def test_disconnect_diagnostic_does_not_replace_audit_completion(self):
        events = list(call_events("a", "canceled", "preparing", "starting", "started", "cleanup_started", "failed"))
        failure = dict(type="session_failed", reason="session_canceled")
        counts = dict(attempts=1, admitted=1)
        phase3.check_trace([*events, failure], counts, disconnected=True)
        with self.assertRaises(AssertionError):
            phase3.check_trace([*events, failure], counts)
        with self.assertRaises(AssertionError):
            phase3.check_trace([*events[:-1], failure], counts, disconnected=True)

    def test_reject_incomplete_or_extra_events_and_retained_resources(self):
        good = successful_call("a")
        for events in (
            [dict(e, subject_id="") if "request_id" in e else e for e in good],
            [e for e in good if e["type"] != "workload_started"],
            [e for e in good if e["type"] != "workload_cleanup_started"],
            [*good, dict(type="workload_started", workload_id="extra")],
            [*good[:-1], good[-2], good[-1]],
            [*good, *good],
            [*good[:-1], dict(good[-1], resources_retained=True)],
            [*good[:-1], dict(good[-1], cleanup_failed=True)],
            [*good[:-1], dict(good[-1], workload_id="wrong")],
        ):
            with self.subTest(events=events), self.assertRaises(AssertionError):
                phase3.check_trace(events, dict(attempts=1, admitted=1))


class JudgeTests(unittest.TestCase):
    def test_verify_autonomous_candidate_regardless_of_action_sequence(self):
        for outcomes, partial in ((["succeeded"], False), (["succeeded", "not_started"], True),
                                  (["succeeded", "command_failed"], True)):
            report = dict(completed=[dict(outcome=s) for s in outcomes], partial=partial)
            original = {"labels.sh": b"original"}
            with (self.subTest(outcomes=outcomes), tempfile.TemporaryDirectory() as root,
                  mock.patch.dict(os.environ, AGENTGUARD_CGROUP_ROOT=root),
                  mock.patch.object(sys, "argv", ["phase3.py", "--bridge"]),
                  mock.patch.object(phase3, "fixture", return_value=original),
                  mock.patch.object(phase3, "session", return_value=nullcontext((None, report))),
                  mock.patch.object(phase3, "verify") as verify, redirect_stderr(io.StringIO())):
                phase3.main()
                verify.assert_called_once_with(report, original)


class ProtocolTests(unittest.TestCase):
    def test_direct_ready_and_pi_goal(self):
        # Mimic the first and last frames on each side of the Pi adapter.
        script = """
import json, pathlib, sys
bridge = sys.argv[1] == "--bridge"
ready = dict(op="ready", workspace_access="read_only", default_timeout_s=5, max_timeout_s=5, max_script_bytes=128)
print(json.dumps(dict(goal=sys.argv[2]) if bridge else ready), flush=True)
assert json.loads(input()) == (dict(script=":") if bridge else dict(op="shell", script=":"))
reply = dict(outcome="succeeded")
print(json.dumps(dict(result=reply) if bridge else reply), flush=True)
assert json.loads(input()) == (dict(done="end") if bridge else dict(op="finish"))
if bridge:
    print(json.dumps(dict(done="end")), flush=True)
pathlib.Path(sys.argv[3]).write_text(json.dumps(dict(attempts=0, admitted=0)))
"""
        def command(model, result, *flags):
            return [sys.executable, "-B", "-c", script, model or "direct", phase3.GOAL, result]

        for mode in (None, "--bridge"):
            with self.subTest(mode=mode), mock.patch.object(phase3, "command", command):
                with phase3.session("--workspace-access", "read_only", model=mode) as (call, _):
                    self.assertEqual(call(":"), dict(outcome="succeeded"))

    def test_partial_reply_and_stalled_input_time_out(self):
        cmd = [sys.executable, "-B", "-c", "import time; print('{', end='', flush=True); time.sleep(10)"]
        with phase3.helper(cmd, subprocess.DEVNULL) as proc:
            with self.assertRaises(TimeoutError):
                phase3.receive(proc, timeout=0.1)
            with self.assertRaises(TimeoutError):
                phase3.send(proc, {"script": "x" * (1 << 20)}, timeout=0.1)

    def test_interactive_stdio_inherited_and_hung_helper_killed(self):
        with mock.patch.object(subprocess, "Popen") as launch, mock.patch.object(os, "killpg") as kill:
            proc = launch.return_value
            proc.stdin = proc.poll.return_value = None
            proc.wait.side_effect = [subprocess.TimeoutExpired("fake", 15), -signal.SIGKILL]
            with phase3.helper(["fake"], subprocess.DEVNULL, autonomous=True):
                self.assertNotIn("stdin", launch.call_args.kwargs)
                self.assertNotIn("stdout", launch.call_args.kwargs)
                self.assertTrue(launch.call_args.kwargs["start_new_session"])
            proc.terminate.assert_called_once()
            kill.assert_called_once_with(proc.pid, signal.SIGKILL)
            self.assertEqual(proc.wait.call_args_list, [mock.call(timeout=15), mock.call(timeout=5)])


if __name__ == "__main__":
    unittest.main()
