import copy
import difflib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch as mock_patch

if __package__:
    from . import phase4
else:
    import phase4


def patch(path, old, new):
    return (f'diff --git "a/{path}" "b/{path}"\n' +
            "".join(difflib.unified_diff(old.decode().splitlines(True), new.decode().splitlines(True),
                                         f'"a/{path}"', f'"b/{path}"'))).encode()


def execution(code=0, *, timeout="", killed=False, stdout="", stderr=""):
    result = dict(state="failed" if timeout else "finished", guest_exited=code != -1, exit_code=code,
                  timed_out=bool(timeout), canceled=False, cleanup_failed=False, resources_retained=False,
                  descendants_killed=killed, stdout=stdout, stderr=stderr,
                  stdout_truncated=False, stderr_truncated=False)
    if timeout:
        result["runtime_reason"] = timeout
    return result


class Acceptance(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "candidate"

    def test_pinned_go_repair(self):
        files = phase4.fixture("go")
        seeded = phase4.seed(files)
        key = phase4.SPEC
        self.assertEqual([key], [k for k in files if files[k] != seeded[k]])
        restored = phase4.candidate(self.root, patch(key, seeded[key], files[key]), seeded, "go")
        self.assertEqual(files, restored)

    def test_bad_live_routes_fail_before_fixture_creation(self):
        for flags, expected in (
                (["--auth", "chatgpt", "--endpoint", "https://other.invalid/responses"], "official"),
                (["--auth", "chatgpt", "--max-turns", "0"], "positive"),
                (["--auth", "api-key"], "OPENAI_API_KEY"),
                (["--auth", "api-key", "--endpoint", "https://other.invalid/responses"], "AGENTGUARD_API_KEY")):
            with self.subTest(flags=flags):
                cmd = [sys.executable, "-B", phase4.__file__, "--live", "--model", "example",
                       "--output", str(self.root), "--binary", "/nonexistent", *flags]
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10,
                                      env={"PATH": os.defpath})
                self.assertEqual(proc.returncode, 2)
                self.assertIn(expected, proc.stderr)
                self.assertFalse(self.root.exists())

    def test_delegated_launcher_check_survives_filtered_environment(self):
        args = SimpleNamespace(output=self.root, binary="agentguard", profile="shell", deadline="1m",
                               startup_timeout="5s", shell_timeout="10s")
        self.root.mkdir()
        env = {"AGENTGUARD_LAUNCHER": "/test/selected", "AGENTGUARD_CHECKED_LAUNCHER": "/test/checked"}
        with mock_patch.dict(os.environ, env, clear=True), mock_patch.object(subprocess, "run", side_effect=InterruptedError) as run:
            with self.assertRaises(InterruptedError):
                phase4.invoke(args, "baseline", {}, ["true"])
        command = run.call_args.args[0]
        self.assertEqual("/test/selected", command[command.index("--launcher") + 1])
        self.assertEqual("10s", command[command.index("--shell-timeout") + 1])
        self.assertEqual({"AGENTGUARD_CHECKED_LAUNCHER": "/test/checked"}, run.call_args.kwargs["env"])

    def test_omitted_shell_timeout_inherits_the_host_default(self):
        flags = ["phase4.py", "--binary", "/bin/echo", "--output", str(self.root)]
        with mock_patch.object(sys, "argv", flags), mock_patch.object(phase4, "fixture", return_value={}), \
                mock_patch.object(subprocess, "check_output", return_value="version"), \
                mock_patch.object(subprocess, "run", side_effect=InterruptedError) as run:
            with self.assertRaises(InterruptedError):
                phase4.main()
        self.assertNotIn("--shell-timeout", run.call_args.args[0])
        evidence = json.loads((self.root / "evidence.json").read_text())
        self.assertIsNone(evidence["shell_timeout"])

    def test_example_matches_pinned_labels(self):
        demo = phase4.REPO / "testdata/packing-labels"
        for name, data in phase4.fixture("shell").items():
            with self.subTest(path=name):
                self.assertFalse((demo / name).is_symlink())
                self.assertEqual(data, (demo / name).read_bytes())

    def test_packing_labels(self):
        files = phase4.fixture("shell")
        before = files["labels.sh"]
        after = before.replace(b"items / capacity", b"(items + capacity - 1) / capacity")
        restored = phase4.candidate(self.root, patch("labels.sh", before, after), files, "shell")
        self.assertEqual(after, restored["labels.sh"])
        self.assertEqual(files["test.sh"], restored["test.sh"])

    def test_repair_evidence_requires_ordered_test_results(self):
        for profile, failure, passed in (
                ("go", "--- FAIL: TestNewCopiesSpec (0.00s)",
                 "ok  \tgithub.com/Oreki0504/AgentGuard/internal/workload\t0.011s"),
                ("shell", "items=13 expected=2 got=1", "ok")):
            red = dict(outcome="command_failed", execution=dict(stderr=failure, stdout=""))
            green = dict(outcome="succeeded", execution=dict(stderr="", stdout=passed))
            unrelated = dict(outcome="succeeded", execution=dict(stderr="", stdout="ok other\nlook\n"))
            with self.subTest(profile=profile):
                self.assertEqual({"failing_attempt": 1, "passing_attempt": 3, "self_test_observed": True},
                                 phase4.repair_checks(profile, [red, unrelated, green]))
                for bad in ([green, red], [red, unrelated], [dict(red, outcome="succeeded"), green]):
                    with self.assertRaises(ValueError):
                        phase4.repair_checks(profile, bad)

    def test_live_shell_markers_do_not_imply_order_or_override_verdict(self):
        files = phase4.fixture("shell")
        before = files["labels.sh"]
        after = before.replace(b"items / capacity", b"(items + capacity - 1) / capacity")
        folder = self.root / "repair/result"
        folder.mkdir(parents=True)
        (folder / "changes.patch").write_bytes(patch("labels.sh", before, after))
        combined = dict(outcome="succeeded",
                        execution=dict(stdout="ok\n", stderr="items=13 expected=2 got=1\n"))
        self.assertEqual({"test_markers": [], "self_test_observed": False},
                         phase4.repair_checks("shell", [], live=True))
        with self.assertRaises(ValueError):
            phase4.repair_checks("shell", [combined])
        self.assertFalse(phase4.repair_checks("go", [combined], live=True)["self_test_observed"])
        args = SimpleNamespace(output=self.root, profile="shell", live=True, evidence={"repair": {}})
        baseline = [1, 11, 13, 25, 143]
        with mock_patch.object(phase4, "invoke", return_value=[combined]), \
                mock_patch.object(phase4, "shell_checks", side_effect=[baseline, []]) as checks:
            phase4.acceptance(args)
            self.assertEqual(["baseline", "independent"], [c.args[1] for c in checks.call_args_list])
            self.assertEqual({"labels.sh": after, "test.sh": files["test.sh"], "README.md": files["README.md"]},
                             checks.call_args.args[2])
        self.assertEqual(["labels.sh"], args.evidence["changed_files"])
        self.assertEqual([{"attempt": 1, "success": True, "failure": True}],
                         args.evidence["repair"]["test_markers"])
        self.assertTrue(args.evidence["repair"]["self_test_observed"])
        self.assertEqual("passed", args.evidence["independent_verdict"])
        self.assertEqual("3/8 original, 8/8 candidate", args.evidence["verdict"])
        args.evidence = {"repair": {}}
        with mock_patch.object(phase4, "invoke", return_value=[combined]), \
                mock_patch.object(phase4, "candidate", return_value=files), \
                mock_patch.object(phase4, "shell_checks", side_effect=[baseline, [13]]):
            with self.assertRaisesRegex(ValueError, "incorrect label results"):
                phase4.acceptance(args)
        self.assertNotIn("verdict", args.evidence)
        self.assertEqual("failed", args.evidence["independent_verdict"])

    def test_live_go_self_tests_are_diagnostic_only(self):
        red = "--- FAIL: TestNewCopiesSpec (0.00s)\n"
        green = "ok  \tgithub.com/Oreki0504/AgentGuard/internal/workload\t0.011s\n"

        def observation(stdout="", stderr="", outcome="succeeded"):
            return dict(outcome=outcome, execution=dict(stdout=stdout, stderr=stderr))

        for attempts, expected in (
            ([observation(green, red)], [(1, True, True)]),
            ([observation(red), observation(green)], [(1, True, False), (2, False, True)]),
            ([observation(green.replace("0.011s", "(cached)"))], [(1, False, True)]),
            ([observation(green.rstrip() + "\tcoverage: 25.7% of statements\n")], [(1, False, True)]),
            ([observation("--- PASS: TestNewCopiesSpec (0.00s)", outcome="command_failed")], [(1, False, True)]),
            ([observation(red, outcome="command_failed")], [(1, True, False)]),
            ([dict(outcome="not_started"), observation("ok  other/package")], []),
            ([], []),
        ):
            with self.subTest(expected=expected):
                stats = phase4.repair_checks("go", attempts, live=True)
                self.assertEqual(stats["self_test_observed"], any(s for _, _, s in expected))
                self.assertEqual(stats["test_markers"],
                                 [dict(attempt=i, failure=f, success=s) for i, f, s in expected])

    def test_empty_go_runs_are_not_self_test_evidence(self):
        package = "github.com/Oreki0504/AgentGuard/internal/workload"
        red = dict(outcome="command_failed",
                   execution=dict(stderr="", stdout="--- FAIL: TestNewCopiesSpec (0.00s)\n"))
        for suffix in ("0.003s [no tests to run]", "(cached) [no tests to run]",
                       "0.003s\tcoverage: 0.0% of statements [no tests to run]", "[no test files]", ""):
            with self.subTest(suffix=suffix):
                empty = dict(outcome="succeeded", execution=dict(stdout=f"ok  \t{package}\t{suffix}\n", stderr=""))
                stats = phase4.repair_checks("go", [red, empty], live=True)
                self.assertFalse(stats["self_test_observed"])
                self.assertEqual([dict(attempt=1, failure=True, success=False)], stats["test_markers"])
                with self.assertRaisesRegex(ValueError, "repair lacks observed"):
                    phase4.repair_checks("go", [red, empty])

    def test_shell_verdict_distinguishes_candidate_errors_from_incomplete_runs(self):
        def results(stage):
            add = 0 if stage == "baseline" else 11
            return [dict(outcome="succeeded", execution=execution(stdout=f"{(n + add) // 12}\n"))
                    for n in phase4.COUNTS]

        for name, outcome, result, expected in (
                ("nonzero", "command_failed", execution(42), "failed"),
                ("syntax", "command_failed", execution(2, stderr="syntax error\n"), "failed"),
                ("warning", "succeeded", execution(stderr="unexpected diagnostic\n"), "failed"),
                ("timeout", "timed_out", execution(-1, timeout="timeout"), "inconclusive"),
                ("wrong_exit", "succeeded", execution(42), "inconclusive"),
                ("wrong_state", "succeeded", dict(execution(), state="failed"), "inconclusive"),
                ("no_guest", "succeeded", dict(execution(), guest_exited=False), "inconclusive"),
                ("missing_stderr", "succeeded", execution(stderr=None), "inconclusive"),
                ("truncated", "succeeded", dict(execution(), stdout_truncated=True), "inconclusive"),
                ("null_flag", "succeeded", dict(execution(), stderr_truncated=None), "inconclusive"),
                ("zero_failure", "command_failed", execution(0), "inconclusive")):
            output = self.root / name
            self.root.mkdir(exist_ok=True)

            def invoke(args, stage, files, scripts=None):
                if stage == "repair":
                    folder = output / "repair/result"
                    folder.mkdir(parents=True)
                    before = files["labels.sh"]
                    after = before.replace(b"items / capacity", b"(items + capacity - 1) / capacity")
                    (folder / "changes.patch").write_bytes(patch("labels.sh", before, after))
                    args.evidence[stage] = {"answered": True}
                    return []
                observed = results(stage)
                if stage == "independent":
                    observed[1] = dict(outcome=outcome, execution=dict(result, stdout=observed[1]["execution"]["stdout"]))
                return observed

            flags = ["phase4.py", "--output", str(output), "--binary", "/bin/echo",
                     "--live", "--auth", "chatgpt", "--model", "example"]
            with self.subTest(name=name), mock_patch.object(sys, "argv", flags), \
                    mock_patch.object(phase4, "invoke", invoke), mock_patch("builtins.print"):
                with self.assertRaises(ValueError):
                    phase4.main()
                evidence = json.loads((output / "evidence.json").read_text())
                self.assertEqual(expected, evidence["independent_verdict"])
                self.assertNotIn("verdict", evidence)

        # The original fixture must fail by returning the wrong numbers.
        # A broken command at one of those indices cannot stand in for that.
        baseline = results("baseline")
        baseline[1]["outcome"] = "command_failed"
        baseline[1]["execution"]["exit_code"] = 1
        with mock_patch.object(phase4, "invoke", return_value=baseline), self.assertRaises(ValueError):
            phase4.shell_checks(None, "baseline", {})

    def test_go_marker_cannot_replace_exit_evidence(self):
        valid = execution(stdout="--- PASS: TestNewCopiesSpec (0.00s)\n")
        invalid = [dict(valid, exit_code=code) for code in (False, 0.0, "0", -1, 42)]
        invalid += [dict(valid, guest_exited=1), dict(valid, state="failed"), dict(valid, timed_out=True)]
        invalid += [{k: v for k, v in valid.items() if k != field}
                    for field in ("state", "guest_exited", "exit_code")]
        for result in invalid:
            with self.subTest(result=result), self.assertRaises(ValueError), \
                    mock_patch.object(phase4, "invoke", return_value=[dict(outcome="succeeded", execution=result)]):
                phase4.go_checks(None, "independent", {})

    def test_live_go_evidence_survives_missing_self_tests_and_failed_verification(self):
        pristine = phase4.fixture("go")
        seeded = phase4.seed(pristine)
        for success in (True, False):
            output = self.root / str(success)
            self.root.mkdir(exist_ok=True)

            def invoke(args, stage, files, scripts=None):
                if stage == "repair":
                    folder = output / "repair/result"
                    folder.mkdir(parents=True)
                    path = phase4.SPEC
                    (folder / "changes.patch").write_bytes(patch(path, seeded[path], pristine[path]))
                    args.evidence["repair"] = {"answered": True}
                    return []
                if stage == "independent":
                    self.assertEqual(files, pristine)
                passed = stage == "baseline" or stage == "independent" and success
                marker = "PASS" if passed else "FAIL"
                return [dict(outcome="succeeded" if passed else "command_failed",
                             execution=execution(0 if passed else 1, stdout=f"--- {marker}: TestNewCopiesSpec (0.00s)"))]

            flags = ["phase4.py", "--output", str(output), "--binary", "/bin/echo", "--profile", "go",
                     "--go-root", "/unused", "--go-version", "go1.25.0", "--live", "--auth", "chatgpt",
                     "--model", "example"]
            with self.subTest(success=success), mock_patch.object(sys, "argv", flags), \
                    mock_patch.object(phase4, "invoke", invoke), mock_patch("builtins.print"):
                if success:
                    phase4.main()
                else:
                    with self.assertRaises(ValueError):
                        phase4.main()
                evidence = json.loads((output / "evidence.json").read_text())
                self.assertEqual("passed" if success else "failed", evidence["independent_verdict"])
                self.assertTrue(evidence["repair"]["answered"])
                self.assertFalse(evidence["repair"]["self_test_observed"])
                self.assertEqual([], evidence["repair"]["test_markers"])

    def test_scripted_order_failure_preserves_completed_independent_verdict(self):
        def repair(args, stage, files):
            self.assertEqual("repair", stage)
            folder = args.output / "repair/result"
            folder.mkdir(parents=True)
            old = files["labels.sh"]
            new = old.replace(b"items / capacity", b"(items + capacity - 1) / capacity")
            (folder / "changes.patch").write_bytes(patch("labels.sh", old, new))
            args.evidence[stage] = {"answered": False, "partial": True}
            return []

        flags = ["phase4.py", "--output", str(self.root), "--binary", "/bin/echo"]
        with mock_patch.object(sys, "argv", flags), mock_patch.object(phase4, "invoke", repair), \
                mock_patch.object(phase4, "shell_checks", side_effect=[[1, 11, 13, 25, 143], []]):
            with self.assertRaisesRegex(ValueError, "repair lacks observed"):
                phase4.main()
        evidence = json.loads((self.root / "evidence.json").read_text())
        self.assertEqual("passed", evidence["independent_verdict"])
        self.assertFalse(evidence["repair"]["answered"])
        self.assertFalse(evidence["repair"]["self_test_observed"])

    def test_independent_verdict_never_converts_partial_live_task_to_answer(self):
        def verified_partial(args):
            args.evidence.update(verdict="3/8 original, 8/8 candidate",
                                 repair={"answered": False, "partial": True, "reason": "max_turns"})

        flags = ["phase4.py", "--output", str(self.root), "--binary", "/bin/false",
                 "--live", "--auth", "chatgpt", "--model", "example", "--max-turns", "4"]
        with mock_patch.object(sys, "argv", flags), mock_patch.object(phase4, "acceptance", verified_partial), \
                mock_patch.object(subprocess, "check_output", return_value="test"), mock_patch("builtins.print"):
            with self.assertRaises(SystemExit) as stop:
                phase4.main()
        self.assertEqual(3, stop.exception.code)
        evidence = json.loads((self.root / "evidence.json").read_text())
        self.assertEqual("3/8 original, 8/8 candidate", evidence["verdict"])
        self.assertFalse(evidence["repair"]["answered"])
        self.assertTrue(evidence["repair"]["partial"])

    def test_untrusted_patch(self):
        files = phase4.fixture("go")
        key = phase4.SPEC
        valid = patch(key, files[key], files[key] + b"\n")
        for i, invalid in enumerate((
                b"", b"bad\n", b"a" * ((1 << 20) + 1),
                valid + patch("go.mod", files["go.mod"], b"module nope\n"),
                patch("internal/workload/spec_test.go", files["internal/workload/spec_test.go"], b"// bypass\n"),
                valid.replace(key.encode(), b"../../outside"),
                valid.replace(key.encode(), b"newname"),
                valid.replace(b"--- ", b"old mode 100644\nnew mode 100755\n--- "),
                valid + valid,
        )):
            with self.subTest(i=i), self.assertRaises(ValueError):
                phase4.candidate(self.root.with_name(f"trial-{i}"), invalid, files, "go")

    def test_manifest_is_exact(self):
        files = {"a/b": b"1", "c": b"22"}
        manifest = {"files": [{"path": "a/b", "size": 1}, {"path": "c", "size": 2}],
                    "directories": ["a"], "bytes": 3, "entries": 3}
        phase4.check_manifest(manifest, files)
        for field in manifest:
            modified = copy.deepcopy(manifest)
            del modified[field]
            with self.assertRaises(ValueError):
                phase4.check_manifest(modified, files)

    def test_attempts_require_ordered_one_to_one_links(self):
        observation = dict(task_id="trial", subject_id="owner", request_id="tool-1",
                           decision="DENY", outcome="not_started")
        report = dict(task_id="trial", subject_id="owner", mode="agent", shell_attempts=1,
                      answered=True, meter={"turns": 2}, last_tool=observation)
        events = [
            dict(gateway="model", type="model_decision", request_id="m1", decision="ALLOW"),
            dict(gateway="model", type="model_completed", request_id="m1", decision="ALLOW",
                 outcome="completed", turns=1),
            dict(gateway="tool", type="tool_decision", request_id="tool-1", decision="DENY"),
            dict(gateway="tool", type="tool_completed", **observation),
            dict(gateway="model", type="model_tool_link", request_id="m1", tool_request_id="tool-1"),
            dict(gateway="model", type="model_decision", request_id="m2", decision="ALLOW"),
            dict(gateway="model", type="model_completed", request_id="m2", decision="ALLOW",
                 outcome="completed", turns=2),
        ]
        for event in events:
            if event["gateway"] == "tool":
                event.update(workspace_id="ws", workspace_source="managed")
        self.assertEqual([events[3]], phase4.check_attempts(events, report, [observation]))
        for i, invalid in enumerate((
                events[:-1], events + [events[-1]], events[:2] + events[1:],
                events[:3] + [events[4], events[3]] + events[5:],
                events[:3] + [dict(events[3], workload_id="unexpected")] + events[4:],
                events[:4] + [dict(events[4], request_id="m2")] + events[5:],
                events[:5] + [dict(e, request_id="m1") for e in events[5:]],
        )):
            with self.subTest(i=i), self.assertRaises(ValueError):
                phase4.check_attempts(invalid, report, [observation])
        with self.assertRaises(ValueError):
            phase4.check_attempts(events, report, [dict(observation, outcome="succeeded")])

    def test_guest_exit_and_background_cleanup(self):
        # Under the terminate policy, stopping remaining descendants is a
        # normal finish. The shell's own exit code still sets the outcome.
        reason = "guest_exited"
        stages = [("workload_validating", ""), ("workload_preparing", ""), ("workload_starting", ""),
                  ("workload_started", ""), ("workload_stopping", reason), ("descendants_killed", ""),
                  ("workload_cleanup_started", ""), ("workload_finished", reason)]

        def check(code, outcome):
            events = (dict(gateway="runtime", type=kind, workload_id="w", reason=why) for kind, why in stages)
            result = dict(execution(code, killed=True), runtime_reason=reason)
            phase4.check_workload(events, "w", dict(outcome=outcome, execution=result, reason=reason))

        check(0, "succeeded")
        check(255, "command_failed")
        for code in (-1, 0, 256):
            with self.subTest(code=code), self.assertRaises(ValueError):
                check(code, "command_failed")

    def test_recoverable_timeouts_require_the_exact_cleanup_sequence(self):
        def check(stages, reason, killed=False, code=None):
            events = (dict(gateway="runtime", type=kind, workload_id="w", reason=why) for kind, why in stages)
            if code is None:
                code = 0 if reason == "drain_timeout" else -1
            obs = dict(outcome="timed_out", reason=reason,
                       execution=execution(code, timeout=reason, killed=killed))
            phase4.check_workload(events, "w", obs)

        preparing = [("workload_validating", ""), ("workload_preparing", "")]
        starting = preparing + [("workload_starting", "")]
        running = starting + [("workload_started", "")]
        draining = running + [("workload_draining", "")]
        cleanup = [("workload_cleanup_started", "")]
        check(preparing + cleanup + [("workload_failed", "timeout")], "timeout")
        with self.assertRaises(ValueError):
            check(preparing + cleanup + [("workload_failed", "timeout")], "timeout", code=0)
        for prefix, reason, failure, killed in (
                (starting, "startup_timeout", "execution", False),
                (starting, "timeout", "timeout", False),
                (running, "timeout", "timeout", False),
                (draining, "drain_timeout", "drain_timeout", True)):
            stop = [("workload_stopping", reason)] + ([("descendants_killed", "")] if killed else [])
            tail = [("sandbox_failed", failure), ("workload_failed", reason)]
            stages = prefix + stop + cleanup + tail
            check(stages, reason, killed)
            if prefix == running:
                check(stages, reason, killed, code=137)
            else:
                with self.assertRaises(ValueError):
                    check(stages, reason, killed, code=-1 if prefix == draining else 0)
            for invalid in (prefix + stop + tail, prefix + stop + cleanup + tail[1:],
                            prefix + stop + stop + cleanup + tail, prefix + cleanup + stop + tail,
                            prefix + stop + cleanup + [("sandbox_failed", "oom_killed"), tail[1]],
                            stages[:-1] + [("workload_failed", "canceled")]):
                with self.subTest(reason=reason, invalid=invalid), self.assertRaises(ValueError):
                    check(invalid, reason, killed)
        for reason in ("startup_timeout", "drain_timeout", "oom_killed"):
            with self.assertRaises(ValueError):
                check(running + [("workload_stopping", reason)] + cleanup +
                      [("sandbox_failed", reason), ("workload_failed", reason)], reason)

    def test_native_audit_binds_each_call_through_cleanup(self):
        self.root.mkdir()
        binding = dict(task_id="task", subject_id="owner")
        report = dict(**binding, profile="shell", mode="scripts", shell_attempts=2, answered=False,
                      meter={"turns": 0, "shell_calls": 2}, status="completed")
        observations, events = [], [dict(gateway="task", type="task_started")]
        for n in ("1", "2"):
            wid = "work-" + n
            tool = dict(gateway="tool", request_id="req-" + n, decision="ALLOW",
                        workspace_id="ws", workspace_source="managed")
            observations.append(dict(**binding, request_id=tool["request_id"], workload_id=wid,
                                     decision="ALLOW", outcome="succeeded", reason="succeeded", execution=execution()))
            events.append(dict(tool, type="tool_decision"))
            events.append(dict(tool, type="tool_execution", workload_id=wid))
            for stage in ("validating", "preparing", "starting", "started", "cleanup_started", "finished"):
                events.append(dict(gateway="runtime", type="workload_" + stage, workload_id=wid))
            events.append(dict(tool, type="tool_completed", workload_id=wid, outcome="succeeded", reason="succeeded"))
        report["last_tool"] = observations[-1]
        events.append(dict(gateway="task", type="task_drained", outcome=report["status"]))

        def check(trace, qualification=None):
            lines = [json.dumps(dict(binding, policy_version="1", **e)) for e in trace]
            (self.root / "audit.jsonl").write_text("\n".join(lines) + "\n")
            return phase4.audit_summary(self.root, report, observations, qualification=qualification)

        self.assertEqual(2, check(events)["admitted"])
        for change in (dict(exit_code=25), dict(guest_exited=False), dict(state="failed"), dict(canceled=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                observations[0]["execution"] = dict(execution(), **change)
                check(events)
        observations[0]["execution"] = execution()
        del observations[0]["execution"]["descendants_killed"]
        with self.assertRaises(ValueError):
            check(events)
        observations[0]["execution"] = execution()
        wrong = copy.deepcopy(events)
        next(e for e in wrong if e["type"] == "tool_completed")["reason"] = "command_failed"
        observations[0]["reason"] = "command_failed"
        with self.assertRaises(ValueError):
            check(wrong)
        observations[0]["reason"] = "succeeded"
        for extra in (dict(gateway="network", type="network_connection"),
                      dict(gateway="unexpected", type="unexpected"), events[0], events[-1]):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                check(events[:1] + [extra] + events[1:])
        # A different task cannot silently disappear when selecting the main trace.
        first_end = next(i for i, e in enumerate(events) if e["type"] == "tool_completed")
        probe = []
        for e in events[1:first_end + 1]:
            event = dict(e, task_id="probe")
            if e["gateway"] == "tool":
                event.update(request_id="req-probe", workspace_id="ws-probe", granted_access="read_only")
            if "workload_id" in e:
                event["workload_id"] = "work-probe"
            probe.append(event)
        qualification = dict(observations[0], task_id="probe", request_id="req-probe",
                             workload_id="work-probe", granted_access="read_only")
        combined = events[:1] + probe + events[1:]
        with self.assertRaises(ValueError):
            check(combined)
        report["profile"] = "go"
        self.assertEqual(2, check(combined, qualification)["admitted"])
        with self.assertRaises(ValueError):
            check(combined, dict(qualification, execution=execution(1)))
        for invalid in ([], probe[:-1], probe + probe, probe[:2] + probe[3:], list(reversed(probe)),
                        [dict(probe[0], subject_id="other")] + probe[1:],
                        [dict(task_id="probe", gateway="model", type="model_decision")] + probe,
                        probe + [dict(task_id="probe", gateway="network", type="network_connection")],
                        [dict(e, workspace_id="ws") if "workspace_id" in e else e for e in probe]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check(events[:1] + invalid + events[1:], qualification)
        for change in ({"workload_id": "wrong"}, {"request_id": "wrong"}, {"decision": "DENY"},
                       {"subject_id": "other"}, {"outcome": "command_failed"}, {"granted_access": "read_write"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(combined, dict(qualification, **change))
        with self.assertRaises(ValueError):
            check(events[:first_end + 1] + probe + events[first_end + 1:], qualification)
        report["profile"] = "shell"
        validating = next(i for i, e in enumerate(events) if e["type"] == "workload_validating")
        stopping = dict(gateway="runtime", type="workload_stopping", workload_id="work-1")
        with self.assertRaises(ValueError):
            check(events[:validating] + [stopping] + events[validating:])
        for kind, change in [
            ("tool_decision", {"workspace_id": "other"}),
            ("tool_execution", {"workspace_source": "attached"}),
            ("tool_completed", {"request_id": "other"}),
            ("workload_started", {"workload_id": "work-2"}),
            ("workload_finished", {"resources_retained": True}),
            ("tool_completed", {"cleanup_failed": True}),
        ]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                invalid = copy.deepcopy(events)
                next(e for e in invalid if e["type"] == kind).update(change)
                check(invalid)
        cleanup = next(i for i, e in enumerate(events) if e["type"] == "workload_cleanup_started")
        missing = events.copy()
        missing.pop(cleanup)
        reordered = events.copy()
        reordered[cleanup], reordered[cleanup + 1] = reordered[cleanup + 1], reordered[cleanup]
        for trace in (missing, reordered):
            with self.assertRaises(ValueError):
                check(trace)

        # A command deadline can be followed by another admitted call.
        retry = copy.deepcopy(events)
        retry[cleanup:cleanup] = [dict(stopping, reason="timeout")]
        retry[cleanup + 2:cleanup + 3] = [dict(stopping, type=kind, reason="timeout")
                                        for kind in ("sandbox_failed", "workload_failed")]
        retry[first_end + 2].update(outcome="timed_out", reason="timeout")
        observations[0].update(outcome="timed_out", reason="timeout",
                               execution=execution(-1, timeout="timeout"))
        # Only the model loop retries a timed-out command. Include the model
        # dispatch and tool link on both sides of the recovery.
        report.update(mode="agent", status="budget_exceeded", meter={"turns": 2, "shell_calls": 2})
        recovered = [retry[0]]
        for n, attempt in enumerate((retry[1:first_end + 3], retry[first_end + 3:-1]), 1):
            model = dict(gateway="model", request_id=f"m{n}")
            recovered.extend([dict(model, type="model_decision", decision="ALLOW"),
                              dict(model, type="model_completed", decision="ALLOW", outcome="completed", turns=n),
                              *attempt, dict(model, type="model_tool_link", tool_request_id=f"req-{n}")])
        recovered.append(dict(retry[-1], outcome=report["status"]))
        self.assertEqual(["timed_out", "succeeded"], check(recovered)["outcomes"])
        observations[0]["execution"]["runtime_reason"] = "drain_timeout"
        with self.assertRaises(ValueError):
            check(recovered)
