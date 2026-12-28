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

import phase4


def patch(path, old, new):
    return (f'diff --git "a/{path}" "b/{path}"\n' +
            "".join(difflib.unified_diff(old.decode().splitlines(True), new.decode().splitlines(True),
                                         f'"a/{path}"', f'"b/{path}"'))).encode()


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
                self.assertEqual({"failing_attempt": 1, "passing_attempt": 3},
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
        self.assertEqual({"test_markers": []}, phase4.repair_checks("shell", [], live=True))
        with self.assertRaises(ValueError):
            phase4.repair_checks("shell", [combined])
        with self.assertRaises(ValueError):
            phase4.repair_checks("go", [combined], live=True)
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
        self.assertEqual("3/8 original, 8/8 candidate", args.evidence["verdict"])
        args.evidence = {"repair": {}}
        with mock_patch.object(phase4, "invoke", return_value=[combined]), \
                mock_patch.object(phase4, "candidate", return_value=files), \
                mock_patch.object(phase4, "shell_checks", side_effect=[baseline, [13]]):
            with self.assertRaisesRegex(ValueError, "incorrect label results"):
                phase4.acceptance(args)
        self.assertNotIn("verdict", args.evidence)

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
