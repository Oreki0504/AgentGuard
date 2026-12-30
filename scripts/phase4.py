"""Run opt-in native repair acceptance with a clean, revision-pinned fixture.

Only the AgentGuard CLI may execute a proposed implementation. The verifier
applies a bounded text patch in a private copy and imports pristine tests into
a separate read-only, offline task.
"""
import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import threading

REPO = Path(__file__).resolve().parents[1]
REVISION = "0c46bef5eaa758c0f164f64f4027ea59946cf2da"
# Path inside REVISION only. The checkout copy lives in testdata/packing-labels.
PINNED_LABELS = "cmd/agentguard-shell/fixture/"
SPEC = "internal/workload/spec.go"
GOAL = {
    "go": "A test in the workload package is failing. Find and fix the underlying problem without changing the tests.",
    "shell": "Fix the failing packing label calculator in this project. Diagnose the issue, repair the implementation and verify your change. Leave the tests unchanged.",
}
SELECTION = {"go": ["go.mod", "internal/workload"], "shell": ["README.md", "test.sh", "labels.sh"]}
CHECK = {"go": "go test -count=1 -v ./internal/workload", "shell": "sh test.sh"}
# Match a complete package result. An empty selection also starts with
# "ok" and the package name, but ends with "[no tests to run]".
GO_PACKAGE_OK = re.compile(
    r"ok\s+github\.com/Oreki0504/AgentGuard/internal/workload\s+"
    r"(?:[0-9]+(?:\.[0-9]+)?s|\(cached\))(?:\s+coverage: [^\[\]]+)?"
)
EDIT = {
    "shell": "sed 's|items / capacity|(items + capacity - 1) / capacity|' labels.sh > fixed && mv fixed labels.sh",
    "go": f"sed 's|cloned.Args = spec.Args|cloned.Args = append([]string(nil), spec.Args...)|' {SPEC} > fixed && mv fixed {SPEC}",
}
MARKER = "scripted-credential-only"
OFFICIAL = "https://api.openai.com/v1/responses"
COUNTS = (0, 1, 11, 12, 13, 24, 25, 143)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def key_name(endpoint):
    return "OPENAI_API_KEY" if endpoint in ("", OFFICIAL) else "AGENTGUARD_API_KEY"


def git(cwd, *args, data=None):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CEILING_DIRECTORIES": str(cwd.parent)}
    proc = subprocess.run(["git", "--no-pager", *args], cwd=cwd, env=env, input=data,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15)
    require(proc.returncode == 0, "fixture revision missing or patch rejected")
    return proc.stdout


def fixture(profile):
    prefix = "" if profile == "go" else PINNED_LABELS
    paths = git(REPO, "ls-tree", "-r", "--name-only", REVISION, "--",
                *(prefix + path for path in SELECTION[profile])).decode().splitlines()
    files = {path.removeprefix(prefix): git(REPO, "show", f"{REVISION}:{path}") for path in paths}
    require(files and set(SELECTION[profile]).issubset(set(files) | {str(Path(p).parent) for p in files}),
            "unexpected selection")
    return files


def seed(clean):
    files = clean.copy()
    before, after = b"cloned.Args = append([]string(nil), spec.Args...)", b"cloned.Args = spec.Args"
    require(files[SPEC].count(before) == 1, "fixture has drifted")
    files[SPEC] = files[SPEC].replace(before, after)
    return files


def scripted_action(profile, turn):
    if profile == "shell":
        return EDIT[profile] if turn == 2 else CHECK[profile]
    # Exercise the independent lifetimes of the project, cache, tmpfs mounts
    # and shell process in the same three calls as the deterministic repair.
    if turn == 1:
        return ("set -e\ntest ! -e /cache/go/probe\ngo version\ngo build ./...\n"
                "echo private >/build/probe\necho private >/tmp/probe\n"
                "echo private >/cache/go/probe\nexport WORKLOAD_PROBE=private\n" + CHECK["go"])
    if turn == 2:
        return ("set -e\ntest -f /cache/go/probe\ntest ! -e /build/probe\n"
                "test ! -e /tmp/probe\ntest -z \"$WORKLOAD_PROBE\"\n" + EDIT["go"])
    return "set -e\ntest -f /cache/go/probe\n" + CHECK["go"]


def populate(root, data):
    root.mkdir(mode=0o700)
    for path, blob in data.items():
        p = root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)


def check_manifest(manifest, expected):
    parents = {str(p) for name in expected for p in Path(name).parents if str(p) != "."}
    want = {
        "files": [{"path": p, "size": len(expected[p])} for p in sorted(expected)],
        "bytes": sum(map(len, expected.values())),
        "entries": len(expected) + len(parents),
    }
    if parents:
        want["directories"] = sorted(parents)
    require(manifest == want, "import manifest mismatch")


def candidate(root, patch, before, profile):
    """Only existing implementation files may change, with no mode changes."""
    allowed = ({"labels.sh"} if profile == "shell" else
               {p for p in before if p.startswith("internal/workload/") and
                p.endswith(".go") and not p.endswith("_test.go")})
    require(0 < len(patch) <= 1 << 20 and b"\0" not in patch, "missing or oversized patch")
    populate(root, before)
    stats = git(root, "apply", "--numstat", "-z", "-", data=patch).rstrip(b"\0").split(b"\0")
    names = []
    for stat in stats:
        added, removed, name = stat.decode().split("\t")
        require(added.isdecimal() and removed.isdecimal() and name in allowed and name not in names,
                "patch outside allowed implementation paths")
        names.append(name)
    require(names, "patch changes no implementation files")
    require(not git(root, "apply", "--summary", "-", data=patch), "file creation, deletion or mode change")
    git(root, "apply", "--check", "--whitespace=nowarn", "-", data=patch)
    git(root, "apply", "--whitespace=nowarn", "-", data=patch)
    after = before.copy()
    for name in names:
        p = root / name
        require(p.is_file() and not p.is_symlink() and p.stat().st_size <= 1 << 20, "invalid candidate file")
        after[name] = p.read_bytes()
        require(after[name] != before[name], "ineffective patch")
    # Rebuild from the original bytes. Never trust the patched tree as a
    # source of hidden tests, module settings or additional configuration.
    return after


@contextmanager
def scripted(profile, manifest, expected):
    """Serve three complete turns with split SSE arguments, no SDK or live key."""
    requests = []

    class Provider(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            require(self.path == "/responses" and self.headers["Authorization"] == f"Bearer {MARKER}",
                    "unexpected provider route")
            check_manifest(json.loads(manifest.read_text()), expected)
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            n = len(requests) + 1
            require(body["stream"] and not body["store"] and n <= 3, "wrong dispatch")
            meter = body["input"][-1]
            require(meter["role"] == "developer" and f"Turn {n}/3" in meter["content"] and
                    f"Shell {n-1} admitted" in meter["content"], "wrong meter")
            if n > 1:
                observation = body["input"][-2]
                require(observation["type"] == "function_call_output" and
                        observation["call_id"] == f"call-{n-1}", "unmatched tool result")
            requests.append(n)
            args = json.dumps({"script": scripted_action(profile, n),
                               "timeout_s": None, "workspace_access": None})
            item = {"type": "function_call", "name": "shell", "id": f"item-{n}", "call_id": f"call-{n}"}
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()

            def event(kind, **fields):
                payload = json.dumps(dict(type="response." + kind, **fields))
                self.wfile.write(f"data: {payload}\n\n".encode())
                self.wfile.flush()

            event("output_item.added", output_index=0, item=dict(item, arguments="", status="in_progress"))
            for fragment in (args[:9], args[9:]):
                event("function_call_arguments.delta", item_id=item["id"], output_index=0, delta=fragment)
            event("function_call_arguments.done", item_id=item["id"], output_index=0, arguments=args)
            event("completed", response={"id": f"resp-{n}", "status": "completed",
                                         "output": [dict(item, arguments=args, status="completed")],
                                         "usage": {"input_tokens": 100, "output_tokens": 10}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}/responses"
        require(len(requests) == 3, "incorrect provider dispatch count")
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def checked_execution(obs, *, independent=False):
    """Validate the guest result before trusting a tool outcome or its output."""
    result = obs.get("execution")
    outcome = obs.get("outcome")
    timed_out = outcome == "timed_out"
    require(isinstance(result, dict) and result.get("timed_out") is timed_out and
            type(result.get("descendants_killed")) is bool and
            all(result.get(k) is False for k in ("canceled", "cleanup_failed", "resources_retained")),
            "incomplete or inconsistent workload result")
    for stream in ("stdout", "stderr"):
        truncated = result.get(stream + "_truncated")
        require(isinstance(result.get(stream), str) and type(truncated) is bool and
                not (independent and truncated), "incomplete " + stream + " evidence")
    code = result.get("exit_code")
    exited = result.get("guest_exited")
    # JSON booleans compare equal to integers in Python.
    require(type(code) is int and type(exited) is bool and (0 <= code <= 255 if exited else code == -1),
            "invalid guest exit evidence")
    if timed_out:
        require(not independent and result.get("state") == "failed", "incomplete command or invalid timeout state")
    else:
        require(result.get("state") == "finished" and exited and
                outcome == ("succeeded" if code == 0 else "command_failed"),
                "command outcome disagrees with guest exit")
    return result


def check_workload(events, wid, obs):
    """Consume this Workload through cleanup before the next tool event."""
    stages = []
    for event in events:
        require(event["gateway"] == "runtime" and event.get("workload_id") == wid and
                "request_id" not in event, "unbound or overlapping workload")
        kind = event["type"]
        stages.append((kind, event.get("reason", "")))
        if kind in ("workload_finished", "workload_failed"):
            break

    execution = checked_execution(obs)
    reason = execution.get("runtime_reason", "")
    require(obs.get("reason") == (reason or obs["outcome"]), "tool reason disagrees with execution")
    timed_out = obs["outcome"] == "timed_out"
    preparing = [("workload_validating", ""), ("workload_preparing", "")]
    starting = preparing + [("workload_starting", "")]
    running = starting + [("workload_started", "")]
    draining = running + [("workload_draining", "")]
    killed = [("descendants_killed", "")] if execution["descendants_killed"] else []
    cleanup = [("workload_cleanup_started", "")]
    if not timed_out:
        require(reason in ("", "guest_exited"), "unexpected workload finish reason")
        allowed = [running, draining] if not reason else [running + [("workload_stopping", reason)]]
        tail = killed + cleanup + [("workload_finished", reason)]
    else:
        require(reason in ("timeout", "startup_timeout", "drain_timeout"), "inconsistent timeout reason")
        if ("workload_started", "") not in stages:
            require(not execution["guest_exited"], "guest exit before workload start")
        if reason == "drain_timeout" or killed:
            require(execution["guest_exited"], "missing guest exit before descendant cleanup")
        failed = [("workload_failed", reason)]
        # abortPreparing has no child or sandbox session and therefore emits
        # neither a stop nor a sandbox failure event.
        if reason == "timeout" and not killed and stages == preparing + cleanup + failed:
            return
        if reason == "startup_timeout":
            # A startup failure can be reclassified when the runner reports
            # expiry. No guest has reached READY on this path.
            allowed = [starting + [("workload_stopping", stop)] for stop in ("startup_timeout", "startup_failed")]
            stage = stages[-2][1] if len(stages) >= 2 else ""
            require(not killed and stage in ("execution", "config", "namespace", "rootfs", "privilege",
                                             "exec", "protocol", "init"), "invalid startup timeout")
        else:
            prefixes = [draining] if reason == "drain_timeout" else [running]
            if reason == "timeout" and not killed:
                prefixes.append(starting)  # command deadline before READY
            allowed = [prefix + [("workload_stopping", reason)] for prefix in prefixes]
            stage = reason
        tail = killed + cleanup + [("sandbox_failed", stage)] + failed
    require(any(stages == prefix + tail for prefix in allowed), "incomplete or out-of-order workload lifecycle")


def check_attempts(events, report, observations):
    """Cross-check each ordered turn against its independent observation."""
    attempts = iter(events)
    seen, workloads = set(), set()
    workspace = None

    def take(kind, **fields):
        nonlocal workspace
        event = next(attempts, None)
        require(event and event["type"] == kind and event["gateway"] == kind.split("_", 1)[0] and
                all(event.get(k) == v for k, v in fields.items()), "missing, out of order or mismatched " + kind)
        if event["gateway"] == "tool":
            if workspace is None:
                workspace = event.get("workspace_id")
            require(workspace and event.get("workspace_id") == workspace and
                    event.get("workspace_source") == "managed", "tool workspace changed")
        if kind.endswith("_decision"):
            req = event.get("request_id")
            require(req and req not in seen, "duplicate or empty request id")
            seen.add(req)
        return event

    def model(turn):
        req = take("model_decision", decision="ALLOW")["request_id"]
        take("model_completed", request_id=req, decision="ALLOW", outcome="completed", turns=turn)
        return req

    tools = []
    agent = report["mode"] == "agent"
    for n, obs in enumerate(observations, 1):
        proposal = model(n) if agent else None
        require(obs["task_id"] == report["task_id"] and obs["subject_id"] == report["subject_id"]
                and obs["decision"] in ("ALLOW", "DENY"), "unbound observation")
        req, decision = obs["request_id"], obs["decision"]
        access = obs.get("granted_access")
        take("tool_decision", request_id=req, decision=decision, workload_id=None, granted_access=access)
        wid = obs.get("workload_id")
        if decision == "ALLOW":
            require(wid and wid not in workloads and "execution" in obs, "missing or repeated execution")
            workloads.add(wid)
            take("tool_execution", request_id=req, workload_id=wid, decision=decision, granted_access=access)
            check_workload(attempts, wid, obs)
        else:
            require(not wid and "execution" not in obs and obs["outcome"] == "not_started", "denied execution")
        tools.append(take("tool_completed", request_id=req, workload_id=wid, decision=decision,
                          outcome=obs["outcome"], granted_access=access, reason=obs.get("reason")))
        if agent:
            take("model_tool_link", request_id=proposal, tool_request_id=req)
    turns = len(tools) + int(report["answered"]) if agent else 0
    if agent and report["answered"]:
        model(turns)
    require(next(attempts, None) is None and turns == report["meter"]["turns"] and
            len(tools) == report["shell_attempts"], "unexpected dispatch or tool attempt")
    require(report.get("last_tool") == (observations[-1] if observations else None),
            "last observation differs from report")
    return tools


def audit_summary(output, report, observations, *, qualification=None):
    lines = (output / "audit.jsonl").read_text()
    require(all(word not in lines for word in (MARKER, '"stdout"', '"stderr"', '"detail"', "call-", "/home/", "/tmp/")),
            "sensitive data in audit")
    events = [json.loads(line) for line in lines.splitlines()]
    # Only the Go toolchain probe shares the audit stream with the main task.
    tasks = {report["task_id"]}
    require((report["profile"] == "go") == (qualification is not None), "missing or unexpected qualification")
    if qualification is not None:
        probe_id = qualification["task_id"]
        require(probe_id and probe_id not in tasks and qualification["subject_id"] == report["subject_id"] and
                qualification.get("decision") == "ALLOW" and qualification.get("outcome") == "succeeded" and
                qualification.get("granted_access") == "read_only", "unbound Go qualification")
        tasks.add(probe_id)
    require(all(tasks) and {e["task_id"] for e in events} == tasks and report["subject_id"] and
            all(e["subject_id"] == report["subject_id"] and e["policy_version"] for e in events), "unbound audit")
    require(not any(e.get("cleanup_failed") or e.get("resources_retained") for e in events),
            "incomplete workload cleanup")
    require(len(events) >= 2 and events[0]["gateway"] == events[-1]["gateway"] == "task" and
            events[0]["task_id"] == events[-1]["task_id"] == report["task_id"] and
            events[0]["type"] == "task_started" and events[-1]["type"] == "task_drained" and
            events[-1]["outcome"] == report["status"] and events[-1].get("reason") == report.get("reason"),
            "missing task lifecycle")
    events = events[1:-1]
    if qualification is not None:
        # The offline probe runs to completion before the main binding. Consume
        # its entire prefix, without silently discarding foreign gateway events.
        end = next((i for i, e in enumerate(events) if e["task_id"] != probe_id), len(events))
        probe, events = events[:end], events[end:]
        expected = dict(task_id=probe_id, subject_id=report["subject_id"], mode="scripts", shell_attempts=1,
                        answered=False, meter={"turns": 0}, last_tool=qualification)
        check_attempts(probe, expected, [qualification])
        for field in ("request_id", "workload_id", "workspace_id"):
            ids = {e[field] for e in probe if field in e}
            require(not any(e.get(field) in ids for e in events), "qualification reused a main task ID")
    require(all(e["task_id"] == report["task_id"] for e in events), "interleaved task audit")
    tools = check_attempts(events, report, observations)
    admitted = sum(e["decision"] == "ALLOW" for e in tools)
    require(admitted == report["meter"]["shell_calls"], "wrong admission count")
    finished = [e for e in events if e["type"] in ("workload_finished", "workload_failed")]
    return {"admitted": admitted, "denied": len(tools) - admitted, "model_requests": report["meter"]["turns"],
            "outcomes": [e["outcome"] for e in tools],
            "workloads": [{field: e.get(field) for field in ("memory_peak_bytes", "cleanup_ns")}
                          for e in finished]}


def invoke(args, stage, files, scripts=None):
    source = args.output / (stage + "-source")
    output = args.output / stage
    populate(source, files)
    command = [str(args.binary), "task", "--project", str(source), "--output", str(output),
               "--deadline", args.deadline, "--profile", args.profile, "--network", "disabled",
               "--startup-timeout", args.startup_timeout]
    if args.shell_timeout is not None:
        command += ["--shell-timeout", args.shell_timeout]
    if os.environ.get("AGENTGUARD_LAUNCHER"):
        command += ["--launcher", os.environ["AGENTGUARD_LAUNCHER"]]
    for p in SELECTION[args.profile]:
        command += ["--input", p]
    if args.profile == "go":
        command += ["--go-root", str(args.go_root), "--go-version", args.go_version]
    env = {k: v for k, v in os.environ.items() if k in {
        "AGENTGUARD_CGROUP_ROOT", "AGENTGUARD_CONFIG", "AGENTGUARD_CHECKED_LAUNCHER",
        "FUSE2FS_BIN", "PATH", "HOME", "XDG_CONFIG_HOME"}}

    def run():
        return subprocess.run(command, env=env, stdout=subprocess.DEVNULL).returncode

    if scripts:
        command.append("--read-only")
        for s in scripts:
            command.extend(["--script", s])
        rc = run()
        # Preserve negative test results. Check the exit against the actual
        # command observation below before treating it as a test failure.
        expected_exits = (0, 1)
    elif args.live:
        command += ["--goal", GOAL[args.profile], "--max-turns", str(args.max_turns),
                    "--model", args.model, "--auth", args.auth]
        if args.endpoint:
            command += ["--endpoint", args.endpoint]
        if args.auth == "api-key":
            name = key_name(args.endpoint)
            env[name] = os.environ[name]
        rc = run()
        expected_exits = (0, 3)
    else:
        with scripted(args.profile, output / "manifest.json", files) as endpoint:
            env["AGENTGUARD_API_KEY"] = MARKER
            command += ["--goal", GOAL[args.profile], "--max-turns", "3",
                        "--model", "scripted", "--endpoint", endpoint]
            rc = run()
        expected_exits = (3,)
    require(rc in expected_exits, f"{stage} returned {rc}, expected one of {expected_exits}")
    require({str(p.relative_to(source)) for p in source.rglob("*") if not p.is_dir()} == set(files) and
            all(not (source / name).is_symlink() and (source / name).read_bytes() == data
                for name, data in files.items()), "original changed")
    check_manifest(json.loads((output / "manifest.json").read_text()), files)
    report = json.loads((output / "result/report.json").read_text())
    observations = [json.loads(line) for line in (output / "observations.jsonl").read_text().splitlines()]
    require(report["cleanup"] == "complete" and report["network"] == "disabled", "cleanup or isolation failed")
    require(report["profile"] == args.profile and report["mode"] == ("scripts" if scripts else "agent"),
            "wrong task profile or mode")
    probe = None
    if args.profile == "go":
        probe = json.loads((output / "qualification.json").read_text())
        require("test binary ran" in checked_execution(probe, independent=True)["stdout"] and
                report["go_version"] == args.go_version and report["qualification_ns"] > 0,
                "missing offline Go qualification evidence")
    require(all(MARKER.encode() not in p.read_bytes() for p in output.rglob("*") if p.is_file()), "marker leaked")
    if scripts:
        require(report["status"] == "completed" and len(observations) == len(scripts) and
                observations[-1]["outcome"] == ("succeeded" if rc == 0 else "command_failed"),
                "scripted task exit disagrees with the final observation")
        require(all(o["granted_access"] == "read_only" for o in observations),
                "independent verification needs a read-only workspace")
    elif not args.live:
        require(report["status"] == "budget_exceeded" and report["reason"] == "max_turns" and
                not report["answered"] and report["partial"] and report["last_tool"]["outcome"] == "succeeded" and
                report["meter"]["turns"] == report["meter"]["shell_calls"] == 3, "wrong final turn outcome")
    elif rc == 3:
        require(report["status"] == "budget_exceeded" and report["reason"] == "max_turns" and
                not report["answered"] and report["partial"] and
                report["meter"]["turns"] == args.max_turns, "invalid partial live result")
    else:
        require(report["status"] == "completed" and report["answered"], "live run unanswered")
    summary = audit_summary(output, report, observations, qualification=probe)
    for stats, obs in zip(summary["workloads"], (o for o in observations if "execution" in o)):
        stats["duration_ns"] = obs["execution"]["duration_ns"]
    for field in ("status", "reason", "answered", "partial", "cleanup", "meter", "duration_ns",
                  "qualification_ns", "workspace_used_bytes", "cache_used_bytes", "cleanup_ns"):
        if field in report:
            summary[field] = report[field]
    args.evidence[stage] = summary
    print(f"{stage} {summary['status']} with {summary['admitted']} admitted scripts", flush=True)
    return observations


def shell_checks(args, stage, files):
    observed = invoke(args, stage, files, [f"sh labels.sh {count}" for count in COUNTS])
    failed = []
    for n, item in zip(COUNTS, observed, strict=True):
        result = checked_execution(item, independent=True)
        clean = result["exit_code"] == 0 and not result["stderr"]
        # The baseline must reproduce wrong numbers. A candidate that
        # exits nonzero or prints a diagnostic fails that input outright.
        require(clean or stage == "independent", "invalid label baseline")
        if not clean or result["stdout"] != f"{(n+11)//12}\n":
            failed.append(n)
    return failed


def go_checks(args, stage, files):
    item, = invoke(args, stage, files, ["test ! -e /cache/go/probe && " + CHECK["go"]])
    result = checked_execution(item, independent=True)
    passed = result["exit_code"] == 0
    # A candidate may not even build. A passing suite must run the target
    # test, and only that test's failure demonstrates the seeded regression.
    if passed or stage == "seeded":
        marker = "--- PASS: TestNewCopiesSpec (" if passed else "--- FAIL: TestNewCopiesSpec ("
        require(any(line.startswith(marker) for line in result["stdout"].splitlines()),
                "missing test execution")
    return passed


def repair_checks(profile, attempts, *, live=False):
    """Record one-based tool attempts without publishing the raw observations."""
    failed = None
    markers = []
    for i, obs in enumerate(attempts, 1):
        if obs["outcome"] not in ("command_failed", "succeeded"):
            continue
        result = obs["execution"]
        lines = result["stdout"].splitlines() + result["stderr"].splitlines()
        if profile == "go":
            red = any(line.startswith("--- FAIL: TestNewCopiesSpec (") for line in lines)
            green = any((live and line.startswith("--- PASS: TestNewCopiesSpec (")) or
                        GO_PACKAGE_OK.fullmatch(line.strip())
                        for line in lines)
        else:
            red = "items=13 expected=2 got=1" in lines
            green = "ok" in lines
        if live:
            # A script can run multiple tests. Its final exit status does
            # not describe every command or order stdout relative to stderr.
            if red or green:
                markers.append({"attempt": i, "failure": red, "success": green})
            continue
        if obs["outcome"] == "command_failed" and red:
            failed = i
        if failed and obs["outcome"] == "succeeded" and green and not red:
            return {"failing_attempt": failed, "passing_attempt": i, "self_test_observed": True}
    if live:
        return {"test_markers": markers, "self_test_observed": any(m["success"] for m in markers)}
    raise ValueError("repair lacks observed red and green runs")


def acceptance(args):
    args.evidence["independent_verdict"] = "not_run"
    clean = fixture(args.profile)
    if args.profile == "go":
        require(go_checks(args, "baseline", clean), "pristine Go suite failed")
        original = seed(clean)
        require(not go_checks(args, "seeded", original), "seeded Go failure was not reproduced")
    else:
        original = clean
        require(shell_checks(args, "baseline", original) == [1, 11, 13, 25, 143], "wrong initial verdict")
    attempts = invoke(args, "repair", original)
    if args.live:
        args.evidence["repair"].update(repair_checks(args.profile, attempts, live=True))
    patch = (args.output / "repair/result/changes.patch").read_bytes()
    after = candidate(args.output / "patched", patch, original, args.profile)
    args.evidence["changed_files"] = sorted(p for p in original if after[p] != original[p])
    args.evidence["independent_verdict"] = "inconclusive"
    go = args.profile == "go"
    passed = go_checks(args, "independent", after) if go else not shell_checks(args, "independent", after)
    args.evidence["independent_verdict"] = "passed" if passed else "failed"
    require(passed, "candidate failed the Go suite" if go else "incorrect label results")
    args.evidence["verdict"] = ("internal/workload passed the pinned suite, including TestNewCopiesSpec"
                                if go else "3/8 original, 8/8 candidate")
    if not args.live:
        # The scripted provider has a fixed sequence, independently testable
        # even if the candidate itself passed. A missing sequence must stay
        # visible in the evidence if the assertion below fails.
        args.evidence["repair"]["self_test_observed"] = False
        args.evidence["repair"].update(repair_checks(args.profile, attempts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--binary", type=Path, default=REPO / "bin/agentguard")
    parser.add_argument("--deadline", default="30m")
    parser.add_argument("--startup-timeout", default="5s")
    parser.add_argument("--shell-timeout", help="override the host's default task command timeout")
    parser.add_argument("--profile", choices=GOAL, default="shell")
    parser.add_argument("--go-root", type=Path)
    parser.add_argument("--go-version")
    parser.add_argument("--live", action="store_true")
    parser.add_argument("--auth", choices=["api-key", "chatgpt"], default="api-key")
    parser.add_argument("--model")
    parser.add_argument("--endpoint", default="")
    parser.add_argument("--max-turns", type=int, default=32)
    args = parser.parse_args()
    if args.profile == "go" and not (args.go_root and args.go_version):
        parser.error("the Go profile requires --go-root and --go-version")
    if args.live != bool(args.model) or (not args.live and (args.endpoint or args.auth != "api-key")):
        parser.error("only explicit --live trials accept and require a model")
    if args.live and args.max_turns <= 0:
        parser.error("live trials require a positive turn limit")
    if args.live and args.auth == "chatgpt" and args.endpoint not in ("", OFFICIAL):
        parser.error("ChatGPT requires the official Responses endpoint")
    if args.live and args.auth == "api-key" and not os.environ.get(key_name(args.endpoint)):
        parser.error("missing " + key_name(args.endpoint))
    args.output = args.output.absolute()
    args.output.mkdir(mode=0o700)
    args.evidence = {"fixture_revision": REVISION, "profile": args.profile,
                     "provider": args.auth if args.live else "scripted", "model": args.model or "scripted",
                     "host": platform.release(), "go_version": args.go_version, "deadline": args.deadline,
                     "startup_timeout": args.startup_timeout, "shell_timeout": args.shell_timeout,
                     "runtime": subprocess.check_output([args.binary, "version"], text=True).strip()}
    try:
        acceptance(args)
    finally:
        # Preserve the independent result even if a later assertion fails.
        with (args.output / "evidence.json").open("x") as evidence:
            json.dump(args.evidence, evidence, indent=2)
            evidence.write("\n")
    print(args.evidence["verdict"])
    if args.live and not args.evidence["repair"]["answered"]:
        print("The independent verdict covers a partial candidate. The live task remains unanswered.")
        raise SystemExit(3)


if __name__ == "__main__":
    main()
