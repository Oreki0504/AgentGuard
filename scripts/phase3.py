"""Exercise Pi through the installed, delegated AgentGuard sandbox."""
import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time

FIXTURE = Path("cmd/agentguard-shell/fixture").resolve()
FIXTURE_REVISION = "packing-labels-v1"
GOAL = "Fix the failing packing label calculator in this project. Diagnose the issue, repair the implementation and verify your change. Leave the tests unchanged."
SHELL = ["/bin/sh", "scripts/run-shell.sh"]


def command(model, result, *flags):
    helper = [*SHELL, "--result", str(result), *flags]
    if not model:
        return helper
    return [os.getenv("NODE", "node"), "integrations/pi/main.mjs", model, GOAL, *helper]


def check_lifecycle(life, outcome):
    assert life and life[0] == "workload_validating"
    assert life.count("workload_finished") + life.count("workload_failed") == 1
    if outcome in ("succeeded", "command_failed"):
        assert life[-1] == "workload_finished" and "workload_started" in life
    else:
        assert outcome in ("runtime_failed", "timed_out", "canceled")
        assert life[-1] == "workload_failed"
    if "workload_rejected" in life:
        # Runtime validation rejected the Workload before any allocation.
        assert outcome == "runtime_failed"
        assert life == ["workload_validating", "workload_rejected", "workload_failed"]
        return
    assert life.count("workload_cleanup_started") == 1 and "workload_cleanup_failed" not in life
    if "workload_started" in life:
        assert life.count("workload_started") == 1
        assert life.index("workload_started") < life.index("workload_cleanup_started")


def check_trace(events, result, *, disconnected=False):
    """Check one bound shell session in stream order, including cleanup."""
    requests, workloads = set(), set()
    binding = decision = workload = None
    admitted = 0
    life = []
    completed = []
    for event in events:
        kind = event["type"]
        if kind == "session_failed":
            assert disconnected and decision is None
            assert "request_id" not in event and "workload_id" not in event
            continue
        if kind not in ("tool_decision", "tool_execution", "tool_completed"):
            # Runtime events carry only the active Workload's ID.
            assert workload and event.get("workload_id") == workload
            assert "request_id" not in event
            life.append(kind)
            continue

        identity = tuple(event.get(k) for k in ("subject_id", "task_id", "workspace_id"))
        assert all(isinstance(value, str) and value for value in identity)
        if binding is None:
            binding = identity
        assert identity == binding, "shell session binding changed"
        request = event.get("request_id")
        if kind == "tool_decision":
            # The reference protocol serializes requests through tool_completed.
            assert decision is None, "overlapping shell requests"
            assert isinstance(request, str) and request and request not in requests
            assert "workload_id" not in event and event["decision"] in ("ALLOW", "DENY")
            requests.add(request)
            decision = event
            # Admission consumes a call even if cancellation precedes allocation.
            admitted += event["decision"] == "ALLOW"
            continue

        assert decision is not None and request == decision["request_id"]
        assert event["decision"] == decision["decision"]
        if kind == "tool_execution":
            assert workload is None and decision["decision"] == "ALLOW"
            workload = event.get("workload_id")
            assert isinstance(workload, str) and workload and workload not in workloads
            workloads.add(workload)
            life.clear()
            continue

        assert not event.get("cleanup_failed") and not event.get("resources_retained")
        if workload is None:
            assert event["outcome"] == "not_started" and "workload_id" not in event
        else:
            assert event.get("workload_id") == workload
            check_lifecycle(life, event["outcome"])
        completed.append(event)
        decision = workload = None

    assert decision is None and len(requests) == result["attempts"]
    assert admitted == result["admitted"]
    return completed


@contextmanager
def helper(cmd, log, env=None, autonomous=False):
    """Give the wrapper time to clean up, then bound teardown even if it hangs."""
    pipes = {} if autonomous else dict(stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    proc = subprocess.Popen(cmd, stderr=log, env=env, start_new_session=True, bufsize=0, **pipes)
    try:
        yield proc
    finally:
        if proc.stdin:
            proc.stdin.close()
            proc.stdout.close()
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=5)


def send(proc, frame, timeout=5):
    data = memoryview((json.dumps(frame) + "\n").encode())
    deadline = time.monotonic() + timeout
    while data:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([], [proc.stdin], [], remaining)[1]:
            raise TimeoutError("session input stalled")
        size = os.write(proc.stdin.fileno(), data[:select.PIPE_BUF])
        data = data[size:]


def receive(proc, timeout=30):
    # One reply per request. A partial frame must not block readline forever.
    deadline = time.monotonic() + timeout
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
            raise TimeoutError("session reply stalled")
        chunk = os.read(proc.stdout.fileno(), 65536)
        if not chunk:
            raise RuntimeError("unexpected session disconnect")
        data.extend(chunk)
        if len(data) > 1 << 20:
            raise ValueError("oversized session reply")
        if b"\n" in chunk:
            assert data.endswith(b"\n") and data.count(b"\n") == 1
            return json.loads(data)


@contextmanager
def session(*flags, model=None, source=FIXTURE, autonomous=False):
    """Only an explicit successful finish can return candidate bytes."""
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "result"
        trace = Path(tmp) / "audit"
        start = time.monotonic()
        env = dict(os.environ, AGENTGUARD_SHELL_SOURCE=str(source))
        cmd = command(model, result, *flags)
        report = {}
        try:
            with trace.open("w") as log, helper(cmd, log, env, autonomous) as proc:
                def call(script, **kwargs):
                    frame = dict(script=script, **kwargs)
                    send(proc, frame if model else dict(op="shell", **frame))
                    reply = receive(proc)
                    return reply["result"] if model else reply

                if not autonomous:
                    hello = receive(proc)
                    if model:
                        assert hello["goal"] == GOAL
                    else:
                        access = "read_write"
                        if "--workspace-access" in flags:
                            access = flags[flags.index("--workspace-access") + 1]
                        assert hello["op"] == "ready" and hello["workspace_access"] == access
                        assert 0 < hello["default_timeout_s"] <= hello["max_timeout_s"]
                        assert hello["max_script_bytes"] > 0
                yield call, report
                if not autonomous:
                    if model:
                        send(proc, {"done": "end"})
                        assert receive(proc) == {"done": "end"}
                    else:
                        send(proc, {"op": "finish"})
                    proc.stdin.close()
                if proc.wait(timeout=360 if autonomous else 15):
                    raise RuntimeError("shell session failed")
        except Exception:
            decisions = []
            for line in trace.read_text(errors="replace").splitlines():
                if line == "workspace truncation check failed, use a compatible fuse2fs":
                    print(line, file=sys.stderr)
                if line.startswith("{"):
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # Forced termination may cut the final event short.
                    if event.get("type") == "tool_decision":
                        decisions.append(event.get("decision"))
                    elif event.get("type") == "session_failed":
                        print(f"Session failed: {event.get('reason')}", file=sys.stderr)
            print(f"{len(decisions)} decisions, {decisions.count('DENY')} denied, "
                  f"result present={result.exists()}", file=sys.stderr)
            raise
        report.update(json.loads(result.read_text()))
        data = trace.read_text()
        assert all(s not in data for s in ("labels.sh", "expected=", "/tmp/", "/home/", "stdout", "stderr"))
        events = [json.loads(line) for line in data.splitlines()]
        report["completed"] = check_trace(events, report)
        if autonomous:
            workloads = sum("workload_id" in e for e in report["completed"])
            print(f"{FIXTURE_REVISION} {model}: {report['attempts']} calls, {workloads} Workloads, "
                  f"{time.monotonic()-start:.2f}s, partial={report['partial']}, outcomes "
                  + ", ".join(e["outcome"] for e in report["completed"]), file=sys.stderr)


def verify(result, original):
    # Only this known file is accepted. The host supplies integer arguments
    # and checks exact output outside the restricted sandboxes.
    assert set(result["changes"]) == {"labels.sh"} and not result.get("deleted")
    candidate = base64.b64decode(result["changes"]["labels.sh"], validate=True)

    def independent_check(implementation):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            for name, data in original.items():
                (project / name).write_bytes(implementation if name == "labels.sh" else data)
            failed = []
            with session("--workspace-access", "read_only", "--max-timeout", "5s", source=project) as (call, _):
                for count in (0, 1, 11, 12, 13, 24, 25, 143):
                    reply = call(f"sh labels.sh {count}")
                    assert reply["outcome"] == "succeeded" and reply["granted_access"] == "read_only"
                    output = reply["execution"]
                    assert not output["stdout_truncated"] and not output["stderr"]
                    if output["stdout"] != f"{(count + 11) // 12}\n":
                        failed.append(count)
            return failed

    before = independent_check(original["labels.sh"])
    after = independent_check(candidate)
    assert before == [1, 11, 13, 25, 143] and not after, (before, after)
    print("Independent checks: original failed 5/8, candidate passed 8/8", file=sys.stderr)


def repair():
    # Scripted regression only. The autonomous run below supplies no script.
    with session(model="--bridge") as (call, report):
        failed = call("sh test.sh")
        assert failed["outcome"] == "command_failed" and "got=1" in failed["stderr"]
        source = call("grep ' / ' labels.sh")["stdout"].strip()
        assert source == "labels=$((items / capacity))"
        edit = "sed 's|items / capacity|(items + capacity - 1) / capacity|' labels.sh > fixed && mv fixed labels.sh"
        assert call(edit)["outcome"] == "succeeded"
        assert call("sh test.sh")["stdout"] == "ok\n"
    assert report["partial"] and report["admitted"] == 4
    return report


def stalled_audit():
    # Leave the reader open, but never drain it. This is distinct from EPIPE.
    with tempfile.TemporaryDirectory() as tmp:
        result = Path(tmp) / "result"
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb"), os.fdopen(write_fd, "wb", buffering=0) as log:
            capacity = fcntl.fcntl(write_fd, fcntl.F_GETPIPE_SZ)
            assert log.write(b"x" * capacity) == capacity
            with helper(command(None, result), log) as proc:
                assert receive(proc)["op"] == "ready"
                send(proc, {"op": "shell", "script": "while :; do :; done"})
                root = Path(os.environ["AGENTGUARD_CGROUP_ROOT"])
                for _ in range(200):
                    if list(root.glob("agentguard-*")):
                        break
                    time.sleep(0.01)
                else:
                    raise AssertionError("no Workload started with the stalled audit pipe")
                assert proc.wait(timeout=10) != 0
                assert not result.exists() and not list(root.glob("agentguard-*"))


def negative_cases():
    stalled_audit()
    with session("--workspace-access", "read_only", model="--bridge") as (call, report):
        denied = call("printf change > labels.sh", workspace_access="read_write")
        assert denied == dict(decision="DENY", reason="workspace_access_exceeded", outcome="not_started")
        assert call("cat README.md", workspace_access="read_only")["outcome"] == "succeeded"
        blocked = call("printf change > labels.sh")
        assert blocked["decision"] == "ALLOW" and blocked["outcome"] == "command_failed"
        assert "Read-only file system" in blocked["stderr"]
    assert report["attempts"] == 3 and report["admitted"] == 2 and not report["changes"]

    with session("--max-calls", "1", model="--bridge") as (call, report):
        assert call(":", timeout_s=3601)["reason"] == "invalid_timeout"
        assert call(":")["outcome"] == "succeeded"
        assert call(":")["reason"] == "call_limit"
    assert report["attempts"] == 3 and report["admitted"] == 1

    with session() as (call, report):
        assert call("while :; do :; done", timeout_s=1)["outcome"] == "timed_out"
        assert call("x=private; cd /tmp; echo x > transient; echo kept > /workspace/state")["outcome"] == "succeeded"
        probe = 'test "$PWD" = /workspace && test -z "${x-}" && test ! -e /tmp/transient && cat state'
        assert call(probe)["execution"]["stdout"] == "kept\n"
        for seed in (12345, 2):
            observed = int(call(f"echo $(({seed} + 1))")["execution"]["stdout"])
            assert observed == seed + 1
            assert call(f"echo {observed} > rewrite")["outcome"] == "succeeded"
            rewritten = call("cat rewrite")["execution"]["stdout"]
            assert rewritten == f"{observed}\n", rewritten
        assert call("rm rewrite")["outcome"] == "succeeded"
        assert call("test ! -e state", workspace_access="none")["outcome"] == "succeeded"
        large = call("printf '%100000s' x")["execution"]
        assert len(large["stdout"]) == 65536 and large["stdout_truncated"]
        full = call("i=0; while [ $i -lt 2560 ]; do printf '%4096s' x || exit 1; i=$((i+1)); done > full", timeout_s=10)
        assert full["outcome"] == "command_failed"
        size = int(call("wc -c < full")["execution"]["stdout"])
        assert (6 << 20) < size <= (8 << 20), size
        assert call("printf x > overflow")["outcome"] == "command_failed"
        assert call("rm -f full overflow && cat state")["execution"]["stdout"] == "kept\n"
    assert report["partial"] and set(report["changes"]) == {"state"}

    # Disconnect only after observing a live guest. No candidate can be
    # handed back from an interrupted session, even with clean teardown.
    with tempfile.TemporaryDirectory() as tmp:
        trace, result = Path(tmp) / "trace", Path(tmp) / "result"
        cmd = command("--bridge", result, "--max-timeout", "10s")
        with trace.open("w") as log, helper(cmd, log) as proc:
            assert receive(proc)["goal"] == GOAL
            send(proc, {"script": "while :; do :; done"})
            for _ in range(500):
                if '"workload_started"' in trace.read_text():
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("missing guest startup")
            proc.stdin.close()
            assert proc.wait(timeout=12) != 0 and not result.exists()
        events = [json.loads(line) for line in trace.read_text().splitlines() if line.startswith("{")]
        completed = check_trace(events, dict(attempts=1, admitted=1), disconnected=True)
        assert completed[0]["outcome"] == "canceled"
    print("Stalled audit, read-only, budgets, timeout recovery, output, disk exhaustion and cancellation passed")


def fixture():
    return {p.name: p.read_bytes() for p in FIXTURE.iterdir()}


def main():
    if not __debug__ or len(sys.argv) > 2:
        raise SystemExit("Use python3 scripts/phase3.py [--bridge | provider/model]")
    original = fixture()
    start = time.monotonic()
    mode = sys.argv[1] if len(sys.argv) == 2 else "scripted"
    try:
        if len(sys.argv) == 2:
            with session("--max-calls", "24", "--deadline", "5m", model=mode, autonomous=True) as (_, report):
                pass
        else:
            negative_cases()
            report = repair()
        # The script exercises Partial. Only independent checks judge the repair.
        verify(report, original)
    except Exception:
        print(f"{FIXTURE_REVISION} {mode} failed after {time.monotonic()-start:.2f}s", file=sys.stderr)
        raise
    finally:
        assert fixture() == original
        assert not list(Path(os.environ["AGENTGUARD_CGROUP_ROOT"]).glob("agentguard-*"))
    print("Phase 3 shell integration passed", file=sys.stderr)


if __name__ == "__main__":
    # The interactive bridge inherits our streams but runs in its own process
    # group. Unwind the helper context on terminal disconnect or cancellation.
    def stop(signum, _frame):
        raise SystemExit(128 + signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGHUP, stop)
    main()
