# Phase 3D–3G — Offline shell tasks through Pi

On 2026-12-19 an external Codex Agent solved the
[packing label fixture](../cmd/agentguard-shell/fixture) through Pi on the
Linux development host. The independent verifier passed 3 of 8 cases on
the original and 8 of 8 on the returned candidate. The run covered one
offline shell project. Two more runs reproduced the result, including
one on 2026-12-20 after the protocol update. See [host verification](#host-verification)
for all four trials, including the interrupted attempt.

## What runs where

The trusted host chooses the project inputs, model, task identity,
workspace ceiling and limits. It starts [Pi Agent Core](../integrations/pi/main.mjs)
with a single shell tool. Pi forwards validated arguments to
[agentguard-shell](../cmd/agentguard-shell/main.go) over private pipes.
The Go process owns one [Gateway binding](TOOL_GATEWAY.md#task-scoped-shell).
The model cannot send a host path, executable, identity, policy or environment.
No coding-agent extensions, direct host tools or local execution fallback
are registered. Provider credentials stay with the host integration.

The Go helper sends one `ready` frame after staging inputs and binding
the task. Pi validates the frame before asking the model for a decision.
The tool description reports the actual access ceiling, default timeout,
maximum timeout and script byte limit. Allowed calls return `granted_access`.
A missing or invalid startup frame cannot authorize a model request.

| Reference setting | Value |
| --- | --- |
| Command timeout | 10 minutes by default, capped at 1 hour. The host can configure the ceiling up to 24 hours with `--max-timeout`. Lower ceilings also cap the built-in default. |
| Workload | 128 MiB, 128 tasks, 0.5 CPU, one active call through cleanup |
| Session | No deadline or call cap by default. Optional `--deadline` and `--max-calls` are independent. Only admitted calls consume the allowance. |
| Storage | One disposable 8 MiB ext2 image with 1,024 inodes including filesystem overhead. The host supplies a trusted FUSE server. |
| Workspace | A private copy with `read_write` access by default in this fixture. The host can select `read_only` or `none`. |
| Output | Gateway retains at most 64 KiB per stream. Pi exposes up to 16 KiB per stream with truncation flags. |
| Script | Up to 16,344 UTF-8 bytes within the Gateway's 16 KiB request limit. |
| Pi history | Up to 1 MiB of serialized messages. Preserve the goal, tool declaration and recent complete turns. The external bridge keeps its own history. |
| Tool set | dash as `/bin/sh`, loader, libc and static BusyBox mapped as `ls cat grep sed find head tail wc diff mv rm mkdir sort tr` |

Each admitted request gets a fresh restricted Workload. Its guest starts
in `/workspace` with `LC_ALL=C` and `PATH=/bin`. Workspace changes persist.
Shell variables, working directory changes, processes and `/tmp` do not.
The mappings provide convenient tool names. Treat the whole BusyBox binary
as available. Execution of generated native binaries remains outside this
milestone. Both `/workspace` and `/tmp` retain `noexec`.

The history limit bounds retained conversation data. It does not cap
provider response buffers or total Node.js memory. A single turn that
cannot fit alongside the goal and tool declaration fails the session.
The adapter bounds invalid bridge inputs before adding messages to Pi.

The Go helper queues up to 64 audit records and writes them in order.
Queue overflow, a write error or a two-second stall cancels the session.
The helper waits for the preceding audit writes before replying to a
command. Reply writes have the same two-second limit. A stalled reader
cannot block Runtime cleanup. A failed pipe can lose pending records.

### Input and result handling

The [reference wrapper](../scripts/run-shell.sh) requires a delegated
`AGENTGUARD_CGROUP_ROOT`, an absolute `FUSE2FS_BIN` and a trusted output
path supplied as its first two arguments, `--result NEW_FILE`. It uses the
fixture by default. For other tasks, set `AGENTGUARD_SHELL_SOURCE` to a
static, operator-selected directory containing only files the model may see.
Every regular file under that directory is included, including hidden files.
Keep credentials, repository metadata and private checks out of it.

The host stages file bytes in a fresh directory. Use a source path without
`..` components. The host rejects symlinks in that path and inside the
tree, special files and invalid paths. It reads entries in
batches and checks both inputs and outputs against 1,024 entries including
directories and 8 MiB of logical file data. The transfer omits
permission metadata and empty directories. The trusted caller reads the
result only after a successful wrapper exit. A new mode-0600 JSON file
contains `attempts`, `admitted`, `partial`, base64 file contents under
`changes` and, when applicable, relative paths in `deleted`. An initial
failing test sets `partial` even after a successful repair. Treat every
returned name and byte as untrusted. The integration never applies edits
to the checkout.

### Result commit point

An explicit `finish` requests publication. Before that, a disconnect,
session timeout or malformed frame cancels the session. Export gets up
to 15 seconds after task close, shortened by any earlier session deadline.
The helper writes a private candidate and the absolute cutoff. The wrapper
releases the workspace, waits for the filesystem process to exit successfully
and uses `exec` to run the [Go publisher](../cmd/agentguard-shell/publish.go)
under the same PID.

The publisher checks cancellation and the current time immediately before
one `os.Link` attempt. Entry to that attempt is the commit point. There is
no external command between the final check and the filesystem operation.

| Event | Owner path | Wrapper status |
| --- | --- | --- |
| Cancellation observed or cutoff reached before commit | Unchanged | Failure |
| Link fails, including when the destination already exists | Unchanged | Failure |
| Link succeeds, even with a late cancellation or deadline | Complete candidate | Success |

The deadline limits when the publisher may begin committing. An in-flight
kernel operation can finish later. The link makes the complete file visible
atomically. Cleanup of private staging files cannot revoke a successful
link or change its exit status. A crash or `SIGKILL` can prevent the caller
from receiving that status. Inspect the unique destination before retrying
in this case. Use a trusted filesystem supporting hard links and budget
separately for retained output and audit storage.

## Running the tests

Use the [installed Linux sandbox](../README.md) on amd64 with a delegated
user scope, matching Launcher and Bootstrap builds in `bin/`, the enforced
AppArmor profile, dash and static BusyBox at `/usr/bin/busybox`. Install
Python 3, Node.js 22.19 or later, npm, e2fsprogs, FUSE 3 and a compatible
`fuse2fs`. The account needs access to `/dev/fuse`. The wrapper checks file
truncation at mount time. On this host `fuse2fs` 1.47.4 with matching
libext2fs passed. Version 1.47.2 left trailing bytes on shorter overwrites.

From the repository root, run the following with the trusted host tools
on PATH. Set `NODE` or `FUSE2FS_BIN` to an absolute path if necessary.

```sh
(cd integrations/pi && npm ci --ignore-scripts && npm test)
python3 -B -m unittest discover -s scripts -p 'test_phase3.py'
go vet ./...
go test -race ./...
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-shell-integration.sh
```

The last command builds the Go helper, runs negative cases and performs
a **scripted regression**. It needs no model credentials. The Go race
suite needs a host that permits the kernel control test. Additional
isolated policy tests require their own explicit setup.

### Autonomous run

Use a new scope and pass one model argument to select the goal-only run.
The harness caps this experiment at 24 admitted calls and 5 minutes.
These settings apply to the experiment alone.

```sh
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-shell-integration.sh --bridge
```

With `--bridge`, connect a stateful external model to stdin and stdout.
The first JSON line supplies the goal, shell description and schema.
Respond with one JSON line containing `script` and optionally
`workspace_access` or integer `timeout_s`. Wait for the `result` line
before each subsequent decision. A final line such as
`{"done":"Verified the change."}` requests normal completion. Keep the
connection open until Pi returns its final answer. Tool replies can include
project data. Keep this channel separate from audit logs.

Pi forwards cancellation during export and uses the wrapper exit status
to decide whether publication succeeded. Only then does Pi write `done`.
It allows two seconds for this final reply. A `final_reply_timeout` or
`final_reply_failed` diagnostic means the result was already committed
and delivery failed. The CLI exits with a failure status. An embedding
host using `run` should discard a stalled output stream. The committed
result remains available without replaying the task.

For providers with ambient credentials, replace `--bridge` with
`provider/model` and configure the trusted host. An embedding host can
pass a Pi `CredentialStore` to `run(source, goal, path, args, { credentials })`
for OAuth providers. The CLI does not import a Codex login. Pi checks
the selected model and available authentication before making a model
request. A missing model or missing credentials produce
`provider_model_unknown` or `provider_auth_unavailable`. Provider use can
send project data off-host and incur charges. The host owns spending
limits. Provider tests use synthetic credentials and mocked model replies.

## Host verification

The [harness](../scripts/phase3.py) names this fixture
`packing-labels-v1`. The original implementation divides by 12 and drops
the remainder. Its project tests cover 0, 12 and 13 items. Each trial
gave a fresh Codex Agent the shell schema and this goal.

> Fix the failing packing label calculator in this project. Diagnose the issue, repair the implementation and verify your change. Leave the tests unchanged.

Pi Agent Core and Pi AI were pinned to 1.10.0. Node was 24.22.3. All four
trials used an external Codex Agent from the GPT-6 session through the
stdio bridge. The parent relayed JSON decisions and replies because the
child could not address the terminal directly. It supplied no commands or
repair hints. Elapsed time includes this relay. The bridge recorded no
independent provider model ID, token usage or price.

| Trial | Calls / Workloads | Denials | Elapsed | Result |
| --- | --- | --- | --- | --- |
| Initial run on fuse2fs 1.47.2 | 4 / 4 | 0 | 116.59 s | Reproduced the failure, repaired the copy, retested and returned only `labels.sh`. Independent verification passed. |
| Repeat on fuse2fs 1.47.4 | 3 / 3 observed | 0 observed | 300.42 s | Project tests passed during the edit. External relay lost access before the next call. The task deadline expired. No independent result was verified. |
| Retry on fuse2fs 1.47.4 | 4 / 4 | 0 | 78.47 s | Reproduced the failure, edited only `labels.sh`, then reran the project tests and seven additional cases in a read-only Workload. Independent verification passed. |
| 2026-12-20 with the ready frame on 1.47.4 | 3 / 3 | 0 | 79.42 s | Inspected the project and reproduced the failure in two read-only calls. Edited only `labels.sh` and ran the project tests and seven more checks in the third call. Independent verification passed. |

In all three completed trials the Agent added a label for a nonzero remainder.
The project test failed once, then passed. There were no Agent permission
prompts. For each trial the verifier required exactly one changed file and
no deletions. It reconstructed a candidate from clean inputs and ran 0, 1,
11, 12, 13, 24, 25 and 143 items on **each** version in 16 fresh read-only
Workloads.
The host computed the expected answers separately. The original failed
1, 11, 13, 25 and 143. The candidate passed all cases. The source files
remained byte-for-byte unchanged. The autonomous judge checks the
candidate independently of command order, intermediate failures and
the `partial` flag. The scripted regression separately tests that flag.

The harness correlated every decision, execution and completion with
request and workspace IDs. Each admitted call had a distinct Workload ID,
startup, cleanup and a terminal event. The three successful runs left no
`agentguard-*` cgroups under the delegated root. The harness checked for
sensitive markers in its temporary audit stream. It publishes no raw
scripts, tool output or credentials in the audit record.

The [trace checker](../scripts/phase3.py) processes events in arrival
order. All tool events in a session must share the same subject, task
and workspace IDs. Each request must finish before the next decision.
The checker correlates Runtime events with the active Workload through
cleanup and terminal status. [Regression tests](../scripts/test_phase3.py)
exercise identity changes and overlapping Workloads using synthetic traces.

The scripted suite passed on 1.47.4 with the corrected mount check and
result handoff. It verified a denied write request with zero Workloads,
a read-only retry, enforcement against an allowed read-only script, budget
exhaustion, timeout recovery without task budgets, dynamic commands,
shorter rewrites, transient state, output truncation, disk exhaustion
and recovery, and cancellation after Guest startup. On 2026-12-20 the
scripted suite also ran with a full audit pipe and an open, stalled reader.
The helper canceled the Workload and exited with no result or remaining
Workload cgroup. A [Runtime test](../internal/runtime/audit_stream_integration_test.go)
verified that a shorter command timeout still fires while the writer is
blocked. A separate
[Gateway workspace probe](../internal/toolgateway/workspace_integration_test.go)
observed `EPERM` for `socket(AF_INET, SOCK_STREAM, 0)` under the restricted
profile. See the [evidence limits](THREAT_MODEL.md#task-scoped-shell-risks).

Earlier setup trials exposed two issues. A restrictive inherited umask
prevented execution of the staged tools. The wrapper now uses 022 for
the Go helper and private modes for data. A shorter overwrite on 1.47.2
retained stale bytes. A startup probe now rejects that filesystem and a
regression test verifies the shorter file across Workloads. The first
autonomous repair wrote a longer file and did not expose that issue.

The full delegated Go suite passed with two separately authorized tests
skipped, `TestSandboxWorkloadLabelIntegration` and `TestBootstrapConfinedExec`.
Neither policy was changed for these trials. The final host run included
the protocol and result publication tests. The Go race suite, `go vet`
and all 25 Pi adapter tests and 10 Python regressions also passed. The
[paired task-success experiment](ROADMAP.md#measuring-the-effect-on-task-success)
remains separate.
