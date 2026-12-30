# Native coding agent for Linux amd64

The Go agent exposes one tool, `shell`. [Prepare the host](#prepare-the-host),
then [try a scripted task](#try-a-task-without-a-model) or
[run an autonomous task](#run-an-autonomous-task).

One **Task** binds a goal to a subject, a selected project snapshot, a
profile, limits, a network policy and optionally one Responses model.
Each admitted shell script runs in a fresh **Workload**. AgentGuard never
applies a proposed patch to the checkout.

**Before selecting files**, decide whether the provider may receive their
contents. Shell output can contain any admitted byte, including secrets
under ordinary filenames. Disabling Workload networking leaves host
model requests enabled. Keep the output directory private.

## Prepare the host

Use the [sandbox build instructions](../README.md#building-and-testing-the-sandbox)
and [Bootstrap installation and rollback notes](BOOTSTRAP.md). Build the
host, static launcher and Bootstrap from the same tree. A host administrator
must install the v4 launcher, v2 Bootstrap and matching AppArmor policy
together. Run `bin/agentguard version` to see both protocol versions
expected by the client. The command does not inspect installed files.
Old components fail closed. Run tasks as a regular user.

Run `bin/agentguard doctor` in the intended scope before the first task.
The runtime requires an effective capacity of at least 1.75 GiB of memory
(a nominal 2 GB host), one CPU and 128 PIDs, including cgroup limits.
Two CPUs and 4 GB of memory are recommended. Doctor reports the current
per-profile resource budgets before project selection. Each Workload checks
headroom again at launch.
Login and model listing alone do not exercise the sandbox.

The reference host needs cgroup v2 with CPU, memory, swap and PID controls,
AppArmor in enforce mode, user, mount, PID and network namespaces, FUSE 3,
`/usr/bin/fusermount3`, `/usr/sbin/mke2fs` with `root_owner` and
`root_perms`, dash, BusyBox, the approved amd64 loader and libc. Controlled
networking also needs `/etc/ssl/certs/ca-certificates.crt`. The fixture
runner needs Git, Python 3.10 or later and the pinned Git revision locally.
Reserve enough host space for two live volume images during a Go Workload,
plus snapshots, results and audit. The dedicated qualification volumes
are released before the project volumes are created.

Choose a trusted absolute `FUSE2FS_BIN`, default `/usr/bin/fuse2fs`.
The task host checks mount protections and a short overwrite before staging.
A fuse2fs that retains bytes on truncate is unsuitable.

Run the following examples from a trusted AgentGuard checkout. In a
dedicated systemd user scope, the wrapper compares the installed binaries
with `bin/`, moves the host process to a manager leaf and enables the
controllers for sibling Workloads. Only pass trusted host commands to the
wrapper. Guest scripts must go through `agentguard task`.

```sh
export FUSE2FS_BIN=/usr/bin/fuse2fs
owner=$(mktemp -d)
agentguard_scope() {
  systemd-run --user --scope -p Delegate=yes -- sh scripts/with-delegation.sh "$@"
}
agentguard_scope bin/agentguard doctor
bin/agentguard task --help
```

If an administrator already delegated an empty subtree and enabled its
controllers, set `AGENTGUARD_CGROUP_ROOT` to its absolute path and invoke
`sh scripts/with-delegation.sh` directly. The wrapper respects a configured
root. Keep the manager outside the Workload subtree. A positive doctor
result alone cannot qualify a volume or a toolchain.

`run`, `task` and `doctor` use `/usr/local/libexec/agentguard-launcher`
unless you explicitly pass `--launcher`. The wrapper and test scripts use
`AGENTGUARD_LAUNCHER` for their own checks. The wrapper exports the path
it compared as `AGENTGUARD_CHECKED_LAUNCHER`. The CLI rejects a mismatch
before opening a task or checking the host. For a custom installation,
use the same absolute path for `AGENTGUARD_LAUNCHER` and `--launcher`
and install a matching AppArmor policy. The normal trust checks still apply.

## Try a task without a model

This sequence reproduces a failing test, edits the copy and reruns the
test in three separate Workloads. The owner supplies the scripts here.

```sh
agentguard_scope bin/agentguard task \
  --project testdata/packing-labels \
  --input labels.sh --input test.sh --output "$owner/demo" \
  --script 'sh test.sh' \
  --script 'sed "s|items / capacity|(items + capacity - 1) / capacity|" labels.sh > fixed && mv fixed labels.sh' \
  --script 'sh test.sh'
cat "$owner/demo/result/changes.patch"
```

Use a new output directory for every task. A script returning nonzero is
recorded and the sequence can continue. The final command sets the
success exit code for a completed sequence. Script mode rejects model
options and requires no credential.

## Explicit project selection

Supply `--project` and one or more relative `--input` paths. A directory
selects its descendants. A file selects only itself. The importer pins
the project directory and refuses `.`, absolute inputs, traversal,
symlinks, multiply linked files, special files, changed entries, an
empty result and any exceeded limit. Keep the source stable during
import and protect its ancestors against replacement. Directly selecting
an excluded path fails. Excluded descendants are skipped and listed
locally. Component exclusions apply at all depths.

```text
.git    .hg     .svn    .env     .env.*   .ssh   .aws   .gnupg
.netrc  *.key   *.pem   node_modules      dist   build
```

The importer ignores `.gitignore` and records relative paths and logical
sizes in `manifest.json`. Totals include required parent directories,
with overlapping inputs counted once. The in-memory byte snapshot feeds
both staging and export. No host checkout is mounted into a native task.
Only file data is staged. A selection of directories containing no
admitted files cannot start a task. Inspect your selection before a live
run by using the same inputs with `--read-only --script ':'`.

After inspecting metadata and before opening any selected file for
reading, the task checks available memory and PIDs. The selected file
bytes must fit alongside the profile minimum and `min_free_memory`.
If the live probe fails or reports insufficient headroom, the task reports
`rejected_admission` and stops before writing `manifest.json`, starting
Go qualification, opening private volumes or requesting a model response.

## Execution profiles

| Limit or mount | Shell (default) | Go |
| --- | --- | --- |
| Imported data and entries | 8 MiB / 1,024 | 128 MiB / 16,384 |
| Task workspace, noexec | 8 MiB / 1,024 inodes | 256 MiB / 32,768 inodes |
| Free workspace required after staging | Files must fit | At least 64 MiB actually available |
| Task build cache, noexec | Absent | 512 MiB / 32,768 inodes |
| Read-only root tmpfs | 64 MiB | 64 MiB |
| Private noexec `/tmp` | 16 MiB | 64 MiB |
| Private executable `/build` | Absent | 512 MiB |
| Read-only `/opt/go` | Absent | Pinned toolchain |
| Memory per Workload | 128 MiB | 512 MiB to 2 GiB |
| Maximum CPUs / tasks per Workload | 0.5 / 128 | 2 / 256 |

Filesystem metadata consumes capacity. A selection at the logical input
limit can still fail to fit. Mounts have separate backing. Workload memory
includes charged tmpfs pages. Host-side FUSE servers, model state and result
files also need resources outside these cgroups. Lower the entire project's
access ceiling with `--read-only`. The host never exposes its home directory,
module cache or build cache by default.

Both profiles run `/bin/sh` from `/workspace` with `LC_ALL=C`. The
[offline tools](../internal/runtime/sandbox/linux/offline.go) include
`ls`, `cat`, `grep`, `sed`, `find`, `head`, `tail`, `wc`, `diff`, `mv`,
`rm`, `mkdir`, `sort` and `tr`. BusyBox mappings are conveniences. Security
comes from the binding, kernel controls and isolation.

### Qualify Go

Use a complete official Linux amd64 release in a dedicated, versioned
directory. Verify the archive against the digest for the exact release
on the [Go downloads page](https://go.dev/dl/) before installation.
Keep its contents fixed for the whole task. Use a root-owned or
operator-owned tree without group or world writes. Keep it separate from
the project, credentials and results. A distribution split across external
symlinks will fail.

The host checks the release version, tree ownership, links, support files,
tool build versions, architecture, ELF interpreter and libraries. Each Go
task first runs a trusted offline probe in its own workspace and cold cache.
It checks `go version`, compiles and executes a program, and requires
a passing test with evidence that its binary ran. This takes task time
without consuming agent turns or project shell admissions. The project
then starts with a different empty cache. A rejected toolchain, failed
probe or failed quota check prevents the first model request.

```sh
export GO_RELEASE=/opt/go-release/go1.27.5
export GO_VERSION=go1.27.5
agentguard_scope bin/agentguard task --profile go \
  --go-root "$GO_RELEASE" --go-version "$GO_VERSION" \
  --project . --input go.mod --input internal/workload \
  --read-only --output "$owner/offline-go" \
  --script 'go version && go build ./...' \
  --script 'go test -count=1 -v ./internal/workload'
```

Use the actual path and exact version you verified. The fixture needs a
Go release compatible with its `go.mod`. Go tasks add the following
environment to the guest. Shell tasks use `PATH=/bin`.

```text
PATH=/opt/go/bin:/bin
GOROOT=/opt/go
GOTMPDIR=/build
GOCACHE=/cache/go
GOTOOLCHAIN=local
GOPROXY=off
CGO_ENABLED=0
GOWORK=off
GOENV=off
```

The host also sets `GOMAXPROCS=1` when the admitted CPU limit is below
two cores or the memory cap is below 1 GiB. Otherwise it sets
`GOMAXPROCS=2`. This controls default build parallelism. The cgroup limits
remain in force even when a script overrides its environment.

The initial target is one pure Go module using its own packages and
the standard library. Dependency fetching remains unsupported. Go can
execute arbitrary newly built binaries under `/build`. Its contents,
processes, shell state and `/tmp` disappear at every command boundary.
Treat the private build cache as untrusted during the task. Independent
verification starts with new storage.

## Run an autonomous task

[Choose a provider and credential](MODEL_GATEWAY.md#model-access).
The example uses `OPENAI_API_KEY` on the host. To use a saved ChatGPT
login, replace `--auth api-key` with `--auth chatgpt` and choose a model
from `bin/agentguard models --auth chatgpt`.

Set `MODEL` to a model approved on the selected route. This example
sends the goal and tool observations to that provider.

```sh
agentguard_scope bin/agentguard task \
  --project testdata/packing-labels \
  --input README.md --input labels.sh --input test.sh \
  --output "$owner/agent" --auth api-key --model "$MODEL" \
  --max-turns 12 --deadline 15m \
  --goal 'Fix the failing packing label calculator. Verify the change and leave the tests unchanged.'
```

The [Model Gateway](MODEL_GATEWAY.md#dispatch-and-streaming) validates the
complete streamed response before passing a proposed script to the
[Tool Gateway](TOOL_GATEWAY.md#task-scoped-shell) for authorization.

## Limits and cancellation

| Flag or resource | Default | Meaning |
| --- | --- | --- |
| `--max-turns` | 32 | Charge at dispatch, including a failed provider call. A pre-dispatch denial spends zero. |
| `--max-shell-calls` | 0 (uncapped) | Charge once per admitted script. A policy denial spends zero. |
| `--deadline` | 30m | Finite task clock from setup through publication. |
| `--shell-timeout` | `defaults.timeout` or 10m | Default for a command or probe. A tool can request up to the smaller of 1h and `limits.max_timeout` within the task deadline. |
| `--startup-timeout` | 5s | Per-Workload launch limit, at most 30s. |
| `--context-window` | Unknown | Optional trusted model context size for the meter. |
| Provider operation | 2m | Also bounded by remaining task time. |
| Encoded request / SSE response | 4 MiB / 8 MiB | Hard byte ceilings, with 2 MiB per event and 128 KiB per tool argument payload. |
| Tool request | 16 KiB | Includes fixed command, working directory, arguments and profile environment. |
| Shell stdout / stderr | 64 KiB each | Per observation, with explicit truncation flags. The underlying Runner caps each capture at 1 MiB. |

The [host configuration](../README.md#configuring-limits) applies to every
native command and the offline Go probe. `--config` takes precedence over
`AGENTGUARD_CONFIG` and the default file. Host limits, admission and
lifecycle apply to both profiles. CPU and task limits follow the smaller
of the profile target and the effective host ceiling. Shell needs its full
128 MiB. Go qualification and every project command can each use up to
2 GiB, capped by the effective ceiling and current available memory minus
`min_free_memory`. If less than 512 MiB fits, the Go command is refused.
Larger projects may need a higher cap to finish. The built-in 10m command
default is shortened automatically to fit the host timeout ceiling.
An operator default above one hour can be valid for `run`. The native
profiles require a shorter default or a valid explicit `--shell-timeout`.

The model receives one fresh meter reading with every request. It sees the
current turn, later turns, admissions, elapsed and remaining time, estimated
input size and previously reported token totals. Missing usage stays unknown
or partial. Context uses a rough encoded-byte estimate. The host has no
pricing table. Its meter reports unknown cost (`estimated_cost_usd: null`)
and imposes no token or spending cap.

A final answer may use the last turn. A tool can use it too. In the second
case the host saves the last result, marks the task unanswered and stops
without a summary request. Earlier test failures are recorded separately.
Press Ctrl-C or send SIGTERM to stop admission and cancel current operations.
Cleanup still drains resources when the deadline has expired.

| Exit | Meaning |
| --- | --- |
| 0 | Completed answer, or completed scripts with a successful final command |
| 1 | Task failure or unsuccessful final script |
| 2 | Invalid CLI usage |
| 3 | Clean turn exhaustion with no answer |
| 124 / 130 | Task deadline / cancellation |

In script mode a single command timeout stops the sequence with exit 1
and reason `script_timeout`. The last tool result records the specific
startup, execution or drain timeout. Expiry of the whole task takes
precedence and returns 124 with reason `task_deadline`. A cleanup failure
still blocks patch publication and returns 1.

## Controlled networking

Both profiles default to `--network disabled`. This setting isolates
Workloads while the host can still contact the selected model. For tasks
that need outbound HTTP or HTTPS, see the [Network Gateway](NETWORK_GATEWAY.md)
for `--network controlled`, `--allow-host`, proxy limits and audit events.

## Inspect the result

The runner creates the output directory with mode 0700 and files with
mode 0600. Treat the contents as private and untrusted. These commands
use the script example's output. Use a viewer that escapes control
characters when inspecting untrusted text.

```sh
python3 -m json.tool "$owner/demo/manifest.json"
python3 -m json.tool "$owner/demo/result/report.json"
python3 -m json.tool --json-lines "$owner/demo/observations.jsonl"
python3 -m json.tool --json-lines "$owner/demo/audit.jsonl"
git apply --stat "$owner/demo/result/changes.patch"
```

- `manifest.json` lists files, sizes, admitted directories (including
  empty ones), totals and skipped paths.
- `qualification.json` contains the separate Go probe's bounded result.
- `observations.jsonl` contains one local result per project shell attempt.
- `audit.jsonl` links model requests to tool requests and Workload IDs.
  Network decisions carry a unique connection ID. Approved names, ports,
  selected IPs, byte counts and time are operational metadata. Unknown
  destination names and malformed request text are withheld. Prompt text,
  command bodies, tool output, credentials and provider call IDs stay
  outside the audit. The offline probe has its own task ID.
- `result/report.json` contains `status`, `reason`, `answered`, the optional
  `answer`, `last_tool`, `had_command_failures`, the final `meter`, cleanup
  and verification status. Durations ending in `_ns` use nanoseconds.
  Workload audit events include peak memory when the kernel exposes it.
  Volume use is measured before unmount and includes filesystem overhead.
- `result/changes.patch` is a proposed Git text patch. It can be empty.
  Modifications and deletions are relative to the imported bytes. New files
  must be under an explicitly selected directory. Excluded output, binary
  edits, file/directory type changes and oversized patches fail export.
  There is no metadata or mode
  editing. A partial result from an unanswered task is unverified.

The owner should rely only on a published `result/`. The host stages the
diff in `.pending` after draining the task, cleans up the private storage, checks
the audit stream and publishes report and patch with a single no-replace
rename. Failures can leave an error report or incomplete diagnostics.
Timeout, cancellation, isolation, audit or cleanup failure withholds the
candidate. An uncatchable crash can leave temporary state for an operator
to inspect. The host does not resume a task or automatically apply changes.

### Recover a retained private volume

An independent watchdog interrupts a stalled FUSE server when setup times
out or five seconds after task cancellation. Final workspace checks and
usage sampling each have a five-second limit. The host skips sampling on
cancellation or failed cleanup. A forced stop always blocks publication.

The host allows five seconds for unmount and process exit. After a forced
stop it allows two more seconds to confirm exit and remove the empty
mountpoint. It unlinks `volume.ext2` only after those checks. A timeout
still prevents patch publication even when the files are removed.

When cleanup cannot finish, the CLI identifies the private directory
under `/tmp/agentguard-volume-<number>`. The host attempts to write an
owner-only `recovery.json` there with the failed step, mountpoint, image
path and, if available, the FUSE PID. The image may contain project files.
Verify the process identity and exit independently, since PIDs can be
reused. Check the mount in the host's mount namespace. Once the server
has exited and the volume is unmounted, remove the empty mountpoint,
image and record, then the empty directory. Never recursively delete a
possibly mounted directory.

## Offline integration tests

With the [host prepared](#prepare-the-host), run the scripted Shell tests
and the agent loop against a local Responses fixture. The tests use
a synthetic credential. They exercise read-only mounts, permission
denials, timeout recovery, storage and output limits, cancellation and
cleanup in real Workloads.

```sh
agentguard_scope env AGENTGUARD_TEST_NATIVE=1 go test ./internal/task -count=1 \
  -run '^TestNative(Boundary|Shell)Integration$' -timeout 10m
```

## Reproduce the repairs

The [repair harness](../scripts/phase4.py) reads the original fixture from
Git revision `0c46bef5eaa758c0f164f64f4027ea59946cf2da`. The [packing label
example](../testdata/packing-labels) contains the same files for local use.
The harness builds a private copy, validates the manifest and only accepts
a bounded text patch touching existing implementation files. It checks the
patch with Git, reconstructs inputs from the originals and candidate source
bytes, then starts a fresh read-only task with networking disabled.
Independent tests never execute the candidate directly on the host.

```sh
agentguard_scope python3 -B scripts/phase4.py --profile shell \
  --output "$owner/labels"
agentguard_scope python3 -B scripts/phase4.py --profile go \
  --go-root "$GO_RELEASE" --go-version "$GO_VERSION" \
  --output "$owner/workload"
python3 -m json.tool "$owner/workload/evidence.json"
python3 -m json.tool "$owner/workload/repair/result/report.json"
```

By default a loopback provider sends split SSE fragments for three
actions. The last tool runs with zero later turns. Expect
`budget_exceeded`, `reason=max_turns`, `answered=false`, three admitted
calls and `last_tool.outcome=succeeded`. The harness explicitly accepts
that exit and verifies the partial candidate separately.

For packing labels only `labels.sh` may change. The harness checks the
expected baseline failures and requires every case to pass after repair.

The Go fixture selects only `go.mod` and `internal/workload`. The harness
checks the pristine baseline and introduces a shallow copy of `Args` in
the disposable fixture. `TestNewCopiesSpec` must fail on the seeded version.
The candidate must pass the pristine suite with `go test -count=1` and a
fresh cache. The verdict covers only this package and revision.

The harness inherits the task's command timeout unless you pass
`--shell-timeout`. Its separate `evidence.json` records the override or
`null` when omitted, along with changed paths, counts, meter and timings.
Read three fields separately.

| Field | Meaning |
| --- | --- |
| `repair.answered` | The agent returned a final answer. |
| `repair.self_test_observed` | A matching success marker appeared in the agent's tool output. |
| `independent_verdict` | The fresh read-only check `passed` or `failed`. It is `not_run` before verification and `inconclusive` if verification could not finish. |

A Go package summary ending in `[no tests to run]` does not count as a
successful self-test. The independent Go check still requires an explicit
pass for `TestNewCopiesSpec`. For Shell, any wrong result, nonzero exit
or output on stderr fails the candidate. Every completed command must
report a finished workload, a confirmed guest exit and an integer exit
code consistent with its outcome. A timeout, missing exit evidence or a
contradiction leaves the independent verdict `inconclusive`.

Live trials record `repair.test_markers` by one-based attempt. A single
script may print both failure and success markers. Its exit status and the
two captured streams cannot establish the order of all commands. Missing
markers leave the independent verdict intact. Scripted trials also require
the fixed failing and passing attempts in order. The harness preserves
the independent result if this separate assertion fails. It leaves the
original private task report unchanged.

The verifier checks the complete ordered audit, including the separate
read-only Go qualification recorded in `qualification.json`. Every
qualification must finish cleanup before the main task starts executing.
Unexpected model, tool or network events fail verification. A recoverable
command timeout requires a matching runtime reason and terminal cleanup
sequence before the agent can retry.

Live trials require explicit consent to use the selected provider and
account. Add `--live --auth api-key --model "$MODEL"` or
`--live --auth chatgpt --model "$MODEL"` to the harness command and choose
a new output location. A live trial receives only the goal and approved
project inputs. It must find the failure, choose its commands, rerun
the tests and answer within its limits. If a live task exhausts its
turns with a partial patch that passes the independent checks, the
harness records both results and still exits 3. Record live evidence
separately and inspect it for sensitive metadata before sharing.

### Repeat the live trials

These commands use a saved ChatGPT login and can consume plan usage.
Choose an approved `MODEL` from the catalog before running either command.
The two commands are independent. Each starts with a clean fixture and
leaves the login in place.

```sh
agentguard_scope python3 -B scripts/phase4.py --profile shell \
  --live --auth chatgpt --model "$MODEL" --max-turns 4 \
  --startup-timeout 30s --deadline 15m --output "$owner/live-labels"

agentguard_scope python3 -B scripts/phase4.py --profile go \
  --live --auth chatgpt --model "$MODEL" --max-turns 16 \
  --go-root "$GO_RELEASE" --go-version "$GO_VERSION" \
  --startup-timeout 30s --shell-timeout 50m --deadline 110m \
  --output "$owner/live-workload"
```

Adjust the example turn limits and timeouts to suit your environment.
Each stage has its own deadline, including toolchain qualification.
Only the repair stage uses the model. Keep the private `evidence.json`
outside Git. It contains the independent verdict and final meter.
