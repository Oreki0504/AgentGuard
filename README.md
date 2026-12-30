# AgentGuard

> A security control plane for AI agents.

**AgentGuard** is a Go-based security infrastructure project for controlling how AI agents access local tools, untrusted workloads, networks, and model providers.

The project separates **security policy** from **enforcement** so that agent-controlled actions can be evaluated, constrained, isolated, and audited before they reach sensitive host capabilities.

> **Native coding agent for Linux amd64.** The Go agent works on selected
> project files in a disposable workspace. Each admitted shell call gets a
> fresh sandbox. The owner receives a patch for review. See the
> [native task guide](docs/NATIVE_AGENT.md) for setup and limits.

## Try a native task

Build and [install the matched sandbox](#building-and-testing-the-sandbox)
first. Use a delegated cgroup v2 subtree and set `FUSE2FS_BIN` to the
absolute path of a compatible fuse2fs. Run from the repository root.

```sh
owner=$(mktemp -d)
systemd-run --user --scope -p Delegate=yes -- sh scripts/with-delegation.sh \
  bin/agentguard task --project testdata/packing-labels \
  --input labels.sh --input test.sh --output "$owner/trial" \
  --script 'sh test.sh' \
  --script 'sed "s|items / capacity|(items + capacity - 1) / capacity|" labels.sh > fixed && mv fixed labels.sh' \
  --script 'sh test.sh'
cat "$owner/trial/result/changes.patch"
```

This example uses no model. For an autonomous task, replace the script
options with `--goal 'Fix the failing test without editing it' --model NAME`
and [bind a credential](docs/MODEL_GATEWAY.md#model-access). Use a new output
directory each time. Shell networking defaults to disabled. The provider
can still receive project contents in tool results.

---

## Why AgentGuard?

AI agents may be able to:

- execute commands;
- read or modify files;
- run generated code;
- access external APIs;
- connect to internal services;
- call LLM providers.

Agent-controlled behavior may be incorrect, compromised, or influenced by untrusted external content.

Our [design goal](docs/DESIGN_PRINCIPLES.md#design-goal) is to give an Agent
as much freedom as possible to solve a problem without trusting its behavior.
For example, a host should be able to let an Agent investigate a failing test,
try a fix and try again in a private copy while keeping the original project
and host credentials out of reach.

---

## Architecture

The target architecture has a **Control Plane** and an **Enforcement Plane**.
The Model, Tool and Network Gateways each use local static authorization.
The unified Policy Engine follows acceptance of all three.

```text
                     CONTROL PLANE

                    Policy Engine
                         |
                 security decisions
                         |
       +-----------------+-----------------+
       |                 |                 |
       v                 v                 v
 Model Gateway      Tool Gateway      Network Gateway
                         |
                         v
                    WorkloadSpec
                         |
                         v
                   Sandbox Runtime
                         |
                         v
                      Workload
                         |
                  controlled egress
                         |
                         v
                  Network Gateway
```

### Policy Engine

Defines **what is allowed** and under which constraints.

Examples:

- tool permissions;
- execution timeout;
- memory and process limits;
- filesystem access;
- network mode;
- model/provider access.

### Gateways

Gateways are capability-level enforcement points.

- **Tool Gateway** — mediates shell, command, filesystem, and local tool access.
- **Network Gateway** — controls outbound network access.
- **Model Gateway** — controls access to LLM providers.

### Workload

A **Workload** is a uniquely identifiable, policy-constrained execution unit.

A Workload may contain an entire process tree rather than a single process.

### WorkloadSpec

A **WorkloadSpec** is the execution contract passed to the Sandbox Runtime.

It is derived from the request, policy decision, runtime defaults, and mandatory security requirements.

### Sandbox Runtime

The Sandbox Runtime translates a WorkloadSpec into operating-system-level enforcement.

The initial Linux backend will use mechanisms such as:

- namespaces;
- cgroup v2;
- filesystem isolation;
- seccomp;
- Linux capability reduction;
- `no_new_privs`;
- process-tree cleanup.

---

## Trust Model

The initial single-host design assumes that the **Agent Runtime integration itself is trusted to route protected capabilities through AgentGuard**.

Agent-controlled inputs are not trusted, including:

- tool calls;
- generated code;
- command arguments;
- requested paths;
- external content;
- downloaded dependencies;
- Workloads.

Protecting against a fully compromised Agent Runtime that intentionally bypasses AgentGuard is outside the initial MVP and may be addressed by future runtime-confinement work.

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the detailed threat model.

---

## Initial MVP

The first complete MVP focuses on secure local tool execution:

```text
Agent Request
     |
     v
Tool Gateway
     |
     v
Local Tool Decision (ALLOW or DENY)
     |
     v
WorkloadSpec
     |
     v
Sandbox Runtime
     |
     v
Controlled Workload
     |
     v
Audit + Result
```

The execution core covers the following capabilities.

- reliable process execution;
- timeout and cancellation;
- Workload lifecycle management;
- Linux isolation;
- resource limits;
- filesystem isolation;
- syscall restrictions;
- trusted local authorization;
- structured audit events;
- adversarial security tests.

The [native agent](docs/NATIVE_AGENT.md) binds the Model Gateway and
optional Network Gateway to the same task. The [repair harness](docs/NATIVE_AGENT.md#reproduce-the-repairs)
checks Shell and Go patches in fresh offline sandboxes.

---

## Security Principles

AgentGuard follows a small set of project-wide rules:

- deny by default;
- fail closed;
- least privilege;
- separate policy from enforcement;
- never silently downgrade security;
- constrain the entire Workload;
- do not implicitly inherit host secrets;
- make security claims testable;
- make security-relevant decisions observable.

See [`docs/DESIGN_PRINCIPLES.md`](docs/DESIGN_PRINCIPLES.md).

---

## Roadmap

Development is incremental:

```text
Phase 0   Design Baseline
Phase 1   Execution Core
Phase 2   Workload + Linux Sandbox
Phase 3   Tool Gateway MVP
Phase 4   Native coding agent and Network Gateway
Phase 5   Reserved
Phase 6   Unified Policy Engine
Phase 7   Unified Security Control Plane
```

See the [roadmap](docs/ROADMAP.md) for milestones and acceptance criteria.

---

## Non-Goals

AgentGuard is not intended to be:

- a Docker replacement;
- a general-purpose container runtime;
- a Kubernetes platform;
- an AI agent framework;
- an MCP framework;
- an antivirus or EDR product;
- a general-purpose firewall;
- a guarantee that arbitrary untrusted code is perfectly safe.

---

## Documentation

- [Native agent](docs/NATIVE_AGENT.md) — host setup, task profiles, limits and patch review
- [Model Gateway](docs/MODEL_GATEWAY.md) — credentials, model selection and streamed responses
- [Tool Gateway](docs/TOOL_GATEWAY.md) — authorization, task workspaces and shell execution
- [Network Gateway](docs/NETWORK_GATEWAY.md) — controlled outbound access and proxy limits
- [Bootstrap](docs/BOOTSTRAP.md) — sandbox installation, startup and rollback
- [Architecture](docs/ARCHITECTURE.md) — component boundaries and system design
- [Threat model](docs/THREAT_MODEL.md) — threats, trust assumptions, and expected controls
- [Roadmap](docs/ROADMAP.md) — implementation order and acceptance criteria
- [Design principles](docs/DESIGN_PRINCIPLES.md) — project-wide engineering and security principles

---

## Platform

AgentGuard is implemented in **Go** and primarily targets **Linux**.

The sandbox uses Linux namespaces, AppArmor, seccomp and cgroup v2.

---

## Development Status

The [in-process Tool Gateway](docs/TOOL_GATEWAY.md) matches exact commands
against operator rules and runs each in a fresh restricted sandbox. Managed
workspaces retain files across commands. Attached projects default to
read-only. A denial starts no Workload.

Native tasks use a managed workspace and an explicit shell rule. The task
has a deadline and can have a shell call cap. Model-backed tasks also
require a positive turn limit. See [limits and cancellation](docs/NATIVE_AGENT.md#limits-and-cancellation).

No production-ready security guarantees are currently provided.

### System requirements

AgentGuard runs next to your agent, so the host must fit the agent itself
plus the workloads it runs.

| | Minimum | Recommended |
|---|---|---|
| Memory | 2 GB (1.75 GiB effective) | 4 GB or more |
| CPU | 1 vCPU | 2 vCPU or more |
| PID capacity | 128 processes and threads | Allow room for concurrent tasks |
| Kernel | Linux with cgroup v2 (unified hierarchy) and AppArmor | Ubuntu 26.04 LTS |

Requirements are measured as *effective* resources, including cgroup memory
limits, CPU quota and affinity, and PID limits, not just `/proc/meminfo` and
`nproc`. The `run` and `task` commands refuse to start below the minimum
(exit code 69). Use `agentguard doctor` to inspect the effective limits
and the current memory budget for `run`, Shell and Go. The displayed
budgets precede project selection. Tasks check headroom before reading
file contents and again at each launch. Temporary pressure can leave one
profile available while another cannot run.

For sandbox runs, set `AGENTGUARD_CGROUP_ROOT` or pass `--cgroup-root` with
a delegated cgroup v2 directory. The read-only `doctor` command checks
controller and swap control support and the enforce mode of both AppArmor
profiles. It warns when it cannot inspect a profile. The runtime still
verifies confinement and disables swap for each workload.

Current PID headroom also reflects the PID allocation range and the caller's
soft process limit (`RLIMIT_NPROC`). This is an estimate. Restricted procfs
visibility and concurrent process creation can affect it.

### Building and testing the sandbox

The initial tool set targets Debian/Ubuntu Linux amd64 and provides `/bin/sh`
(dash), its dynamic loader and libc. Sandbox commands use absolute guest paths.
Additional tools require explicit trusted Runtime file mappings. Host source
paths must be canonical and contain no symlink components.

```sh
go build -o bin/agentguard ./cmd/agentguard
CGO_ENABLED=0 go build -o bin/agentguard-launcher ./cmd/agentguard-launcher
go test ./... -count=1
go vet ./...
go test -race ./... -count=1
```

Build and install the independent Bootstrap using [docs/BOOTSTRAP.md](docs/BOOTSTRAP.md)
before installing the matching v4 launcher. After reviewing `scripts/install-launcher.sh` and
`contrib/apparmor/agentguard-launcher`, a host administrator installs the
root-owned launcher and its confined AppArmor profile:

```sh
sudo sh scripts/install-launcher.sh
# Run only the reviewed, individually authorized integration case:
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh -run '^TestSandboxExecutionIntegration$'
```

The integration script first verifies that the installed Launcher and Bootstrap
match `bin/agentguard-launcher` and `bin/agentguard-bootstrap`. Only then does it
create a manager leaf inside its dedicated delegated scope and enable
CPU/memory/PID controllers. Pass the specific authorized test
selector; an unrestricted invocation runs all tests. Missing
integration prerequisites produce explicit skips in ordinary test runs;
explicit but invalid prerequisites fail. The scoped profile supports guest
tools under `/bin`, workspace at `/workspace`, scratch at `/scratch`, and
Runtime rootfs allocations directly under `/tmp`. Native Go tasks also
mount a read-only toolchain, task-private cache and executable build tmpfs.

### Using the CLI

```sh
agentguard version          # never inspects the host
agentguard doctor [--json]  # exit 1 for failed static checks, warn on live pressure
```

Given an already configured delegated `AGENTGUARD_CGROUP_ROOT`, every run is
sandboxed by default:

```sh
bin/agentguard run --timeout 30s --memory 512MiB --tasks 64 --cpu 0.5 \
  --workspace /absolute/canonical/project --scratch /absolute/canonical/scratch \
  --cwd /workspace --env EXPLICIT=value -- /bin/sh -c 'pwd; printf "%s\n" "$EXPLICIT"'
```

- Workspace defaults to read-only; `--workspace-readonly=false` explicitly
  permits writes. Scratch is writable.
- `--tasks` counts processes **and threads** (cgroup `pids.max`), 16-1024.
  The launcher's own threads count too.
- `--on-guest-exit=wait|terminate` overrides what happens to background
  processes after the command exits (see `lifecycle` below).
- `--unsafe-direct` runs the command on the host without isolation or cgroup
  limits, for development only. The same per-command timeout and ceiling
  apply to both modes. A failed sandbox never falls back to this mode.
- Neither mode implicitly inherits host environment variables.
- The sandbox CLI explicitly sets `Spec.Security.Isolation` to `restricted`.
  Runtime requires the trusted Linux Launcher and Bootstrap for this intent.
  It rejects unknown intents and never falls back to direct execution.
  Legacy callers passing an empty intent retain the operator-selected mode.
- Exit codes: the command's own code; 128+N if it was killed by signal N; 124
  on timeout; 130 if canceled; 69 if the host is below the minimum; 1 for
  other AgentGuard failures; 2 for usage errors.

## Configuring limits

AgentGuard enforces host limits on `agentguard run` and on each workload
in `agentguard task`, including Go qualification. The [native profiles](docs/NATIVE_AGENT.md#limits-and-cancellation)
apply per-profile ceilings and a one-hour upper bound for a command.
If `limits.max_timeout` allows a longer `defaults.timeout`, `doctor`
flags the affected native profiles. Use `--shell-timeout` to give a
task a shorter command timeout.
To adjust the host policy, supply a JSON configuration file. AgentGuard
looks for it in this order.

1. `--config PATH`
2. `$AGENTGUARD_CONFIG`
3. `~/.config/agentguard/config.json` (or `$XDG_CONFIG_HOME/agentguard/config.json`)

The built-in defaults adapt to the host without a configuration file.
The [example](contrib/agentguard.example.json) leaves resource settings
unset to preserve this behavior even on a single-core host.

```json
{
  "limits": {
    "max_timeout": "1h"
  },
  "defaults": {
    "timeout": "10m"
  },
  "lifecycle": {
    "on_guest_exit": "wait",
    "termination_grace": "1s"
  }
}
```

### `limits`: the most any single run may request

| Key | Default | Meaning |
|---|---|---|
| `max_timeout` | `1h` | Longest duration a single command may request. The host can raise this up to `24h`. |
| `max_memory` | `4GiB`, capped at effective memory minus `host_reserve` | Most memory a run may request. |
| `host_reserve` | 25% of effective memory, bounded to `512MiB`–`1GiB` | Subtracted when sizing the per-run ceiling. Minimum `512MiB`. |
| `max_tasks` | Effective PID capacity, capped at `1024` | Most tasks a run may have at once. A task is a process **or a thread** (cgroup `pids.max`). Range `16`–`1024`. |
| `max_cpu` | all available CPUs | Most CPU cores a run may use. Fractions such as `1.5` are allowed. |

### `defaults`: what a run gets when it doesn't ask

| Key | Default | Meaning |
|---|---|---|
| `timeout` | `10m` | Used when `run` has no `--timeout` or `task` has no `--shell-timeout`. A lower `max_timeout` caps the built-in default. |
| `memory` | Up to `1GiB` | The built-in target can shrink to `64MiB`. A configured value or `--memory` requests an exact limit. |
| `tasks` | `256` | Used when `run` has no `--tasks`. |
| `cpu` | `1` | Used when `run` has no `--cpu`. |

### `admission`: when to turn away new runs

| Key | Default | Meaning |
|---|---|---|
| `min_free_memory` | 12.5% of effective memory, bounded to `256MiB`–`512MiB` | Headroom that must remain after accounting for a new run's limit. Minimum `256MiB`. Swap is excluded. |

AgentGuard compares the host ceiling with the current available memory
minus `min_free_memory`. The smaller budget applies. Resource checks
never resize running workloads. Exact memory requests that do not fit are
rejected before the workload cgroup is created.

Before reading project files, `task` checks that available memory can fit
the selected file bytes, the profile minimum (128 MiB for Shell or 512 MiB
for Go) and `min_free_memory`. Overlapping selections count once.

For example, on a host with 2 GiB effective memory, the default reserve
is 512 MiB and the free-memory floor is 256 MiB. A 128 MiB Go import needs
at least 896 MiB available. If 1 GiB is available at launch, a new Go
command can use up to 768 MiB. If only 300 MiB is
available, even a default Shell command is refused. Measurements are
snapshots. Use a limit on the delegated cgroup to bound aggregate usage
when running concurrent tasks.

### `lifecycle`: what happens after the main command exits

| Key | Default | Meaning |
|---|---|---|
| `on_guest_exit` | `wait` | `wait`: keep the run alive until every background process it started has exited, but never past the run's timeout. `terminate`: stop leftover background processes as soon as the main command exits. Override per run with `--on-guest-exit`. |
| `termination_grace` | `1s` | When a run is stopped (timeout, cancel, or `terminate`), processes get SIGTERM, then SIGKILL after this long. Range `100ms`-`10s`. |

The timeout is measured from Workload creation, including preparation and
startup. Waiting for background processes never extends it.

### Rules

- Limits cannot exceed what the host actually has. AgentGuard measures this
  including cgroup limits, CPU quota and CPU affinity. A limit that is too
  high is an error. AgentGuard never silently lowers it.
- Each default must be within its limit.
- CPU values are rounded to the nearest millicore. Positive values that
  round to zero or overflow the integer range are rejected.
- Missing keys use the default. Unknown keys and negative values are errors.
- Limits cannot be disabled. The minimum host requirements (1.75 GiB
  effective memory, 1 vCPU and 128 PIDs) cannot be lowered.
- Limits can only be changed in this file, not with command-line flags.
- The config file must be owned by you (or root), must not be writable by
  others, must not be a symbolic link, and must not be inside a directory
  that runs can write to. Writable mounts must also leave the default
  configuration path protected when the file does not yet exist.

Run `agentguard doctor` to see the effective value and source of every limit.

### Sandbox internals

The Launcher runs the fixed C Bootstrap after the Workload AppArmor transition.
It checks the enforce label, all five zero capability sets, readonly executable
mounts and FD contract, then installs NNP and a default-deny seccomp filter.
Go PID1 reports READY only after the expected Guest exec event and successful
resume/detach. The launcher uses protocol v4 with Bootstrap wire version 2.
Every sandbox gets a private network namespace. Only a native task with
explicit destinations can enable its loopback proxy. Native tasks always
use the sandbox. The separate legacy `run` command retains direct mode.

See [Bootstrap installation](docs/BOOTSTRAP.md#build-and-installation)
and [Tool Gateway tests](docs/TOOL_GATEWAY.md#testing-the-gateway) for
build instructions and integration checks.
