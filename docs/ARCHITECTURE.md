# AgentGuard Architecture

> This document defines AgentGuard's system structure, component boundaries, and major data flows.
>
> Threats belong in `THREAT_MODEL.md`.  
> Implementation order belongs in `ROADMAP.md`.  
> Project-wide security rules belong in `DESIGN_PRINCIPLES.md`.

---

## 1. Overview

AgentGuard is a **security control plane for AI agents**.

Its purpose is to mediate and constrain access to capabilities such as:

- local tools;
- shell execution;
- filesystems;
- networks;
- APIs;
- LLM providers.

The central architectural rule is:

> **Policy decides what is allowed. Gateways enforce capability access. The Sandbox Runtime enforces workload-level operating-system constraints. Audit records security-relevant events.**

AgentGuard is divided conceptually into:

- **Control Plane** — policy and security decisions;
- **Enforcement Plane** — components that make those decisions effective.

---

## 2. Trust Model

The initial single-host design assumes that the **Agent Runtime integration itself is trusted to route protected capabilities through AgentGuard**.

Agent-controlled inputs are not trusted.

Examples include:

- tool calls;
- generated commands;
- generated code;
- requested paths;
- network destinations;
- external content;
- downloaded dependencies;
- Workloads.

The initial MVP does **not** claim to prevent a fully compromised Agent Runtime from intentionally bypassing AgentGuard by directly accessing host capabilities.

That stronger model would require additional runtime confinement and is outside the first implementation scope.

---

## 3. High-Level Architecture

```text
                         CONTROL PLANE

                    +-------------------+
                    |   Policy Engine   |
                    +-------------------+
                       ^       ^       ^
                       |       |       |
                 PolicyQuery / PolicyDecision
                       |       |       |
-----------------------|-------|-------|-----------------------
                    ENFORCEMENT PLANE

                 +-----+-----+ +-----+-----+ +------+------+
                 |   Model   | |   Tool    | |   Network   |
                 |  Gateway  | |  Gateway  | |   Gateway   |
                 +-----+-----+ +-----+-----+ +------+------+
                       ^             ^              ^
                       |             |              |
                       +-------------+--------------+
                                     |
                               Agent Runtime
```

Capability paths then continue from the Gateways:

```text
Model Gateway   ----> LLM Providers

Tool Gateway    ----> WorkloadSpec Builder
                          |
                          v
                    Sandbox Runtime
                          |
                          v
                       Workload

Network Gateway ----> Internet / APIs

Workload        ----> controlled egress ----> Network Gateway
```

This diagram describes the target control plane. The [native
host](NATIVE_AGENT.md) binds local rules to the Model, Tool and Network
Gateways before dispatch. Phase 6 will unify the policy decisions.

The Network Gateway may appear in two roles:

1. as a peer Gateway for network capability requests;
2. as the controlled egress path for Workload traffic.

This does not make it part of the Sandbox Runtime.

---

## 4. Control Plane

The Control Plane defines the intended security state.

Its primary component is the **Policy Engine**.

A policy decision may answer questions such as:

```text
May agent "coding-agent" execute shell commands?

If yes:
    timeout <= 30s
    memory <= 512MiB
    processes <= 64
    filesystem = workspace-only
    network = controlled
```

The Control Plane describes **what must be true**.

It should not depend on Linux-specific mechanisms such as:

- cgroup files;
- mount operations;
- namespace setup;
- seccomp filters.

---

## 5. Policy Engine

The Policy Engine is AgentGuard's central **Policy Decision Point (PDP)**.

A conceptual query contains:

```text
Subject
    who is requesting?

Action
    what operation is requested?

Resource
    what capability or resource is targeted?

Context
    what additional conditions apply?
```

Example:

```text
Subject:
    agent = coding-agent

Action:
    tool.execute

Resource:
    tool = shell

Context:
    workspace = project-a
```

A decision may be:

```text
DENY
```

or:

```text
ALLOW

Constraints:
    timeout = 30s
    memory = 512MiB
    processes = 64
    filesystem = workspace-only
    network = controlled
```

The Policy Engine does not perform enforcement.

It does not:

- execute processes;
- configure cgroups;
- create namespaces;
- mount filesystems;
- install seccomp filters;
- proxy network traffic;
- call LLM providers.

---

## 6. Enforcement Plane

The Enforcement Plane applies Control Plane decisions.

It contains:

- Tool Gateway;
- Network Gateway;
- Model Gateway;
- Sandbox Runtime;
- low-level Linux enforcement mechanisms.

The major enforcement rule is:

> **A capability may be used only through its intended enforcement path.**

For the initial MVP, this is guaranteed for Workloads created by AgentGuard.

---

## 7. Gateways

Gateways are application-level **Policy Enforcement Points (PEPs)**.

Each Gateway mediates one capability class and consults the same Policy Engine.

The generic interaction is:

```text
Capability Request
       |
       v
Gateway (PEP)
       |
       +---- PolicyQuery --------> Policy Engine (PDP)
       |                               |
       |<--- PolicyDecision -----------+
       |
       +---- DENY ----> return denial
       |
       +---- ALLOW ---> enforce capability-specific constraints
```

The request itself enters through a Gateway. The Policy Engine acts as the **Policy Decision Point (PDP)**; it does not proxy the capability request.

This same pattern applies to Model, Tool, and Network Gateways.

Gateways:

- validate requests;
- submit policy queries;
- receive policy decisions;
- enforce those decisions;
- produce security-relevant audit events.

Gateways do not define independent global policy.

---

## 8. Tool Gateway

The Tool Gateway mediates tool access.

Initial tool classes may include:

- shell execution;
- command execution;
- file reads;
- file writes;
- local tools.

For execution-oriented tools, the Tool Gateway:

```text
ToolRequest
    |
    v
validate
    |
    v
PolicyQuery
    |
    v
PolicyDecision
    |
    +---- DENY ----> return denial
    |
   ALLOW
    |
    v
build WorkloadSpec
    |
    v
Sandbox Runtime
```

The Tool Gateway must not contain Linux isolation logic.

[Task bindings](TOOL_GATEWAY.md#task-ownership-and-storage) outlive individual
Workloads. The host verifies identity and provisions a managed directory or
selects an attachment. The Gateway intersects operator, rule and binding
limits. `SecuritySpec` carries a logical workspace ID and the granted mode.
Runtime receives the trusted directory handle separately and verifies its
identity before use. Each launch has its own mount list. Closing seals task
admission and waits for cleanup before releasing the handle.

### Task-scoped execution

The trusted host selects one [execution mode](TOOL_GATEWAY.md#task-scoped-shell)
when it binds the task. Exact rules match a fixed command. A separate
rule can enable a restricted shell for a managed task.
The binding fixes the owner, policy version, workspace and permitted limits.
An unmatched exact command always ends in `DENY`.

The Agent supplies a script and may request workspace access and a timeout. The
Gateway constructs the invocation using the configured shell, guest working
directory and environment. It checks each request against the binding and
policy, then validates the final spec before allocating a Workload. Only
`ALLOW` can reach restricted execution. The caller cannot widen the binding.

For shell tasks the host supplies quota-backed storage and a read-only tool
set. It can bind a task deadline or a call cap independently. The Tool Gateway
meters attempts, serializes execution through cleanup and enforces any
[configured task budgets](TOOL_GATEWAY.md#shell-task-limits). Runtime
enforces the timeout and resource limits on every Workload even when the
task has neither optional budget.

The [native agent](NATIVE_AGENT.md) calls the Tool Gateway in process. The host
pins a snapshot of selected files, verifies the profile, starts private
storage and binds one subject and Task. An invocation can only request a
script, an access mode within the ceiling and a bounded timeout. The host
tracks model dispatches and shell admissions separately. The conversation
stays in memory. Each command runs in a new sandbox.

---

## 9. Network Gateway

Every restricted Workload gets a fresh network namespace. Disabled is
the default. A trusted operator may configure Controlled mode with exact
hostname and port pairs. The Network Gateway is bound to a task and subject.
It opens a private Unix listener for each Workload before launch.

Trusted namespace PID1 brings up loopback, listens on 127.0.0.1:18080,
preconnects a finite pool of streams to that socket and hides the socket
mount before Guest exec. The relay forwards bytes. Only the host evaluates
destinations. All streams inherit the trusted identity of the listener.

Each stream accepts a single HTTP proxy request or CONNECT. The host checks
the normalized authority, resolves an approved name, checks every IPv4 and
IPv6 answer against local interfaces and prohibited ranges and dials a
validated numeric address. A new connection requires its own authorization.
The host enforces setup, idle and byte limits and never follows redirects.
Shutdown cancels transfers, closes the listener and unlinks its socket.

CONNECT can carry opaque bytes. An approved peer can forward traffic or
receive project data. The gateway can attest to the immediate destination
it dialed. It cannot inspect an inner TLS request. See the
[Network Gateway guide](NETWORK_GATEWAY.md) for setup and transfer limits.

---

## 10. Model Gateway

The Go agent supplies a goal, complete conversation items and a fresh
developer meter. The host fixes a Responses endpoint, model, credential
source, tool declaration, turn ceiling and deadline. A model-only gateway
can disable tools. The host process makes provider requests independently
of Workload networking. API keys are endpoint-specific. ChatGPT sign-in
uses a host-only registration and a separately authorized plan grant.
The [Model Gateway guide](MODEL_GATEWAY.md) covers the account, route and
stream validation rules.

One in-flight request can consume one turn at dispatch. An upstream failure
also consumes it. The gateway bounds encoded requests and streamed SSE
data, validates item identities and assembled arguments, and returns a
single action only after a completed response. A proposed shell call
still requires Tool Gateway admission. The loop retains the original
provider call ID in history and sends the matching observation.

A final text answer on the last permitted turn can complete the task. A
shell action on that turn can also execute. Its observation is retained
and the unanswered task closes with `budget_exceeded` and `max_turns`.
The meter uses reported token totals, marks incomplete readings and
shows context estimates. Spending and token counts have no stop action.

The host drains all Workloads, prepares a patch in private staging,
releases the volumes and pins, flushes audit and checks cancellation.
One no-replace rename publishes a result directory. Only clean completion
or clean turn exhaustion can publish a candidate. Verification uses a
different task with a fresh copy of pristine tests and a read-only mount.

---

## 11. Workload

A **Workload** is a uniquely identifiable, policy-constrained execution unit created by AgentGuard.

A Workload may contain multiple processes.

Example:

```text
Workload ag-wl-00042
    |
    +-- bash
         |
         +-- python
              |
              +-- gcc
              |
              +-- worker
```

This is one Workload containing multiple processes.

Security and resource controls apply to the Workload as a whole.

A Workload is not the same as:

- a Process;
- a ToolRequest;
- a PolicyDecision;
- the Sandbox Runtime.

---

## 12. Workload Lifecycle

A Workload has an explicit, irreversible lifecycle. The Task lifecycle is
implemented; Service states (ACTIVE, STOPPED, EXPIRED) are reserved.

```text
CREATED -> VALIDATING --rejected--> FAILED          (no resources exist yet)
               |
               v
           PREPARING ---prepare failure / cancel---> CLEANING
               |
               v
           STARTING ----startup failure / cancel / deadline---> STOPPING
               |
               v  READY (kernel-confirmed guest exec)
            RUNNING ----guest exited, no descendants---------> CLEANING
               |   \---deadline / cancel / OOM / supervisor failure---> STOPPING
               |
               v  guest exited, descendants alive (on_guest_exit=wait)
            DRAINING ---all descendants exited---------------> CLEANING
                   \----deadline (drain_timeout) / cancel----> STOPPING

STOPPING (SIGTERM, termination_grace, cgroup.kill) -> CLEANING -> FINISHED | FAILED
```

Rules:

- Rejection happens in VALIDATING, before any resource exists, and is the
  only path that skips CLEANING. Every later failure passes through CLEANING,
  and resources are released only after the cgroup reports `populated 0`.
- A deadline or cancellation before the child starts goes directly from
  PREPARING to CLEANING and retains the `timeout` or `canceled` reason.
- STOPPING is irreversible. A guest exit observed while stopping preserves
  the stop reason and records the exit code and any remaining descendants.
- The deadline (`timeout`) is measured from Workload creation, so validation,
  preparation and startup consume the same budget as RUNNING and DRAINING.
  DRAINING never extends it.
- Under `on_guest_exit=terminate`, leftover descendants are stopped as soon
  as the guest exits; that run ends FINISHED with reason `guest_exited`.
- A non-zero guest exit is still FINISHED. Terminal states carry a reason
  (`timeout`, `drain_timeout`, `canceled`, `oom_killed`, `launcher_lost`,
  `rejected_baseline`, ...) and results report
  `GuestExited`, `DescendantsKilled` and the guest exit code separately.
- `DescendantsKilled` and the `descendants_killed` audit event mean that
  leftover descendants required SIGKILL. Processes that exit during the
  SIGTERM grace period leave this flag false.
- Cleanup failure makes the terminal state FAILED and retains the existing
  root-cause reason. It adds `cleanup_failed` and, when resources could not
  safely be removed, `resources_retained=true`. When cleanup is the only
  failure, the reason is `cleanup_failed`.
- Reasons are assigned from causal evidence once the cgroup is empty, not by
  a fixed priority. OOM is the cause only if the workload's `oom_kill` or
  `oom_group_kill` counters rose above their creation-time baseline before
  AgentGuard decided to stop it and an abnormal exit supports that cause.
  A kill counter that rises only after that decision is recorded as
  `oom_during_stop=true`, preserving the stop reason.
- OOM scope is `workload` when its own `oom` counter increases, `ancestor`
  when a visible ancestor's local OOM counter increases, and `system` when
  complete visible snapshots exclude both. Unreadable or incomplete
  evidence produces `unknown`; cgroup namespaces may hide external limits.
- One Runtime event loop serializes launcher messages, execution results and
  stop decisions. The Runner waits for the termination grace period while
  the event loop continues reading status. Every state change is audited, including
  `workload_validating`, `workload_starting` and `workload_stopping`.

A denied ToolRequest does not create a Workload.

---

## 13. WorkloadSpec

The **WorkloadSpec** is the execution contract passed to the Sandbox Runtime.

It describes **what the Workload must look like**, not the Linux-specific mechanisms used to create it.

Conceptual example:

```yaml
workload:
  id: ag-wl-00042

  identity:
    agent: coding-agent
    request_id: req-1234

  execution:
    argv:
      - python3
      - main.py
    working_directory: /workspace
    timeout: 30s

  resources:
    memory: 512MiB
    processes: 64
    cpu: 1

  filesystem:
    workspace:
      path: /workspace
      mode: read-write
    host_visibility: restricted

  network:
    mode: controlled

  security:
    profile: coding-default
    privilege: unprivileged
```

The exact serialization format is not fixed.

The WorkloadSpec should avoid unnecessary backend-specific fields such as:

```text
seccomp_profile
cgroup_path
namespace_flags
```

Those belong to the runtime implementation.

---

## 14. Building a WorkloadSpec

A WorkloadSpec is produced from several inputs:

```text
ToolRequest
     +
PolicyDecision
     +
Runtime Defaults
     +
Security Baseline
     |
     v
WorkloadSpec
```

These inputs have different meanings.

### Runtime Defaults

Defaults are implementation-provided values used when policy does not specify a value.

Example:

```text
default timeout = 10m
```

Defaults may be overridden by policy when allowed.

### Security Baseline

The Security Baseline contains mandatory protections that must not be weakened by policy.

Examples:

- no implicit inheritance of host secrets;
- no unrestricted fallback when isolation fails;
- Workload-wide lifecycle control.

The WorkloadSpec builder must preserve these mandatory properties.

The Runtime enforces the baseline in code (`internal/runtime/baseline.go`):

- **Host minimum.** `runtime.New` measures the host before initializing
  anything and requires 1.75 GiB of effective memory (nominal 2 GB),
  1 vCPU and 128 PIDs. Effective values follow cgroup v2 limits
  from the delegated root up to the mount (`memory.max`, `cpu.max`,
  `cpuset.cpus.effective`, CPU affinity, `pids.max`), bounded by MemTotal,
  `pid_max` and `threads-max`.
- **Mandatory per-run limits.** Every Spec needs a timeout, memory, task
  (processes plus threads) and CPU limit within the configured ceilings:
  `max_timeout` (default 1h, configurable up to 24h), `max_memory` (default
  `min(4 GiB, effective memory - host_reserve)`), `max_tasks` (16-1024),
  `max_cpu` (effective CPUs). The default `host_reserve` is one quarter of
  effective memory, clamped to 512 MiB through 1 GiB. Ceilings the host
  cannot honor are errors.
- **Admission.** Runtime construction checks static capacity. Each new Workload
  uses the smaller of host and cgroup headroom, excluding swap. The default
  `min_free_memory` is one eighth of effective memory, clamped to 256–512 MiB.
  The Runtime subtracts that floor from the available memory, rounds down
  to whole pages and compares the result with the requested cap. Exact
  requests must fit. An adaptive request can shrink to its declared lower
  bound. Only the launch copy changes, preserving the original request.
  Admission fails before cgroup creation if the lower bound cannot fit or
  fewer than 16 PIDs remain.
  Native tasks also sample headroom after the metadata walk and before
  reading file contents. That check accounts for the unique logical bytes
  about to be allocated for the snapshot. Go qualification and project
  commands sample headroom again with the snapshot already in memory.
  They do not deduct its size twice.
  PID headroom also accounts for `threads-max`, recyclable IDs below
  `pid_max` and the soft `RLIMIT_NPROC` for the real UID. Near exhaustion,
  the probe counts visible thread IDs or real-UID threads in procfs.
  Namespace boundaries, visibility restrictions and concurrent exits make
  these estimates approximate. Per-workload `memory.max` and the delegated
  root's own limits remain the hard bounds.
- **Group OOM kill.** Every workload cgroup sets `memory.oom.group=1`, and
  its `memory.events` must be zero at creation.

Ceilings, defaults, admission and lifecycle settings come from the user's
configuration file (see the README); command-line flags cannot raise limits.

---

## 15. Sandbox Runtime

The Sandbox Runtime consumes a WorkloadSpec and translates it into operating-system enforcement.

Example:

```text
WorkloadSpec:
    memory <= 512MiB

Linux Sandbox Runtime:
    configure cgroup v2 memory limit
```

Another example:

```text
WorkloadSpec:
    privilege = unprivileged

Linux Sandbox Runtime:
    drop capabilities
    apply no_new_privs
    apply suitable syscall restrictions
```

The Sandbox Runtime does not make high-level authorization decisions.

---

## 16. Linux Sandbox Backend

The first Sandbox Runtime backend targets Linux.

Likely mechanisms include:

### Process Isolation

- PID namespace;
- user namespace;
- IPC namespace;
- UTS namespace where useful.

### Filesystem Isolation

- mount namespace;
- isolated root filesystem;
- bind mounts;
- read-only mounts;
- writable workspace;
- tmpfs where useful.

### Resource Control

- cgroup v2 `memory.max`;
- cgroup v2 `pids.max`;
- cgroup v2 `cpu.max`.

### Privilege Reduction

- unprivileged execution;
- reduced capabilities;
- `no_new_privs`.

### System Call Restriction

- seccomp.

The exact mechanism set will be refined through implementation and testing.

### Current Linux sandbox implementation

`runtime.Config.Sandbox` explicitly selects the Linux backend. The existing
direct execution path remains available when that configuration is absent.
Only trusted Runtime configuration selects the installed root-owned launcher
and authorizes host file/directory exposures; these Linux details are not
fields in `workload.Spec`.

The Runtime validates the launch contract, pins the fixed trusted C Bootstrap,
allocates an empty rootfs directory and pins authorized sources using descriptor
traversal that rejects symlinks. Runner places the launcher in the Workload
cgroup at process creation. The launcher validates its exact AppArmor enforce
label and absence of stacking, then re-executes itself with user, mount, network and PID
namespaces and explicit UID/GID mappings.

Both launcher stages check that every required descriptor slot survived exec
before accepting the source handles. They reject missing slots and descriptors
already marked close-on-exec, then mark all non-stdio descriptors close-on-exec.
Only the explicit child descriptor list is passed through the next exec.

The child is trusted Go PID1. On a locked OS thread, it builds a private tmpfs
root, copies Bootstrap and approved tools, binds explicit directories and mounts
guest proc. Authorized bind sources are reopened in the new mount namespace and
matched against their pinned descriptors before mounting. PID1 closes host
sources, detaches the old root using `pivot_root`, and remounts the executable
layer read-only. `/tmp` and `/workspace` are separate noexec mounts; explicit
directory binds preserve the operator's chosen readonly mode.

PID1 is non-dumpable to protect its control descriptors. It clears the forking
thread's five capability sets, locks out UID 0's implicit exec capabilities and
starts only `/.agentguard/bootstrap` through the fixed AppArmor Cx transition.
The single-threaded C Bootstrap verifies its actual workload label, capabilities,
executable mounts, configuration and descriptors, then installs no_new_privs
and default-deny seccomp before Guest exec. Other Go runtime threads remain part
of the trusted PID1; the thread-local drop does not imply that the entire Go
process has lost its privileges. See [the Bootstrap contract](BOOTSTRAP.md).

Versioned, bounded READY/GUEST_EXITED/EXIT/ERROR frames travel over dedicated descriptors.
The parent-to-Runtime and init-to-parent channels are independent. `OnStarted`
only means the host launcher exists; `OnReady` advances the Workload to RUNNING
after PID1 verifies the expected Guest PTRACE_EVENT_EXEC, matches its former
TID and successfully detaches/resumes it. Bootstrap's initial exec stop is a
separate event and cannot produce READY. The outer contract is version 4.
It carries trusted Go and proxy configuration and uses Bootstrap protocol 2.
Mixed versions fail closed. Unexpected EOF after READY without EXIT
is `launcher_lost`; malformed messages are `protocol_error`. Failure to reach
READY remains a startup failure. A guest nonzero exit is a normal FINISHED
result, while launcher/init failure is FAILED.

After confirmation, the same PID1 reaper forwards signals and reaps all children,
including adopted orphans. When the guest exits and no descendants remain,
PID1 sends EXIT at once. Otherwise it sends GUEST_EXITED once and either keeps
reaping until the namespace is empty (`wait`) or stops the descendants with
SIGTERM, the grace period and SIGKILL (`terminate`). ECHILD proves the
namespace is empty. `kill(-1)` is used only when running as namespace PID 1.
There is no second tracer or reaper.

The launcher and PID1 keep their signal subscriptions through process exit.
This covers late signals between writing the terminal status and exiting.
The outer launcher still requires a successful wait for PID1 before forwarding
its EXIT frame.

On deadline or cancellation the Runtime sends SIGTERM to the launcher, which
forwards it to PID1, waits up to `termination_grace` (default 1s) for the
cgroup to empty, then writes `cgroup.kill` only if processes remain. EOF
without EXIT, ERROR and malformed status messages stop the workload promptly;
they do not wait for its execution deadline.

Parent death propagates without the Runtime: the outer launcher and PID1
each arm `PR_SET_PDEATHSIG(SIGKILL)` themselves after exec and then check a
lifeline pipe whose only writer is their parent. A parent-set signal cannot
be used: the AppArmor transition into `agentguard-launcher` is a secure exec,
which clears `pdeath_signal`, and Go's `SysProcAttr.Pdeathsig` kills a
`CLONE_NEWPID` child that sees `getppid() == 0`. Killing the Runtime process
therefore kills the launcher, then PID1, then the whole PID namespace.

The host Runner observes its direct child's exit with `waitid(WNOWAIT)` and
collects standard streams before reaping it with `cmd.Wait()`. Until all
termination decisions finish, the unreaped child reserves its PID, so a direct
execution timeout cannot signal a recycled process-group number. Output pipe
draining keeps its existing 500 ms bound and remains cancellable when an
exited leader leaves descendants holding the pipes. For cgroup-managed runs,
the termination hook kills the cgroup and Runner's fallback targets only the
direct child through `os.Process`; it sends no additional process-group signal.
Runner exclusively owns the direct child's reap; hooks must not reap that PID.

Cleanup releases host descriptor references and retries a cgroup kill when
stopping has not completed or completion has not been confirmed. A completed
workload only needs the final `populated 0` check, without an extra kill.
Cleanup checks host mount references and allocation identity, then
uses non-recursive removal for the rootfs before removing the empty cgroup.
An independent bounded context controls cleanup. Unconfirmed live processes
retain both cgroup and rootfs; unexpected rootfs contents or mounts retain the
directory and produce a cleanup failure. The Runtime holds no namespace FD or
host mount of the guest root; external namespace pinning by another trusted
host process is outside this in-process ownership model. A Runtime crash
kills the workload processes through the parent-death chain, but the empty
cgroup and rootfs directories remain; persistent crash recovery is not
implemented.

Sandbox integration and adversarial tests are implemented in
`internal/runtime/sandbox_integration_test.go`.

Host acceptance is performed using `scripts/test-integration.sh`
inside a delegated systemd scope.

The separately built Bootstrap test probe exercises confined exec-observer
failures. Its helper entry points exist only in the Go test binary; its AppArmor
attachment is generated from the production policy.

### Offline development and native builds

Both profiles share the [offline tool set](../internal/runtime/sandbox/linux/offline.go),
a separate 64 MiB root tmpfs and a private noexec workspace. Interpreters
can still read scripts on noexec mounts. In the native path the host
formats one quota-backed filesystem per workspace and a separate one
for the Go build cache. It checks mount flags, capacity and short-write
behavior before use.

The Go profile verifies an operator-provisioned toolchain, pins it for
the task and mounts it read-only at `/opt/go`. It qualifies that pin with
a trusted offline build and test in an entirely separate task. Only the
selected source snapshot and the private cache survive subsequent calls.
Each Workload gets a new executable `/build` tmpfs. Ordinary directory
mounts, the cache and `/tmp` stay noexec. The launcher, AppArmor profile,
Bootstrap mount checks and syscall filter jointly enforce this distinction.
See [limits and environment](NATIVE_AGENT.md#execution-profiles).

---

## 17. Environment and Secrets

Host environment variables must not be inherited by default.

A Workload should receive only explicitly provided or explicitly allowed values.

Conceptually:

```yaml
environment:
  inherit: false

  allow:
    - PATH
    - LANG

  values:
    APP_MODE: test
```

Sensitive credentials should eventually be represented by references or controlled injection mechanisms rather than being embedded directly into WorkloadSpec or audit logs.

---

## 18. Audit

Audit is a cross-cutting capability that provides a **structured and correlated record of security-relevant events**.

It is intended to support:

- debugging;
- security forensics;
- incident investigation;
- security test evidence;
- operational monitoring;
- future detection and alerting systems.

Security-relevant components may emit structured events:

```text
Policy Engine  -----+
Tool Gateway    ----+
Sandbox Runtime ----+----> Audit Event Stream
Network Gateway ----+
Model Gateway   ----+
```

Audit should make it possible to reconstruct a security-relevant execution path and answer questions such as:

- what happened?
- who requested it?
- which request and Workload were involved?
- what policy decision was made?
- what enforcement action occurred?
- what network or resource event occurred?
- how did the Workload terminate?
- was cleanup successful?

Events should carry correlation identifiers where available, for example:

```text
agent_id
request_id
workload_id
policy_id
correlation_id
```

A minimal event may conceptually look like:

```json
{
  "event_type": "network.denied",
  "agent_id": "coding-agent",
  "request_id": "req-123",
  "workload_id": "ag-wl-42",
  "destination": "169.254.169.254",
  "decision": "deny",
  "reason": "link-local destination"
}
```

The initial implementation may begin with a small structured event interface and a simple sink such as JSON output. More advanced consumers can be added later:

```text
Audit Event Stream
        |
        +--> Logs / Forensics
        +--> Metrics
        +--> Monitoring
        +--> Alerting
        +--> Detection
        +--> External SIEM
```

Audit does **not** make authorization decisions and does not directly enforce policy.

If future active response is needed, that responsibility should belong to a separate monitoring or detection component that consumes Audit events.

Audit must also avoid becoming a secret-leakage channel. Sensitive fields should be omitted or redacted before events are emitted.

---

## 19. Execution Flow

The first complete MVP path is:

```text
Agent Runtime
     |
     v
Tool Gateway
     |
     +---- PolicyQuery --------> Policy Engine
     |                              |
     |<--- PolicyDecision ----------+
     |
     +---- DENY ----------------> Audit + ToolResult
     |
    ALLOW
     |
     v
WorkloadSpec Builder
     |
     v
Sandbox Runtime
     |
     v
Workload
     |
     v
Cleanup
     |
     v
Audit + ToolResult
```

The Tool Gateway remains the enforcement point throughout the request. The Policy Engine only returns the decision and constraints used by that enforcement path.

The Agent Runtime does not directly create AgentGuard-managed Workloads.

---

## 20. Workload Network Flow

The implemented paths are independent.

```text
Host agent -> Model Gateway -> fixed Responses endpoint

Disabled Workload -> isolated network namespace, no guest socket creation

Controlled Workload -> loopback HTTP proxy -> assigned Unix stream
                    -> Network Gateway -> checked numeric destination
```

The supervisor creates a fresh endpoint after the host has assigned a
Workload ID. Network events use this identity and a host connection ID.
Model and tool attempts have separate request IDs linked by the agent.
A denial before tool admission has no Workload.

---

## 21. Creation-Time and Runtime Policy

Some policy decisions apply before the Workload starts.

Examples:

- timeout;
- memory limit;
- process limit;
- CPU limit;
- filesystem visibility;
- initial network mode;
- security profile.

Other decisions may occur while the Workload is running.

Example:

```text
Workload
   |
   v
connect to github.com?
   |
   v
Network Gateway
   |
   +---- PolicyQuery --------> Policy Engine
   |                              |
   |<--- PolicyDecision ----------+
   |
   v
ALLOW / DENY
```

The Policy Engine may therefore remain active after Workload creation, while the Network Gateway remains responsible for enforcement.

---

## 22. Dependency Direction

The codebase should preserve simple dependency direction.

Conceptually:

```text
cmd
 |
 v
gateway
 | \
 |  +----> policy
 |  +----> workload
 |  +----> audit
 |
 v
workload orchestration
 |
 +----> runtime
 +----> audit

runtime
 |
 v
linux backend
```

Important rules:

- Policy Engine must not depend on Gateways.
- Policy Engine must not depend on Sandbox Runtime.
- Sandbox Runtime must not depend on Tool Gateway.
- Network Gateway must not own the global policy model.
- Audit must not make authorization decisions.
- Circular package dependencies should be avoided.

---

## 23. Possible Package Layout

A future layout may resemble:

```text
internal/
├── policy/
├── gateway/
│   ├── tool/
│   ├── network/
│   └── model/
├── workload/
├── runtime/
│   └── sandbox/
├── audit/
└── linux/
```

This is not a requirement to create all packages immediately.

Packages should be introduced only when their functionality exists.

---

## 24. Open Architecture Questions

The following questions remain intentionally unresolved.

### Workload

- When should a Workload ID be allocated?
- Should WorkloadSpec be persisted?
- How should cleanup success be verified?

### Sandbox Runtime

- How should persistent crash-recovery ownership records be managed?
- What additional rootfs/tool profiles should follow the initial minimal set?

### Policy

- What initial policy serialization format should be used?
- How should policy precedence work?
- How should path and domain matching work?

### Network

- Which capabilities, if any, should be available beyond HTTP and CONNECT?
- How should limits across simultaneous Tasks be set and accounted for?

### Audit

- Should audit emission be synchronous?
- What happens if the audit sink fails?
- Which fields require redaction?

These questions should be answered through focused implementation work rather than premature abstraction.

---

## 25. Summary

AgentGuard separates security responsibilities:

```text
Policy Engine
    decides what is allowed

Gateways
    enforce capability-level access

WorkloadSpec
    defines the execution contract

Sandbox Runtime
    translates the contract into OS enforcement

Workload
    is the controlled execution unit

Audit
    records security-relevant behavior
```

The most important architectural boundary is:

> **High-level policy must remain independent from low-level enforcement mechanisms.**

The initial design also assumes that the Agent Runtime integration itself is trusted not to bypass AgentGuard. Stronger confinement of the Agent Runtime may be added in future hardening work.
