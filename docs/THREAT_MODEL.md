# AgentGuard Threat Model

> This document defines the security threats AgentGuard is designed to mitigate.
>
> System structure belongs in `ARCHITECTURE.md`.  
> Implementation order belongs in `ROADMAP.md`.  
> Project-wide security rules belong in `DESIGN_PRINCIPLES.md`.

---

## 1. Scope

This threat model covers the initial **single-host Linux** design of AgentGuard.

The current analysis focuses on:

- agent-controlled tool execution;
- Workload isolation;
- host filesystem protection;
- host resource protection;
- network egress;
- credential exposure;
- policy enforcement;
- security-relevant auditability.

The [native task boundary](#native-task-boundary) also covers provider credentials,
prompt injection, model dispatch and publication of untrusted patches.

---

## 2. Trust Assumptions

The initial design assumes that:

- the Linux kernel is trusted;
- the AgentGuard process is trusted;
- the host administrator is trusted;
- policy configuration is controlled by an authorized operator;
- the Agent Runtime integration is trusted to route protected capabilities through AgentGuard rather than intentionally bypassing it.

Agent-controlled inputs are **not trusted**.

This includes:

- tool calls;
- generated commands;
- generated code;
- requested file paths;
- requested network destinations;
- downloaded dependencies;
- external content that may influence the Agent;
- Workloads created from Agent requests.

The initial MVP does **not** claim to contain a fully compromised Agent Runtime that intentionally accesses host capabilities outside AgentGuard.

---

## 3. Protected Assets

AgentGuard aims to protect:

- host files and source code;
- host processes;
- CPU and memory;
- process capacity;
- credentials and secrets;
- internal network services;
- other Workloads;
- policy configuration;
- audit data.

---

## 4. Threat Sources

Unsafe behavior may originate from:

- a malicious Agent;
- an Agent influenced by prompt injection;
- incorrect Agent behavior;
- malicious generated code;
- malicious third-party dependencies;
- unsafe tool arguments;
- unsafe operator configuration.

AgentGuard does not depend on correctly determining whether unsafe behavior was intentional.

---

## 5. Trust Boundaries

The important boundaries are:

```text
Agent Runtime
     |
     | untrusted Agent-controlled request
     v
===============================
         AgentGuard
```

```text
AgentGuard
    |
    | approved execution contract
    v
===============================
        Workload
```

```text
Workload
   |
   | syscalls / resource use
   v
===============================
Linux Kernel / Host Resources
```

```text
Workload
   |
   | controlled egress
   v
===============================
Network Gateway
```

Inputs crossing these boundaries must be validated, constrained, or isolated according to policy.

---

## 6. Threat Scenarios

### T01 — Host Filesystem Access

**Threat**

A Workload attempts to read or modify host files that were not explicitly exposed.

**Examples**

- `~/.ssh/id_rsa`
- `/etc/shadow`
- source code outside the workspace

**Expected controls**

- filesystem isolation;
- mount namespace;
- isolated root filesystem;
- explicit bind mounts;
- read-only mounts where appropriate.

**Required property**

Only explicitly exposed filesystem resources are visible to the Workload.

---

### T02 — Secret Inheritance

**Threat**

A Workload receives host or AgentGuard credentials through inherited environment variables or configuration.

**Expected controls**

- no default host-environment inheritance;
- explicit environment allowlist;
- controlled secret injection;
- audit redaction.

**Required property**

Host secrets are not implicitly available inside a Workload.

---

### T03 — Resource Exhaustion

**Threat**

A Workload attempts to exhaust shared host resources.

Examples include:

- excessive memory allocation;
- fork bombs;
- infinite CPU loops.

**Expected controls**

- cgroup v2 memory limits;
- cgroup v2 process limits;
- CPU controls;
- execution timeout.

**Required property**

Resource limits apply to the entire Workload, including child processes.

---

### T04 — Host Process Interference

**Threat**

A Workload attempts to inspect, trace, signal, or interfere with unrelated host processes.

**Expected controls**

- PID namespace;
- user namespace;
- reduced Linux capabilities;
- syscall restrictions where appropriate.

**Required property**

A Workload cannot directly interfere with unrelated host processes.

---

### T05 — Dangerous System Calls

**Threat**

A Workload invokes unnecessary high-risk system calls.

**Examples**

- `ptrace`;
- `mount`;
- unnecessary namespace operations.

**Expected controls**

- seccomp;
- reduced capabilities;
- `no_new_privs`.

---

### T06 — Child Process Escape

**Threat**

A child process escapes Workload accounting or survives after the Workload should have terminated.

**Expected controls**

- Workload-wide cgroup membership;
- process-group management;
- namespace containment;
- verified cleanup.

**Required property**

Every process created for a Workload remains attributable to that Workload for its entire lifetime.

---

### T07 — Network Exfiltration

**Threat**

A Workload attempts to send sensitive data to an unauthorized destination.

**Expected controls**

- controlled egress;
- Network Gateway;
- deny-by-default network policy.

**Required property**

A Workload configured for controlled networking cannot obtain unrestricted Internet access.

---

### T08 — Internal Network Access

**Threat**

A Workload attempts to access:

- localhost services;
- private networks;
- internal APIs;
- link-local services;
- cloud metadata endpoints.

**Expected controls**

- network isolation;
- Network Gateway policy;
- private-address restrictions;
- link-local restrictions.

---

### T09 — Network Enforcement Bypass

**Threat**

A Workload attempts to bypass the Network Gateway or another required network enforcement path.

**Expected controls**

- network isolation;
- forced controlled egress;
- explicit bypass tests.

**Required property**

Controlled networking cannot silently become direct host networking.

---

### T10 — Policy Bypass

**Threat**

A protected capability is reached without an explicit policy decision.

**Expected controls**

- Gateway mediation;
- deny-by-default behavior;
- explicit PolicyDecision.

**Required property**

No protected capability is implicitly allowed.

---

### T11 — Policy Constraint Loss

**Threat**

A PolicyDecision contains restrictions, but one or more restrictions are lost while building the WorkloadSpec.

Example:

```text
PolicyDecision:
    network = controlled

WorkloadSpec:
    network = unrestricted
```

**Expected controls**

- typed constraint structures;
- WorkloadSpec validation;
- policy-to-spec tests;
- mandatory Security Baseline checks.

---

### T12 — Silent Security Downgrade

**Threat**

A required security mechanism fails and AgentGuard silently continues with weaker security.

**Expected controls**

- fail-closed behavior;
- setup validation;
- no unrestricted fallback.

**Required property**

If required protection cannot be established, the Workload does not start.

---

### T13 — Security Baseline Override

**Threat**

Policy, defaults, or request data weakens a mandatory security invariant.

Example:

```text
Security Baseline:
    host secrets are not inherited

Request or Policy:
    inherit all host environment variables
```

**Expected controls**

- mandatory baseline validation;
- explicit WorkloadSpec construction order;
- validation before execution.

**Required property**

Security Baseline requirements cannot be weakened by ordinary policy or request data.

---

### T14 — Cross-Workload Interference

**Threat**

One Workload attempts to inspect or interfere with another Workload.

**Expected controls**

- per-Workload identity;
- separate cgroups;
- isolated process visibility;
- isolated filesystem state.

---

### T15 — Audit Data Leakage

**Threat**

Credentials or other sensitive values are written into security events.

**Expected controls**

- structured audit schema;
- field allowlists;
- redaction;
- avoid raw environment logging.

**Required property**

Audit must not become a secret-exfiltration channel.

---

### T16 — Missing or Uncorrelated Security Events

**Threat**

A security-relevant action occurs but cannot later be reconstructed because events are missing or lack correlation identifiers.

**Expected controls**

- structured event types;
- stable request and Workload identifiers;
- correlation fields;
- tests for expected security events.

**Required property**

Important security decisions and enforcement outcomes remain observable.

---

### T17 — Prompt-Injection-Induced Unsafe Action

**Threat**

External content causes the Agent to request an unsafe action.

**Expected controls**

The request must still pass through normal AgentGuard enforcement:

```text
Agent-controlled request
        |
        v
Policy Engine
        |
        v
Gateway
        |
        v
Workload / Sandbox
        |
        v
Network controls, if applicable
```

**Required property**

Security enforcement does not depend on correctly determining the Agent's intent.

---

## 7. Threat-to-Control Matrix

| Threat | Primary Controls |
|---|---|
| Host filesystem access | Filesystem isolation |
| Secret inheritance | Environment allowlist, secret handling |
| Resource exhaustion | cgroup v2, timeout |
| Host process interference | Namespaces, privilege reduction |
| Dangerous syscalls | seccomp, `no_new_privs` |
| Child process escape | cgroup membership, lifecycle cleanup |
| Network exfiltration | Network Gateway, controlled egress |
| Internal network access | Network isolation and policy |
| Network bypass | Forced controlled egress |
| Policy bypass | Gateway mediation |
| Constraint loss | WorkloadSpec validation |
| Silent downgrade | Fail closed |
| Security baseline override | Mandatory baseline validation |
| Cross-Workload interference | Per-Workload isolation |
| Audit leakage | Structured schema, redaction |
| Missing audit correlation | Correlation identifiers |
| Prompt-injection action | Independent policy and enforcement |

---

## 8. Out of Scope

The initial threat model does not claim protection against:

- a fully compromised Agent Runtime that intentionally bypasses AgentGuard;
- unknown Linux kernel vulnerabilities that fully escape the sandbox;
- malicious host root administrators;
- physical or hardware attacks;
- firmware compromise;
- microarchitectural side channels;
- compromise of the AgentGuard binary itself;
- perfect semantic detection of prompt injection;
- distributed multi-host threats.

---

## 9. Residual Risk

Even when all planned controls work correctly:

- the Linux kernel remains part of the trusted computing base;
- the Agent Runtime integration remains trusted in the initial design;
- policies may still be too permissive;
- allowed destinations may be malicious;
- allowed files may already contain secrets;
- AgentGuard may contain implementation bugs.

AgentGuard should document these limitations rather than imply perfect isolation.

### Linux sandbox implementation boundary

The integrated backend implements per-Workload user, mount, PID and network namespaces,
private tmpfs roots, explicit source descriptors, guest-only proc, and trusted
PID 1 supervision. Read-only bind mounts are paired with removal of guest
capabilities and UID 0 exec capability restoration; plain read-only remounts
alone are insufficient. Source traversal rejects symlinks and overlapping guest
targets, and directory binds are non-recursive to avoid exposing nested host
mounts. Runtime-owned cleanup retains resources when safety cannot be confirmed.

These controls do not establish a production-grade security boundary.

The installed Launcher and C Bootstrap, their root-owned ancestor directories,
explicit operator source mappings and confined AppArmor profile are trusted. The host operator
must not authorize sensitive trees, host control sockets, or source directories
that undermine the intended filesystem boundary. Directory content can change
while exposed; pinning a source prevents path replacement, not changes to its
contents. Another privileged/trusted host process retaining namespace FDs is
outside the Runtime's resource ownership model.

For [Tool Gateway tasks](TOOL_GATEWAY.md), the trusted host controls storage
and attachment selection. It must protect the parent paths and keep approved tools,
configuration and secrets outside writable projects, including aliases and
hard links. Gateway runs exclude legacy directory mappings. The Shell profile can mount the bound workspace.
The native Go profile adds the approved read-only toolchain and a separate
private build cache. A read-only task view can see
changes made by other authorized writers. A writable attachment edits the
selected project in place. A task ID cannot be reused after closure on the
same Gateway. Retained managed files remain untrusted input for the owner.

The [Bootstrap](BOOTSTRAP.md) requires a fixed Cx transition, exact enforce/no-stacking checks,
five zero capability sets at the Guest boundary, readonly executable mounts,
descriptor checks, `no_new_privs` and an amd64 default-deny seccomp allowlist.
Go PID1 reports readiness only after verifying the expected Guest exec event
and successfully resuming it. The allowlist supports the tested shell/Go
workloads; it does not establish compatibility for arbitrary executables.

Disabled Workloads have an isolated network namespace and cannot create
sockets. Controlled mode enables IPv4 TCP for the namespace-local relay.
Guest access to Unix sockets and inherited relay descriptors stays blocked.
The host authorizes each outbound destination on a dedicated Workload
endpoint. See [controlled egress](#controlled-egress) for residual risk.

Workload lifetime is bounded. Every run has a mandatory timeout measured from
Workload creation; background processes left by the guest are drained only
until that deadline, then stopped with SIGTERM and `cgroup.kill`. If the Runtime process
is killed, the parent-death chain (launcher, then namespace PID1) kills the
workload. An abrupt host crash can leave cgroup or rootfs directories,
volume images, socket paths, uncommitted results and incomplete audit logs.
Crash recovery and a persistent ownership registry are outside this release.

Only the Runtime event loop decides lifecycle transitions. Loss of the
supervision channel stops the workload promptly, and a deadline or cancellation
processed first cannot be replaced by a later successful guest exit. OOM
attribution uses kill-counter snapshots and abnormal-exit evidence; an OOM
during an already requested stop is supplemental evidence. Ancestor and system
scope require readable ancestor snapshots, otherwise scope is unknown. Cleanup
failure preserves the original reason and retains resources whose safe removal
cannot be confirmed.

Resource exhaustion is bounded per run by mandatory memory (with group OOM
kill and no swap), task and CPU limits, and AgentGuard refuses to run on hosts
below its minimum. Admission based on current headroom is best effort:
concurrent runs can race, so the delegated root's own limits must cap the
aggregate. Gateway scratch uses a fresh size-limited tmpfs. Managed task
output survives close until owner cleanup. Exact-mode managed storage, writable
attachments and operator-provided CLI scratch have no AgentGuard disk quota.
The operator must provide sufficient storage, monitor usage and arrange
cleanup. Running out of space can prevent binding or leave partial output.

### Task-scoped shell risks

The [task-scoped shell](TOOL_GATEWAY.md#task-scoped-shell)
lets an Agent choose arbitrary scripts within a managed task. Assume scripts,
project files and command output can be hostile. A script can read all
exposed data, return it through stdout or destroy writable files. A fresh
Workload can still run code left in the workspace by a previous call.

- Start with a private, disposable copy containing only inputs the Agent
  and its model provider may see. Exclude credentials, host control sockets
  and links to unrelated files. Keep trusted tools and checks outside the
  writable tree. Treat results as untrusted and never apply them automatically.
- Enforce [shell task limits](TOOL_GATEWAY.md#shell-task-limits),
  bounded output, serialized execution through cleanup and a storage quota.
  The host must dedicate a bounded filesystem to the task and trust its
  implementation. Checking the pinned filesystem's reported blocks and
  inodes cannot detect a dishonest FUSE server or prevent the host from
  changing the limits. Budget for filesystem metadata and the host-side
  result copy as well.
  Keep cancellation available even with no task deadline or call cap.
- Per-command limits alone allow repeated calls to consume resources over
  time. The host chooses whether to bound total duration or admitted calls.
  Test both limits across retries and concurrent submissions when enabled.
  Denied requests still cost host time and audit space. The trusted host
  must account for request traffic and retained data across tasks.
- Keep log I/O out of Runtime lifecycle hooks. Test a full pipe with the
  reader still open as well as a disconnected reader. The reference
  helper cancels on audit failure and withholds results. Pending records
  can be lost. Durable audit storage remains a host responsibility.
- Treat verification as execution of untrusted code. An independent test
  may load the Agent's changes. Run it in a fresh restricted sandbox with
  a clean project copy and read-only checks. Never run the returned project
  directly on the host.
- Test host integrations for direct host tools and local fallback on
  errors. The host integration remains trusted. Guest socket restrictions
  cannot control data sent by the host to a model provider. Treat retained
  conversation history, provider buffers and credentials as host resources
  outside the Workload's memory limit.

A socket probe covers only the operation it attempts. Check the
[Network Gateway](NETWORK_GATEWAY.md#testing-the-gateway) separately from
the [Model Gateway](MODEL_GATEWAY.md#model-access). Disabling Workload
networking still allows the host to send selected data to a provider.

---

### Native task boundary

The operator chooses a stable project tree, relative inputs, profile,
network policy, provider, account, model and limits. The local runner,
trusted host utilities, FUSE implementation and credential directory must
be protected from other host writers. Processes sharing the operator's
UID may have access to the same data. Use a dedicated account on shared
hosts. Budget space for snapshots, logs, results and concurrent tasks
in addition to the guest quotas.

Repository text, tool observations and model proposals can be malicious.
A prompt can persuade a model to print selected data, spoil the patch
or spend all available turns. Only complete, valid provider responses
can propose a command. The Tool Gateway applies the same binding to
every proposal. The host refuses automatic fallback, retries and route
changes. A valid tool call can still damage the private workspace or
exhaust resources within its grant. The meter cannot ensure a spending
ceiling.

Tool output may reach the provider even with all Workloads offline.
Filename exclusions cannot recognize arbitrary secrets. Review inputs
before authorizing a provider. The official API key, a custom endpoint's
key and the ChatGPT plan grant use separate credential sources. Sign-in
relies on the browser, trusted TLS roots, the authorization server and
a state-bound loopback callback. Credentials are stored in private local
files without a separate encryption key. If remote revocation fails,
check the account at the provider.

Go enables arbitrary native code execution from a Workload-private
`/build`. The writable cache can influence later builds in the same task.
Protect the entire approved release throughout the task. Directory pins
preserve identity while in-place changes by a trusted writer remain
possible. A cold build qualifies compatibility. The operator still has
to verify the release's provenance.

Keep manifests, observations, reports and patches private. Audit contains
operational metadata including IDs and approved destinations. Review it
before publishing. Independently verify changes in a new offline task
with pristine tests, read-only sources and a fresh cache. A passing suite
only covers that fixture. Never execute returned code on the host.

### Controlled egress

Opting in grants a channel for data disclosure. An allowlisted endpoint
can host many services, forward requests or receive secrets. CONNECT
carries an opaque byte stream. The gateway checks the immediate destination.
It cannot verify the TLS name, content, path or downstream routing. Clients
still need to validate certificates. DNS, host routing, interface settings
and the host resolver are trusted. Avoid destinations with unsafe routing,
shared infrastructure or proxy services.

The guest has only loopback, a finite set of relay connections and no
external route. The host filters the full address set and pins each dial.
Unknown names are denied before DNS. Direct IP literals, ambiguous names,
private or mixed answers and addresses assigned to host interfaces are
rejected. Each HTTP request consumes a fresh connection. The gateway never
follows redirects. A client following a redirect must request a new
connection subject to policy. Per-Workload limits bound attempts, bytes
and waiting time. Cross-task rate limits remain an operator responsibility.

---

## 10. Security Test Mapping

Security claims should be backed by adversarial tests.

Planned categories include:

```text
tests/attacks/
├── host_file_read/
├── secret_inheritance/
├── memory_exhaustion/
├── fork_bomb/
├── cpu_spin/
├── host_process_probe/
├── forbidden_syscall/
├── child_process_escape/
├── network_bypass/
├── metadata_access/
└── cross_workload_probe/
```

Each security test should define:

- the attack action;
- the expected enforcement behavior;
- the expected structured audit event;
- the expected cleanup behavior.

The audit event is evidence that the security-relevant outcome was observable, not the enforcement mechanism itself.

---

## 11. Summary

AgentGuard assumes that Agent-controlled behavior may be unsafe, whether intentionally or accidentally.

Its security model is based on independent enforcement:

```text
Agent-controlled Request
        |
        v
Policy Decision
        |
        v
Gateway Enforcement
        |
        v
WorkloadSpec
        |
        v
Sandbox Runtime
        |
        v
Controlled Workload
```

The initial design also assumes that the Agent Runtime integration itself does not intentionally bypass AgentGuard.

The central threat-model principle is:

> **Assume Agent-controlled requests and Workloads may behave incorrectly or maliciously, and enforce security boundaries independently of their intent.**
