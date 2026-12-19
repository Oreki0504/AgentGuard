# AgentGuard Roadmap

> This document defines the implementation order for AgentGuard.
>
> Architecture belongs in `ARCHITECTURE.md`.  
> Security threats belong in `THREAT_MODEL.md`.  
> Project-wide security rules belong in `DESIGN_PRINCIPLES.md`.
>
> This file defines **what to build, in what order, and how to know each phase is complete**.

**Current focus — Phase 3D, human approval.**
The restricted intent (3A) and static Tool Gateway (3B) passed host tests
on 2026-12-18. [Task workspaces and per-request access (3C)](PHASE_3C.md)
passed on 2026-12-19.
Each Gateway uses local decisions until all three MVPs pass acceptance.

---

## Phase 0 — Design Baseline

### Goal

Define enough of the system before implementation begins.

### Scope

- project positioning;
- architecture baseline;
- trust assumptions;
- Workload / WorkloadSpec model;
- threat model;
- development roadmap;
- design principles.

### Deliverables

- `README.md`
- `docs/ARCHITECTURE.md`
- `docs/THREAT_MODEL.md`
- `docs/ROADMAP.md`
- `docs/DESIGN_PRINCIPLES.md`

### Acceptance Criteria

- [x] AgentGuard has a clear project definition.
- [x] Control Plane and Enforcement Plane are defined.
- [x] Policy Engine, Gateways, Sandbox Runtime, Workload, and WorkloadSpec have clear responsibilities.
- [x] Agent Runtime trust assumptions are documented.
- [x] Initial threat scenarios and trust boundaries are documented.
- [x] Runtime Defaults and mandatory Security Baseline are distinguished.
- [x] Implementation phases are defined.
- [x] Design principles are documented.
- [x] Phase 0 documents have been reviewed for duplicated or conflicting responsibilities.
- [x] Repository metadata and root files are aligned with the current project definition.

---

## Phase 1 — Execution Core

### Goal

Build a reliable local process-execution foundation before adding isolation.

### Scope

Implement a process runner capable of executing a command and reliably managing its lifecycle.

Initial capabilities:

- command execution;
- argument handling;
- working directory;
- controlled environment variables;
- stdout capture;
- stderr capture;
- exit code;
- execution duration;
- timeout;
- cancellation;
- process-tree cleanup.

### Deliverables

- AgentGuard CLI entry point;
- execution request/result types;
- process runner;
- unit tests;
- basic integration tests.

Example target interface:

```text
agentguard run -- python3 main.py
```

### Acceptance Criteria

- [x] A normal command executes successfully.
- [x] Command arguments are passed correctly.
- [x] stdout and stderr are captured separately.
- [x] Non-zero exit codes are reported correctly.
- [x] Working directory can be controlled.
- [x] Host environment variables are not blindly inherited.
- [x] A configured timeout terminates execution.
- [x] Child processes do not remain alive after timeout or cancellation.
- [x] Tests cover success, failure, timeout, and cancellation paths.

---

## Phase 2 — Workload + Linux Sandbox

### Goal

Turn unrestricted process execution into a policy-constrained Linux Workload.

Phase 2 is split into smaller implementation steps so that each isolation mechanism can be understood and verified independently.

---

### Phase 2A — Workload Lifecycle + Resource Control

#### Scope

Introduce the Workload abstraction and establish Workload-wide lifecycle and resource control.

Initial capabilities:

- Workload identity;
- Workload lifecycle;
- WorkloadSpec;
- process-tree attribution;
- cgroup v2;
- memory limits;
- process-count limits;
- CPU controls;
- cleanup;
- minimal structured security events.

#### Deliverables

- `WorkloadSpec`;
- Workload state model;
- Sandbox Runtime skeleton;
- cgroup v2 integration;
- minimal Audit event interface;
- resource-abuse tests.

#### Acceptance Criteria

- [x] Every Workload has an explicit non-empty identity.
- [x] Workload state transitions are observable.
- [x] Child processes inherit the Workload cgroup and remain attributable across normal fork/clone and process-group changes.
- [x] Configured memory limits are enforced across the entire Workload.
- [x] Swap is disabled for memory-limited Workloads by default.
- [x] Configured process-count limits are enforced across the entire Workload.
- [x] Excess process creation is rejected by the kernel.
- [x] Configured CPU limits produce observable Workload-wide throttling.
- [x] Resource-abuse tests verify memory, process-count, and CPU enforcement.
- [x] Timeout or cancellation terminates processes remaining in the Workload cgroup, including descendants that escape the original process group.
- [x] Cleanup removes remaining processes and Workload cgroup state.
- [x] Important lifecycle and failure events are emitted as structured events.

---

### Phase 2B — Namespace + Filesystem Isolation

Implementation and acceptance tests:
[`sandbox_integration_test.go`](../internal/runtime/sandbox_integration_test.go).

Host integration verification:
[`scripts/test-integration.sh`](../scripts/test-integration.sh).

Phase 2B acceptance has passed on the tested Linux development environment.

#### Scope

Introduce process-visibility and filesystem boundaries.

Initial capabilities:

- PID namespace;
- user namespace where appropriate;
- mount namespace;
- isolated filesystem view;
- explicit bind mounts;
- writable workspace;
- read-only mounts.

#### Deliverables

- namespace setup;
- filesystem-isolation layer;
- workspace mount model;
- adversarial filesystem/process tests.

#### Acceptance Criteria

- [x] Host files not explicitly exposed are unavailable.
- [x] A writable workspace can be explicitly provided.
- [x] Read-only mounts remain read-only.
- [x] The Workload cannot directly inspect unrelated host processes.
- [x] Namespace or filesystem setup failure prevents execution.
- [x] Host-file and host-process attack tests produce the expected denial behavior.
- [x] Security-relevant failures are observable through structured events.

---

### Phase 2C — Privilege Reduction + Syscall Hardening

The fixed Bootstrap/Launcher policy is implemented. Selected shell/Go,
descendant, startup-failure and lifecycle checks passed on the development
Linux host. See [the Bootstrap design](BOOTSTRAP.md) and
[`sandbox_integration_test.go`](../internal/runtime/sandbox_integration_test.go).
Phase 3A verified the mapping from WorkloadSpec to the installed Launcher
and Bootstrap on the [tested Linux host](TOOL_GATEWAY.md#evidence-and-limits).

#### Scope

Reduce the privilege and syscall surface available to Workloads.

Initial capabilities:

- unprivileged execution;
- Linux capability reduction;
- `no_new_privs`;
- seccomp;
- security-profile mapping;
- fail-closed setup behavior.

#### Deliverables

- privilege-reduction layer;
- initial seccomp profile;
- Workload security-profile handling;
- syscall adversarial tests.

#### Acceptance Criteria

- [x] Unnecessary Linux capabilities are removed.
- [x] `no_new_privs` is applied where required.
- [x] A first seccomp profile is implemented.
- [x] At least one intentionally forbidden syscall is verified to fail.
- [x] Runtime maps the platform-neutral `restricted` intent to the trusted Linux sandbox. `TestSandboxRestrictedIntentIntegration` verified the Guest's protections.
- [x] Failure to establish required protection prevents Workload startup.
- [x] AgentGuard never silently falls back to unrestricted host execution.

### Phase 2 acceptance

The development host has passing evidence for Phases 2A, 2B and 2C.

---

## Phase 3 — Tool Gateway MVP

### Goal

Give the Agent Runtime a controlled path for local commands. A denied or
pending request creates zero Workloads. Only an authorized request can
start a sandboxed Workload.

### Phase 3A — Workload intent and backend mapping

Runtime maps `Spec.Security.Isolation = restricted` to the existing Linux
Launcher and Bootstrap. It rejects unknown intents and refuses restricted
execution without a sandbox before admission or allocation. Empty intent
preserves the trusted configuration for legacy callers. Only the operator
CLI exposes `--unsafe-direct`.

[`TestSandboxRestrictedIntentIntegration`](../internal/runtime/sandbox_integration_test.go)
observed five empty capability sets, `NoNewPrivs=1`, `Seccomp=2` and an
enforced AppArmor workload profile. The test verified that the Workload's
rootfs and cgroup disappeared after exit.

### Phase 3B — Static authorization and execution

The [Tool Gateway](TOOL_GATEWAY.md) binds a verified caller and task to an
exact command, arguments, working directory and environment. It validates
the entire policy against the configured Runtime before accepting requests.
Only `ALLOW` reaches execution. Without a review channel, uncovered requests
receive `DENY`. The 3B profile used fixed operator-owned mounts.

[`TestGatewaySandboxIntegration`](../internal/toolgateway/integration_test.go)
verified that an excessive memory limit prevented Gateway construction,
a denied command created no Workload and two allowed commands completed
with distinct Workload IDs and correlated cleanup events.

### Phase 3C — Task workspaces and per-request access

[Accepted on the development host on 2026-12-19](PHASE_3C.md#host-verification).
The Gateway retains task files across fresh sandbox runs. A verified owner
can retrieve managed output after closing the task. Existing projects default
to a read-only binding. Each request receives `none`, `read_only` or
`read_write` within the operator, exact rule and task binding limits.

[`TestGatewayWorkspaceIntegration`](../internal/toolgateway/workspace_integration_test.go)
and [`TestSandboxWorkspaceIntegration`](../internal/runtime/sandbox_integration_test.go)
verified continuity, isolation, concurrent modes, cancellation, cleanup,
directory identity, socket restrictions and redacted audit correlation.

### Remaining Tool Gateway work

- **3D — Human approval.** Evaluate `REQUIRE_APPROVAL` only inside the
  operator's approval boundary. Bind grants to the verified caller, task,
  operation, workspace identity and mode, resources, effective limits and
  policy version. Recheck them before execution. Approval cannot weaken
  the Security Baseline.
- **3E — End-to-end acceptance.** Verify one-use grants under concurrent
  retries, expiry, task completion, cancellation and cleanup. Correlate
  review events with the request, final decision and Workload.

### Acceptance Criteria

- [ ] Agent requests cannot directly invoke unrestricted execution through the Tool Gateway path.
- [ ] Tool Gateway validates incoming requests.
- [ ] Every protected tool request receives an explicit authorization decision.
- [ ] Denied and pending requests never create a Workload.
- [x] A new managed task starts empty. A second Workload reads the first Workload's output. The owner can retrieve it after task closure.
- [x] A different managed task cannot read the first task's files. Closing an attached task never removes the user's project.
- [x] A request with `none` cannot access task files. Read-only requests cannot modify them. Authorized writes persist. Unsupported capabilities create no Workloads.
- [ ] Requests within default permissions run without prompting. In 3D, additional eligible writes require approval. Writes outside the boundary are denied without prompting.
- [ ] Allowed execution requests create a validated WorkloadSpec.
- [ ] Sandbox execution respects the authorized constraints and the Security Baseline.
- [ ] ToolResult reports execution outcome consistently.
- [ ] Important allow, deny, execution, timeout, and cleanup events are correlated.
- [ ] Audit output avoids leaking sensitive data.
- [x] End-to-end tests cover allowed and denied static command requests under the fixed sandbox profile (3B).

### MVP Complete When

The following path works end to end:

```text
Agent Request
     |
     v
Tool Gateway
     |
     v
Local authorization and review when required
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

---

## Phase 4 — Model Gateway MVP

### Goal

Mediate Agent access to LLM providers through AgentGuard policy and auditing.

### Scope

Initial capabilities may include:

- provider allowlists;
- model allowlists;
- provider-owned credentials;
- request limits;
- token limits;
- basic secret detection;
- usage auditing;
- optional provider routing.

### Deliverables

- Model Gateway;
- model request/response abstraction;
- provider adapter interface;
- policy integration;
- credential isolation;
- audit events;
- tests.

### Acceptance Criteria

- [ ] Agent code does not need direct access to provider credentials.
- [ ] Unauthorized models/providers are denied.
- [ ] Allowed models/providers can be accessed through the Gateway.
- [ ] Request limits are enforced.
- [ ] Sensitive provider credentials are not exposed to Workloads.
- [ ] Model requests produce structured, correlated audit events.
- [ ] Policy failure defaults to deny.

---

## Phase 5 — Network Gateway MVP

### Goal

Provide controlled outbound network access for AgentGuard-managed Workloads.

### Scope

Introduce network policy enforcement with a deny-by-default model.

Initial capabilities:

- controlled egress;
- destination allow / deny policy;
- private-network blocking;
- loopback restrictions;
- link-local blocking;
- cloud metadata protection;
- Workload identity propagation;
- network auditing.

The exact mechanism may use a proxy, network namespaces, or a combination determined during implementation.

### Deliverables

- Network Gateway;
- network policy request/decision model;
- controlled Workload egress path;
- Network Gateway audit events;
- network adversarial tests.

### Acceptance Criteria

- [ ] A Workload with networking disabled has no outbound network access.
- [ ] A Workload with controlled networking cannot bypass the Network Gateway.
- [ ] Explicitly allowed destinations are reachable.
- [ ] Non-allowed destinations are denied.
- [ ] Private-network access is denied by default.
- [ ] Loopback and link-local access are denied by default unless explicitly allowed.
- [ ] Cloud metadata endpoints are denied by default.
- [ ] Network decisions are attributable to a Workload identity.
- [ ] Network enforcement failure never results in unrestricted egress.
- [ ] Network bypass tests are included.
- [ ] Network allow / deny events are correlated with the originating Workload.

---

## Phase 6 — Unified Policy Engine

### Goal

After the Tool, Model and Network MVPs pass acceptance, unify their common
authorization rules. Keep enforcement in each Gateway. Replay sanitized
decisions and constraints from each MVP before switching over.

### Scope

Implement a minimal Policy Engine capable of:

1. loading policy;
2. evaluating a request;
3. returning an explicit decision and constraints.

The first version should remain intentionally small.

### Deliverables

- policy data model;
- `PolicyQuery`;
- `PolicyDecision`;
- policy loader;
- evaluator;
- policy tests;
- WorkloadSpec builder integration.

Example conceptual result:

```text
ALLOW

timeout = 30s
memory = 512MiB
processes = 64
filesystem = workspace-only
network = disabled
```

### Acceptance Criteria

- [ ] Requests without an explicit allow rule are denied.
- [ ] Policy can allow or deny tool execution.
- [ ] Policy can produce execution constraints.
- [ ] Runtime Defaults can be overridden only where allowed.
- [ ] Security Baseline requirements cannot be weakened by ordinary policy.
- [ ] Policy constraints are preserved when building WorkloadSpec.
- [ ] Conflicting or invalid policy fails predictably.
- [ ] Policy Engine contains no Linux-specific enforcement logic.
- [ ] Policy evaluation is covered by unit tests.
- [ ] Policy-to-WorkloadSpec translation is covered by tests.
- [ ] All three Gateway acceptance suites pass with the shared evaluator.

---

## Phase 7 — Unified Security Control Plane

### Goal

Integrate the major AgentGuard enforcement domains into a coherent security control plane.

### Scope

Unify:

- identity;
- policy;
- Workload context;
- auditing;
- configuration;
- Tool Gateway;
- Network Gateway;
- Model Gateway.

This phase focuses on coherence rather than adding many new features.

### Deliverables

- unified Agent identity model;
- shared policy context;
- cross-component correlation identifiers;
- unified audit schema;
- configuration model;
- end-to-end multi-gateway tests;
- updated Architecture and Threat Model.

### Acceptance Criteria

- [ ] Tool, Network, and Model Gateways use the same Agent identity model.
- [ ] Policy decisions use consistent subject/action/resource/context semantics.
- [ ] Workload events can be correlated with originating Agent requests.
- [ ] Network activity can be correlated with the originating Workload.
- [ ] Model activity can be correlated with the originating Agent request.
- [ ] Audit records across components use a consistent schema.
- [ ] No Gateway maintains an independent conflicting global policy model.
- [ ] End-to-end tests exercise multiple enforcement domains together.
- [ ] Architecture and Threat Model are updated to reflect the implemented system.

---

## Post-MVP / Optional Extensions

These are intentionally **not part of the core roadmap** until justified by implementation needs.

Possible future work:

- Agent Runtime confinement;
- gVisor backend;
- VM / Firecracker backend;
- remote sandbox workers;
- persistent Workloads;
- multi-tenant isolation;
- secret injection service;
- dynamic runtime policy;
- additional Tool protocols;
- MCP integration;
- advanced DLP;
- distributed policy delivery;
- external audit sinks;
- monitoring / detection engine;
- performance benchmarking.

These should not block the core AgentGuard implementation.

---

## Roadmap Rule

A Phase is complete only when its **Acceptance Criteria are demonstrably satisfied**.

Completing code is not enough.

Each security claim should be supported by:

```text
implementation
     +
test
     +
observable result
```

If implementation evidence shows that the Architecture or Threat Model is wrong, the relevant design document should be updated before continuing.
