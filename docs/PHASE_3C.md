# Phase 3C — Task workspaces and per-request access

**Accepted on the development host · 2026-12-19 UTC · Tool Gateway MVP**

See the [host integration example](TOOL_GATEWAY.md#host-integration-sketch)
and [verification record](#host-verification).

A user starts a task without supplying a project. The first command creates
`/workspace/main.go` and exits. A second command in a fresh sandbox reads
the same bytes. Once the task ends, the user can still retrieve the file.
A separate task starts with an empty directory.

The Gateway uses the restricted sandbox and static command authorization.
An unmatched command receives `DENY`.

## 3C.1 — Give each task a workspace

The trusted host integration binds a workspace to a verified task and
caller. Create it once when the task opens. Repeated binding of the same
active task must reuse its workspace, including during concurrent calls.
Keep policy, workspace identity and lifecycle state outside Guest-writable
directories. The Agent cannot choose a host path or supply a binding.

| Source | Provisioning | Default when the rule permits workspace access | At task close |
| --- | --- | --- | --- |
| `managed` | With no supplied project, create an empty private directory under an operator-owned storage root. Use a generated identity independent of the task name. | `read_write` | Retain the directory and give the trusted caller a way to locate it. |
| `attached` | Bind an existing directory explicitly selected and validated by the trusted caller. | `read_only` | Release the binding. The directory and its contents remain under user control. |

If attachment fails, reject task creation. Never substitute an empty
directory for a missing project. Keep the binding stable throughout
the task. Reject a different owner, a different source or a stale binding.
The task progresses from reserved to active, closing and closed. Admission
and close share the same task lock. Closing waits for admitted requests even
when authorization has finished and Workload creation has yet to start.
Closed IDs stay reserved for the lifetime of this Gateway.

### What survives cleanup

- **Workload exit** releases the sandbox, cgroup, rootfs and private temporary storage. Keep the task directory for subsequent requests.
- **Task completion or cancellation** closes admission, drains or stops active Workloads and releases their mounts. End the task binding even when retained files exist. Mark partial output on failure or cancellation.
- **Retrieval** gives the trusted host caller the managed directory location or a resolvable reference. Keep the location out of Agent responses and audit logs. Retain files until explicit owner cleanup. Never delete an attached project.
- **Scratch** holds temporary data. Each Gateway Workload gets a fresh private `/tmp`. Fixed directory mounts are excluded from this execution path. With the existing standalone CLI, a host-supplied scratch directory remains operator-owned. Do not delete it during cleanup.

For a read-only attached project, commands can return text through the tool
result. For new files the host can use a separate managed task. Staging
selected inputs, automated export, retention scheduling and task resumption
after restart remain future work.

The operator provides and monitors the storage root. Failure to allocate
storage fails the bind. Guest write errors remain visible to the command.
No disk quota or automatic retention policy is enforced. The trusted host
keeps the path returned by `CloseTask` or `CancelTask` for explicit owner
cleanup. A failed cleanup blocks new admission and withholds the path.

## 3C.2 — Enforce the access granted to each request

Keep the workspace source separate from the request's access mode.
An authorized command can run with reduced access even on a writable project.

| Requested access | What the Guest can do |
| --- | --- |
| `none` | No access to task files. The existing private, temporary `/workspace` may still be writable. Its contents never enter the task directory. |
| `read_only` | Read task files through `/workspace`. Writes, creates, renames and removals must fail. |
| `read_write` | Read and change task files within the approved workspace. Other restrictions remain in force. |

1. **Tool Gateway.** Validate the binding and the full 3B command tuple. Snapshot the request. Resolve an omitted mode from trusted defaults bounded by the matching rule and host configuration. When a rule grants only command execution, the implicit workspace mode is `none`. Reject unknown capabilities and access modes.
2. **Static authorization.** The effective ceiling is the lowest of the operator, matched rule and task binding maxima. Omitted policy or rule maxima grant `none`. Use the order `none < read_only < read_write`. Preserve an explicitly requested lower mode. Deny an explicit request above the ceiling before creating a Workload.
3. **WorkloadSpec.** Carry the authorized access as a platform-neutral constraint. Resolve the workspace identity through trusted task state. The Agent cannot supply mount flags, host paths or an authorization result.
4. **Runtime.** Validate the same mapping during policy checks and launch. Build a fresh mount list for each Workload. Never mutate the Runtime's shared sandbox configuration. Verify the effective mount before Guest execution. Reject unsafe overlap with other writable mappings, including scratch. Fail closed if a required source is missing, replaced or cannot be mounted with the approved mode.
5. **Audit.** Correlate task, request, subject, policy version, logical workspace ID, source, requested mode, granted mode and enforcement outcome. Record a Workload ID only when allocated. Distinguish denial from an allowed command whose attempted write failed. Omit host paths, file contents and secrets.

Read-only access prevents that Workload from writing. Other authorized
writers can still change the files it sees. The Gateway need not predict
file operations by parsing shell code.

## 3C.3 — Attached projects and directory identity

`AttachTask` sets a binding maximum of `read_only` unless the trusted host
explicitly selects a different limit. Even with a `read_write` binding and
policy, writes to an attached project require an explicit write request.
Changing the maximum during an active task fails. Managed storage and
attached projects must have disjoint paths.

The Runtime holds an open directory descriptor for the task. It checks the
directory at request validation and compares the descriptor sent to the
Launcher with that original directory. The Launcher rechecks it before
mounting. Replacing a path between requests or during preparation prevents
the new source from reaching the Guest.

## 3C.4 — Acceptance tests

Use a disposable workspace and a small test program. Verify file contents
from the host as well as the Guest result. Record the revision, host setup,
test selector and observed result. A skipped host test leaves the item open.

- [x] **Continuity.** Task A starts empty. Workload 1 writes a marker and exits. Workload 2 has a different ID and reads the marker. Closing A leaves it retrievable by the owner. Task B cannot see it.
- [x] **No access.** A `none` request cannot read the marker. A temporary file created in its private workspace never appears in A's workspace.
- [x] **Read-only enforcement.** Run an allowed command that attempts create, overwrite, rename and unlink. All writes fail. The host sees the original bytes and directory entries. A separate scratch write succeeds.
- [x] **Writable control.** Run the same program with an explicit write grant and a writable host mapping. The host observes the expected changes and the next Workload reads them.
- [x] **Denial.** An excessive access request, unknown capability or invalid binding creates zero Workloads. A missing or replaced mount source prevents Guest startup. No weaker fallback occurs.
- [x] **Concurrency.** Concurrent task opens create one workspace. A read-only and a writable Workload on the same task retain their own modes. Parallel tasks cannot modify each other's managed files.
- [x] **Close and cleanup.** Cancellation stops new admission. Stale bindings fail. Partial output survives. No live mounts, rootfs or cgroups remain after successful cleanup. Attached directories are never removed.
- [x] **Regression.** Verify default socket restrictions, restricted execution, 3B command matching and redacted audit correlation. Record the exact network behavior tested.

## Host verification

On 2026-12-19 UTC the 3C working tree based on `d8fea98` passed the four
selected integration tests on Ubuntu 26.04.1 LTS, Linux `7.0.0-34-generic`
amd64, Go 1.26.8 and cgroup v2. The host used the existing installed v3
Launcher and Bootstrap, both checked against the files in `bin/` by the test
script. The installed AppArmor profile matched the repository copy. This
change updates the Runtime side of session preparation and keeps the
Launcher protocol and installed protections unchanged.

```sh
go build ./...
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
go test -race -shuffle=on ./internal/toolgateway -run '^TestWorkspace' -count=20
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh \
  -run '^(TestSandboxRestrictedIntentIntegration|TestSandboxWorkspaceIntegration|TestGatewaySandboxIntegration|TestGatewayWorkspaceIntegration)$' -timeout=120s
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh \
  -run '^TestSandboxExecutionIntegration$' -timeout=120s
```

- [Gateway host tests](../internal/toolgateway/workspace_integration_test.go)
  used a disposable Go Guest and compared the resulting files on the host.
  The same authorized command returned four `EROFS` errors in a read-only
  Workload and made all four changes with a write grant. Cancellation removed
  the concurrent writer's cgroup and preserved its output. Replacing a project
  between requests prevented Guest startup. Each probe observed
  `socket(AF_INET, SOCK_STREAM, 0)` returning `EPERM`. The host network
  namespace remains shared. This test covers socket creation only.
- [Runtime host tests](../internal/runtime/sandbox_integration_test.go)
  verified that the exact cgroup and rootfs for each mode disappeared.
  The restricted Guest reported five zero capability sets, `NoNewPrivs=1`,
  `Seccomp=2` and `agentguard-launcher//workload (enforce)`. The static
  [3B regression](../internal/toolgateway/integration_test.go) also passed.
  A separate `TestSandboxExecutionIntegration` run verified legacy Runtime
  execution with a fixed read-only workspace and host scratch mapping.
- The build, vet, unit and race commands above passed. The
  [Gateway tests](../internal/toolgateway/workspace_test.go) cover close and
  cancellation during admission, failed cleanup, permission limits and
  rollback ownership. The [Runtime tests](../internal/runtime/workspace_test.go)
  cover source replacement after admission and the launch frame size with
  a real workspace mapping.

## Handoff

[Phase 3D](ROADMAP.md#phase-3d--task-scoped-shell-execution) builds on the
managed workspace and per-request access checks. A separate operator rule
will enable dynamic scripts for a bound task. Exact rules keep their
current semantics. Every request still receives `ALLOW` or `DENY`.

Task budgets and offline tools (3E) precede the Pi adapter (3F) and a real
Agent repair task (3G). The unified Policy Engine still follows acceptance
of all three Gateway MVPs.
