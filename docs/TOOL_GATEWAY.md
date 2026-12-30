# Tool Gateway authorization, task workspaces and shell execution

The [native agent](NATIVE_AGENT.md) calls the Tool Gateway in process.
Only the host chooses the workspace, shell profile, network policy,
deadline and optional call limit.

The trusted Agent Runtime constructs an in-process Gateway from
`internal/toolgateway` and calls `Execute` or `ExecuteShell`. Only the operator CLI
(`agentguard run`) exposes `--unsafe-direct`. The Gateway always requires a
restricted sandbox.

## Boundary and current scope

One gateway binds an immutable static policy to one preconfigured Sandbox
Runtime. The host integration is trusted to verify caller/task identity and load
rules from operator-owned configuration, outside an agent-writable workspace.
After verification the host calls `BindTask`, `AttachTask` or `BindShellTask` to obtain an
opaque in-process binding. Keep all task management, policy, storage and
Runtime configuration APIs private to the host. A task ID by itself grants no permission.
`New` rejects rules assigning the same task to different subjects. A configured
task ID is reserved for its owner even before the first binding. The Gateway
rejects reassignment, a zero binding and another gateway's binding. Task IDs
must be unique for the lifetime of a Gateway.

`ToolRequest` contains a command, arguments, guest working directory, explicit
environment, requested capabilities, optional `workspace_access` and an
optional activity label. It cannot set subject/task/request/Workload IDs,
policy, decisions, profiles, mounts, security mode or host execution flags.
For native tasks the [Model Gateway](MODEL_GATEWAY.md#dispatch-and-streaming)
validates proposed shell arguments. The [agent loop](../internal/agent/loop.go)
passes the script, access request and timeout to the existing task binding.

The only supported capability is `command.execute`. A rule's `Resource`
provides a safe logical label for audit. The agent can request a level of
file access but cannot specify the workspace identity or host path.

## Task ownership and storage

- **Managed tasks** use `BindTask(subjectID, taskID)` for exact rules or
  [`BindShellTask`](#task-scoped-shell) for shell rules. Configure
  `StaticPolicy.WorkspaceRoot` with an existing clean absolute directory owned
  by the effective host user. Use mode `0700` under an operator-controlled
  parent. Group or other write access, symlinks and `/` are rejected. Each
  task gets a new private directory, with a name independent of its audit ID.
- **Attached tasks** use `AttachTask(subjectID, taskID, projectPath, maxAccess)`.
  Select a trusted existing directory outside the storage tree. Paths that
  overlap the managed root, symlinks and missing projects are rejected. Passing `""` sets the
  binding maximum to `read_only`. A writable attachment needs an explicit
  `workload.WorkspaceReadWrite` from the host.
- Concurrent opens of an active exact-mode task reuse its binding. A change of
  owner, source, directory identity or binding maximum fails. Use a fresh task
  ID after close. The Gateway retains the reservation for its lifetime.
- Call `CloseTask(binding)` to stop admission and drain admitted requests, or
  `CancelTask(binding)` to also cancel them. Both wait for execution and
  cleanup, including requests between authorization and Workload creation.
  Call one terminal operation per task from outside the execution callbacks.
- On success, store `TaskOutput.Path` privately for the verified owner of a
  managed task. The owner can inspect the retained files and explicitly
  remove that directory when done. An attached project stays in place and
  returns an empty path. Cancellation or an unsuccessful allowed request
  marks `Partial`. A cleanup failure seals admission and cancels other
  active commands on that task before the completion event. Close still
  releases the binding and reports an error with no output path if cleanup
  or managed directory identity cannot be confirmed.

The Runtime holds an open directory descriptor for the task. It checks
the directory at request validation and compares the descriptor sent to
the Launcher with the original directory. The Launcher checks it again
before mounting. A replacement directory cannot take over the binding.
If attachment fails, the Gateway rejects the task without substituting
an empty directory. Directory identity checks do not freeze file contents.

**Workspace configuration.** Set the storage root before using `BindTask`.
Leaving it empty supports attached tasks only. Set both policy and rule
`MaxWorkspaceAccess` to permit file access. A zero maximum grants `none`.
Gateway runs keep the approved executable and library files and discard all
fixed directory mounts. Scratch is the existing private `/tmp` in each
sandbox. The standalone CLI retains its own workspace and scratch mappings.

## Per-request access

The effective maximum is the lowest of the operator, rule and binding
limits in the order `none < read_only < read_write`. An omitted mode
uses that maximum for managed tasks. Attached tasks also cap the default at
`read_only`, even when writable. An explicit lower mode is preserved.
An excessive mode, unknown mode or extra capability yields `DENY` before
Workload creation. `Evaluate` and `Execute` report the grant as `granted_access`.

| Grant | Guest view of `/workspace` |
| --- | --- |
| `none` | Empty private writable tmpfs, discarded at exit |
| `read_only` | Task directory mounted read-only. Concurrent writers may change its contents. |
| `read_write` | Changes persist in the bound directory, including direct edits to a writable attachment. |

See the [Linux sandbox boundary](THREAT_MODEL.md#linux-sandbox-implementation-boundary).

## Static decision and execution

At construction, `New` validates a snapshot of the whole policy against the
configured Runtime. A missing sandbox, a rule exceeding the effective timeout,
memory, task or CPU limits, or an unmapped executable rejects the entire
configuration. The 64 KiB launch frame limit applies after JSON escaping,
including the generated Workload ID and the longest temporary rootfs path
under the configured base. Opening the task repeats preflight with the real
directory and every permitted mode. Neither check allocates a Workload.
Runtime verifies the pinned directory and current capacity again on launch.

1. Validate the trusted binding and snapshot the request. Require a clean
   absolute guest executable and working directory, valid bounded arguments and
   environment, unique environment keys and exactly the supported capability.
   Environment order is normalized. Argument order and all values are preserved.
   There is no host filesystem lookup, shell expansion or environment inheritance.
2. Match the whole executable/arguments/cwd/environment tuple and exact
   subject/task against a static rule. There are no wildcard or executable-only
   grants. A matching shell command authorizes that exact shell program text,
   not arbitrary arguments. Activity labels have no authority.
3. Without a matching grant, return `DENY`. Denial leaves the Workload ID
   unset and skips Workload creation and Runtime invocation.
4. Only `ALLOW` reaches the internal builder. It uses the same validated snapshot
   and trusted rule's timeout/resource limits, and always sets
   `Security.Isolation = restricted`. A canceled or expired context detected
   before creation returns `not_started` with no Workload. Runtime handles later
   cancellation and cleanup. Setup failure never triggers a direct host retry.
5. Return the authorization in `decision` and `decision_reason`. The final
   `outcome` distinguishes success, nonzero guest exit, Runtime failure,
   timeout, cancellation and cleanup failure. The final `reason` reports a
   denial, a pre-execution error or a known Runtime code, falling back to the
   outcome code. Guest signal exits use `128 + signal`. The outer launcher's
   signal is recorded separately in `execution.launcher_signal`.

For example, if startup times out and cleanup fails, the result retains
`decision_reason=static_rule`, `outcome=cleanup_failed` and
`reason=startup_timeout`. The execution record preserves the bounded
`runtime_reason` and independent `timed_out`, `canceled`, `cleanup_failed`
and `resources_retained` flags. The caller also receives stdout and stderr
with truncation flags. Literal workspace paths and their mount-listing escape
form are replaced with `/workspace`. Treat Guest output as untrusted data.
This convenience filter cannot conceal arbitrary encoded content.

`Evaluate(binding, request)` is an offline preview with no audit, Workload or
Runtime side effects. It is not an authorization token. `Execute` rechecks a new
snapshot, so a changed request cannot reuse a previous decision.
Rules and request slices are copied. The integration must not concurrently
modify input slices while a call is copying them.

## Host integration sketch

With a configured restricted Runtime `rt`, trusted shell files, an existing
private `storageRoot` and the same audit sink, a host can run the following
sequence. The first exact command writes a file. The second reads it in a
fresh sandbox.

```go
func runExample(ctx context.Context, rt *runtime.Runtime, sink audit.Sink, storageRoot string) (toolgateway.TaskOutput, error) {
    rule := func(script string, maxAccess workload.WorkspaceAccess) toolgateway.Rule {
        return toolgateway.Rule{
            SubjectID: "agent-1", TaskID: "task-1", Resource: "project",
            MaxWorkspaceAccess: maxAccess,
            Command: toolgateway.Command{
                Executable: "/bin/sh", Args: []string{"-c", script}, WorkingDir: "/workspace",
            },
            Limits: toolgateway.Limits{
                Timeout: 5 * time.Second,
                Resources: workload.ResourceSpec{
                    MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500,
                },
            },
        }
    }
    policy := toolgateway.StaticPolicy{
        ID: "local-tools", Version: "2",
        WorkspaceRoot: storageRoot, MaxWorkspaceAccess: workload.WorkspaceReadWrite,
        Rules: []toolgateway.Rule{
            rule(`printf 'package main\n' > main.go`, workload.WorkspaceReadWrite),
            rule(`read -r line < main.go && printf '%s\n' "$line"`, workload.WorkspaceReadOnly),
        },
    }
    g, err := toolgateway.New(rt, policy, sink)
    if err != nil {
        return toolgateway.TaskOutput{}, err
    }
    b, err := g.BindTask("agent-1", "task-1")
    if err != nil {
        return toolgateway.TaskOutput{}, err
    }
    for _, r := range policy.Rules {
        result := g.Execute(ctx, b, toolgateway.ToolRequest{
            Command: r.Command,
            Capabilities: []toolgateway.Capability{toolgateway.CommandExecution},
            WorkspaceAccess: r.MaxWorkspaceAccess,
        })
        if result.Outcome != toolgateway.Succeeded {
            partial, closeErr := g.CancelTask(b)
            return partial, errors.Join(fmt.Errorf("command failed: %s", result.Reason), closeErr)
        }
    }
    return g.CloseTask(b)
}
```

The host supplies a non-nil audit sink. The Gateway and Runtime constructors
reject typed nil sinks, including a nil `audit.SinkFunc`. A sink shared by
concurrent requests must be safe for concurrent calls. Runtime calls
`Record` from lifecycle hooks, so a custom implementation must return
promptly even when its log destination stalls. The sink interface has
no durable-write acknowledgment.

The [native task](../internal/task/audit.go) shares one [bounded stream](../internal/audit/stream.go)
across the Runtime and Gateways. Its single writer removes free-form `detail`
and preserves event order. Call `Flush` outside execution hooks. Stop
producers before calling `Close`. A stalled write cancels the task. If
the host cannot confirm audit delivery, it withholds the patch.

## Audit

Tool decision/completion records include `time`, `type`, `gateway`, trusted
request/task/subject IDs when resolved, action, safe logical resource, policy
ID/version, decision, bounded reason and outcome. Unresolved identity fields
are omitted, never fabricated. Every call gets a fresh request ID. Denials omit
`workload_id`. Use the same sink for Runtime and Gateway to join startup,
exit and cleanup events through `workload_id`. The Gateway records the logical
`workspace_id`, `workspace_source`, `requested_access` and `granted_access`.
Omission and malformed access are logged as `default` and `invalid`. Denials
carry no grant. An allowed read-only command can still exit nonzero with
`command_failed`. The Gateway does not infer file operations from shell text.

`tool_decision` records the authorization reason. `tool_execution` links the
request to the Workload at the handoff to Runtime. Only `workload_started`
confirms Guest startup. `tool_completed` records the final outcome and reason,
including `cleanup_failed` and `resources_retained` when true. Gateway events omit command
text, arguments, environment values, activity labels, stdout/stderr and raw
error messages. Trusted identifiers and resource names must be safe to log.

## Testing the gateway

The [workspace tests](../internal/toolgateway/workspace_integration_test.go)
check file persistence, isolation between tasks, concurrent access modes,
directory replacement, cancellation and cleanup. The
[Runtime](../internal/runtime/sandbox_integration_test.go) and
[Gateway](../internal/toolgateway/integration_test.go) integration tests
check the restricted launch path and admission decisions.

Tests exercise the public binding/evaluation/execution entry points with fake
execution dependencies, and exercise the real Runtime's restricted-mode
rejection without a sandbox. They check exact constraints, mutation isolation,
identity conflicts, deny/no-allocation, independent request IDs, validation,
result categories, cancellation and audit redaction.

```sh
go test ./internal/toolgateway ./internal/runtime ./internal/audit
go test -race ./internal/toolgateway ./internal/runtime ./internal/audit

# After completing the sandbox setup in the README
systemd-run --user --scope -p Delegate=yes -- sh scripts/test-integration.sh \
  -run '^(TestSandboxRestrictedIntentIntegration|TestSandboxWorkspaceIntegration|TestGatewaySandboxIntegration|TestGatewayWorkspaceIntegration)$' -timeout=120s
```

The [integration script](../scripts/test-integration.sh) checks that the
installed Launcher and Bootstrap match the local builds. The Gateway test
executes `printf approved`, checks that denial emits no Runtime events, and
verifies each Workload's startup, cleanup and terminal state. The Runtime
test checks the exact rootfs and cgroup paths for its own Workload. Both use
the AppArmor profile's default rootfs location directly under `/tmp`.
Ordinary test runs without both integration variables skip the host tests.
Providing only one variable fails. Skips do not establish sandbox acceptance.

## Native profile binding

The native host supplies a managed copy of the admitted snapshot. The
profile fixes `/workspace`, the shell and per-Workload ceilings. The Runtime
fits the Go memory limit to live headroom at each launch. The host can
lower the binding to read-only for verification.
The Go rule requires both a qualified toolchain and a separate private
cache filesystem. Its script limit accounts for the profile environment,
including the Runtime-selected `GOMAXPROCS`. It denies `workspace_access=none`.
The Shell profile can grant an empty, temporary workspace for that access
mode.

With [controlled networking](NETWORK_GATEWAY.md) the Runtime checks that
all policy rules belong to the same Task and subject as its Network Gateway.
The trusted launch path supplies the proxy settings and assigned socket.
The agent cannot replace either binding. A model tool request carries a provider
call ID in conversation history. The local audit links the proposing
model request to a fresh tool request ID. Only admission can allocate a
Workload ID.

The native host distinguishes a command that failed during a repair
from an unanswered run. It retains prior failures in the private report.
A candidate at turn exhaustion has `partial=true`. Every candidate
requires independent review, even when the final command succeeded.

## Task-scoped shell

The trusted host selects this mode with a [`ShellRule`](../internal/toolgateway/shell.go)
and `BindShellTask`. It supplies selected file contents and the task's
access ceiling in `ShellTaskOptions`. The task must be managed. The Gateway
rejects duplicate shell grants, mixing shell and exact rules for a task,
and attempts to rebind the task. An exact miss always ends in denial.

A shell request supplies bounded script text, an optional workspace
mode and an optional timeout. The Gateway constructs `/bin/sh -c` in
`/workspace` with the profile's host-controlled environment. The 16 KiB request
limit includes the fixed command fields. With `PATH=/bin` and `LC_ALL=C`,
the base shell profile leaves `MaxShellScriptBytes` (16,344) for the
UTF-8 script. `ShellRule.ScriptLimit()` accounts for additional environment
entries. The Gateway checks the limits and actual launch
frame for each new script before creating a Workload. A denied request
returns a reason immediately. Later calls use the same task limits.

### Shell task limits

The trusted host binds the limits once. By default the Gateway meters
calls without imposing a task deadline or call cap. The host can enable
either budget independently. These rules apply to managed shell tasks.

- **Command timeout.** Use the host default (initially `10m`) when the Agent
  omits a duration. The ceiling defaults to `1h`. Only the host can change
  it, up to `24h`. Require a positive default within the configured ceiling.
  Reject nonpositive requests or requests above the effective ceiling
  before allocation. After a timeout and successful cleanup the Agent may
  try again if the task is still open and has budget remaining.
- **Deadline.** If set, the same absolute deadline covers all calls and
  idle time between them. At expiry, close admission and cancel active
  work even if its own timeout is later. Cleanup retains its independent
  time bound.
- **Calls.** Meter each bound execution attempt, including denials and
  retries. A configured cap counts admitted calls. Reserve one allowance
  atomically with the execution slot before allocation. A failed launch
  or a nonzero exit still consumes that allowance. Denials consume none.
  An offline `EvaluateShell` preview never reserves a slot or spends budget.
- **Concurrency.** Keep one active Workload per shell task through cleanup.
  Deny a concurrent submission while the slot is busy. Once the final
  allowance is spent, deny further submissions without interrupting the
  admitted call. Failed cleanup prevents further admission.

Return distinct reasons for a busy task, an exhausted budget and a policy
denial. Every denial creates zero Workloads. Explicit cancellation remains
available with or without a task budget.

The host supplies a private, size- and inode-limited tmpfs or trusted FUSE
filesystem. The Gateway checks the pin and total capacity before staging,
admission and output handoff. A failed command marks the task output
`Partial` even when a later call succeeds. Unconfirmed cleanup blocks
further calls and withholds the workspace path. See the [scripted task](NATIVE_AGENT.md#try-a-task-without-a-model)
for an example with multiple Workloads.
