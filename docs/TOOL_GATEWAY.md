# Tool Gateway static authorization (3B)

The trusted Agent Runtime constructs an in-process Gateway from
`internal/toolgateway` and calls `Execute`. Only the operator CLI
(`agentguard run`) exposes `--unsafe-direct`. The Gateway always requires a
restricted sandbox.

## Boundary and current scope

One gateway binds an immutable static policy to one preconfigured Sandbox
Runtime. The host integration is trusted to verify caller/task identity and load
rules from operator-owned configuration, outside an agent-writable workspace.
`BindTask(subjectID, taskID)` creates an opaque in-process binding after that
verification. Do not expose `BindTask`, `New`, policy configuration or Runtime
configuration as Agent tools. A task ID by itself grants no permission.
`New` rejects rules assigning the same task to different subjects. A configured
task ID is reserved for its owner even before the first binding. The Gateway
rejects reassignment, a zero binding and another gateway's binding. Task IDs
must be unique for the lifetime of a Gateway.

`ToolRequest` contains a command, arguments, guest working directory, explicit
environment, requested capabilities and an optional activity label. It cannot
set subject/task/request/Workload IDs, policy, approval, profiles, mounts, security
mode or host execution flags. A future transport must reject unknown input
fields and keep binding establishment separate from request decoding.

The only supported capability is `command.execute`. Every allowed command runs
with the same trusted Runtime files and mounts, **including any writable
workspace**. A rule's `Resource` names that exposure for audit. It cannot alter
the mounts. Use a read-only host mapping for read-only access. Requests for
additional capabilities are denied. See the [Linux sandbox boundary](THREAT_MODEL.md#linux-sandbox-implementation-boundary)
for the current socket restrictions and shared network namespace.

## Static decision and execution

At construction, `New` validates a snapshot of the whole policy against the
configured Runtime. A missing sandbox, a rule exceeding the effective timeout,
memory, task or CPU limits, or an unmapped executable rejects the entire
configuration. The 64 KiB launch frame limit applies after JSON escaping,
including the generated Workload ID and the longest temporary rootfs path
under the configured base. This check creates no Workloads and does not probe
free resources. Runtime checks the actual launch configuration and current
capacity at execution.

1. Validate the trusted binding and snapshot the request. Require a clean
   absolute guest executable and working directory, valid bounded arguments and
   environment, unique environment keys and exactly the supported capability.
   Environment order is normalized. Argument order and all values are preserved.
   There is no host filesystem lookup, shell expansion or environment inheritance.
2. Match the whole executable/arguments/cwd/environment tuple and exact
   subject/task against a static rule. There are no wildcard or executable-only
   grants. A matching shell command authorizes that exact shell program text,
   not arbitrary arguments. Activity labels have no authority.
3. Without a match, return `DENY`. 3B has no review channel. Denial leaves
   the Workload ID unset and skips Workload creation and Runtime invocation.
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
with truncation flags.

`Evaluate(binding, request)` is an offline preview with no audit, Workload or
Runtime side effects. It is not an authorization token. `Execute` rechecks a new
snapshot, so a caller cannot approve one request and submit a changed one.
Rules and request slices are copied. The integration must not concurrently
modify input slices while a call is copying them.

## Host integration sketch

Given an existing `*runtime.Runtime` named `rt`, created by the trusted host with
fixed sandbox files/mounts and the same audit sink:

```go
policy := toolgateway.StaticPolicy{
    ID: "local-tools", Version: "1",
    Rules: []toolgateway.Rule{{
        SubjectID: "agent-1", TaskID: "task-1", Resource: "fixed-sandbox",
        Command: toolgateway.Command{
            Executable: "/bin/sh", Args: []string{"-c", "printf approved"},
            WorkingDir: "/", // no host environment inherited
        },
        Limits: toolgateway.Limits{
            Timeout: time.Second,
            Resources: workload.ResourceSpec{
                MemoryBytes: 128 << 20, MaxTasks: 128, CPUMilliCores: 500,
            },
        },
    }},
}
gateway, err := toolgateway.New(rt, policy, sink)
// Handle err before proceeding. Only trusted ingress calls BindTask.
binding, err := gateway.BindTask("agent-1", "task-1")
// Handle err before accepting requests on this binding.
result := gateway.Execute(ctx, binding, toolgateway.ToolRequest{
    Command: policy.Rules[0].Command,
    Capabilities: []toolgateway.Capability{toolgateway.CommandExecution},
})
```

The host supplies a non-nil audit sink. The Gateway and Runtime constructors
reject typed nil sinks, including a nil `audit.SinkFunc`. A sink shared by
concurrent requests must be safe for concurrent calls. The existing sink
interface has no durable-write acknowledgment.

## Audit

Tool decision/completion records include `time`, `type`, `gateway`, trusted
request/task/subject IDs when resolved, action, safe logical resource, policy
ID/version, decision, bounded reason and outcome. Unresolved identity fields
are omitted, never fabricated. Every call gets a fresh request ID. Denials omit
`workload_id`. Use the same sink for Runtime and Gateway to join startup,
exit and cleanup events through `workload_id`.

`tool_decision` records the authorization reason. `tool_execution` links the
request to the Workload at the handoff to Runtime. Only `workload_started`
confirms Guest startup. `tool_completed` records the final outcome and reason,
with bounded cleanup flags on cleanup failure. Gateway events omit command
text, arguments, environment values, activity labels, stdout/stderr and raw
error messages. Trusted identifiers and resource names must be safe to log.

## Evidence and limits

On 2026-12-18 both host tests passed on Ubuntu 26.04.1 LTS, Linux
`7.0.0-34-generic` (amd64), with Go 1.26.8, cgroup v2 and the repository
AppArmor profile. The installed Launcher and Bootstrap matched the local
builds. The [Runtime test](../internal/runtime/sandbox_integration_test.go)
observed the `restricted` Guest running under `agentguard-launcher//workload (enforce)`.
The [Gateway test](../internal/toolgateway/integration_test.go) rejected
an over-limit policy before admission, denied a changed argument with no
Workload and ran the approved shell command twice with separate lifecycles.
These results cover the fixed shell profile and static authorization.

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
  -run '^(TestSandboxRestrictedIntentIntegration|TestGatewaySandboxIntegration)$'
```

The [integration script](../scripts/test-integration.sh) checks that the
installed Launcher and Bootstrap match the local builds. The Gateway test
executes `printf approved`, checks that denial emits no Runtime events, and
verifies each Workload's startup, cleanup and terminal state. The Runtime
test checks the exact rootfs and cgroup paths for its own Workload. Both use
the AppArmor profile's default rootfs location directly under `/tmp`.
Ordinary test runs without both integration variables skip the host tests.
Providing only one variable fails. Skips do not establish sandbox acceptance.

Per-request workspace permissions, trusted review, temporary grants and the
unified Policy Engine remain future work.
