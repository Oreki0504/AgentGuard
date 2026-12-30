# Model Gateway

The [native agent](NATIVE_AGENT.md) binds one provider endpoint, credential
and model to a task. Only the host contacts the provider. A task with
Workload networking disabled can still send the goal, conversation history
and tool output to that provider. Use [script mode](NATIVE_AGENT.md#try-a-task-without-a-model)
for an offline run.

## Model access

Use an endpoint and account approved for the selected data. Supply keys
to the host through your secret manager or environment. Do not put keys
in flags, source files, goals, command bodies or test evidence.

| Host selection | Credential | Responses route |
| --- | --- | --- |
| `--auth api-key` (default) | `OPENAI_API_KEY` | `https://api.openai.com/v1/responses` |
| `--auth api-key --endpoint URL` for a custom service | `AGENTGUARD_API_KEY` | The exact HTTPS Responses URL |
| `--auth chatgpt` | Local ChatGPT grant | Only the official OpenAI Responses URL |

Plain HTTP is limited to literal loopback addresses for local tests.
The host ignores environment HTTP proxies for these requests. There is
no automatic endpoint, account or billing fallback. The selected model
must support the Responses API, streaming and the declared shell tool.

## Sign in with ChatGPT

For ChatGPT, use `bin/agentguard login`. The default flow uses
`/usr/bin/xdg-open`. Use `bin/agentguard login --manual` on a local
terminal to open the printed link yourself. Complete the browser flow
on the same host as the loopback listener. The flow uses an AgentGuard
registration, PKCE, state, a nonce, identity validation and a separate
grant for plan usage. An eligible account and consent are required.

The store is `$XDG_CONFIG_HOME/agentguard/credentials/chatgpt.json`,
normally `~/.config/agentguard/credentials/chatgpt.json`. The final
directory must be private (0700) and the file owner-only (0600).
Keep it outside the project, toolchain and results. The `run` command
also rejects workspace and scratch mounts that overlap the credential
directory, including read-only mounts. One login generation
and account are bound per task. Refresh is serialized across processes.
Grant changes are committed by atomic replacement. If issuer keys are
temporarily unavailable after rotation, the private store keeps the new
grant pending. The next request must verify it against the bound account
before use. Logout also revokes a pending refresh token. A normal task exit,
including a failed trial, leaves the login available to the next CLI
process. Run `login` again only if a new authorization is needed.

After signing in, run `bin/agentguard models --auth chatgpt` to read the
official [account catalog](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference).
The JSON array contains the visible models in service order, with only
`display_name` and `slug`. Choose a supported slug for `--model`. This
explicit host command sends no project data. A task never consults the
catalog or switches models on its own.

To disconnect, run `bin/agentguard logout`. This revokes the renewable
session and clears local access. The registration remains available for
the same account. If revocation fails, follow the diagnostic and disconnect
AgentGuard in ChatGPT settings. See OpenAI's [registration
guide](https://developers.openai.com/siwc/token-sharing-open-source/sign-in),
[session rules](https://developers.openai.com/siwc/token-sharing-open-source/profiles-and-sessions)
and [preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations).

### Troubleshoot a blocked sign-in

If the browser shows `3p_delegated_access_policy_denied`, stop the
attempt. The provider can refuse delegated access without sending
anything back to the loopback listener. Press Ctrl-C in the waiting
terminal or let the five-minute sign-in window expire. A timeout by
itself does not identify the cause.

Check the intended account and workspace. Identity sign-in and
[permission to use a ChatGPT plan](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites)
are separate. AgentGuard does not request access to connected apps.

If the browser specifically mentions open-source software, ask a global
administrator to check **External access → All open-source software
(OSS) → Use ChatGPT plan** at the organization level in the
[Admin Console](https://admin.openai.com/). A workspace default of
**Allowed** cannot override an organization restriction. Check any
application-specific rules and plan eligibility too. Review the scope
before making changes. A category-wide approval can affect other clients.
See the [organization controls](https://help.openai.com/en/articles/12289294-managing-your-tenant-in-admin-console).

If the effective permissions appear to allow access, give the error code
and request ID privately to [OpenAI support](https://help.openai.com/).
Never send a callback URL, token or credential file. Retry only after
clarifying the access decision.

If the consent step succeeded but the browser cannot connect to
`127.0.0.1`, check that the browser can reach the listener on the
development host. For a remote development session, forward just the
assigned port to the same loopback port on the browser machine. Close
the forwarding rule after sign-in. Do not expose the listener publicly.

## Dispatch and streaming

The host counts a turn when it dispatches a request. A refusal before
dispatch consumes no turns. A provider error consumes one. See
[limits and cancellation](NATIVE_AGENT.md#limits-and-cancellation) for
the task deadline, byte limits, usage meter and last-turn behavior.

Each request sends the required in-memory conversation with `stream=true`
and `store=false`. For ChatGPT the shell function is namespaced. The gateway
buffers streamed arguments until `response.completed`. The completed output
must agree with reported item indices, types, IDs and completed messages.
Wire fields require their exact spelling. An empty final answer, conflicting
IDs, multiple tool proposals, malformed input or a broken stream terminate the
task without executing a partial response. No automatic model retry is made.

Every shell proposal must include `script`, `workspace_access` and `timeout_s`.
An explicit `null` for access or timeout selects the host default. Omitting
either field rejects the proposal before the Tool Gateway can run it.

API key routes require `text/event-stream`. On the pinned ChatGPT route,
the host also accepts a missing media type or a generic `text/plain`,
`application/octet-stream` or `application/json` label if the **body**
is a valid SSE stream. This path checks every field name. Informational
`response.metadata` events carry no tool authority and never replace
the completed response or its usage counts. A JSON document,
an error page or a completed event without SSE framing cannot start a tool.

For a failed stream, inspect the local report's `reason`. For example,
`stream_incomplete` means the stream ended before a completed response.
`conflicting_response_id` means events identified different responses.
`unsupported_stream_event` means the gateway could not classify an event.
These codes omit provider text. The turn still counts and an absent usage
report leaves the cost unknown.

## Tool handoff and audit

A complete tool proposal goes through the [Tool Gateway](TOOL_GATEWAY.md#task-scoped-shell).
The host assigns a local tool request ID. The `model_tool_link` event in
[`audit.jsonl`](NATIVE_AGENT.md#inspect-the-result) links it to the model
request ID. Match the tool request ID to `tool_decision` to see whether
the gateway allowed the script. A `tool_execution` event identifies the
Workload when the gateway hands off to the Runtime. Provider call IDs
stay in the conversation.

## Local checks

Run the credential, protocol and agent tests from the repository root.
These tests use local fixtures and need permission to listen on loopback.
They require no provider account.

```sh
go test ./internal/credential ./internal/modelgateway ./internal/agent
```

To use a real provider, follow [Run an autonomous task](NATIVE_AGENT.md#run-an-autonomous-task).
