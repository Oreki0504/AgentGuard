// Trusted host entrypoint. Only the operator chooses the model and Gateway argv.
import { spawn } from "node:child_process";
import { writeSync } from "node:fs";
import { isAbsolute } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { pathToFileURL } from "node:url";
import { Agent } from "@earendil-works/pi-agent-core";
import { builtinModels } from "@earendil-works/pi-ai/providers/all";
import { createAssistantMessageEventStream } from "@earendil-works/pi-ai";
import { compile, int, obj, oneOf, opt, str } from "@earendil-works/pi-schema";

const accessModes = ["none", "read_only", "read_write"];
const historyBytes = 1024 * 1024;
const finalReplyTimeoutMs = 2000;
const encode = frame => JSON.stringify(frame) + "\n";

class SessionError extends Error {}

function shellConfig(ready) {
  const { op, workspace_access: mode, default_timeout_s: timeout,
    max_timeout_s: maximum, max_script_bytes: bytes } = ready ?? {};
  if (op !== "ready" || !accessModes.includes(mode) || !Number.isFinite(timeout) ||
      !Number.isFinite(maximum) || timeout <= 0 || timeout > maximum || maximum > 86400 ||
      !Number.isInteger(bytes) || bytes < 1 || bytes > 16344) {
    throw new SessionError("gateway_not_ready");
  }
  const parameters = obj({
    script: str({ minLength: 1, maxLength: bytes }),
    workspace_access: opt(oneOf(accessModes)),
    // The wire format is fixed. Go decides and audits policy denials.
    timeout_s: opt(int({ minimum: 1, maximum: 86400 })),
  });
  const schema = compile(parameters);
  const description = "Offline /bin/sh in /workspace. Fresh shell and /tmp each call. " +
    "read_write persists edits, read_only reads task files, none uses an empty temporary workspace. " +
    `Default and maximum access: ${mode}. Script limit: ${bytes} UTF-8 bytes. ` +
    `Timeout: ${timeout}s by default, maximum ${maximum}s.` +
    (maximum < 1 ? " Omit timeout_s." : "");
  return {
    description, parameters,
    // Reject invalid types before Pi's optional argument coercion.
    valid: args => schema.check(args) && args.script.isWellFormed() &&
      !args.script.includes("\0") && Buffer.byteLength(args.script) <= bytes,
  };
}

function gatewayEnv() {
  const env = { PATH: "/usr/sbin:/usr/bin:/sbin:/bin" };
  for (const name of [
    "AGENTGUARD_CGROUP_ROOT", "AGENTGUARD_LAUNCHER", "FUSE2FS_BIN",
    "AGENTGUARD_SHELL_BIN", "AGENTGUARD_SHELL_SOURCE",
  ]) {
    if (process.env[name] !== undefined) env[name] = process.env[name];
  }
  return env;
}

// One response per request. Do not buffer unsolicited turns or unbounded lines.
function channel(input, output, limit, abort) {
  let pending;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  function settle() {
    if (pending?.sent && pending.received) {
      pending.resolve(pending.response);
      pending = undefined;
    }
  }
  function receive(chunk) {
    if (!pending || pending.received || pending.size + chunk.length > limit) return abort();
    pending.chunks.push(chunk);
    pending.size += chunk.length;
    const end = chunk.indexOf(10);
    if (end < 0) return;
    if (end !== chunk.length - 1) return abort();
    try {
      pending.response = JSON.parse(decoder.decode(Buffer.concat(pending.chunks)));
      pending.received = true;
      settle();
    } catch {
      abort();
    }
  }
  input.on("data", receive);
  input.on("end", abort);
  input.on("close", abort);
  input.on("error", abort);
  output.on("error", abort);
  output.on("close", abort);
  return {
    exchange(frame) {
      if (pending) throw new Error("overlapping calls");
      return new Promise((resolve, reject) => {
        pending = { resolve, reject, size: 0, chunks: [], sent: frame === undefined };
        // A peer replying without reading must not grow the write queue.
        if (frame !== undefined) output.write(encode(frame), error => {
          if (error) return abort();
          if (!pending) return;
          pending.sent = true;
          settle();
        });
      });
    },
    cancel() {
      pending?.reject(new Error("channel closed"));
      pending = undefined;
    },
    stop() {
      input.off("data", receive);
      input.pause();
      input.off("end", abort);
      input.off("close", abort);
      input.off("error", abort);
      output.off("error", abort);
      output.off("close", abort);
    },
  };
}

// Keep only the model-facing fields from the bounded Go ToolResult.
function visible({ decision, reason, outcome, execution, granted_access }, expectedAccess) {
  if (!["ALLOW", "DENY"].includes(decision) || typeof reason !== "string" ||
      !/^[a-z_]{1,64}$/.test(reason) ||
      !["not_started", "succeeded", "command_failed", "runtime_failed",
        "timed_out", "canceled", "cleanup_failed"].includes(outcome) ||
      (decision === "DENY" && (outcome !== "not_started" || granted_access !== undefined)) ||
      (decision === "ALLOW" && granted_access !== expectedAccess) ||
      (outcome === "not_started") !== (execution === undefined)) {
    throw new Error("invalid gateway reply");
  }
  const result = { decision, reason, outcome };
  if (decision === "ALLOW") result.granted_access = granted_access;
  if (execution !== undefined) {
    if (!Number.isInteger(execution.exit_code)) throw new Error("invalid exit code");
    result.exit_code = execution.exit_code;
    for (const key of ["stdout", "stderr"]) {
      const text = execution[key];
      const truncated = execution[key + "_truncated"];
      if (typeof text !== "string" || typeof truncated !== "boolean") {
        throw new Error("invalid output");
      }
      // StringDecoder withholds the last partial UTF-8 code point.
      result[key] = new StringDecoder("utf8").write(Buffer.from(text).subarray(0, 16384));
      result[key + "_truncated"] = truncated || result[key] !== text;
    }
  }
  return result;
}

// A stateful external model supplies one decision per turn via JSONL.
// Pi validates the tool, executes it and constructs the next turn.
function bridge(channel, goal, { description, parameters, valid }) {
  let calls = 0;
  return async (_model, { messages }, { signal }) => {
    signal.throwIfAborted();
    const last = messages.at(-1);
    let turn = await channel.exchange(last.role === "user"
      ? { goal, shell: description, parameters }
      : { result: last.details?.decision ? last.details : { error: "invalid shell arguments" } });
    // Do not put malformed or oversized arguments into Pi's transcript.
    const isDone = frame => typeof frame?.done === "string" && Object.keys(frame).length === 1;
    while (!isDone(turn) && !valid(turn)) {
      signal.throwIfAborted();
      turn = await channel.exchange({ result: { error: "invalid shell arguments" } });
    }
    const done = isDone(turn);
    const content = done ? { type: "text", text: turn.done }
      : { type: "toolCall", id: "call-" + ++calls, name: "shell", arguments: turn };
    const stream = createAssistantMessageEventStream();
    const counts = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };
    stream.end({
      role: "assistant", model: "stdio", api: "stdio", provider: "external",
      timestamp: Date.now(), content: [content], stopReason: done ? "stop" : "toolUse",
      usage: { ...counts, totalTokens: 0, cost: { ...counts, total: 0 } },
    });
    return stream;
  };
}

function shellTool({ description, parameters, valid }, defaultAccess, gateway, child, abort) {
  return {
    name: "shell", label: "Shell", description, parameters, replay: "never",
    prepareArguments(args) {
      if (!valid(args)) throw new Error("invalid shell arguments");
      return args;
    },
    async execute(_id, { script, workspace_access, timeout_s }, signal) {
      signal.throwIfAborted();
      const cancel = () => child.stdin.write(encode({ op: "cancel" }));
      signal.addEventListener("abort", cancel, { once: true });
      try {
        const reply = await gateway.exchange({ op: "shell", script, workspace_access, timeout_s });
        const details = visible(reply, workspace_access ?? defaultAccess);
        return {
          content: [{ type: "text", text: JSON.stringify(details) }],
          details, isError: details.outcome !== "succeeded",
        };
      } catch {
        abort();
        throw new Error("gateway unavailable");
      } finally {
        signal.removeEventListener("abort", cancel);
      }
    },
  };
}

// Keep the system declaration, goal and a suffix of complete turns. A tool
// result must never outlive its assistant call. The bridge owns its own history.
function boundHistory(agent, external) {
  const messages = agent.state.messages;
  const turns = [];
  let bytes = Buffer.byteLength(JSON.stringify(messages));
  let prefix = messages.length;
  agent.subscribe(({ type, message }) => {
    if (type !== "message_end" || message.stopReason === "error" || message.stopReason === "aborted") return;
    const size = Buffer.byteLength(JSON.stringify(message)) + 1;
    bytes += size;
    if (message.role === "assistant") turns.push({ length: 0, bytes: 0 });
    if (turns.length === 0) prefix++;
    else {
      const current = turns.at(-1);
      current.length++;
      current.bytes += size;
    }
    while (turns.length > 1 && (external || bytes > historyBytes)) {
      const old = turns.shift();
      messages.splice(prefix, old.length);
      bytes -= old.bytes;
    }
    if (bytes > historyBytes) throw new Error("turn too large");
  });
}

// The helper has committed. A failed notification cannot roll it back.
// Embedding hosts retain ownership of the stream and must discard it on
// timeout. Bytes already handed to a Writable may still arrive later.
async function writeDone(output, summary) {
  let timer, fail;
  try {
    await new Promise((resolve, reject) => {
      fail = () => reject(new SessionError("final_reply_failed"));
      if (output.destroyed || output.writableEnded) return fail();
      output.once("error", fail);
      output.once("close", fail);
      timer = setTimeout(() => reject(new SessionError("final_reply_timeout")), finalReplyTimeoutMs);
      try {
        output.write(encode({ done: summary }), error => {
          // Writable may emit error immediately after its write callback.
          if (error) setImmediate(fail);
          else resolve();
        });
      } catch {
        fail();
      }
    });
  } finally {
    clearTimeout(timer);
    output.off("error", fail);
    output.off("close", fail);
  }
}

// Hosts may inject a Pi CredentialStore, including for OAuth-only providers.
// The CLI uses Pi's default in-memory store and ambient provider configuration.
export async function run(source, goal, path, args = [], {
  input = process.stdin, output = process.stdout, credentials,
  models = source === "--bridge" ? undefined : builtinModels({ credentials }),
} = {}) {
  if (!source || !goal || !path || !isAbsolute(path)) throw new SessionError("invalid_host_configuration");
  const external = source === "--bridge";
  const split = source.indexOf("/");
  const model = external ? undefined : models.getModel(source.slice(0, split), source.slice(split + 1));
  if (!external && (split <= 0 || !model)) throw new SessionError("provider_model_unknown");

  const child = spawn(path, args, {
    stdio: ["pipe", "pipe", "inherit"],
    env: gatewayEnv(),
  });
  const closed = new Promise(resolve => child.once("close", resolve));
  const startup = new AbortController();
  let agent;
  let failed = false;
  let closing = false;
  function abort() {
    if (closing || failed) return;
    failed = true;
    startup.abort();
    agent?.abort();
    modelChannel?.cancel();
    gateway.cancel();
    child.stdin.end();
  }
  function interrupt() {
    if (!closing) return abort();
    // The wrapper decides whether cancellation preceded its commit point.
    // Its exit status remains authoritative even after this signal.
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGTERM");
    }
  }
  // Worst-case JSON escaping expands the Gateway's two 64 KiB streams by 6x.
  const gateway = channel(child.stdout, child.stdin, 1024 * 1024, abort);
  const modelChannel = external ? channel(input, output, 128 * 1024, abort) : undefined;
  child.once("error", abort);
  process.on("SIGINT", interrupt);
  process.on("SIGTERM", interrupt);

  let summary;
  try {
    const ready = await gateway.exchange();
    const config = shellConfig(ready);
    startup.signal.throwIfAborted();
    if (!external) {
      try {
        if (!await models.getAuth(model, { signal: startup.signal })) {
          throw new Error("provider not configured");
        }
      } catch {
        startup.signal.throwIfAborted();
        throw new SessionError("provider_auth_unavailable");
      }
      startup.signal.throwIfAborted();
    }
    const shell = shellTool(config, ready.workspace_access, gateway, child, abort);
    agent = new Agent({
      initialState: { model, tools: [shell] },
      toolExecution: "sequential",
      // Pi also accumulates a private per-run transcript. Release it each turn.
      finishTurn: () => ({ action: "end" }),
      streamFn: external ? bridge(modelChannel, goal, config)
        : (m, context, opts) => models.streamSimple(m, context, { ...opts, maxRetries: 0 }),
    });
    boundHistory(agent, external);
    await agent.prompt(goal);
    while (!failed && agent.state.messages.at(-1)?.role === "toolResult") {
      await agent.continue();
    }
    const last = agent.state.messages.at(-1);
    if (!failed && !agent.state.errorMessage && last?.stopReason === "stop") {
      summary = last.content.filter(c => c.type === "text").map(c => c.text).join("");
    }
  } finally {
    closing = true;
    modelChannel?.stop();
    if (!child.stdin.writableEnded) {
      child.stdin.end(summary === undefined ? undefined : encode({ op: "finish" }));
    }
    if (await closed !== 0) failed = true;
    gateway.stop();
    process.off("SIGINT", interrupt);
    process.off("SIGTERM", interrupt);
  }
  if (failed || summary === undefined) throw new Error("session failed");
  await writeDone(output, summary);
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  run(process.argv[2], process.argv[3], process.argv[4], process.argv.slice(5)).catch(error => {
    process.exitCode = 1;
    const reason = error instanceof SessionError ? error.message : "pi_session_failed";
    // Best effort at shutdown. A closed or full pipe must not queue a write.
    try { writeSync(process.stderr.fd, encode({ type: "session_failed", reason })); } catch {}
    // A pending stdout write keeps libuv alive even after the timer fires.
    if (reason === "final_reply_timeout") process.exit(1);
  });
}
