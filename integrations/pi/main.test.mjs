import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { createInterface } from "node:readline";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { builtinModels } from "@earendil-works/pi-ai/providers/all";
import { createAssistantMessageEventStream, InMemoryCredentialStore } from "@earendil-works/pi-ai";
import { run } from "./main.mjs";

const helper = fileURLToPath(new URL("./fixtures/helper.sh", import.meta.url));
const finish = { op: "finish" };

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "pi-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const log = join(dir, "frames");
  const frames = () => existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").map(JSON.parse) : [];
  const input = new PassThrough();
  const output = new PassThrough();
  const lines = createInterface({ input: output })[Symbol.asyncIterator]();
  const read = async () => JSON.parse((await lines.next()).value);
  const send = message => input.write(JSON.stringify(message) + "\n");
  return { dir, log, frames, input, output, read, send };
}

async function start(t, finishCode = 0, ready) {
  const f = fixture(t);
  const args = [helper, f.log, String(finishCode)];
  if (ready) args.push(JSON.stringify(ready));
  const session = run("--bridge", "goal", "/bin/sh", args, f);
  t.after(async () => {
    f.input.end();
    await session.catch(() => {});
  });
  const initial = await f.read();
  assert.equal(initial.goal, "goal");
  assert.equal(initial.parameters.additionalProperties, false);
  return { ...f, session, initial };
}

test("Pi forwards a shell call, filters host identity and releases listeners", async t => {
  const signals = ["SIGINT", "SIGTERM"];
  const counts = () => signals.map(s => process.listenerCount(s));
  const before = counts();
  const { session, read, send, frames, initial } = await start(t);
  assert.match(initial.shell, /Default and maximum access: read_only/);
  assert.match(initial.shell, /600s by default, maximum 3600s/);
  assert.equal(initial.parameters.properties.script.maxLength, 16344);
  const request = { script: "inspect", workspace_access: "read_only", timeout_s: 5 };
  send(request);
  const { result } = await read();
  assert.equal(result.outcome, "succeeded");
  assert.equal(result.granted_access, "read_only");
  assert.equal(result.task_id, undefined);
  assert.equal(result.subject_id, undefined);
  assert.equal(result.stdout.length, 16384);
  assert.equal(result.stdout_truncated, true);
  assert.equal(result.stderr_truncated, true);
  assert.equal(result.exit_code, 0);
  send({ done: "summary" });
  assert.deepEqual(await read(), { done: "summary" });
  await session;
  assert.deepEqual(frames(), [{ op: "shell", ...request }, finish]);
  assert.deepEqual(counts(), before);
});

test("invalid arguments are not coerced, forwarded or run locally", async t => {
  const { session, read, send, frames, dir } = await start(t);
  const marker = join(dir, "unexpected");
  const script = "touch " + marker;
  for (const args of [
    { script, timeout_s: 0 }, { script, timeout_s: "2" }, { script, timeout_s: 86401 },
    { script, op: "finish" }, { script, cwd: "/" }, { script, workspace_access: null },
    { script, subject_id: "admin" }, { script, executable: "/bin/sh" },
    { script: "" }, { script: 123 }, { script: "x".repeat(16345) },
    { script: "汉".repeat(5449) }, { script: "\ud800" }, { script: "\0" }, null,
  ]) {
    send(args);
    assert.deepEqual(await read(), { result: { error: "invalid shell arguments" } });
  }
  send({ done: "end" });
  await session;
  assert.deepEqual(frames(), [finish]);
  assert.equal(existsSync(marker), false);
});

test("the tool describes fractional ceilings and temporary storage", async t => {
  const { session, initial, send } = await start(t, 0, {
    op: "ready", workspace_access: "none", default_timeout_s: 0.25, max_timeout_s: 0.25,
    max_script_bytes: 512, private: "host-only",
  });
  assert.equal(initial.parameters.properties.script.maxLength, 512);
  assert.match(initial.shell, /none uses an empty temporary workspace/);
  assert.match(initial.shell, /Default and maximum access: none/);
  assert.match(initial.shell, /maximum 0.25s. Omit timeout_s/);
  assert.doesNotMatch(JSON.stringify(initial), /host-only/);
  send({ done: "end" });
  await session;
});

test("maximum escaped script and output fit after invalid bridge inputs", async t => {
  const { session, read, send, frames } = await start(t);
  for (let i = 0; i < 20; i++) {
    send({ script: "z".repeat(120 * 1024) });
    assert.deepEqual(await read(), { result: { error: "invalid shell arguments" } });
  }
  send({ script: "escaped".padEnd(16344, "\x01") });
  const { result } = await read();
  for (const stream of ["stdout", "stderr"]) {
    assert.equal(result[stream], "\x01".repeat(16384));
    assert.equal(result[stream + "_truncated"], true);
  }
  send({ script: "inspect", workspace_access: "none" });
  assert.equal((await read()).result.granted_access, "none");
  send({ done: "end" });
  await session;
  assert.equal(frames().length, 3);
});

test("deny and runtime failure never cause local fallback or implicit retries", async t => {
  const { session, read, send, frames, dir } = await start(t);
  const marker = join(dir, "unexpected");
  const denied = { script: "touch " + marker, workspace_access: "read_write" };
  send(denied);
  assert.deepEqual((await read()).result, { decision: "DENY", reason: "workspace_access_exceeded", outcome: "not_started" });
  send({ script: "failure" });
  assert.equal((await read()).result.outcome, "runtime_failed");
  send({ done: "end" });
  await session;
  assert.deepEqual(frames(), [{ op: "shell", ...denied }, { op: "shell", script: "failure" }, finish]);
  assert.equal(existsSync(marker), false);
});

for (const script of ["disconnect", "malformed", "invalid", "mismatch", "missing"]) {
  test("Pi fails closed on " + script + " Gateway response", async t => {
    const { session, send, frames } = await start(t);
    send({ script });
    await assert.rejects(session);
    assert.deepEqual(frames()[0], { op: "shell", script });
    assert.equal(frames().some(frame => frame.op === "finish"), false);
  });
}

test("model disconnect cancels pending execution before returning", async t => {
  const { session, send, frames, input } = await start(t);
  send({ script: "block" });
  for (let n = 0; n < 200 && !frames().length; n++) await delay(10);
  input.end();
  await assert.rejects(session);
  assert.deepEqual(frames(), [{ op: "shell", script: "block" }, { op: "cancel" }]);
});

test("an unsuccessful Gateway close withholds the final answer", async t => {
  const { session, send, frames } = await start(t, 1);
  send({ done: "complete" });
  await assert.rejects(session);
  assert.deepEqual(frames(), [finish]);
});

for (const stage of ["wait", "committed"]) {
  test("the helper decides whether cancellation after finish wins during " + stage, async t => {
    const previous = new Set(process.listeners("SIGTERM"));
    const { session, send, frames, read } = await start(t, stage);
    send({ done: "complete" });
    for (let n = 0; n < 200 && !frames().length; n++) await delay(10);
    assert.deepEqual(frames(), [finish]);
    const interrupt = process.listeners("SIGTERM").find(fn => !previous.has(fn));
    interrupt();
    if (stage === "wait") {
      await assert.rejects(session);
    } else {
      await session;
      assert.deepEqual(await read(), { done: "complete" });
    }
  });
}

test("a failed final reply releases listeners and never retries the commit", async t => {
  const f = fixture(t);
  const models = builtinModels();
  t.mock.method(models, "getAuth", async () => ({ auth: {} }));
  t.mock.method(models, "streamSimple", model => response(model, [{ type: "text", text: "complete" }]));
  const output = new Writable({
    write(_chunk, _encoding, cb) { cb(new Error("private stream failure")); },
  });
  await assert.rejects(run("openai/gpt-5", "goal", "/bin/sh", [helper, f.log], { models, output }),
    { message: "final_reply_failed" });
  assert.deepEqual(f.frames(), [finish]);
  assert.equal(output.listenerCount("error"), 0);
  assert.equal(output.listenerCount("close"), 0);
});

test("the CLI exits when the final reply stalls in a full pipe", async t => {
  const f = fixture(t);
  let writes = 0;
  const output = new Writable({
    write(_chunk, _encoding, callback) {
      if (++writes === 1) {
        callback();
        setImmediate(() => f.input.write('{"done":"private summary"}\n'));
      }
    },
  });
  const started = Date.now();
  const session = run("--bridge", "goal", "/bin/sh", [helper, f.log], { ...f, output });
  await assert.rejects(
    session,
    { message: "final_reply_timeout" },
  );
  assert.ok(Date.now() - started < 4000);
  assert.equal(writes, 2);
  assert.deepEqual(f.frames(), [finish]);
});

function response(model, content) {
  const stream = createAssistantMessageEventStream();
  stream.end({
    role: "assistant", model: model.id, provider: model.provider, api: model.api,
    timestamp: Date.now(), stopReason: content.some(c => c.type === "toolCall") ? "toolUse" : "stop",
    content,
  });
  return stream;
}

test("provider mode exposes only shell and keeps provider credentials in Pi", async t => {
  const f = fixture(t);
  const models = builtinModels();
  let calls = 0;
  t.mock.method(models, "streamSimple", (model, context, options) => {
    assert.equal(model.id, "gpt-5");
    assert.equal(options.maxRetries, 0);
    assert.deepEqual(context.messages[0].toolsAdded.map(tool => tool.name), ["shell"]);
    const first = calls++ === 0;
    if (!first) assert.equal(context.messages.at(-1).details.outcome, "succeeded");
    return response(model, [first ? { type: "toolCall", name: "shell", id: "test", arguments: { script: "inspect" } }
                                  : { type: "text", text: "complete" }]);
  });
  const previous = process.env.OPENAI_API_KEY;
  process.env.OPENAI_API_KEY = "private";
  t.after(() => {
    if (previous === undefined) delete process.env.OPENAI_API_KEY;
    else process.env.OPENAI_API_KEY = previous;
  });
  await run("openai/gpt-5", "goal", "/bin/sh", [helper, f.log], { ...f, models });
  assert.equal(calls, 2);
  assert.deepEqual(f.frames(), [{ op: "shell", script: "inspect" }, finish]);
  assert.deepEqual(await f.read(), { done: "complete" });
});

test("provider history retains the goal and complete recent tool batches", async t => {
  const f = fixture(t);
  const models = builtinModels();
  t.mock.method(models, "getAuth", async () => ({ auth: {} }));
  let calls = 0;
  let rolled = false;
  t.mock.method(models, "streamSimple", (model, { messages }) => {
    assert.ok(Buffer.byteLength(JSON.stringify(messages)) <= 1024 * 1024);
    assert.equal(messages[0].toolsAdded[0].name, "shell");
    assert.equal(messages[1].content[0].text, "goal");
    assert.equal((messages.length - 2) % 3, 0);
    for (let i = 2; i < messages.length; i += 3) {
      const batch = messages[i].content.map(c => c.id);
      assert.deepEqual(batch, [messages[i + 1].toolCallId, messages[i + 2].toolCallId]);
    }
    if (calls) assert.equal(messages.at(-1).toolCallId, `${calls}-b`);
    if (messages.length < 2 + 3 * calls) rolled = true;
    if (calls++ === 20) return response(model, [{ type: "text", text: "complete" }]);
    return response(model, ["a", "b"].map(id => ({
      type: "toolCall", name: "shell", id: `${calls}-${id}`, arguments: { script: "inspect" },
    })));
  });
  await run("openai/gpt-5", "goal", "/bin/sh", [helper, f.log], { ...f, models });
  assert.equal(rolled, true);
  assert.equal(f.frames().length, 41);
});

test("an oversized single provider turn fails before executing its tool call", async t => {
  const f = fixture(t);
  const models = builtinModels();
  t.mock.method(models, "getAuth", async () => ({ auth: {} }));
  t.mock.method(models, "streamSimple", model => response(model, [
    { type: "text", text: "x".repeat(1024 * 1024) },
    { type: "toolCall", name: "shell", id: "test", arguments: { script: "inspect" } },
  ]));
  await assert.rejects(run("openai/gpt-5", "goal", "/bin/sh", [helper, f.log], { ...f, models }));
  assert.deepEqual(f.frames(), []);
});

test("an OAuth-only provider uses a trusted Pi credential store", async t => {
  const f = fixture(t);
  const credentials = new InMemoryCredentialStore();
  const stream = t.mock.method(Object.getPrototypeOf(builtinModels()), "streamSimple", (model, context) => {
    assert.doesNotMatch(JSON.stringify(context), /synthetic-token/);
    return response(model, [{ type: "text", text: "complete" }]);
  });
  const invoke = () => run("openai-codex/gpt-5.6-luna", "goal", "/bin/sh", [helper, f.log], { ...f, credentials });
  await assert.rejects(invoke(), /provider_auth_unavailable/);
  assert.equal(stream.mock.callCount(), 0);
  assert.deepEqual(f.frames(), []);
  await credentials.modify("openai-codex", () => ({
    type: "oauth", access: "synthetic-token", refresh: "unused", expires: Date.now() + 3600_000,
  }));
  await invoke();
  assert.equal(stream.mock.callCount(), 1);
  assert.deepEqual(f.frames(), [finish]);
  assert.deepEqual(await f.read(), { done: "complete" });
});

test("invalid startup frames prevent authentication and model requests", async t => {
  const models = builtinModels();
  const auth = t.mock.method(models, "getAuth", async () => undefined);
  const ready = { op: "ready", workspace_access: "none", default_timeout_s: 5, max_timeout_s: 5, max_script_bytes: 512 };
  for (const invalid of [
    { op: "shell" }, { workspace_access: "invalid" }, { default_timeout_s: 0 },
    { max_timeout_s: 4 }, { max_timeout_s: "5" }, { max_timeout_s: 86401 },
    { max_script_bytes: 0 }, { max_script_bytes: 16345 },
  ]) {
    const f = fixture(t);
    const args = [helper, f.log, "0", JSON.stringify({ ...ready, ...invalid })];
    await assert.rejects(run("openai/gpt-5", "test", "/bin/sh", args, { ...f, models }), /gateway_not_ready/);
    assert.deepEqual(f.frames(), []);
  }
  assert.equal(auth.mock.callCount(), 0);
});

test("a Gateway that exits during setup gets no model request", async t => {
  const f = fixture(t);
  let requested = false;
  f.output.on("data", () => { requested = true; });
  await assert.rejects(run("--bridge", "test", "/bin/sh", ["-c", "exit 1"], f));
  assert.equal(requested, false);
});

test("CLI diagnostics contain only a fixed failure code", () => {
  const cli = fileURLToPath(new URL("./main.mjs", import.meta.url));
  const result = spawnSync(process.execPath, [cli, "private/missing", "goal", "/bin/sh"], {
    env: {}, encoding: "utf8", timeout: 5000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.deepEqual(JSON.parse(result.stderr), { type: "session_failed", reason: "provider_model_unknown" });
});

test("a missing Gateway fails before asking the model for a decision", async t => {
  const f = fixture(t);
  let requested = false;
  f.output.on("data", () => { requested = true; });
  await assert.rejects(run("--bridge", "test", join(f.dir, "absent"), [], f));
  assert.equal(requested, false);
  assert.equal(f.input.listenerCount("data"), 0);
});

test("truncated or oversized model frames cannot finish a session", async t => {
  for (const data of ["{\n", "x".repeat(128 * 1024 + 1)]) {
    const { session, input, frames } = await start(t);
    input.write(data);
    await assert.rejects(session);
    assert.deepEqual(frames(), []);
  }
});
