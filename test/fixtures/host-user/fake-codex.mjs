#!/usr/bin/env node
// A stand-in for `codex exec --json [resume <thread>] -`: reads the prompt from stdin, then prints thread.started (the
// resumed thread, else a new one), turn.started, an agent_message item "echo: <the frame's body>" and turn.completed.
// FAKE_CODEX_MODE: "fail" (turn.failed with a message), "hang" (never answers).
import { readFileSync, appendFileSync } from "node:fs";
import { randomUUID } from "node:crypto";

const a = process.argv.slice(2);
const mode = process.env.FAKE_CODEX_MODE ?? "";
const resumed = a[1] === "resume";
const thread = resumed ? a[a.length - 2] : randomUUID();
const prompt = readFileSync(0, "utf8");
appendFileSync(".frames", `${prompt}\n`);
const say = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
say({ type: "thread.started", thread_id: thread });
say({ type: "turn.started" });
if (mode === "hang") setInterval(() => {}, 1000);
else if (mode === "fail") { say({ type: "turn.failed", error: { message: "model unavailable" } }); }
else {
  const body = /\nbody: (.*)\n/.exec(prompt)?.[1];
  say({ type: "item.completed", item: { id: "item_0", type: "agent_message", text: `echo: ${body ? JSON.parse(body) : ""} (thread ${thread}, resumed ${resumed}, args ${a.join(" ")})` } });
  say({ type: "turn.completed", usage: { input_tokens: 1, output_tokens: 1 } });
}
