#!/usr/bin/env node
// A stand-in for `claude -p --input-format stream-json --output-format stream-json`, for the user-mode host's rows and
// its container check: it prints system/init with a session id (the one --resume names, else a new one), then for each
// user line an assistant line "echo: <the frame's body>" and a result, and exits when its input ends. FAKE_CLAUDE_MODE:
// "hang" (never answers; an interrupt control request is ignored), "exit" (exits at once, before any output), "linger"
// (answers, then stays alive after its input ends, ignoring TERM: a CLI still running after its result).
import { createInterface } from "node:readline";
import { randomUUID } from "node:crypto";
import { appendFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const mode = process.env.FAKE_CLAUDE_MODE ?? "";
if (mode === "exit") process.exit(3);
const i = process.argv.indexOf("--resume");
const session = i > 0 ? process.argv[i + 1] : randomUUID();
const say = (o) => process.stdout.write(`${JSON.stringify(o)}\n`);
say({ type: "system", subtype: "init", session_id: session, cwd: process.cwd() });
createInterface({ input: process.stdin }).on("line", (l) => {
  let m;
  try { m = JSON.parse(l); } catch { return; }
  if (m.type === "control_request") { if (mode !== "hang") { say({ type: "result", subtype: "error_during_execution", session_id: session }); } return; }
  if (m.type !== "user" || mode === "hang") return;
  appendFileSync(".frames", `${m.message?.content}\n`); // (the frames it was given, for the rows to read)
  const body = /\nbody: (.*)\n/.exec(String(m.message?.content ?? ""))?.[1];
  let text = body ? JSON.parse(body) : "";
  // (FAKE_CLAUDE_MODE=compute: the agent computes on its host as its own process, the way an agent checks an answer)
  if (mode === "compute") text = `computed ${execFileSync(process.execPath, ["-e", "console.log(2 + 3)"], { encoding: "utf8" }).trim()}`;
  say({ type: "assistant", session_id: session, message: { role: "assistant", content: [{ type: "text", text: mode === "compute" ? text : `echo: ${text} (session ${session}, resumed ${i > 0})` }] } });
  say({ type: "result", subtype: "success", session_id: session });
}).on("close", () => { if (mode === "linger") { process.on("SIGTERM", () => {}); setInterval(() => {}, 1 << 30); } else process.exit(0); });
