#!/usr/bin/env node
// A stand-in for `opencode run --format json [-m provider/model] [--session <id>]`: reads the prompt from stdin, then
// prints step_start, a text part "echo: <the frame's body>" and step_finish, each with the session's id (the resumed
// one, else a new one), and exits. FAKE_OPENCODE_MODE: "error" (an error event, exit 1).
import { readFileSync, appendFileSync } from "node:fs";
import { randomBytes } from "node:crypto";

const a = process.argv.slice(2);
const i = a.indexOf("--session");
const session = i >= 0 ? a[i + 1] : `ses_${randomBytes(8).toString("hex")}`;
const prompt = readFileSync(0, "utf8");
appendFileSync(".frames", `${prompt}\n`);
const say = (o) => process.stdout.write(`${JSON.stringify({ timestamp: Date.now(), sessionID: session, ...o })}\n`);
say({ type: "step_start", part: { type: "step-start" } });
if (process.env.FAKE_OPENCODE_MODE === "error") { say({ type: "error", error: { name: "ProviderError", data: { message: "no such model" } } }); process.exit(1); }
const body = /\nbody: (.*)\n/.exec(prompt)?.[1];
say({ type: "text", part: { type: "text", text: `echo: ${body ? JSON.parse(body) : ""} (session ${session}, resumed ${i >= 0}, args ${a.join(" ")})` } });
say({ type: "step_finish", part: { type: "step-finish", reason: "stop" } });
