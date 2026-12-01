#!/usr/bin/env node
// One REAL turn through the user-mode host. It runs the whole path of the end-to-end row: pair on a keyless state
// directory, run, a device-signed grant for one agent, the person's message, SIGTERM's drain. The fleet is the shared
// fixtures', and the agent's CLI is a real one instead of the fake:
//   --cli claude     (default) the person's `claude`: their login, or ANTHROPIC_API_KEY in the environment
//   --cli codex      the person's `codex`: their login, or OPENAI_API_KEY in the environment; with --codex-oss, codex's
//                    own local provider (--oss --local-provider ollama) and --model <an Ollama model>: no credential
//   --cli opencode   `opencode` with --model <provider/model>; with --ollama <model> it is given a local Ollama
//                    provider (http://127.0.0.1:11434), so the turn needs no credential at all
// Nothing here reads, copies or prints a CLI's login or key.
//   node scripts/host-user-real-turn.mjs [--cli claude|codex|opencode] [--model <m>] [--ollama <model>] [--codex-oss] [--message <text>]
// Prints one JSON line: the turn's outcome and reply.
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runUserHost } from "../test/fixtures/host-user/fixture-fleet.mjs";

const opt = (name, dflt = null) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] : dflt; };
const cli = opt("--cli", "claude");
const ollama = opt("--ollama");
let model = opt("--model");
const message = opt("--message", "Reply with exactly the words: sagebrush user mode ok");
if (!["claude", "codex", "opencode"].includes(cli)) { process.stderr.write("--cli: claude, codex or opencode\n"); process.exit(2); }
const s = mkdtempSync(join(tmpdir(), "sb-user-real-"));
if (ollama) {
  // (opencode's config, by OPENCODE_CONFIG, inherited by the agent's CLI: Ollama's OpenAI-compatible endpoint)
  const cfg = join(s, "opencode-ollama.json");
  writeFileSync(cfg, JSON.stringify({ $schema: "https://opencode.ai/config.json", provider: { ollama: { npm: "@ai-sdk/openai-compatible", name: "Ollama",
    options: { baseURL: "http://127.0.0.1:11434/v1" }, models: { [ollama]: { name: ollama } } } },
    // (a reply-only check: a small local model otherwise tries to write the answer to a file, which opencode's
    //  non-interactive run rejects, ending the turn with no text)
    tools: { write: false, edit: false, bash: false, patch: false } }), { mode: 0o600 });
  process.env.OPENCODE_CONFIG = cfg;
  model ??= `ollama/${ollama}`;
}
const codexOss = process.argv.includes("--codex-oss");
if (codexOss && cli !== "codex") { process.stderr.write("--codex-oss: only with --cli codex\n"); process.exit(2); }
const runtime = cli === "claude" && !model ? null : { cli, ...(model ? { model } : {}), ...(codexOss ? { args: ["--oss", "--local-provider", "ollama"] } : {}) };
const r = await runUserHost({ s, client: cli === "codex" ? "codex" : "claude", runtime, message, turnMs: 600_000, log: (l) => process.stderr.write(`${l}\n`) });
const reply = r.replies?.filter((x) => x.type === "reply").map((x) => x.text).join("\n") ?? "";
const end = r.replies?.find((x) => x.type === "turn_ended" || x.type === "turn_failed") ?? null;
const errors = r.replies?.filter((x) => x.type === "cli_error").map((x) => x.message) ?? [];
process.stdout.write(`${JSON.stringify({ cli, model: model ?? null, paired: r.paired?.paired === true, ended: end?.type ?? null, reason: end?.reason ?? null, reply, errors, exit: r.code ?? null, left: r.left ?? null })}\n`);
process.exit(end?.type === "turn_ended" && r.code === 0 && r.left === 0 && reply.length > 0 ? 0 : 1);
