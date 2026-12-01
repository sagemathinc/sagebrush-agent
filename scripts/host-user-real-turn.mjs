#!/usr/bin/env node
// One REAL turn through the user-mode host: the whole path of the end-to-end row (pair on a keyless state directory,
// run, a device-signed grant for one claude agent, the person's message, SIGTERM's drain) against the shared fixtures'
// fleet, with the person's own `claude` (signed in as them) as the agent's CLI instead of the fake. Nothing here reads,
// copies or prints the CLI's login; the turn runs in the agent's own home under the state directory.
//   node scripts/host-user-real-turn.mjs [--message <text>]     (prints one JSON line: the turn's outcome and reply)
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runUserHost } from "../test/fixtures/host-user/fixture-fleet.mjs";

const i = process.argv.indexOf("--message");
const message = i > 0 ? process.argv[i + 1] : "Reply with exactly the words: sagebrush user mode ok";
const s = mkdtempSync(join(tmpdir(), "sb-user-real-"));
const r = await runUserHost({ s, message, turnMs: 300_000, log: (l) => process.stderr.write(`${l}\n`) });
const reply = r.replies?.filter((x) => x.type === "reply").map((x) => x.text).join("\n") ?? "";
const end = r.replies?.find((x) => x.type === "turn_ended" || x.type === "turn_failed") ?? null;
process.stdout.write(`${JSON.stringify({ paired: r.paired?.paired === true, ended: end?.type ?? null, reason: end?.reason ?? null, reply, exit: r.code ?? null, left: r.left ?? null })}\n`);
process.exit(end?.type === "turn_ended" && r.code === 0 && r.left === 0 && reply.length > 0 ? 0 : 1);
