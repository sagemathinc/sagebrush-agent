// The agent clients' one table and the model id's one pattern (clients.mjs; ruling Dec 1 2026, agreed with auth): the
// pattern accepts provider/model ids and refuses options, paths, path steps, URLs and "+"; once fleet.schema.json carries
// the grant's opencode client and the model pattern (auth's change), both are pinned equal to this table's.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "./host-linux-only.mjs";
import { CLIENTS, CLIS, MODEL_MAX, MODEL_PATTERN, isModel } from "../lib/fleet/host/clients.mjs";
import { validRuntime } from "../lib/fleet/host/user-clis.mjs";

test("the model pattern: provider/model ids pass; options, paths, path steps, URLs and + are refused; 1 to 128 characters", () => {
  for (const m of ["ollama/qwen2.5:7b", "anthropic/claude-sonnet-5-5", "openrouter/qwen/qwen3-235b-a22b", "gpt-5.1-codex", "a", "x".repeat(128)]) {
    assert.equal(isModel(m), true, m);
    assert.ok(validRuntime({ cli: "opencode", model: m }), m);
  }
  for (const m of ["-x", "--config=y", "/x", ".x", "a/../../x", "http://x", "a+b", "a/", "a/./b", "provider/-x", "provider/--config", "a.-x", "a/-.-x",
    "", "x".repeat(129), "a b", "a\nb", 7]) {
    assert.equal(isModel(m), false, JSON.stringify(m));
    assert.equal(validRuntime({ cli: "opencode", model: m }), null, JSON.stringify(m));
  }
});

test("SEC A's carry-forward: a model that a URL parser would take for a URL (\"https:evil.example\") reaches argv unchanged, as its own element, and nothing in the launchers URL-parses it", async () => {
  const { argvOf } = await import("../lib/fleet/host/user-clis.mjs");
  const m = "https:evil.example";
  assert.equal(isModel(m), true, "the pattern accepts it");
  for (const cli of CLIS) {
    const argv = argvOf({ cli, model: m, args: [] }, null);
    assert.equal(argv.filter((a) => a === m).length, 1, `${cli}: once, verbatim`);
    assert.equal(argv[argv.indexOf(m) - 1], CLIENTS[cli].modelFlag, `${cli}: right after its model flag`);
    assert.ok(!argv.some((a) => a !== m && a.includes(m)), `${cli}: never joined into another element`);
  }
  for (const f of ["clients.mjs", "user-clis.mjs"]) {
    const src = readFileSync(new URL(`../lib/fleet/host/${f}`, import.meta.url), "utf8");
    assert.ok(!/new URL\(|URL\.parse|url\.parse/.test(src), `${f}: no URL parsing`);
  }
});

test("the client table: claude, codex and opencode, each with its CLI and model flag", () => {
  assert.deepEqual(CLIS, ["claude", "codex", "opencode"]);
  assert.deepEqual(Object.fromEntries(Object.entries(CLIENTS).map(([k, v]) => [k, v.modelFlag])), { claude: "--model", codex: "-m", opencode: "-m" });
});

test("pinned to fleet.schema.json: the grant's client enum and the model pattern (once the schema carries them)", (t) => {
  const s = JSON.parse(readFileSync(new URL("../schema/fleet/fleet.schema.json", import.meta.url), "utf8"));
  const enumNow = s.$defs.grant_agent.properties.client.enum;
  const modelDef = s.$defs.model ?? s.$defs.grant_agent.properties.model ?? null;
  if (!enumNow.includes("opencode") || modelDef === null) {
    // (auth's schema change, #225, adds both; until it lands only the subset holds)
    assert.ok(enumNow.every((c) => CLIS.includes(c)), "every schema client is in the table");
    t.skip("fleet.schema.json doesn't carry opencode and the model pattern yet (#225)");
    return;
  }
  assert.deepEqual([...enumNow].sort(), [...CLIS].sort());
  assert.equal(modelDef.pattern, MODEL_PATTERN);
  assert.equal(modelDef.maxLength, MODEL_MAX);
});
