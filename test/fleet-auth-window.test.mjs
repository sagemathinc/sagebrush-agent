// The sign-in window a signed write needs (the service's auth_time check), stated once per verifier: the JS core's chain
// and verify, and the Python port's. They must agree, or one verifier refuses what another accepts. Its past side,
// AUTH_MAX_AGE_MS, is 15 minutes: cocalc-ai's default fresh-auth window (William, Dec 9 2026). Its future side,
// AUTH_SKEW_MS, is the 5-minute clock skew. sagebrush mirrors the JS core and checks
// its own copies against the same value (web/cloud/fleet/test-fleet-auth-window.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const WANT = { AUTH_MAX_AGE_MS: 15 * 60_000, AUTH_SKEW_MS: 5 * 60_000 };
// (each file's one definition, read as written: "<n> * 60_000" or a plain number)
const value = (file, re) => {
  const src = readFileSync(join(root, file), "utf8");
  const all = [...src.matchAll(re)];
  assert.equal(all.length, 1, `${file}: exactly one definition`);
  const [, a, b] = all[0];
  return b === undefined ? Number(a.replace(/_/g, "")) : Number(a) * Number(b.replace(/_/g, ""));
};
const NUM = "([0-9_]+)(?: \\* ([0-9_]+))?";
const JS = (name) => new RegExp(`^const ${name} = ${NUM};$`, "gm");
const PY = (name) => new RegExp(`^${name} = ${NUM}$`, "gm");

test("the auth window: every verifier's copy is 15 minutes old at most and 5 minutes ahead at most", () => {
  for (const [name, want] of Object.entries(WANT)) {
    for (const [file, re] of [["lib/fleet/core/chain.mjs", JS], ["lib/fleet/core/verify.mjs", JS], ["python/sagebrush_fleet/chain.py", PY], ["python/sagebrush_fleet/verify.py", PY]]) {
      assert.equal(value(file, re(name)), want, `${file} ${name}`);
    }
  }
  // (and no file keeps the old single constant, which bounded both sides)
  for (const file of ["lib/fleet/core/chain.mjs", "lib/fleet/core/verify.mjs", "python/sagebrush_fleet/chain.py", "python/sagebrush_fleet/verify.py"]) {
    assert.ok(!/\bAUTH_MS\b/.test(readFileSync(join(root, file), "utf8")), `${file}: no AUTH_MS`);
  }
});
