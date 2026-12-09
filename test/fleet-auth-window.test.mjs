// The sign-in window a signed write needs (AUTH_MS, the service's auth_time check), stated once per verifier: the JS
// core's chain and verify, and the Python port's. They must agree, or one verifier refuses what another accepts.
// 15 minutes: cocalc-ai's default fresh-auth window (William, Dec 9 2026). sagebrush mirrors the JS core and checks
// its own copies against the same value (web/cloud/fleet/test-fleet-auth-window.mjs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const WINDOW_MS = 15 * 60_000;
// (each file's one definition, read as written: "<n> * 60_000" or a plain number)
const value = (file, re) => {
  const src = readFileSync(join(root, file), "utf8");
  const all = [...src.matchAll(re)];
  assert.equal(all.length, 1, `${file}: exactly one AUTH_MS`);
  const [, a, b] = all[0];
  return b === undefined ? Number(a.replace(/_/g, "")) : Number(a) * Number(b.replace(/_/g, ""));
};
const JS = /^const AUTH_MS = ([0-9_]+)(?: \* ([0-9_]+))?;$/gm;
const PY = /^AUTH_MS = ([0-9_]+)(?: \* ([0-9_]+))?$/gm;

test("AUTH_MS: every verifier's copy is 15 minutes", () => {
  for (const [file, re] of [["lib/fleet/core/chain.mjs", JS], ["lib/fleet/core/verify.mjs", JS], ["python/sagebrush_fleet/chain.py", PY], ["python/sagebrush_fleet/verify.py", PY]]) {
    assert.equal(value(file, re), WINDOW_MS, file);
  }
});
