#!/usr/bin/env node
// Runs a test command and fails it if it leaves new sb-* entries in the temporary directory: the tests' own
// directories (test/tmp-dirs.mjs) are removed when each test process exits, so any new one is a leak.  Tests that
// made them and never removed them filled a shared machine's /tmp with about 700,000 (Dec 1 2026).
//
//   node scripts/tmp-guard.mjs -- COMMAND [ARGS...]
//
// The command's own exit status wins when it fails; otherwise the guard's.  New entries are listed by prefix (the
// name without its random suffix), most first.
import { spawnSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { tmpdir } from "node:os";

export const prefixOf = (name) => name.replace(/[-_]?[A-Za-z0-9]{6}$/, "");

export function leaks(before, after) {
  const was = new Set(before);
  const by = new Map();
  for (const n of after) if (!was.has(n)) by.set(prefixOf(n), (by.get(prefixOf(n)) ?? 0) + 1);
  return [...by].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
}

const list = () => readdirSync(tmpdir()).filter((n) => n.startsWith("sb-"));

if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split(/[\\/]/).pop())) {
  const i = process.argv.indexOf("--");
  if (i < 0 || i === process.argv.length - 1) {
    console.error("usage: node scripts/tmp-guard.mjs -- COMMAND [ARGS...]");
    process.exit(2);
  }
  const before = list();
  const r = spawnSync(process.argv[i + 1], process.argv.slice(i + 2), { stdio: "inherit" });
  const found = leaks(before, list());
  if (found.length) {
    console.error(`tmp-guard: the tests left ${found.reduce((s, [, n]) => s + n, 0)} new sb-* entries in ${tmpdir()} (make them with test/tmp-dirs.mjs tmpDir, or remove them):`);
    for (const [p, n] of found.slice(0, 40)) console.error(`  ${n}  ${p}`);
  } else console.log(`tmp-guard: no new sb-* entries in ${tmpdir()}`);
  if (r.error) throw r.error;
  process.exit(r.status !== 0 ? (r.status ?? 1) : found.length ? 1 : 0);
}
