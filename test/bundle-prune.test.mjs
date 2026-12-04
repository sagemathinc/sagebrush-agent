// scripts/bundle-prune.mjs, the pod flavor's prune: a named dependency leaves package.json, and the shrinkwrap keeps
// exactly the packages still reachable (nested and scoped lookups, optional and peer dependencies, dev ones too, so
// `npm ci` still finds it consistent); nothing else is touched.

import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";
import { prune } from "../scripts/bundle-prune.mjs";

function fixture() {
  const dir = tmpDir("sb-bundle-prune-");
  mkdirSync(dir, { recursive: true });
  const deps = { "@big/sdk": "1.0.0", ws: "8.0.0" };
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "a", version: "1.0.0", dependencies: deps, devDependencies: { tool: "1.0.0" } }));
  writeFileSync(join(dir, "npm-shrinkwrap.json"), JSON.stringify({
    name: "a", version: "1.0.0", lockfileVersion: 3, requires: true, packages: {
      "": { name: "a", version: "1.0.0", dependencies: { ...deps }, devDependencies: { tool: "1.0.0" } },
      "node_modules/@big/sdk": { version: "1.0.0", dependencies: { shared: "1.0.0", only: "1.0.0" }, optionalDependencies: { "@big/sdk-linux": "1.0.0" } },
      "node_modules/@big/sdk-linux": { version: "1.0.0", optional: true },
      "node_modules/only": { version: "1.0.0", dependencies: { deep: "1.0.0" } },
      "node_modules/only/node_modules/deep": { version: "1.0.0" },
      "node_modules/shared": { version: "1.0.0" },
      "node_modules/ws": { version: "8.0.0", dependencies: { shared: "1.0.0" }, peerDependencies: { peer: "1.0.0" } },
      "node_modules/peer": { version: "1.0.0" },
      "node_modules/tool": { version: "1.0.0", dev: true, dependencies: { devdep: "1.0.0" } },
      "node_modules/devdep": { version: "1.0.0", dev: true },
      "node_modules/stray": { version: "1.0.0" },
    },
  }));
  return dir;
}

test("the named dependency and what only it reached leave; what anything else reaches stays", () => {
  const dir = fixture();
  const removed = prune(dir, ["@big/sdk"]);
  assert.deepEqual(removed.sort(), ["node_modules/@big/sdk", "node_modules/@big/sdk-linux", "node_modules/only", "node_modules/only/node_modules/deep", "node_modules/stray"]);
  const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
  const lock = JSON.parse(readFileSync(join(dir, "npm-shrinkwrap.json"), "utf8"));
  assert.deepEqual(pkg.dependencies, { ws: "8.0.0" });
  assert.deepEqual(pkg.devDependencies, { tool: "1.0.0" });
  assert.deepEqual(lock.packages[""].dependencies, { ws: "8.0.0" });
  assert.deepEqual(Object.keys(lock.packages).sort(), ["", "node_modules/devdep", "node_modules/peer", "node_modules/shared", "node_modules/tool", "node_modules/ws"]);
  assert.equal(lock.packages["node_modules/ws"].version, "8.0.0", "kept entries unchanged");
});

test("a name package.json doesn't depend on, or a lock that isn't version 3, is refused, and nothing is written", () => {
  const dir = fixture();
  const before = readFileSync(join(dir, "npm-shrinkwrap.json"), "utf8");
  assert.throws(() => prune(dir, ["nope"]), /no dependency nope/);
  assert.equal(readFileSync(join(dir, "npm-shrinkwrap.json"), "utf8"), before);
  const lock = JSON.parse(before);
  lock.lockfileVersion = 2;
  writeFileSync(join(dir, "npm-shrinkwrap.json"), JSON.stringify(lock));
  assert.throws(() => prune(dir, ["@big/sdk"]), /lockfileVersion 3/);
});

test("this repository's own shrinkwrap: without the Claude Agent SDK, only ws and zod are left to install", () => {
  const dir = tmpDir("sb-bundle-prune-");
  for (const f of ["package.json", "npm-shrinkwrap.json"]) writeFileSync(join(dir, f), readFileSync(new URL(`../${f}`, import.meta.url)));
  prune(dir, ["@anthropic-ai/claude-agent-sdk"]);
  const lock = JSON.parse(readFileSync(join(dir, "npm-shrinkwrap.json"), "utf8"));
  const prod = Object.entries(lock.packages).filter(([k, v]) => k && !v.dev).map(([k]) => k).sort();
  assert.deepEqual(prod, ["node_modules/ws", "node_modules/zod"]);
});
