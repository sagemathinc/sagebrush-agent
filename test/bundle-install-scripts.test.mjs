// scripts/bundle-install-scripts.mjs: the dependencies the agent bundle would ship without their install step (it is
// built with --ignore-scripts), which scripts/bundle.sh refuses: an install script, or a binding.gyp npm would
// build (security review N4).

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";
import { needingInstall } from "../scripts/bundle-install-scripts.mjs";

const pkg = (dir, json, files = {}) => {
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify(json));
  for (const [n, body] of Object.entries(files)) writeFileSync(join(dir, n), body);
};

test("install, preinstall and postinstall scripts, a binding.gyp or gypfile: true, at any depth and in a scope, are reported; the rest aren't", () => {
  const nm = join(tmpDir("sb-bundle-scripts-"), "node_modules");
  pkg(join(nm, "plain"), { name: "plain", scripts: { test: "x", prepare: "y" } });
  pkg(join(nm, "post"), { name: "post", scripts: { postinstall: "node x" } });
  pkg(join(nm, "pre"), { name: "pre", scripts: { preinstall: "x" } });
  pkg(join(nm, "gyp"), { name: "gyp" }, { "binding.gyp": "{}" });
  pkg(join(nm, "gypfile"), { name: "gypfile", gypfile: true });
  pkg(join(nm, "@scope", "inner"), { name: "@scope/inner", scripts: { install: "x" } });
  pkg(join(nm, "plain", "node_modules", "nested"), { name: "nested" }, { "binding.gyp": "{}" });
  mkdirSync(join(nm, ".bin"));
  assert.deepEqual(needingInstall(nm).sort(), ["@scope/inner", "gyp", "gypfile", "nested", "post", "pre"]);
  assert.deepEqual(needingInstall(join(nm, "missing")), []);
});

test("the CLI, run from a path with a space or a %, prints the names or \"none\", never nothing (review 2 at 05a03e9, 3)", () => {
  const nm = join(tmpDir("sb-bundle-scripts-"), "node_modules");
  pkg(join(nm, "plain"), { name: "plain" });
  const dir = join(tmpDir("sb-bundle-scripts-"), "a dir 100%");
  mkdirSync(dir, { recursive: true });
  const cli = join(dir, "bundle-install-scripts.mjs");
  copyFileSync(fileURLToPath(new URL("../scripts/bundle-install-scripts.mjs", import.meta.url)), cli);
  const out = () => spawnSync(process.execPath, [cli, nm], { encoding: "utf8" }).stdout;
  assert.equal(out(), "none");
  pkg(join(nm, "pre"), { name: "pre", scripts: { preinstall: "x" } });
  assert.equal(out(), "pre");
});
