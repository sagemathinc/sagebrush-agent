// scripts/pin-gcc.sh, offline: the package tools and curl are shims on PATH, and the script runs as written up to its install,
// which is recorded, not done. The fetch itself is scripts/pin-debs.sh, whose rows are in pin-binutils.test.mjs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpDir } from "./tmp-dirs.mjs";

const SCRIPT = fileURLToPath(new URL("../scripts/pin-gcc.sh", import.meta.url));
const VER = "13.3.0-6ubuntu2~24.04.1", NEW = "13.3.0-6ubuntu2~24.04.2";
const NEEDED = ["cpp-13", "cpp-13-x86-64-linux-gnu", "gcc-13", "gcc-13-base", "gcc-13-x86-64-linux-gnu", "libgcc-13-dev"];
const PINS = ((s) => s.slice(s.indexOf("<<'PINS'\n") + 9, s.indexOf("\nPINS\n")).split("\n"))(fs.readFileSync(SCRIPT, "utf8"));
const skip = process.platform === "win32" ? "a POSIX shell script" : false;

/** Run the script with `have` ("source package" lines) installed, gcc-13 at `version`; `served`: what curl writes for a URL. */
function run({ version = NEW, have = NEEDED.map((p) => `gcc-13 ${p}`), served = (pkg) => "ok:" + pkg, after = VER } = {}) {
  const d = tmpDir("pin-gcc-");
  const w = (name, body) => fs.writeFileSync(join(d, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  fs.writeFileSync(join(d, "version"), version);
  fs.writeFileSync(join(d, "have"), have.map((l) => { const [s, p, st = "ii "] = l.split(" "); return `${st.padEnd(3)}|${s}|${p.split("=")[0]}|${p.split("=")[1] ?? version}\n`; }).join(""));
  fs.writeFileSync(join(d, "served.json"), JSON.stringify(Object.fromEntries([...NEEDED, "g++-13", "libobjc-13-dev"].map((p) => [p, served(p)]))));
  w("id", "echo 0");
  w("dpkg-query", 'case "$3" in *Status*) cat "$SHIM/have";; *) cat "$SHIM/version";; esac');
  w("curl", `exec "${process.execPath}" "$SHIM/curl.mjs" "$@"`);
  fs.writeFileSync(join(d, "curl.mjs"), `
    import fs from "node:fs";
    const a = process.argv.slice(2), url = a.at(-1), S = process.env.SHIM;
    fs.appendFileSync(S + "/urls", url + "\\n");
    fs.writeFileSync(a[a.indexOf("-o") + 1], JSON.parse(fs.readFileSync(S + "/served.json", "utf8"))[url.split("/").at(-1).split("_")[0]]);
  `);
  // (a served file passes unless the pin is all zeros, the control; the sums asked for are recorded)
  w("sha256sum", 'read -r sum f; echo "$sum $(basename "$f")" >> "$SHIM/sums"; [ "$sum" != 0000000000000000000000000000000000000000000000000000000000000000 ] && grep -q "^ok:" "$f"');
  w("dpkg-deb", `case "$3" in Package) sed "s/^[a-z]*://" "$2";; Version) echo '${VER}';; Architecture) echo amd64;; esac`);
  w("dpkg", `for f; do case $f in -i) ;; *) basename "$f" >> "$SHIM/installed";; esac; done; printf %s '${after}' > "$SHIM/version"`);
  w("apt-mark", 'echo "$*" >> "$SHIM/held"');
  const r = spawnSync("sh", [SCRIPT], { env: { ...process.env, PATH: `${d}:${process.env.PATH}`, SHIM: d }, encoding: "utf8" });
  const read = (f) => { try { return fs.readFileSync(join(d, f), "utf8").trim().split("\n"); } catch { return []; } };
  const out = { code: r.status, out: r.stdout, err: r.stderr, urls: read("urls"), sums: read("sums"), installed: read("installed"), held: read("held") };
  fs.rmSync(d, { recursive: true, force: true });
  return out;
}
const debs = (pkgs) => pkgs.map((p) => `${p}_${VER}_amd64.deb`).sort();

test("the pinned gcc-13 is installed already: nothing is fetched or installed", { skip }, () => {
  const r = run({ version: VER });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual([r.urls, r.installed, r.held], [[], [], []]);
});

test("gcc-13 is the pinned one, but another package of its source is newer: all are installed again", { skip }, () => {
  const r = run({ version: VER, have: [...NEEDED.map((p) => `gcc-13 ${p}`), `gcc-13 libobjc-13-dev=${NEW}`] });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.installed.sort(), debs([...NEEDED, "libobjc-13-dev"]));
});

test("a newer gcc-13: every installed package of its source is replaced, together, and held; others aren't touched", { skip }, () => {
  const r = run({ have: [...NEEDED.map((p) => `gcc-13 ${p}`), "gcc-13 g++-13", "gcc-13 libobjc-13-dev", "gcc-14 gcc-14-base", "gcc-13 gfortran-13 rc"] });
  assert.equal(r.code, 0, r.err);
  const all = [...NEEDED, "g++-13", "libobjc-13-dev"];
  assert.deepEqual(r.installed.sort(), debs(all));
  assert.deepEqual(r.held[0].split(" ").slice(1).sort(), all.sort());
  // (each held to its own pin, and the control's corrupted hash asked for once)
  const pin = Object.fromEntries(PINS.map((l) => l.split(" ")));
  assert.deepEqual(r.sums.filter((l) => !/^0+ /.test(l)).sort(), all.map((p) => `${pin[p]} ${p}_${VER}_amd64.deb`).sort());
  assert.equal(r.sums.filter((l) => /^0+ gcc-13-base_/.test(l)).length, 1);
  assert.ok(r.urls.every((u) => u.startsWith("https://snapshot.ubuntu.com/ubuntu/20261125T000000Z/pool/")), "the dated snapshot goes first");
  assert.ok(r.urls.some((u) => u.includes("/pool/universe/g/gcc-13/libobjc-13-dev_")), "a universe package from universe's directory");
});

test("an install that stopped half-way at the pinned version isn't taken for done", { skip }, () => {
  for (const st of ["iU", "iF"]) {
    const r = run({ version: VER, have: [...NEEDED.slice(1).map((p) => `gcc-13 ${p}`), `gcc-13 cpp-13 ${st}`] });
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(r.installed.sort(), debs(NEEDED), st);
  }
});

test("no gcc-13 at all: it is installed, with what it needs", { skip }, () => {
  const r = run({ version: "", have: ["gcc-14 gcc-14-base"] });
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.installed.sort(), debs(NEEDED));
});

test("an installed package of the source that has no pin is refused before anything is fetched", { skip }, () => {
  const r = run({ have: [...NEEDED.map((p) => `gcc-13 ${p}`), "gcc-13 gnat-13"] });
  assert.equal(r.code, 1);
  assert.match(r.err, /gnat-13 is installed, and has no pin here/);
  assert.deepEqual([r.urls, r.installed], [[], []]);
});

test("bytes that aren't the pin's, from every source: nothing is installed", { skip }, () => {
  const r = run({ served: (p) => (p === "gcc-13" ? "bad:" : "ok:") + p });
  assert.equal(r.code, 1);
  assert.match(r.err, /gcc-13_.*: no source gave the pinned bytes/);
  assert.deepEqual(r.installed, []);
});

test("another version after the install fails", { skip }, () => {
  const r = run({ after: NEW });
  assert.equal(r.code, 1);
  assert.match(r.err, /gcc-13 isn't 13\.3\.0-6ubuntu2~24\.04\.1 after the install/);
});

test("the pins: each a full sha256, each package once, at the version the two build scripts want", { skip }, () => {
  const rows = PINS;
  assert.ok(rows.length >= NEEDED.length && rows.every((l) => /^[a-z0-9+-]+ [0-9a-f]{64} (main|universe)$/.test(l)), rows.join("\n"));
  assert.equal(new Set(rows.map((l) => l.split(" ")[0])).size, rows.length);
  assert.equal(new Set(rows.map((l) => l.split(" ")[1])).size, rows.length);
  for (const b of ["backup-build.sh", "launcher-build.sh"]) assert.ok(fs.readFileSync(new URL(`../scripts/${b}`, import.meta.url), "utf8").includes(`"$(pkg gcc-13)" = ${VER} ]`), b);
});
