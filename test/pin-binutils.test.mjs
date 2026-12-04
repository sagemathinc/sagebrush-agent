// scripts/pin-binutils.sh's fetch, offline: curl, the clock and the package tools are shims on PATH, so each row is a
// scenario of sources (served, 404, timed out, slow) with simulated seconds, and the script runs as written up to its
// install, which is recorded, not done. POSIX only (the script is sh and runs on the Linux CI jobs).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpDir } from "./tmp-dirs.mjs";

const SCRIPT = fileURLToPath(new URL("../scripts/pin-binutils.sh", import.meta.url));
const PKGS = ["binutils", "binutils-common", "binutils-x86-64-linux-gnu", "libbinutils", "libctf0", "libctf-nobfd0", "libgprofng0", "libsframe1"];
const SOURCES = { mirror: "github.com/sagemathinc/sagebrush-agent/releases/download/ci-binutils-2.42-4ubuntu2.10/", snapshot: "snapshot.ubuntu.com",
  archive: "archive.ubuntu.com", security: "security.ubuntu.com", launchpad: "launchpad.net" };
const skip = process.platform === "win32" ? "a POSIX shell script" : false;

/**
 * Run the script with `plan(source, pkg) -> { act: "ok" | "404" | "timeout", s: simulated seconds }`. Resolves
 * { code, err, requests: [{ source, pkg }], clock, installed }.
 */
function run(plan, env = {}) {
  const d = tmpDir("pin-binutils-");
  const bin = join(d, "bin");
  fs.mkdirSync(bin);
  const w = (name, body) => fs.writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  fs.writeFileSync(join(bin, "clock"), "1000000");
  fs.writeFileSync(join(bin, "plan.json"), JSON.stringify(Object.fromEntries(Object.entries(SOURCES).flatMap(([s]) => PKGS.map((p) => [`${s} ${p}`, plan(s, p)])))));
  w("id", 'echo 0');
  w("date", '[ "$1" = "+%s" ] && exec cat "$SHIM/clock"; exec /bin/date "$@"');
  // (curl: the plan's answer for this source and package; its seconds added to the clock; a served file names its package)
  w("curl", `exec "${process.execPath}" "$SHIM/curl.mjs" "$@"`);
  fs.writeFileSync(join(bin, "curl.mjs"), `
    import fs from "node:fs";
    const a = process.argv.slice(2), url = a.at(-1), out = a[a.indexOf("-o") + 1], S = process.env.SHIM;
    const src = ${JSON.stringify(SOURCES)};
    const from = Object.keys(src).find((k) => url.includes(src[k]));
    const pkg = url.split("/").at(-1).split("_")[0];
    const p = JSON.parse(fs.readFileSync(S + "/plan.json", "utf8"))[from + " " + pkg];
    fs.appendFileSync(S + "/requests", from + " " + pkg + "\\n");
    // (curl's own --max-time, as the script passes it: a request longer than that times out at it; none, never)
    const mt = a.includes("--max-time") ? Number(a[a.indexOf("--max-time") + 1]) : Infinity;
    const s = p.act === "timeout" ? Infinity : (p.s ?? 1);
    const took = Math.min(s, mt);
    fs.writeFileSync(S + "/clock", String(Number(fs.readFileSync(S + "/clock", "utf8")) + (took === Infinity ? 1e9 : took)));
    if (s > mt) process.exit(28);
    if (p.act === "ok") { fs.writeFileSync(out, "ok:" + pkg); process.exit(0); }
    if (p.act === "bad") { fs.writeFileSync(out, "bad:" + pkg); process.exit(0); } // (served, but not the pinned bytes)
    process.exit(22);
  `);
  // (sha256sum -c: a served file passes unless the pin is all zeros, the script's control)
  // (ACCEPT_ANY=1: a verifier that accepts every hash, so the script's own control must catch it)
  w("sha256sum", 'read -r sum f; [ -n "$ACCEPT_ANY" ] && exit 0; [ "$sum" != 0000000000000000000000000000000000000000000000000000000000000000 ] && grep -q "^ok:" "$f"');
  // (every metadata read is logged with the file's content, so a row can see what was read from a rejected candidate)
  w("dpkg-deb", 'echo "$3 $(cat "$2")" >> "$SHIM/meta-reads"; case "$3" in Package) sed "s/^[a-z]*://" "$2";; Version) echo 2.42-4ubuntu2.10;; Architecture) echo amd64;; esac');
  w("dpkg", 'echo "dpkg $*" >> "$SHIM/installed"');
  w("apt-mark", 'echo "apt-mark $*" >> "$SHIM/installed"');
  w("dpkg-query", 'echo 2.42-4ubuntu2.10');
  const r = spawnSync("sh", [SCRIPT], { env: { ...process.env, ...env, PATH: `${bin}:${process.env.PATH}`, SHIM: bin }, encoding: "utf8" });
  const read = (f) => { try { return fs.readFileSync(join(bin, f), "utf8"); } catch { return ""; } };
  const out = { code: r.status, err: r.stderr, requests: read("requests").trim().split("\n").filter(Boolean).map((l) => { const [source, pkg] = l.split(" "); return { source, pkg }; }),
    clock: Number(fs.readFileSync(join(bin, "clock"), "utf8")) - 1000000, installed: read("installed"), metaReads: read("meta-reads") };
  fs.rmSync(d, { recursive: true, force: true });
  return out;
}

test("one timeout never drops a source: the snapshot times out for binutils (the archive serves it), then serves the seven others the archive doesn't have", { skip }, () => {
  const r = run((s, p) => (s === "snapshot" ? (p === "binutils" ? { act: "timeout", s: 90 } : { act: "ok" }) : s === "archive" && p === "binutils" ? { act: "ok" } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.match(r.installed, /^dpkg -i /m);
  assert.match(r.installed, /^apt-mark hold binutils /m);
  assert.equal(new Set(r.requests.filter((q) => q.source === "snapshot").map((q) => q.pkg)).size, 8, "the snapshot is still tried for every package");
});

test("the source that served last goes first: four sources failing slowly cost their waits once, not once per package", { skip }, () => {
  const r = run((s) => (s === "launchpad" ? { act: "ok", s: 89 } : { act: "404", s: 89 }));
  assert.equal(r.code, 0, r.err);
  assert.equal(r.requests.length, 5 + 7, "five for the first package, then one each");
  assert.ok(r.clock < 20 * 60, `simulated fetch time ${r.clock} s`);
});

test("the whole fetch has a deadline: slow sources that do serve are cut off at it, in words, before the next request and before any install", { skip }, () => {
  const r = run(() => ({ act: "ok", s: 89 }), { PIN_BINUTILS_FETCH_S: "300" });
  assert.equal(r.code, 1);
  assert.match(r.err, /past the fetch deadline \(300 s\)/);
  assert.equal(r.requests.length, 4, "three packages served by 267 s, then 356 s >= 300: the fourth request is the last");
  assert.equal(r.installed, "", "nothing installed");
});

test("the control: with every package fetched and a verifier that accepts anything, the corrupted-hash check refuses before any install", { skip }, () => {
  const r = run(() => ({ act: "ok" }), { ACCEPT_ANY: "1" });
  assert.equal(r.code, 1);
  assert.match(r.err, /control: a corrupted hash was accepted/);
  assert.equal(r.requests.length, 8);
  assert.equal(r.installed, "");
});

test("each request is bounded by curl's --max-time: a snapshot that would take an hour is left at 90 s for the next source", { skip }, () => {
  const r = run((s) => (s === "snapshot" ? { act: "ok", s: 3600 } : s === "archive" ? { act: "ok", s: 1 } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.equal(r.clock, 1 + 90 + 8, "the mirror's 1 s 404, one 90 s wait, then eight 1 s fetches");
  assert.match(r.installed, /^apt-mark hold /m);
});

test("the hash is checked before anything reads the file: a wrong-hash candidate has none of its metadata read, and the verified fallback is used", { skip }, () => {
  const r = run((s) => (s === "snapshot" ? { act: "bad" } : s === "archive" ? { act: "ok" } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.doesNotMatch(r.metaReads, / bad:/, "no Package, Version or Architecture read from a rejected candidate");
  assert.match(r.metaReads, /^Package ok:binutils$/m);
  assert.match(r.installed, /^apt-mark hold /m);
});

test("a package no source serves fails before any install", { skip }, () => {
  const r = run((s, p) => (p === "libsframe1" ? { act: "404" } : { act: "ok" }));
  assert.equal(r.code, 1);
  assert.match(r.err, /libsframe1_.*: no source gave the pinned bytes/);
  assert.equal(r.installed, "");
});

test("our mirror is the first source: it serves all eight, so no Ubuntu source is asked at all", { skip }, () => {
  const r = run((s) => (s === "mirror" ? { act: "ok" } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.requests.map((q) => q.source), Array(8).fill("mirror"));
  assert.match(r.installed, /^apt-mark hold /m);
});

test("the mirror is held to the same pins: bytes it serves that aren't the pin's are refused unread, and the snapshot serves instead", { skip }, () => {
  const r = run((s) => (s === "mirror" ? { act: "bad" } : s === "snapshot" ? { act: "ok" } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.doesNotMatch(r.metaReads, / bad:/, "nothing read from the mirror's wrong bytes");
  assert.deepEqual(r.requests.map((q) => q.source), ["mirror", ...Array(8).fill("snapshot")], "refused once; the snapshot, which served, goes first after");
});

test("a mirror that's gone (404) costs one request, then the snapshot goes first", { skip }, () => {
  const r = run((s) => (s === "snapshot" ? { act: "ok" } : { act: "404" }));
  assert.equal(r.code, 0, r.err);
  assert.deepEqual(r.requests.map((q) => q.source), ["mirror", ...Array(8).fill("snapshot")]);
});
