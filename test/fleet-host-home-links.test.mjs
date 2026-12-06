// GPU layout C's ~/local after a restore (home-links.mjs), on a real filesystem: a real entry is kept under a new
// name and our link put back; nothing is ever deleted, replaced or followed.
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { SAVED_SUFFIX_MAX, rescueHomeLinks } from "../lib/fleet/host/home-links.mjs";
import { HOST_JSON_EXTRA, homeLinksOf } from "../lib/fleet/host/user-mode.mjs";

const NOW = Date.parse("2026-12-06T05:00:00Z"), DATE = "2026-12-06", TARGET = "/local/mbr_one";
const links = [{ name: "local", target: TARGET }];
const home = () => { const h = join(tmpDir("sb-home-links-"), "home"); mkdirSync(h, { recursive: true }); return h; };
const ours = (h) => lstatSync(join(h, "local")).isSymbolicLink() && readlinkSync(join(h, "local")) === TARGET;
const strays = (h) => readdirSync(h).filter((n) => n.startsWith(".local.link-"));

test("a real ~/local directory from an old snapshot is kept as local.saved-<date>, and our link is put back", () => {
  const h = home();
  mkdirSync(join(h, "local", "sub"), { recursive: true });
  writeFileSync(join(h, "local", "keep"), "work");
  writeFileSync(join(h, "local", "sub", "deep"), "more");
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW }), { local: `local.saved-${DATE}` });
  assert.equal(readFileSync(join(h, `local.saved-${DATE}`, "keep"), "utf8"), "work");
  assert.equal(readFileSync(join(h, `local.saved-${DATE}`, "sub", "deep"), "utf8"), "more");
  assert.ok(ours(h));
  assert.deepEqual(strays(h), []);
});

test("~/local as a link to ~/project becomes our link, and nothing under ~/project is touched (never followed)", () => {
  const h = home();
  mkdirSync(join(h, "project"));
  writeFileSync(join(h, "project", "data.csv"), "1,2");
  symlinkSync(join(h, "project"), join(h, "local"));
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW }), {});
  assert.ok(ours(h));
  assert.deepEqual(readdirSync(join(h, "project")), ["data.csv"]);
  assert.equal(readFileSync(join(h, "project", "data.csv"), "utf8"), "1,2");
  assert.ok(!existsSync(join(h, `local.saved-${DATE}`)), "a link is replaced, never set aside");
});

test("a foreign link is replaced by ours; a regular file named local is set aside, its bytes kept", () => {
  const h = home();
  symlinkSync("/elsewhere", join(h, "local"));
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW }), {});
  assert.ok(ours(h));
  const f = home();
  writeFileSync(join(f, "local"), "notes");
  assert.deepEqual(rescueHomeLinks({ home: f, links, now: () => NOW }), { local: `local.saved-${DATE}` });
  assert.equal(readFileSync(join(f, `local.saved-${DATE}`), "utf8"), "notes");
  assert.ok(ours(f));
});

test("our link already there, or no ~/local at all: our link, nothing set aside; no links configured: nothing touched", () => {
  const h = home();
  symlinkSync(TARGET, join(h, "local"));
  const ino = lstatSync(join(h, "local")).ino;
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW }), {});
  assert.equal(lstatSync(join(h, "local")).ino, ino, "kept, not remade");
  const a = home();
  assert.deepEqual(rescueHomeLinks({ home: a, links, now: () => NOW }), {});
  assert.ok(ours(a));
  const n = home();
  mkdirSync(join(n, "local"));
  writeFileSync(join(n, "local", "keep"), "x");
  assert.deepEqual(rescueHomeLinks({ home: n, links: [], now: () => NOW }), {});
  assert.ok(lstatSync(join(n, "local")).isDirectory(), "no local_link: today's behaviour");
});

test("a taken name moves on to -2 and leaves the existing one alone; every name taken fails closed, ~/local untouched", () => {
  const h = home();
  mkdirSync(join(h, `local.saved-${DATE}`));
  writeFileSync(join(h, `local.saved-${DATE}`, "earlier"), "e");
  mkdirSync(join(h, "local"));
  writeFileSync(join(h, "local", "keep"), "k");
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW }), { local: `local.saved-${DATE}-2` });
  assert.deepEqual(readdirSync(join(h, `local.saved-${DATE}`)), ["earlier"]);
  assert.equal(readFileSync(join(h, `local.saved-${DATE}-2`, "keep"), "utf8"), "k");
  // (a file at a taken name: link() refuses it (EEXIST), never replaces it)
  const f = home();
  writeFileSync(join(f, `local.saved-${DATE}`), "taken");
  writeFileSync(join(f, "local"), "mine");
  assert.deepEqual(rescueHomeLinks({ home: f, links, now: () => NOW }), { local: `local.saved-${DATE}-2` });
  assert.equal(readFileSync(join(f, `local.saved-${DATE}`), "utf8"), "taken");
  const full = home();
  for (let i = 1; i <= SAVED_SUFFIX_MAX; i++) mkdirSync(join(full, `local.saved-${DATE}${i === 1 ? "" : `-${i}`}`));
  mkdirSync(join(full, "local"));
  writeFileSync(join(full, "local", "keep"), "k");
  assert.throws(() => rescueHomeLinks({ home: full, links, now: () => NOW }), (e) => e.code === "home_link_rescue");
  assert.ok(lstatSync(join(full, "local")).isDirectory() && existsSync(join(full, "local", "keep")), "untouched");
  assert.deepEqual(strays(full), []);
});

test("the round trip: a snapshot's real local/keep, restored, then saved and restored again, survives as local.saved-*/keep", () => {
  const h = home();
  mkdirSync(join(h, "local"));
  writeFileSync(join(h, "local", "keep"), "work");
  rescueHomeLinks({ home: h, links, now: () => NOW });
  // (the next start restores the home as saved: local.saved-* is an ordinary directory, ~/local our link)
  assert.deepEqual(rescueHomeLinks({ home: h, links, now: () => NOW + 86_400_000 }), {}, "a second start sets nothing aside");
  assert.equal(readFileSync(join(h, `local.saved-${DATE}`, "keep"), "utf8"), "work");
  assert.ok(ours(h));
});

test("host.json's local_link: /local/<one plain segment> only", () => {
  for (const ok of ["/local/mbr_one", "/local/a.b-c"]) assert.equal(HOST_JSON_EXTRA.local_link(ok), ok);
  for (const bad of ["local/x", "/local/", "/local/a/b", "/local/.", "/local/..", "/tmp/x", "/local/a\nb", "/local/a\0b", 7, null, `/local/${"x".repeat(256)}`]) {
    assert.throws(() => HOST_JSON_EXTRA.local_link(bad), undefined, JSON.stringify(bad));
  }
});

test("user mode's start restore puts back ~/local only when host.json names local_link", () => {
  assert.deepEqual(homeLinksOf({ local_link: "/local/mbr_one", start_restore: true }), [{ name: "local", target: "/local/mbr_one" }]);
  for (const cfg of [{}, { start_restore: true }, null, undefined]) assert.deepEqual(homeLinksOf(cfg), []);
});
