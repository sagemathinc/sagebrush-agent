// The storage prefix, control's form to the engine's (user-save.mjs enginePrefix; the security review's P1-P3):
// control's prefix always ends in "/" (sagebrush-gpu api storagePrefix; the pod agent's PREFIX_RE), the engine's
// dest.json refuses a trailing "/" (backup/src/config.rs check_prefix). The host takes control's exact shape only, and
// drops exactly that one "/". With SB_TEST_BACKUP_BIN set (CI's backup job: the release build), the real engine is the
// other side of the contract, so a mismatch of this kind can't come back unseen.

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { CONTROL_PREFIX, enginePrefix, parseCredential, stageEngine, stopSave, unstageEngine } from "../lib/fleet/host/user-save.mjs";
import { startRestore } from "../lib/fleet/host/user-restore.mjs";
import { runBackupOp } from "../lib/fleet/host/backup-binary.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = Date.now();
// (control's shape exactly, as storagePrefix makes one: three 20-character ids of the pod agent's alphabet)
const ID = (c) => c.repeat(20);
const CONTROL = `p/prj_${ID("a")}/m/mbr_${ID("0")}/mch_${ID("z")}/`;
const CRED = { v: 1, endpoint: "https://127.0.0.1:9", bucket: "homes-w", prefix: CONTROL, access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
const KEY = new Uint8Array(32).fill(5);
const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };

test("P1/P2: control's exact shape, its one trailing '/' dropped; the engine's keys (<prefix>/data/...) are the scope's (<control>data/...)", () => {
  assert.ok(CONTROL_PREFIX.test(CONTROL));
  const e = enginePrefix(CONTROL);
  assert.equal(e, CONTROL.slice(0, -1));
  assert.ok(!e.endsWith("/"));
  // (P3: the engine joins with "/", so every key it writes is byte for byte inside control's prefix)
  for (const k of ["config", "keys/x", "index/x", "snapshots/x", "data/ab/x"]) assert.equal(`${e}/${k}`, `${CONTROL}${k}`);
  assert.equal(parseCredential(JSON.stringify(CRED)).prefix, e);
});

test("P1: every character of the ids' alphabet is taken in each id, and every character outside it refused there", () => {
  const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";
  const at = (prj, mbr, mch) => `p/prj_${prj}/m/mbr_${mbr}/mch_${mch}/`;
  for (const c of ALPHABET) {
    const id = c.repeat(20);
    for (const p of [at(id, ID("a"), ID("a")), at(ID("a"), id, ID("a")), at(ID("a"), ID("a"), id)]) assert.equal(enginePrefix(p), p.slice(0, -1), p);
  }
  // (the excluded letters, and each range's neighbours in ASCII ("/" ":" before and after 0-9, "`" "{" around a-z), so a
  //  range widened by one is caught too)
  for (const c of ["i", "l", "o", "u", "A", "Z", "_", "-", ".", " ", "/", ":", "`", "{", "@", "["]) {
    const id = `${"a".repeat(19)}${c}`;
    for (const p of [at(id, ID("a"), ID("a")), at(ID("a"), id, ID("a")), at(ID("a"), ID("a"), id)]) assert.equal(enginePrefix(p), null, p);
  }
});

test("P1: anything but control's exact shape is refused, never repaired: already stripped, two slashes, a leading slash, other ids or segments", () => {
  const bad = [
    CONTROL.slice(0, -1), // (the engine's form: control never sends it, so it isn't taken as control's)
    `${CONTROL}/`, `/${CONTROL}`, `${CONTROL}data/`,
    `p/prj_${ID("a")}/m/mbr_${ID("0")}/`, `p/prj_${ID("a")}/m/mbr_${ID("0")}/mch_${"z".repeat(19)}/`,
    `p/prj_${ID("A")}/m/mbr_${ID("0")}/mch_${ID("z")}/`, `p/prj_${ID("i")}/m/mbr_${ID("0")}/mch_${ID("z")}/`,
    `p/prj_${ID("a")}/m/mbr_${ID("0")}/mch_${ID("z")}/../`, "p/x/m/y/z/", "", "/", "//",
  ];
  for (const p of bad) {
    assert.equal(enginePrefix(p), null, JSON.stringify(p));
    assert.equal(parseCredential(JSON.stringify({ ...CRED, prefix: p })), null, JSON.stringify(p));
  }
  assert.equal(enginePrefix(null), null);
});

function dirs() {
  const root = tmpDir("sb-prefix-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  return { s, home, shm };
}

/** stopSave with control's credential and an engine stand-in that records dest.json. */
async function save(prefix) {
  const d = dirs();
  put(join(d.s, "stop.json"), JSON.stringify({ v: 1, stop: { deadline_at_ms: NOW + 600_000 } }));
  put(join(d.shm, "save.json"), JSON.stringify({ ...CRED, prefix }));
  put(join(d.s, "repo.key"), `${Buffer.from(KEY).toString("base64url")}\n`);
  const lines = [], dests = [];
  const r = await stopSave({ s: d.s, home: d.home, shm: d.shm, cache: join(d.s, "cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: "h".repeat(26), isTmpfs: () => true,
    say: (x) => lines.push(x), every: () => 0, clearEvery: () => {},
    run: async (_req, { ctx }) => { dests.push(JSON.parse(readFileSync(join(ctx.state, "dest.json"), "utf8"))); return { ok: true, value: { snapshot: { id: "a".repeat(64), summary: { total_bytes_processed: 1 } }, cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  return { r, lines, dests };
}

test("the stop's save with control's real prefix: the engine's dest.json has it less its one '/'; any other shape saves nothing (storage, no engine call)", async () => {
  const ok = await save(CONTROL);
  assert.equal(ok.r.code, 0);
  assert.equal(ok.dests[0].prefix, CONTROL.slice(0, -1));
  for (const p of [CONTROL.slice(0, -1), `${CONTROL}/`]) {
    const bad = await save(p);
    assert.equal(bad.r.code, 4, p);
    assert.equal(bad.lines.at(-1).save_failed, "storage", p);
    assert.equal(bad.dests.length, 0, p);
  }
});

test("the start's restore with control's real prefix: the engine's dest.json has it less its one '/'; any other shape restores nothing", async () => {
  const run = async (prefix) => {
    const d = dirs();
    put(join(d.shm, "restore.json"), JSON.stringify({ ...CRED, prefix, snapshot: null }));
    const lines = [], dests = [];
    const r = await startRestore({ s: d.s, home: d.home, shm: d.shm, cache: join(d.s, "cache"), isTmpfs: () => true,
      binding: async () => ({ repo_id: "e".repeat(64), key_fp: "x" }), repoKey: () => new Uint8Array(KEY), whenKey: async () => {},
      say: (x) => lines.push(x), sleep: async () => {}, every: () => 0, clearEvery: () => {},
      run: async (_req, { ctx }) => { dests.push(JSON.parse(readFileSync(join(ctx.state, "dest.json"), "utf8"))); return { ok: true, value: { repo_id: "e".repeat(64), snapshots: 0 } }; } });
    return { r, lines, dests };
  };
  const ok = await run(CONTROL);
  assert.deepEqual(ok.lines.at(-1), { restored: { snapshot: null, bytes: 0 } });
  assert.equal(ok.dests[0].prefix, CONTROL.slice(0, -1));
  for (const p of [CONTROL.slice(0, -1), `${CONTROL}/`]) {
    const bad = await run(p);
    assert.equal(bad.r.code, 4, p);
    assert.ok(bad.lines.at(-1).restore_failed, p);
    assert.equal(bad.dests.length, 0, p);
  }
});

test("the contract with the real engine (SB_TEST_BACKUP_BIN): control's prefix, through the host, is a config the engine takes; verbatim, it is config_invalid", { skip: !process.env.SB_TEST_BACKUP_BIN && "SB_TEST_BACKUP_BIN is not set" }, async () => {
  const d = dirs();
  const call = async (cred, edit) => {
    const staged = stageEngine({ shm: d.shm, uid: process.getuid(), isTmpfs: () => true, cred, key: KEY, cache: join(d.s, "cache"), tag: "contract", home: d.home });
    try {
      if (edit) edit(staged.ctx);
      // (an endpoint nothing answers: the engine reads its config before any network, so only a config it refused says
      //  config_invalid; one it took fails later, reaching the store)
      // (bounded well past the engine's own retries on a store that doesn't answer: five jittered waits, about a minute)
      return await runBackupOp({ op: "snapshots" }, { ...staged.ctx, bin: process.env.SB_TEST_BACKUP_BIN }, { ms: 180_000 });
    } finally { unstageEngine(staged.dir, { shm: d.shm, tag: "contract", warn: () => {} }); }
  };
  // (past its config: the engine reached for the store, which nothing answers. A setup that broke (a refused config, a
  //  missing file) would end before that, with a config code: so this row can't pass on a broken setup)
  const through = await call(parseCredential(JSON.stringify(CRED)));
  assert.equal(through.ok, false);
  assert.equal(through.code, "destination_unavailable", "the host's dest.json is one the engine takes, and it went on to the store");
  // (and the row sees a broken setup: the same call with the staged credential removed ends at config)
  const unstaged = await call(parseCredential(JSON.stringify(CRED)), (ctx) => { rmSync(join(ctx.secrets, "dest")); });
  assert.equal(unstaged.code, "config_missing");
  // (and the test can see the mismatch: control's prefix verbatim is refused by the engine)
  const verbatim = await call(parseCredential(JSON.stringify(CRED)), (ctx) => {
    const p = join(ctx.state, "dest.json");
    const j = JSON.parse(readFileSync(p, "utf8"));
    chmodSync(p, 0o600);
    writeFileSync(p, JSON.stringify({ ...j, prefix: CONTROL }));
  });
  assert.equal(verbatim.code, "config_invalid");
});
