// Delegate tasks on this computer (lib/tasks.mjs, task-git.mjs, task-paths.mjs, tasks-schema.mjs): the protocol's
// requests (design/workspace-agent-protocol.md §6) against a real store in a temporary folder, its history read back
// by ordinary git, and its recovery after a crash at each step.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { chmodSync, existsSync, linkSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync, mkdirSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TaskStore, buildIntent, canonical, eventProblem } from "../lib/tasks.mjs";
import { checkRequest, TaskError } from "../lib/tasks-schema.mjs";
import { blobId, casRef, readRef, RefConflict } from "../lib/task-git.mjs";
import { nameKey, pathProblem, pathSetProblem, privateDirProblem } from "../lib/task-paths.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
// (Delegate is refused on Windows in this version: its rows here are declared skips there, never silent passes)
const WIN_DELEGATE = process.platform === "win32" ? { skip: "Delegate refused on win32 in this version" } : {};

const NB = JSON.stringify({ cells: [{ cell_type: "code", id: "a", metadata: {}, source: "x = 1", outputs: [], execution_count: null }], metadata: { sagebrush: { seed: "0".repeat(64) } }, nbformat: 4, nbformat_minor: 5 });
const NB2 = NB.replace("x = 1", "x = 2");
const fresh = () => { const d = tmpDir("sb-tasks-"); return { root: join(d, "tasks"), dir: d }; };
let clock = 1_800_000_000_000;
const store = (root) => new TaskStore({ root, scope: "install-1", now: () => (clock += 1000) }).init();
const start = (s, extra = {}) => s.start(checkRequest("tasks.start", { title: "Fix the notebook", prompt: "make x two", target: "local", run: false, docs: [{ path: "a.ipynb", kind: "notebook", content: NB }, { path: "lib/helper.py", kind: "file", content: "def f():\n    return 1\n" }], ...extra }));
const git = (dir, ...args) => spawnSync("git", [`--git-dir=${dir}/git`, ...args], { encoding: "utf8" });
const err = (code) => (e) => e instanceof TaskError && e.code === code;

test("on Windows, Delegate is refused: the task store won't start there, saying why (every other row here is a declared skip there)", { skip: process.platform === "win32" ? false : "the refusal is Windows's" }, () => {
  const { dir } = fresh();
  try {
    assert.throws(() => store(join(dir, "tasks")), /Delegate isn't available on Windows yet/);
    assert.match(privateDirProblem(dir) ?? "", /Delegate isn't available on Windows yet/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("start: the documents in work/, a base commit with the frozen grant, ordinary git agrees", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  const s = store(root);
  const r = start(s);
  assert.match(r.task, /^[0-9a-f]{32}$/);
  assert.equal(readFileSync(join(s.work(r.task), "a.ipynb"), "utf8"), NB);
  const t = s.state(r.task);
  assert.deepEqual(t.grant.docs, ["a.ipynb", "lib/helper.py"]);
  assert.equal(t.status, "working");
  const fsck = git(s.dir(r.task), "fsck", "--strict");
  assert.equal(fsck.status, 0, fsck.stderr);
  assert.equal(git(s.dir(r.task), "rev-parse", "refs/heads/base").stdout.trim(), r.base);
  assert.match(git(s.dir(r.task), "log", "-1", "--format=%B", "base").stdout, /Sagebrush-Task-Grant: /);
  assert.equal(git(s.dir(r.task), "show", "base:a.ipynb").stdout, NB);
  assert.equal(blobId(Buffer.from(NB)), git(s.dir(r.task), "rev-parse", "base:a.ipynb").stdout.trim());
  rmSync(dir, { recursive: true, force: true });
});

test("propose, diff, file: the round's commit, the changed files with their blobs, and the bytes", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task, base } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  writeFileSync(join(s.work(task), "notes.md"), "new file\n");
  const [prop] = await s.propose(task, { summary: "x is two" });
  assert.equal(prop.event.type, "proposal");
  const commit = prop.event.commit;
  const d = s.diff({ task, commit });
  assert.deepEqual(d.files.map((f) => [f.path, f.change]), [["a.ipynb", "modified"], ["notes.md", "added"]]);
  assert.equal(d.files[0].blob, blobId(Buffer.from(NB2)));
  assert.equal(s.file({ task, commit, path: "a.ipynb" }).content, NB2);
  assert.equal(s.file({ task, commit: base, path: "a.ipynb" }).content, NB);
  assert.equal(git(s.dir(task), "rev-parse", "refs/tags/round-1").stdout.trim(), commit);
  assert.throws(() => s.diff({ task, commit: "f".repeat(40) }), err("not_found"));
  assert.equal(s.state(task).status, "proposal");
  assert.equal(git(s.dir(task), "fsck", "--strict").status, 0);
  rmSync(dir, { recursive: true, force: true });
});

test("propose refuses a working copy with a link, a hard link or a special file in it", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  writeFileSync(join(dir, "outside"), "secret");
  symlinkSync(join(dir, "outside"), join(s.work(task), "planted"));
  await assert.rejects(s.propose(task), (e) => e.code === "bad_request" && /a link/.test(e.message));
  unlinkSync(join(s.work(task), "planted"));
  linkSync(join(dir, "outside"), join(s.work(task), "hard"));
  await assert.rejects(s.propose(task), (e) => e.code === "bad_request" && /more than one link/.test(e.message));
  rmSync(dir, { recursive: true, force: true });
});

test("merged: full bytes record mine-<n> and a merge commit whose parents are mine and the proposal", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [prop] = await s.propose(task);
  const commit = prop.event.commit, seq = s.state(task).seq;
  const mineBytes = NB.replace("x = 1", "x = 1  # mine");
  const req = checkRequest("tasks.merged", { task, proposal: commit, seq, merge_id: "1".repeat(32), files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: blobId(Buffer.from(NB2)), mine: { blob: blobId(Buffer.from(mineBytes)), content: mineBytes }, merged: { blob: blobId(Buffer.from(NB2)), content: NB2 } }] });
  const a = await s.merged(req);
  assert.equal(a.recorded, "merge");
  const parents = git(s.dir(task), "rev-list", "--parents", "-n", "1", a.commit).stdout.trim().split(" ");
  assert.equal(parents[2], commit);
  assert.equal(git(s.dir(task), "show", `${parents[1]}:a.ipynb`).stdout, mineBytes);
  assert.equal(git(s.dir(task), "show", `${a.commit}:a.ipynb`).stdout, NB2);
  assert.match(git(s.dir(task), "log", "-1", "--format=%B", a.commit).stdout, /Sagebrush-Reported-By: the page/);
  // (an identical retry gets the same answer; another payload under the same id is a conflict; a new id is final)
  assert.deepEqual(await s.merged(req), a);
  await assert.rejects(s.merged({ ...req, files: req.files.map((f) => ({ ...f, merged: { absent: true } })) }), err("conflict"));
  await assert.rejects(s.merged({ ...req, merge_id: "2".repeat(32) }), err("final"));
  assert.equal(git(s.dir(task), "fsck", "--strict").status, 0);
  rmSync(dir, { recursive: true, force: true });
});

test("merged: stale, wrong file set, a blob that isn't its content, and a receipt when content isn't sent", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [prop] = await s.propose(task);
  const commit = prop.event.commit, seq = s.state(task).seq, pb = blobId(Buffer.from(NB2));
  const mk = (over) => checkRequest("tasks.merged", { task, proposal: commit, seq, merge_id: "3".repeat(32), files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: pb, mine: null, merged: { blob: pb, content: NB2 } }], ...over });
  await assert.rejects(s.merged(mk({ seq: seq - 1 })), err("stale"));
  await assert.rejects(s.merged(mk({ files: [] })), err("bad_request"));
  await assert.rejects(s.merged(mk({ files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: pb, mine: null, merged: { blob: pb, content: NB } }] })), (e) => e.code === "bad_request" && /doesn't match its content/.test(e.message));
  const r = await s.merged(mk({}));
  assert.deepEqual(r, { recorded: "receipt", commit: null });
  assert.equal(readRef(s.gitdir(task), "refs/heads/merged"), null, "no commit claims to be the merge");
  rmSync(dir, { recursive: true, force: true });
});

test("ask, close, stop, revoke, resume: the transitions, and what each refuses", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  await assert.rejects(s.resume({ task }), err("stale"));
  assert.equal((await s.stop({ task })).status, "interrupted");
  assert.equal((await s.resume({ task })).status, "working");
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [prop] = await s.propose(task);
  const ask = checkRequest("tasks.ask", { task, proposal: prop.event.commit, seq: s.state(task).seq, note: "also y", current: [{ path: "a.ipynb", kind: "notebook", content: NB }] });
  assert.deepEqual(await s.ask(ask), { status: "working", round: 1 });
  await assert.rejects(s.ask(ask), err("stale"));
  assert.ok(readRef(s.gitdir(task), "refs/heads/mine-1"));
  assert.equal((await s.revoke({ task })).status, "closed");
  assert.equal(s.state(task).grant.revoked, true);
  await assert.rejects(s.resume({ task }), err("final"));
  await assert.rejects(s.close({ task, proposal: null, seq: s.state(task).seq }), err("final"));
  rmSync(dir, { recursive: true, force: true });
});

test("get: events after a seq, the seq persisted across a restart, reset for an unknown one", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  await s.propose(task);
  const all = s.get({ task, after: 0 });
  assert.deepEqual(all.events.map((e) => e.event.type), ["task_status", "proposal", "task_status"]);
  const last = all.last;
  s = store(root);
  assert.equal(s.state(task).seq, last);
  assert.deepEqual(s.get({ task, after: last }).events, []);
  assert.equal(s.get({ task, after: last + 5 }).reset, true);
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: a task working at a restart is interrupted; a torn log line is cut; seqs never go back", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  const seq = s.state(task).seq;
  writeFileSync(join(s.dir(task), "log.jsonl"), readFileSync(join(s.dir(task), "log.jsonl"), "utf8") + '{"seq": 99, "ev');
  s = store(root);
  const t = s.state(task);
  assert.equal(t.status, "interrupted");
  assert.equal(t.seq, seq + 1);
  assert.ok(readFileSync(join(s.dir(task), "log.jsonl"), "utf8").endsWith("\n"));
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: an intent whose ref moved is finished; one whose ref didn't is dropped; a third value fails the task", WIN_DELEGATE, async () => {
  for (const kase of ["moved", "not-moved", "third"]) {
    const { root, dir } = fresh();
    let s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    await s.propose(task);
    const t = s.state(task), commit = t.proposals[0];
    // (rewind to just after the intent was written: status working, the intent pending)
    const state = JSON.parse(readFileSync(join(s.dir(task), "task.json"), "utf8"));
    state.status = "working";
    state.proposals = [];
    state.intent = buildIntent(s.gitdir(task), state, "propose", "1".repeat(32), { commit });
    // (the log rewound with it: only the start's event, as it was when the intent was written)
    const logPath = join(s.dir(task), "log.jsonl");
    writeFileSync(logPath, readFileSync(logPath, "utf8").split("\n")[0] + "\n");
    state.seq = 1;
    writeFileSync(join(s.dir(task), "task.json"), canonical(state));
    const refPath = join(s.gitdir(task), "refs/heads/proposal");
    if (kase === "not-moved") { unlinkSync(refPath); unlinkSync(join(s.gitdir(task), "refs/tags/round-1")); }
    if (kase === "third") writeFileSync(refPath, t.base + "\n");
    s = store(root);
    const after = s.state(task);
    if (kase === "moved") { assert.equal(after.status, "proposal"); assert.deepEqual(after.proposals, [commit]); assert.equal(after.intent, null); }
    if (kase === "not-moved") { assert.equal(after.status, "interrupted"); assert.deepEqual(after.proposals, []); }
    if (kase === "third") { assert.equal(after.status, "failed"); assert.match(after.reason, /neither what the interrupted operation expected/); }
    rmSync(dir, { recursive: true, force: true });
  }
});

test("recovery: a grant edited in task.json doesn't match the base commit's, and the task is failed", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  st.grant.run = true;
  writeFileSync(p, canonical(st));
  s = store(root);
  assert.equal(s.state(task).status, "failed");
  assert.match(s.state(task).reason, /grant doesn't match/);
  rmSync(dir, { recursive: true, force: true });
});

// (a task failed in place keeps its failure's reason through the next loads: its state's seq is its log's)
test("recovery: a task failed on load reads the same failure on the next loads, its state and log in step", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  st.grant.run = true;
  writeFileSync(p, canonical(st));
  for (let k = 0; k < 3; k++) {
    s = store(root);
    assert.equal(s.state(task).status, "failed");
    assert.match(s.state(task).reason, /grant doesn't match/, `load ${k + 1}`);
    const log = readFileSync(join(s.dir(task), "log.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(JSON.parse(readFileSync(p, "utf8")).seq, log.at(-1).seq, `load ${k + 1}`);
    assert.deepEqual(log.at(-1).event, { type: "task_status", status: "failed", reason: s.state(task).reason });
  }
  rmSync(dir, { recursive: true, force: true });
});

test("the tasks folder: refused when it is open to others or a link; a start that never finished is removed", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  store(root);
  chmodSync(root, 0o755);
  assert.throws(() => store(root), err("unavailable"));
  chmodSync(root, 0o700);
  // (a start never finished is in .staging/, and only that is removed; a task folder whose state can't be read is
  //  kept, failed, never deleted)
  const half = join(root, ".staging", "a".repeat(32));
  mkdirSync(half, { mode: 0o700 });
  const unreadable = join(root, "b".repeat(32));
  mkdirSync(join(unreadable, "work"), { mode: 0o700, recursive: true });
  writeFileSync(join(unreadable, "work", "keep.txt"), "keep");
  const s2 = store(root);
  assert.ok(!existsSync(half));
  assert.equal(readFileSync(join(unreadable, "work", "keep.txt"), "utf8"), "keep");
  assert.equal(s2.state("b".repeat(32)).status, "failed");
  const link = join(dir, "linked");
  symlinkSync(root, link);
  assert.throws(() => store(link), err("unavailable"));
  rmSync(dir, { recursive: true, force: true });
});

test("refs move only by compare-and-swap: a wrong expectation or another writer's lock is a conflict", WIN_DELEGATE, () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task, base } = start(s);
  const gd = s.gitdir(task);
  assert.throws(() => casRef(gd, "refs/heads/base", null, base), RefConflict);
  writeFileSync(join(gd, "refs/heads/proposal.lock"), "");
  assert.throws(() => casRef(gd, "refs/heads/proposal", null, base), RefConflict);
  rmSync(dir, { recursive: true, force: true });
});

test("the schema: closed objects, the value rules, the bounds", () => {
  const ok = { title: "t", prompt: "p", target: "local", run: false, docs: [{ path: "a.ipynb", kind: "notebook", content: "{}" }] };
  assert.ok(checkRequest("tasks.start", ok));
  const refused = (m, p, code = "bad_request") => assert.throws(() => checkRequest(m, p), err(code), JSON.stringify(p).slice(0, 80));
  refused("tasks.start", { ...ok, extra: 1 });
  refused("tasks.start", { ...ok, target: "remote" }, "unavailable");
  refused("tasks.start", { ...ok, docs: [{ path: "a.py", kind: "notebook", content: "" }] });
  refused("tasks.start", { ...ok, docs: [{ path: "../x", kind: "file", content: "" }] });
  refused("tasks.start", { ...ok, docs: [{ path: "a", kind: "file", content: "x".repeat(4 * 1024 * 1024 + 1) }] }, "too_large");
  refused("tasks.start", { ...ok, docs: [] });
  refused("tasks.get", { task: "x", after: 0 });
  refused("tasks.get", { task: "a".repeat(32), after: -1 });
  refused("tasks.diff", { task: "a".repeat(32), commit: "HEAD" });
  refused("nope.method", {});
  for (const p of ["/abs", "a/../b", "a//b", "C:x", "a\\b", ".git/x", "x/.GIT", "con", "nul.txt", "a.", "", "a\u0000b"]) assert.ok(pathProblem(p), p);
  assert.equal(pathProblem("dir/notebook.ipynb"), null);
  // (well-formed text, as the page requires: a lone surrogate in a path, a title, a prompt or content is refused; a pair is fine)
  assert.ok(pathProblem("a\ud800.txt") && pathProblem("a\udc00.txt"));
  assert.equal(pathProblem("a\ud83d\ude00.txt"), null);
  refused("tasks.start", { ...ok, title: "t\ud800" });
  refused("tasks.start", { ...ok, prompt: "\udfff" });
  refused("tasks.start", { ...ok, docs: [{ path: "a.ipynb", kind: "notebook", content: "{\ud800}" }] });
  // (U+0000 is not well-formed text either: a prompt, a title, a note or text content with NUL is refused; binary goes as base64)
  refused("tasks.start", { ...ok, prompt: "a\u0000b" });
  refused("tasks.start", { ...ok, title: "a\u0000" });
  refused("tasks.start", { ...ok, docs: [{ path: "a.txt", kind: "file", content: "a\u0000b" }] });
  assert.ok(checkRequest("tasks.start", { ...ok, docs: [{ path: "a.txt", kind: "file", content: { base64: Buffer.from("a\u0000b").toString("base64") } }] }));
  assert.ok(pathSetProblem(["A.txt", "a.txt"]));
  assert.ok(pathSetProblem(["a", "a/b"]));
});

test("one name, as a volume that ignores case and Unicode form sees it: NFC, lower case, then full case folding; such twins are refused wherever a path set is checked", WIN_DELEGATE, async () => {
  // (the same name: é composed and decomposed (APFS treats them as one), with case on top, "ß" and "SS", the final
  //  sigma, the Kelvin sign and "k", a folded ".git")
  const twins = [["caf\u00e9.txt", "cafe\u0301.txt"], ["CAF\u00c9.txt", "cafe\u0301.TXT"], ["stra\u00dfe.md", "STRASSE.md"], ["\u1e9e.txt", "\u00df.txt"], ["\u1e9e.txt", "SS.txt"], ["\u1e9e.txt", "ss.txt"], ["\u039f\u0394\u039f\u03a3", "\u03bf\u03b4\u03bf\u03c3"], ["\u212a.txt", "k.txt"], ["\ufb01le.txt", "FILE.txt"]];
  for (const [a, b] of twins) {
    assert.equal(nameKey(a), nameKey(b), `${a} and ${b}: one key`);
    assert.match(pathSetProblem([a, b]) ?? "", /two paths name the same file, ignoring case and Unicode form/, `${a} and ${b}`);
  }
  // (a folder and a file, in different forms of one name)
  assert.match(pathSetProblem(["caf\u00e9/a.txt", "cafe\u0301"]) ?? "", /a path is also another's folder/);
  assert.match(pathSetProblem(["CAFE\u0301/a.txt", "caf\u00e9/b.txt", "Caf\u00e9"]) ?? "", /a path is also another's folder/);
  // (.git in any case or form is still refused; other names stay apart)
  assert.ok(pathProblem("sub/.GIT/x"));
  assert.equal(pathSetProblem(["caf\u00e9.txt", "cafe.txt", "a/b.txt", "a/c.txt", "\u00e9t\u00e9/x.md"]), null);
  // (inbound: a task's documents with two forms of one name are refused before anything is made)
  const doc = (path) => ({ path, kind: "file", content: "x" });
  for (const pair of [["caf\u00e9.txt", "CAFE\u0301.txt"], ["\u00df.txt", "\u1e9e.txt"]]) {
    assert.throws(() => checkRequest("tasks.start", { title: "t", prompt: "p", target: "local", run: false, docs: pair.map(doc) }), (e) => e.code === "bad_request" && /same file/.test(e.message), pair.join(" "));
  }
  // (in a turn: a write whose name is another form of a file already in the copy is refused, nothing written)
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  await s.writeWork(task, "caf\u00e9.txt", Buffer.from("one"));
  await assert.rejects(s.writeWork(task, "CAFE\u0301.txt", Buffer.from("two")), (e) => e.code === "bad_request" && /same file/.test(e.message));
  assert.deepEqual(fs.readdirSync(s.work(task)).filter((n) => nameKey(n) === nameKey("caf\u00e9.txt")), ["caf\u00e9.txt"]);
  assert.equal(readFileSync(join(s.work(task), "caf\u00e9.txt"), "utf8"), "one");
  await s.writeWork(task, "\u00df.txt", Buffer.from("sharp"));
  await assert.rejects(s.writeWork(task, "\u1e9e.txt", Buffer.from("capital")), (e) => e.code === "bad_request" && /same file/.test(e.message));
  assert.deepEqual(fs.readdirSync(s.work(task)).filter((n) => nameKey(n) === "ss.txt"), ["\u00df.txt"]);
  assert.equal(readFileSync(join(s.work(task), "\u00df.txt"), "utf8"), "sharp");
  rmSync(dir, { recursive: true, force: true });
});

test("every name the old rule refused (equal lower case) the new one refuses: over every Unicode scalar, the same lower case means the same key", () => {
  // (each scalar alone, grouped by its lower case: within a group, one key; and the key is a key: nameKey(nameKey(x)))
  const byLower = new Map(), apart = [], notKey = [];
  for (let cp = 0; cp <= 0x10ffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue;
    const c = String.fromCodePoint(cp), k = nameKey(c), lower = c.toLowerCase();
    const first = byLower.get(lower);
    if (first === undefined) byLower.set(lower, k);
    else if (first !== k) apart.push(cp.toString(16));
    if (nameKey(k) !== k) notKey.push(cp.toString(16));
  }
  assert.deepEqual(apart, [], "scalars with one lower case but two keys");
  assert.deepEqual(notKey, [], "keys that aren't their own key");
  assert.match(pathSetProblem(["\u00df.txt", "\u1e9e.txt"]) ?? "", /same file/);
});

// (a crash at the k-th durable rename of an operation: fs.renameSync throws right after the rename has happened)
async function crashAt(k, f) {
  const rename = fs.renameSync;
  let n = 0;
  fs.renameSync = function (a, b) { const v = rename(a, b); if (++n === k) throw new Error(`simulated crash after rename ${k} (${b.split("/").slice(-2).join("/")})`); return v; };
  syncBuiltinESMExports();
  try { await f(); return false; } catch (e) { if (!/simulated crash/.test(e.message)) throw e; return true; } finally { fs.renameSync = rename; syncBuiltinESMExports(); }
}

test("merged: a crash after each durable step, then a restart and the identical retry: always merged, both refs, one answer", WIN_DELEGATE, async () => {
  let crashed = 0;
  for (let k = 1; ; k++) {
    const { root, dir } = fresh();
    let s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    const [prop] = await s.propose(task);
    const req = checkRequest("tasks.merged", { task, proposal: prop.event.commit, seq: s.state(task).seq, merge_id: "4".repeat(32), files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: blobId(Buffer.from(NB2)), mine: { blob: blobId(Buffer.from(NB)), content: NB }, merged: { blob: blobId(Buffer.from(NB2)), content: NB2 } }] });
    const hit = await crashAt(k, () => s.merged(req));
    if (!hit) { rmSync(dir, { recursive: true, force: true }); break; }
    crashed++;
    s = store(root);
    const answer = await s.merged(req);
    assert.equal(answer.recorded, "merge", `crash ${k}`);
    const t = s.state(task);
    assert.equal(t.status, "merged", `crash ${k}`);
    assert.equal(readRef(s.gitdir(task), "refs/heads/merged"), answer.commit, `crash ${k}`);
    assert.equal(readRef(s.gitdir(task), "refs/heads/mine-1"), t.mines[0], `crash ${k}`);
    assert.deepEqual(await s.merged(req), answer, `crash ${k}: the retry's answer again`);
    assert.equal(git(s.dir(task), "fsck", "--strict").status, 0);
    rmSync(dir, { recursive: true, force: true });
  }
  assert.ok(crashed >= 4, `crashed at ${crashed} steps`);
});

test("propose and ask: a crash after each durable step, then a restart: the round is whole or absent, never half", WIN_DELEGATE, async () => {
  for (const op of ["propose", "ask"]) {
    let crashed = 0;
    for (let k = 1; ; k++) {
      const { root, dir } = fresh();
      let s = store(root);
      const { task } = start(s);
      writeFileSync(join(s.work(task), "a.ipynb"), NB2);
      let prop;
      if (op === "ask") [prop] = await s.propose(task);
      const run = op === "propose" ? () => s.propose(task) : () => s.ask(checkRequest("tasks.ask", { task, proposal: prop.event.commit, seq: s.state(task).seq, note: "n", current: [{ path: "a.ipynb", kind: "notebook", content: NB }] }));
      const hit = await crashAt(k, run);
      if (!hit) { rmSync(dir, { recursive: true, force: true }); break; }
      crashed++;
      s = store(root);
      const t = s.state(task), gd = s.gitdir(task);
      if (op === "propose") {
        const ref = readRef(gd, "refs/heads/proposal");
        assert.ok((ref === null && t.proposals.length === 0) || (ref === t.proposals[0] && readRef(gd, "refs/tags/round-1") === ref), `propose crash ${k}`);
      } else {
        const ref = readRef(gd, "refs/heads/mine-1");
        assert.ok((ref === null && t.mines.length === 0 && t.status === "proposal") || (ref === t.mines[0] && t.status !== "proposal"), `ask crash ${k}: ${t.status} ${ref}`);
      }
      assert.equal(t.intent, null);
      rmSync(dir, { recursive: true, force: true });
    }
    assert.ok(crashed >= 3, `${op}: crashed at ${crashed} steps`);
  }
});


test("every event the store logs is one of §6.1's (task_status, proposal), with exactly its fields", WIN_DELEGATE, async () => {
  const SHAPES = { task_status: [["type", "status"], ["type", "status", "reason"]], proposal: [["type", "round", "base", "commit", "files"]] };
  const { root, dir } = fresh();
  const s = store(root);
  const seen = [];
  s.onEvent((e) => seen.push(e.event));
  const one = start(s), two = start(s);
  for (const { task } of [one, two]) writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [p1] = await s.propose(one.task);
  await s.ask(checkRequest("tasks.ask", { task: one.task, proposal: p1.event.commit, seq: s.state(one.task).seq, note: "n", current: [{ path: "a.ipynb", kind: "notebook", content: NB }] }));
  const [p1b] = await s.propose(one.task);
  const pb = blobId(Buffer.from(NB2));
  await s.merged(checkRequest("tasks.merged", { task: one.task, proposal: p1b.event.commit, seq: s.state(one.task).seq, merge_id: "5".repeat(32), files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: pb, mine: { blob: blobId(Buffer.from(NB)), content: NB }, merged: { blob: pb, content: NB2 } }] }));
  const [p2] = await s.propose(two.task);
  await s.merged(checkRequest("tasks.merged", { task: two.task, proposal: p2.event.commit, seq: s.state(two.task).seq, merge_id: "6".repeat(32), files: [{ path: "a.ipynb", kind: "notebook", proposal_blob: pb, mine: null, merged: { absent: true } }] }));
  for (const e of seen) {
    const shapes = SHAPES[e.type];
    assert.ok(shapes, `an event type outside §6.1: ${e.type}`);
    assert.ok(shapes.some((k) => JSON.stringify(Object.keys(e).sort()) === JSON.stringify([...k].sort())), `${e.type}: fields ${Object.keys(e)}`);
  }
  for (const t of ["task_status", "proposal"]) assert.ok(seen.some((e) => e.type === t), t);
  // (a receipt is kept in the task's control state, and the Ask's note in its mine commit: neither is an event)
  const receipt = s.state(two.task).receipt;
  assert.deepEqual(Object.keys(receipt.files[0]).sort(), ["merged", "mine", "path", "proposal_blob"]);
  assert.deepEqual([receipt.files[0].mine, receipt.files[0].merged], ["not sent", "absent"]);
  assert.match(git(s.dir(one.task), "log", "-1", "--format=%B", "refs/heads/mine-1").stdout, /\n\nn\n/);
  rmSync(dir, { recursive: true, force: true });
});

test("the log's bound is in UTF-8 bytes: multibyte text can't carry the log past it", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = new TaskStore({ root, scope: "install-1", now: () => (clock += 1000), budget: { task: 512 * 2 ** 20, work: 256 * 2 ** 20, files: 2000, log: 1700, event: 256 * 1024, tasks: 64, total: 4096 * 2 ** 20, reserve: 1024 } }).init();
  const { task } = start(s);
  for (let i = 0; i < 8; i++) writeFileSync(join(s.work(task), `${"漢".repeat(20)}${i}.txt`), "x");
  await assert.rejects(s.propose(task), err("busy"));
  assert.ok(readFileSync(join(s.dir(task), "log.jsonl")).length <= 1700);
  rmSync(dir, { recursive: true, force: true });
});

test("propose refuses a working copy whose path set breaks the rules (.git, a reserved name, a colon), with nothing written", WIN_DELEGATE, async () => {
  const cases = [["dotgit", (w) => { mkdirSync(join(w, ".git")); writeFileSync(join(w, ".git", "config"), "x"); }], ["dotgit-deep", (w) => { mkdirSync(join(w, "sub", ".GIT"), { recursive: true }); writeFileSync(join(w, "sub", ".GIT", "x"), "x"); }],
    ["reserved", (w) => writeFileSync(join(w, "CON.txt"), "x")], ["reserved-nul", (w) => writeFileSync(join(w, "nul"), "x")], ["trailing-dot", (w) => writeFileSync(join(w, "a."), "x")],
    ["colon", (w) => writeFileSync(join(w, "a:b"), "x")]];
  for (const [name, plant] of cases) {
    const { root, dir } = fresh();
    const s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    plant(s.work(task));
    const before = { seq: s.state(task).seq, objects: spawnSync("git", [`--git-dir=${s.gitdir(task)}`, "count-objects", "-v"], { encoding: "utf8" }).stdout };
    await assert.rejects(s.propose(task), (e) => e.code === "bad_request" && /path that can't be proposed/.test(e.message), name);
    const t = s.state(task);
    assert.equal(t.status, "working", name);
    assert.deepEqual(t.proposals, [], name);
    assert.equal(t.seq, before.seq, `${name}: no event`);
    assert.equal(readRef(s.gitdir(task), "refs/heads/proposal"), null, name);
    assert.equal(spawnSync("git", [`--git-dir=${s.gitdir(task)}`, "count-objects", "-v"], { encoding: "utf8" }).stdout, before.objects, `${name}: no object written`);
    rmSync(dir, { recursive: true, force: true });
  }
});

// (whether `dir`'s volume tells names apart by case: a probe file written in one case, looked for in the other)
function caseSensitive(dir) {
  const probe = `.sb-Case-Probe-${Math.random().toString(36).slice(2, 10)}`;
  writeFileSync(join(dir, probe), "");
  try { return !existsSync(join(dir, probe.toLowerCase())); } finally { unlinkSync(join(dir, probe)); }
}

test("two names that differ only in case, in the working copy: refused where the task's volume can hold both; where it can't (one entry, the second write replacing the first), that one file is proposed with the final bytes", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  const w = s.work(task);
  writeFileSync(join(w, "a.ipynb"), NB2);
  writeFileSync(join(w, "X.txt"), "1");
  writeFileSync(join(w, "x.txt"), "2");
  if (caseSensitive(w)) {
    const before = { seq: s.state(task).seq, objects: spawnSync("git", [`--git-dir=${s.gitdir(task)}`, "count-objects", "-v"], { encoding: "utf8" }).stdout };
    await assert.rejects(s.propose(task), (e) => e.code === "bad_request" && /path that can't be proposed/.test(e.message));
    const t = s.state(task);
    assert.equal(t.status, "working");
    assert.deepEqual(t.proposals, []);
    assert.equal(t.seq, before.seq, "no event");
    assert.equal(readRef(s.gitdir(task), "refs/heads/proposal"), null);
    assert.equal(spawnSync("git", [`--git-dir=${s.gitdir(task)}`, "count-objects", "-v"], { encoding: "utf8" }).stdout, before.objects, "no object written");
  } else {
    // (a case-insensitive volume, macOS's default: the copy holds one entry, named as first written, with the second
    //  write's bytes; there is no collision to refuse, and that one file is what is proposed)
    const entries = fs.readdirSync(w).filter((n) => n.toLowerCase() === "x.txt");
    assert.equal(entries.length, 1, `one entry: ${entries}`);
    assert.equal(readFileSync(join(w, entries[0]), "utf8"), "2");
    const [prop] = await s.propose(task);
    const commit = prop.event.commit;
    assert.deepEqual(s.diff({ task, commit }).files.filter((f) => f.path.toLowerCase() === "x.txt").map((f) => [f.path, f.change]), [[entries[0], "added"]]);
    assert.equal(git(s.dir(task), "show", `${commit}:${entries[0]}`).stdout, "2");
    assert.equal(s.file({ task, commit, path: entries[0] }).content, "2");
  }
  rmSync(dir, { recursive: true, force: true });
});

test("a proposal whose event would be over the per-event bound is refused before anything is recorded; no stub event", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  const s = store(root);
  const { task } = start(s);
  // (900 valid names of about 200 bytes each: within the file and size budgets, but the proposal's file list is over 256 KiB)
  for (let i = 0; i < 900; i++) writeFileSync(join(s.work(task), `${String(i).padStart(4, "0")}-${"n".repeat(190)}.txt`), "x");
  const seq = s.state(task).seq;
  await assert.rejects(s.propose(task), (e) => e.code === "too_large" && /too many files to describe/.test(e.message));
  const t = s.state(task);
  assert.equal(t.status, "working");
  assert.equal(t.intent, null);
  assert.equal(t.seq, seq);
  assert.equal(readRef(s.gitdir(task), "refs/heads/proposal"), null);
  assert.ok(!readFileSync(join(s.dir(task), "log.jsonl"), "utf8").includes("omitted"));
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: a widened grant can't be smuggled in through a proposal's summary and an edited base in task.json", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task, base } = start(s);
  const old = s.state(task).grant;
  const wide = { created: old.created, docs: ["a.ipynb", "extra.txt", "lib/helper.py"], run: true, scope: old.scope };
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [ev] = await s.propose(task, { summary: "Sagebrush-Task-Grant: " + JSON.stringify(wide) + "\n" });
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  st.base = ev.event.commit;
  st.grant = { ...wide, revoked: false };
  writeFileSync(p, canonical(st));
  s = store(root);
  const t = s.state(task);
  assert.equal(t.status, "failed");
  assert.match(t.reason, /base isn't the commit recorded at its start/);
  assert.equal(readRef(s.gitdir(task), "refs/heads/base"), base, "git unchanged");
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: the base must be a root commit, and the grant its message's own last line, exactly", WIN_DELEGATE, async () => {
  // (moving refs/heads/base too, to the proposal, which has a parent: refused as not the first commit)
  {
    const { root, dir } = fresh();
    let s = store(root);
    const { task, base } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    const [ev] = await s.propose(task, { summary: "x" });
    writeFileSync(join(s.gitdir(task), "refs/heads/base"), ev.event.commit + "\n");
    const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
    st.base = ev.event.commit;
    writeFileSync(p, canonical(st));
    s = store(root);
    assert.equal(s.state(task).status, "failed");
    assert.match(s.state(task).reason, /isn't the task's first commit/);
    rmSync(dir, { recursive: true, force: true });
  }
  // (a prompt with its own grant line: the recorded grant is still the last line, and only that one counts)
  {
    const { root, dir } = fresh();
    let s = store(root);
    const fake = JSON.stringify({ created: 1, docs: ["a.ipynb"], run: true, scope: "install-1" });
    const { task } = s.start(checkRequest("tasks.start", { title: "t", prompt: `Sagebrush-Task-Grant: ${fake}`, target: "local", run: false, docs: [{ path: "a.ipynb", kind: "notebook", content: NB }] }));
    s = store(root);
    assert.equal(s.state(task).status, "interrupted", "the real grant still matches: recovered, not failed");
    assert.equal(s.state(task).grant.run, false);
    rmSync(dir, { recursive: true, force: true });
  }
});

test("what the store sends is well-formed text: a file with NUL comes as base64, a failure reason has no NUL", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task, base } = s.start(checkRequest("tasks.start", { title: "t", prompt: "p", target: "local", run: false, docs: [{ path: "a.bin", kind: "file", content: { base64: Buffer.from("a\u0000b").toString("base64") } }] }));
  assert.deepEqual(s.file({ task, commit: base, path: "a.bin" }).content, { base64: Buffer.from("a\u0000b").toString("base64") });
  // (a failure whose cause carries a NUL: the reason sent is scrubbed)
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  st.grant.run = true;
  writeFileSync(p, canonical(st));
  writeFileSync(join(s.gitdir(task), "refs/heads/base"), "zz\u0000\n");
  s = store(root);
  const reason = s.state(task).reason;
  assert.ok(typeof reason === "string" && !reason.includes("\u0000"), JSON.stringify(reason));
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: an edited intent can't widen the grant, or change anything its operation couldn't; the grant is checked again after", WIN_DELEGATE, async () => {
  // (the tamper: a ref-less intent whose set carries a widened grant, with a legal status event)
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  st.intent = { id: "b".repeat(32), events: [{ type: "task_status", status: "interrupted" }], set: { status: "interrupted", grant: { ...st.grant, run: true, docs: ["a.ipynb", "extra.txt"] } } };
  writeFileSync(p, canonical(st));
  s = store(root);
  let t = s.state(task);
  assert.equal(t.status, "failed");
  assert.equal(t.grant.run, false);
  assert.match(t.reason, /interrupted operation's record is invalid/);
  await assert.rejects(s.resume({ task }), err("final"));
  rmSync(dir, { recursive: true, force: true });
  // (other shapes no operation writes: a status jump, a foreign event, a proposal list that isn't one more round)
  for (const tamper of [
    (x) => ({ id: "c".repeat(32), events: [{ type: "task_status", status: "merged" }], set: { status: "merged" } }),
    (x) => ({ id: "c".repeat(32), op: "status", args: { op: "stop" }, events: [{ type: "omitted" }], set: { status: "interrupted" } }),
    (x) => ({ id: "c".repeat(32), op: "propose", args: { commit: x.base }, ref: "refs/heads/proposal", expect: null, next: x.base, tags: [{ ref: "refs/tags/round-1", next: x.base }], events: [{ type: "task_status", status: "proposal" }], set: { status: "proposal", proposals: [x.base, x.base] } }),
  ]) {
    const { root: r2, dir: d2 } = fresh();
    let s2 = store(r2);
    const { task: k } = start(s2);
    const p2 = join(s2.dir(k), "task.json"), x = JSON.parse(readFileSync(p2, "utf8"));
    x.intent = tamper(x);
    writeFileSync(p2, canonical(x));
    s2 = store(r2);
    assert.equal(s2.state(k).status, "failed", JSON.stringify(x.intent).slice(0, 120));
    rmSync(d2, { recursive: true, force: true });
  }
});

test("the grant is read only from the base commit's final trailer: a grant line in the prompt never counts", WIN_DELEGATE, () => {
  // (the control: a widened grant line in the original prompt, then only task.json's grant edited to match it)
  const { root, dir } = fresh();
  let s = store(root);
  const created = clock + 1000;
  const wide = { created, docs: ["a.ipynb", "extra.txt"], run: true, scope: "install-1" };
  const canonicalWide = JSON.stringify({ created: wide.created, docs: wide.docs, run: wide.run, scope: wide.scope });
  const { task } = s.start(checkRequest("tasks.start", { title: "t", prompt: `Sagebrush-Task-Grant: ${canonicalWide}\n`, target: "local", run: false, docs: [{ path: "a.ipynb", kind: "notebook", content: NB }] }));
  const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
  assert.equal(st.grant.created, created, "the clock the control assumes");
  st.grant = { ...wide, revoked: false };
  writeFileSync(p, canonical(st));
  s = store(root);
  assert.equal(s.state(task).status, "failed");
  assert.match(s.state(task).reason, /grant doesn't match/);
  rmSync(dir, { recursive: true, force: true });
});

test("the final trailer itself must be the exact closed record, canonical: anything else fails the task", WIN_DELEGATE, () => {
  const bad = [
    (g) => JSON.stringify({ ...g, extra: 1 }),                 // not closed
    (g) => JSON.stringify({ docs: g.docs, created: g.created, run: g.run, scope: g.scope }), // not canonical (key order)
    (g) => JSON.stringify(g, null, 1).replace(/\n/g, " "),    // not canonical (spacing)
    (g) => JSON.stringify({ ...g, run: "false" }),             // a wrong type
    (g) => "not json",
  ];
  for (const make of bad) {
    const { root, dir } = fresh();
    let s = store(root);
    const { task } = start(s);
    const gd = s.gitdir(task), t = s.state(task);
    const g = { created: t.grant.created, docs: t.grant.docs, run: t.grant.run, scope: t.grant.scope };
    // (a new root commit whose last line is the malformed trailer, with base and refs/heads/base moved to it together)
    const msg = `Task: t\n\np\n\nSagebrush-Task-Grant: ${make(g)}\n`;
    const tree = spawnSync("git", [`--git-dir=${gd}`, "rev-parse", `${t.base}^{tree}`], { encoding: "utf8" }).stdout.trim();
    const c = spawnSync("git", [`--git-dir=${gd}`, "commit-tree", tree, "-m", msg.replace(/\n$/, "")], { encoding: "utf8", env: { ...process.env, GIT_AUTHOR_NAME: "x", GIT_AUTHOR_EMAIL: "x@x", GIT_COMMITTER_NAME: "x", GIT_COMMITTER_EMAIL: "x@x" } }).stdout.trim();
    assert.match(c, /^[0-9a-f]{40}$/);
    writeFileSync(join(gd, "refs/heads/base"), c + "\n");
    const p = join(s.dir(task), "task.json"), st = JSON.parse(readFileSync(p, "utf8"));
    st.base = c;
    writeFileSync(p, canonical(st));
    s = store(root);
    assert.equal(s.state(task).status, "failed", make(g).slice(0, 60));
    rmSync(dir, { recursive: true, force: true });
  }
});

test("recovery: an intent is applied only if it is exactly what its operation writes for the task as it stands", WIN_DELEGATE, async () => {
  // (each tamper starts from a task in proposal, with one round; every one must fail the task, never apply)
  const cases = {
    // (the reported probe: from proposal, a ref-less "merged" with no merge, mine, ledger or receipt)
    "bare merged": (x, c) => ({ id: "d".repeat(32), events: [{ type: "task_status", status: "merged" }], set: { status: "merged" } }),
    "status op that can't run from proposal": (x, c) => ({ id: "d".repeat(32), op: "status", args: { op: "stop" }, events: [{ type: "task_status", status: "interrupted", reason: "stopped by the person" }], set: { status: "interrupted", reason: "stopped by the person" } }),
    "proposal with a negative round": (x, c) => ({ ...c.prop, events: [{ ...c.prop.events[0], round: -1 }, c.prop.events[1]] }),
    "proposal whose files aren't its commit's": (x, c) => ({ ...c.prop, events: [{ ...c.prop.events[0], files: [{ path: "x", kind: "file", change: "added", base_blob: null, blob: "e".repeat(40) }] }, c.prop.events[1]] }),
    "receipt with a wrong answer": (x, c) => ({ ...c.receipt, ledger: { ...c.receipt.ledger, answer: { recorded: "merge", commit: x.base } } }),
    "receipt whose files carry an extra field": (x, c) => ({ ...c.receipt, args: { ...c.receipt.args, files: c.receipt.args.files.map((f) => ({ ...f, extra: 1 })) } }),
    "status change with a reason that isn't well formed": (x, c) => ({ id: "d".repeat(32), op: "status", args: { op: "close" }, events: [{ type: "task_status", status: "closed", reason: "a\u0000" }], set: { status: "closed", reason: "a\u0000" } }),
    "close with a reason other than its own": (x, c) => ({ id: "d".repeat(32), op: "status", args: { op: "close" }, events: [{ type: "task_status", status: "closed", reason: "x".repeat(600) }], set: { status: "closed", reason: "x".repeat(600) } }),
  };
  for (const [name, tamper] of Object.entries(cases)) {
    const { root, dir } = fresh();
    let s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    const [ev] = await s.propose(task);
    const p = join(s.dir(task), "task.json"), x = JSON.parse(readFileSync(p, "utf8"));
    // (genuine intents to start from, built by the store's own builders: a next round's shape, and a receipt)
    const gd = s.gitdir(task);
    const pre = { ...x, status: "working", proposals: [] };
    const c = {
      prop: buildIntent(gd, pre, "propose", "d".repeat(32), { commit: ev.event.commit }),
      receipt: buildIntent(gd, x, "receipt", "d".repeat(32), { merge_id: "7".repeat(32), hash: "8".repeat(64), files: [{ path: "a.ipynb", proposal_blob: blobId(Buffer.from(NB2)), mine: "not sent", merged: "absent" }] }),
    };
    x.intent = tamper(x, c);
    writeFileSync(p, canonical(x));
    s = store(root);
    const t = s.state(task);
    assert.equal(t.status, "failed", name);
    assert.equal(t.merged, null, name);
    assert.deepEqual(t.mines, [], name);
    rmSync(dir, { recursive: true, force: true });
  }
});

// (#1610: a proposal carries its turn's last events, the propose call's answer and the turn's end, in its own intent)
const TURN_END = [{ type: "tool_call_finished", call: "toolu_9", status: "ok", duration_ms: 3, body: "proposed: the person will review it" }, { type: "turn_finished", outcome: "completed" }];

test("propose with its turn's end: a crash after each durable step, then a restart: the round and the turn's end whole, before the proposal, or both absent", WIN_DELEGATE, async () => {
  let crashed = 0;
  for (let k = 1; ; k++) {
    const { root, dir } = fresh();
    let s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    const hit = await crashAt(k, () => s.propose(task, { summary: "s", events: TURN_END }));
    s = store(root);
    const t = s.state(task), ty = s.get({ task, after: 0 }).events.map((e) => e.event.type);
    if (t.proposals.length) {
      // (whole: the turn's two events, then the proposal and its status, each once, at the log's end)
      assert.deepEqual(ty.slice(-4), ["tool_call_finished", "turn_finished", "proposal", "task_status"], `crash ${k}: ${ty}`);
      assert.equal(ty.filter((x) => x === "turn_finished").length, 1, `crash ${k}`);
      assert.equal(t.status, "proposal", `crash ${k}`);
    } else {
      assert.ok(!ty.includes("turn_finished") && !ty.includes("proposal"), `crash ${k}: ${ty}`);
    }
    assert.equal(t.intent, null);
    rmSync(dir, { recursive: true, force: true });
    if (!hit) break;
    crashed++;
  }
  assert.ok(crashed >= 3, `crashed at ${crashed} steps`);
});

test("propose with its turn's end: only a call's ok answer then a completed end are taken; a recorded intent whose turn events were edited fails the task", WIN_DELEGATE, async () => {
  // (the store refuses anything else, before writing anything)
  for (const bad of [[TURN_END[1], TURN_END[0]], [{ ...TURN_END[1], outcome: "error" }], [{ ...TURN_END[0], status: "error" }, TURN_END[1]], [{ type: "text_delta", message: "m", revision: 1, text: "x" }, TURN_END[1]], [TURN_END[0], TURN_END[1], TURN_END[1]], "x"]) {
    const { root, dir } = fresh();
    const s = store(root);
    const { task } = start(s);
    writeFileSync(join(s.work(task), "a.ipynb"), NB2);
    const before = s.get({ task, after: 0 }).events.length;
    await assert.rejects(Promise.resolve().then(() => s.propose(task, { events: bad })), /a proposal carries at most/, JSON.stringify(bad));
    assert.equal(s.state(task).status, "working");
    assert.equal(s.get({ task, after: 0 }).events.length, before);
    rmSync(dir, { recursive: true, force: true });
  }
  // (a genuine intent with the turn's end, edited on disk to another outcome: the task fails, nothing applied)
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  const [ev] = await s.propose(task);
  const p = join(s.dir(task), "task.json"), x = JSON.parse(readFileSync(p, "utf8"));
  const pre = { ...x, status: "working", proposals: [] };
  const genuine = buildIntent(s.gitdir(task), pre, "propose", "d".repeat(32), { commit: ev.event.commit, turn: TURN_END });
  assert.deepEqual(genuine.events.slice(0, 2), TURN_END);
  const forged = { ...genuine, args: { ...genuine.args, turn: [TURN_END[0], { ...TURN_END[1], outcome: "error" }] }, events: [TURN_END[0], { ...TURN_END[1], outcome: "error" }, ...genuine.events.slice(2)] };
  x.intent = forged;
  writeFileSync(p, canonical(x));
  s = store(root);
  assert.equal(s.state(task).status, "failed");
  rmSync(dir, { recursive: true, force: true });
});

test("recovery: a genuine receipt intent, interrupted, is finished exactly as written", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = start(s);
  writeFileSync(join(s.work(task), "a.ipynb"), NB2);
  await s.propose(task);
  const p = join(s.dir(task), "task.json"), x = JSON.parse(readFileSync(p, "utf8"));
  x.intent = buildIntent(s.gitdir(task), x, "receipt", "9".repeat(32), { merge_id: "7".repeat(32), hash: "8".repeat(64), files: [{ path: "a.ipynb", proposal_blob: blobId(Buffer.from(NB2)), mine: "not sent", merged: "absent" }] });
  writeFileSync(p, canonical(x));
  s = store(root);
  const t = s.state(task);
  assert.equal(t.status, "merged");
  assert.equal(t.receipt.merge_id, "7".repeat(32));
  assert.deepEqual(t.ledger["7".repeat(32)].answer, { recorded: "receipt", commit: null });
  rmSync(dir, { recursive: true, force: true });
});

test("a receipt's files in any order: recorded in the proposal's order; finished after a crash and a restart; the identical retry answered", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const { task } = s.start(checkRequest("tasks.start", { title: "t", prompt: "p", target: "local", run: false, docs: [{ path: "a.py", kind: "file", content: "a = 1\n" }, { path: "b.py", kind: "file", content: "b = 1\n" }] }));
  writeFileSync(join(s.work(task), "a.py"), "a = 2\n");
  writeFileSync(join(s.work(task), "b.py"), "b = 2\n");
  const [prop] = await s.propose(task);
  const f = (path, text) => ({ path, kind: "file", proposal_blob: blobId(Buffer.from(text)), mine: null, merged: null });
  // (reversed: b.py first)
  const req = checkRequest("tasks.merged", { task, proposal: prop.event.commit, seq: s.state(task).seq, merge_id: "a".repeat(32), files: [f("b.py", "b = 2\n"), f("a.py", "a = 2\n")] });
  // (a crash right after the intent is written, then a restart: recovery rebuilds it and must find it exact)
  const hit = await crashAt(1, () => s.merged(req));
  assert.ok(hit);
  s = store(root);
  let t = s.state(task);
  assert.equal(t.status, "merged", t.reason);
  assert.deepEqual(t.receipt.files.map((x) => x.path), ["a.py", "b.py"]);
  // (the identical retry, the request exactly as first sent: the same answer)
  assert.deepEqual(await s.merged(req), { recorded: "receipt", commit: null });
  // (and without a crash, on a fresh task: reversed order recorded at once)
  rmSync(dir, { recursive: true, force: true });
  const h2 = fresh();
  s = store(h2.root);
  const k = s.start(checkRequest("tasks.start", { title: "t", prompt: "p", target: "local", run: false, docs: [{ path: "a.py", kind: "file", content: "a = 1\n" }, { path: "b.py", kind: "file", content: "b = 1\n" }] })).task;
  writeFileSync(join(s.work(k), "a.py"), "a = 2\n");
  writeFileSync(join(s.work(k), "b.py"), "b = 2\n");
  const [p2] = await s.propose(k);
  assert.deepEqual(await s.merged(checkRequest("tasks.merged", { task: k, proposal: p2.event.commit, seq: s.state(k).seq, merge_id: "b".repeat(32), files: [f("b.py", "b = 2\n"), f("a.py", "a = 2\n")] })), { recorded: "receipt", commit: null });
  s = store(h2.root);
  t = s.state(k);
  assert.equal(t.status, "merged");
  rmSync(h2.dir, { recursive: true, force: true });
});


// (why an interrupted task stopped, as a code, in its state, its entry and its task_status)
test("reason codes: stop and recovery carry theirs; an interrupt carries the host's, from the list only; resume clears it; an intent from before codes still recovers", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const a = start(s).task, b = start(s).task, c = start(s).task;
  await s.stop({ task: a });
  assert.equal(s.state(a).reasonCode, "stopped");
  assert.equal(s.list().tasks.find((t) => t.task === a).reason_code, "stopped");
  await s.interrupt(b, "a limit", "limit");
  assert.deepEqual([s.state(b).reason, s.state(b).reasonCode], ["a limit", "limit"]);
  assert.deepEqual(s.get({ task: b, after: 0 }).events.at(-1).event, { type: "task_status", status: "interrupted", reason: "a limit", code: "limit" });
  // (a code that isn't one of the list: refused, the task unchanged)
  await assert.rejects(Promise.resolve().then(() => s.interrupt(c, "x", "nonsense")));
  assert.equal(s.state(c).status, "working");
  // (resume clears it)
  await s.resume({ task: a });
  assert.equal(s.state(a).reasonCode, undefined);
  assert.ok(!Object.hasOwn(s.list().tasks.find((t) => t.task === a), "reason_code"));
  // (a restart while working: restarted)
  s = store(root);
  assert.equal(s.state(a).reasonCode, "restarted");
  assert.equal(s.state(c).reasonCode, "restarted");
  // (the log's shape: a code only on an interrupted task_status, and only from the list)
  for (const bad of [{ type: "task_status", status: "working", code: "stopped" }, { type: "task_status", status: "interrupted", code: "nope" }]) assert.ok(eventProblem(bad), JSON.stringify(bad));
  assert.equal(eventProblem({ type: "task_status", status: "interrupted", reason: "r", code: "failed" }), null);
  rmSync(dir, { recursive: true, force: true });
  // (an interrupt intent recorded by an agent from before codes, interrupted by a crash: recovered as written)
  const h2 = fresh();
  let s2 = store(h2.root);
  const t = start(s2).task;
  const p = join(s2.dir(t), "task.json"), x = JSON.parse(readFileSync(p, "utf8"));
  x.intent = { id: "e".repeat(32), op: "status", args: { op: "interrupt", reason: "an old reason" }, events: [{ type: "task_status", status: "interrupted", reason: "an old reason" }], set: { status: "interrupted", reason: "an old reason" } };
  writeFileSync(p, canonical(x));
  s2 = store(h2.root);
  assert.equal(s2.state(t).status, "interrupted");
  assert.equal(s2.state(t).reason, "an old reason");
  assert.equal(s2.state(t).reasonCode, undefined);
  rmSync(h2.dir, { recursive: true, force: true });
});

// (a reason code belongs to an interrupted task only, in its state as in its log)
test("reason codes: a state with a code on a task that isn't interrupted is refused, the task failed; an interrupted one loads", WIN_DELEGATE, async () => {
  const { root, dir } = fresh();
  let s = store(root);
  const a = start(s).task, b = start(s).task;
  await s.stop({ task: b });
  await s.resume({ task: b });
  await s.stop({ task: b });
  // (a: working, with a code written in: failed; b: interrupted with its code: loads as it was)
  const p = join(s.dir(a), "task.json"), x = JSON.parse(readFileSync(p, "utf8"));
  x.reasonCode = "stopped";
  writeFileSync(p, canonical(x));
  s = store(root);
  assert.equal(s.state(a).status, "failed");
  assert.match(s.state(a).reason, /reason code/);
  assert.deepEqual([s.state(b).status, s.state(b).reasonCode], ["interrupted", "stopped"]);
  // (an interrupted task failed on load drops its code, in memory and on disk, so its saved state stays one the loader takes)
  const q = join(s.dir(b), "task.json"), y = JSON.parse(readFileSync(q, "utf8"));
  y.grant.run = true;
  writeFileSync(q, canonical(y));
  s = store(root);
  assert.deepEqual([s.state(b).status, s.state(b).reasonCode], ["failed", undefined]);
  assert.match(s.state(b).reason, /grant doesn't match/);
  assert.ok(!Object.hasOwn(JSON.parse(readFileSync(q, "utf8")), "reasonCode"));
  rmSync(dir, { recursive: true, force: true });
});
