// UNREVIEWED (tech debt until its lanes clear): the host's `files` stream provider, for the sagebrush-gpu pods (ruling
// Dec 2 2026: pods run the agent host for notebook, terminal and files) and any host's page.
//
// One `files` stream (past dispatch's decideOpen: host scope, or an agent's own) is a sequence of requests, each one
// stream message of UTF-8 JSON, answered in order by one message:
//   request  {id, verb, params}           id: a string or a safe integer, echoed
//   answer   {id, ok: true, result}  |  {id, ok: false, error, detail?}
// The verbs are the page's workspace verbs (sagebrush web/workspace/schema.json), the subset a directory tree has:
//   workspace.list   {folder, recursive?, cursor?} -> {entries: [entry], cursor: string|null}  (at most LIST_PAGE a page)
//   workspace.stat   {path} -> entry | null
//   workspace.read   {path, offset?, length?} -> {entry, content: {text} | {base64}, offset, eof}
//                    (a file over READ_MAX is read in ranges: offset/length, at most READ_MAX bytes a range, always
//                    {base64}; a whole read under READ_MAX is {text} when it is valid UTF-8)
//   workspace.write  {path, content: {text} | {base64}, base?} -> entry   (base: the revision the writer read, else
//                    the file must not exist; a mismatch is error "conflict" with the current entry as detail; written
//                    to a temporary sibling and renamed over, so a reader never sees half a file; at most WRITE_MAX bytes)
//   workspace.write  {path, content, base?, stage: {id, part, last?}} -> {stage, size, next} | entry (on last)
//                    a staged write, for a file over WRITE_MAX: parts 0, 1, 2, ... in order (each at most WRITE_MAX
//                    bytes) append to one temporary sibling, and the last part commits it as a whole write does (the
//                    base checked at part 0 and again at the commit, then renamed over). id: 16-43 of [A-Za-z0-9_-],
//                    the writer's own; path and base only on part 0's terms (a later part naming another path is
//                    bad_form). Bounds: STAGE_MAX bytes a stage (the caller's stageMax: user mode's host.json), STAGE_OPEN open stages a stream, a stage idle
//                    STAGE_IDLE_MS is dropped; a failed part drops its stage; the stream's end removes what is left.
//   workspace.mkdir  {path} -> entry      (and any folder above it)
//   workspace.rename {from, to} -> entry  (to must be free)
//   workspace.remove {path} -> {trashed: path}  (moved under /.Trash/<ms>-<random>/, a new folder of its own, never
//                    deleted and never over another trashed item: the workspace verb's promise)
// entry: {path, kind: "file" | "folder", size, mtime_ms, revision} (revision: "<mtime ns>-<size>", what write's base
// compares). Errors: bad_form, not_found, exists, conflict, not_folder, is_folder, not_a_file (a read of a FIFO, a
// device or a socket), symlink, too_large, io.
//
// Paths: a workspace path is absolute and "/"-separated, under the stream's root: the host's kernel_workdir (the
// person's home) for a host-scope stream with no agent; the agent's workspace for an agent's (its own, or one a
// host-scope stream names). "." and ".." segments, empty segments, NUL and over-long names are bad_form; a symbolic
// link anywhere on the path is refused (symlink), checked by lstat on each component, and the final open is O_NOFOLLOW.
// What this does NOT give: confinement against the user's own processes. In user mode every agent runs with the user's
// own rights (user-mode.mjs), so the root is the intent of the stream, not a sandbox; the checks keep a page's or an
// agent's request inside it, and a racing symlink swap by the user's own process is out of scope by design.
//
// Bounds: one request at a time per stream (answered before the next is read); a request message at most the files
// cap (streams.mjs CAPS.files); an answer is kept under it by READ_MAX and LIST_PAGE.

import { randomBytes } from "node:crypto";
import fs from "node:fs";
import { join } from "node:path";
import { agentOf } from "./dispatch.mjs";

export const READ_MAX = 512 * 1024;
export const WRITE_MAX = 512 * 1024;
export const STAGE_MAX = 64 * 1024 * 1024;
export const STAGE_OPEN = 4;
export const STAGE_IDLE_MS = 10 * 60 * 1000;
export const LIST_PAGE = 2000;
export const LIST_MAX = 100_000; // (a recursive walk stops here: refused too_large rather than unbounded)
export const TRASH = ".Trash";
const NAME_MAX = 255, PATH_MAX = 1024;
const VERBS = new Set(["workspace.list", "workspace.stat", "workspace.read", "workspace.write", "workspace.mkdir", "workspace.rename", "workspace.remove"]);

class FilesError extends Error {
  constructor(code, detail) { super(code); this.code = code; this.detail = detail; }
}
const no = (code, detail) => { throw new FilesError(code, detail); };

/** A workspace path's segments: absolute, "/"-separated, each a real name. "/" is the root (no segments). */
export function segments(path) {
  if (typeof path !== "string" || !path.startsWith("/") || path.length > PATH_MAX || path.includes("\0")) no("bad_form");
  if (path === "/") return [];
  const s = path.slice(1).split("/");
  for (const x of s) if (x === "" || x === "." || x === ".." || Buffer.byteLength(x) > NAME_MAX) no("bad_form");
  return s;
}

/** The absolute path under root, every existing component checked to be no symbolic link. */
function resolveUnder(root, segs, fsx) {
  let p = root;
  for (const x of segs) {
    p = join(p, x);
    let st;
    try { st = fsx.lstatSync(p); } catch (e) { if (e?.code === "ENOENT") continue; no("io"); }
    if (st.isSymbolicLink()) no("symlink");
  }
  return p;
}

const revisionOf = (st) => `${st.mtimeNs ?? BigInt(Math.round(st.mtimeMs * 1e6))}-${st.size}`;
function entryOf(path, st) {
  return { path, kind: st.isDirectory() ? "folder" : "file", size: st.isDirectory() ? 0 : Number(st.size), mtime_ms: Math.floor(Number(st.mtimeMs)), revision: revisionOf(st) };
}
const joinPath = (segs) => `/${segs.join("/")}`;

/**
 * The verbs over one root. o: { root (an absolute directory), fsx (tests), now }. Returns call(verb, params) -> result
 * (throws FilesError); call.close() removes the temporary files of stages still open.
 */
export function filesAt(root, { fsx = fs, now = Date.now, stageMax = STAGE_MAX, listMax = LIST_MAX } = {}) {
  const at = (path) => { const segs = segments(path); return { segs, abs: resolveUnder(root, segs, fsx) }; };
  const lstat = (abs) => { try { return fsx.lstatSync(abs, { bigint: true }); } catch (e) { if (e?.code === "ENOENT") return null; no("io"); } };
  const statEntry = (path, abs) => {
    const st = lstat(abs);
    if (!st) return null;
    if (st.isSymbolicLink()) no("symlink");
    return entryOf(path, st);
  };
  const exactKeys = (p, keys, optional = []) => p && typeof p === "object" && !Array.isArray(p) && Object.keys(p).every((k) => keys.includes(k) || optional.includes(k)) && keys.every((k) => Object.hasOwn(p, k));
  // (a stage holds its temporary file's fd from part 0: parts are written through it, never reopened by path, so a
  //  folder swapped meanwhile can't redirect them; the commit renames only the file that fd still is)
  const stages = new Map(); // id -> {path, base, abs, tmp, fd, size, next, t}
  const drop = (id) => {
    const g = stages.get(id);
    if (!g) return;
    stages.delete(id);
    try { fsx.closeSync(g.fd); } catch { /* (closed) */ }
    try { fsx.unlinkSync(g.tmp); } catch { /* (gone) */ }
  };
  const sweep = () => { for (const [id, g] of stages) if (now() - g.t > STAGE_IDLE_MS) drop(id); };
  // (the destination as a whole write finds it: a file or nothing, under an existing folder; the base matching)
  const target = (path, base) => {
    const { segs, abs } = at(path);
    if (segs.length === 0) no("is_folder");
    const parent = lstat(join(abs, ".."));
    if (!parent || !parent.isDirectory()) no("not_found");
    const cur = lstat(abs);
    if (cur?.isDirectory()) no("is_folder");
    if (cur?.isSymbolicLink()) no("symlink");
    if ((base === undefined && cur) || (base !== undefined && (!cur || revisionOf(cur) !== base))) no("conflict", cur ? entryOf(path, cur) : null);
    return { segs, abs, cur };
  };

  const verbs = {
    "workspace.stat"(p) {
      if (!exactKeys(p, ["path"])) no("bad_form");
      const { abs } = at(p.path);
      return statEntry(p.path, abs);
    },
    "workspace.list"(p) {
      if (!exactKeys(p, ["folder"], ["recursive", "cursor"]) || (p.recursive !== undefined && typeof p.recursive !== "boolean") || (p.cursor !== undefined && !/^\d{1,9}$/.test(p.cursor))) no("bad_form");
      const { segs, abs } = at(p.folder);
      const top = lstat(abs);
      if (!top) no("not_found");
      if (!top.isDirectory()) no("not_folder");
      const all = [];
      const walk = (dirSegs, dirAbs) => {
        let names;
        try { names = fsx.readdirSync(dirAbs).sort(); } catch { no("io"); }
        for (const n of names) {
          // (the trash is listed only when it is the folder asked for, as the workspace verb says)
          if (dirSegs.length === 0 && n === TRASH && segs.length === 0) continue;
          const s = [...dirSegs, n], a = join(dirAbs, n);
          let st;
          try { st = fsx.lstatSync(a, { bigint: true }); } catch { continue; } // (gone meanwhile)
          if (st.isSymbolicLink()) continue; // (never followed, never listed: nothing under one is reachable here)
          all.push(entryOf(joinPath(s), st));
          if (all.length > listMax) no("too_large");
          if (p.recursive && st.isDirectory()) walk(s, a);
        }
      };
      walk(segs, abs);
      const from = p.cursor === undefined ? 0 : Number(p.cursor);
      const page = all.slice(from, from + LIST_PAGE);
      return { entries: page, cursor: from + LIST_PAGE < all.length ? String(from + LIST_PAGE) : null };
    },
    "workspace.read"(p) {
      if (!exactKeys(p, ["path"], ["offset", "length"])) no("bad_form");
      const ranged = p.offset !== undefined || p.length !== undefined;
      const offset = p.offset ?? 0, length = p.length ?? READ_MAX;
      if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 1 || length > READ_MAX) no("bad_form");
      const { abs } = at(p.path);
      let fd;
      // (O_NONBLOCK: opening a FIFO or a device must never wait; anything that isn't a regular file is refused below)
      try { fd = fsx.openSync(abs, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); } catch (e) {
        if (e?.code === "ENOENT") no("not_found");
        if (e?.code === "ELOOP") no("symlink");
        if (e?.code === "EISDIR") no("is_folder");
        no("io");
      }
      try {
        const st = fsx.fstatSync(fd, { bigint: true });
        if (st.isDirectory()) no("is_folder");
        if (!st.isFile()) no("not_a_file");
        const size = Number(st.size);
        if (!ranged && size > READ_MAX) no("too_large", { size, read_max: READ_MAX });
        const want = Math.max(0, Math.min(length, size - offset));
        const buf = Buffer.alloc(want);
        let got = 0;
        while (got < want) { const n = fsx.readSync(fd, buf, got, want - got, offset + got); if (n === 0) break; got += n; }
        const bytes = buf.subarray(0, got);
        let content;
        if (!ranged) { const text = new TextDecoder("utf-8", { fatal: true }); try { content = { text: text.decode(bytes) }; } catch { content = { base64: bytes.toString("base64") }; } }
        else content = { base64: bytes.toString("base64") };
        return { entry: entryOf(p.path, st), content, offset, eof: offset + got >= size };
      } finally { fsx.closeSync(fd); }
    },
    "workspace.write"(p) {
      if (!exactKeys(p, ["path", "content"], ["base", "stage"]) || (p.base !== undefined && typeof p.base !== "string")) no("bad_form");
      const st = p.stage;
      if (st !== undefined && (!exactKeys(st, ["id", "part"], ["last"]) || typeof st.id !== "string" || !/^[A-Za-z0-9_-]{16,43}$/.test(st.id) || !Number.isSafeInteger(st.part) || st.part < 0 || (st.last !== undefined && typeof st.last !== "boolean"))) no("bad_form");
      const c = p.content;
      let bytes;
      if (exactKeys(c, ["text"]) && typeof c.text === "string") bytes = Buffer.from(c.text, "utf8");
      else if (exactKeys(c, ["base64"]) && typeof c.base64 === "string" && /^[A-Za-z0-9+/]*={0,2}$/.test(c.base64)) bytes = Buffer.from(c.base64, "base64");
      else no("bad_form");
      if (bytes.length > WRITE_MAX) { if (st) drop(st.id); no("too_large", { size: bytes.length, write_max: WRITE_MAX }); }
      if (st) return staged(p, st, bytes);
      const { segs, abs, cur } = target(p.path, p.base);
      const tmp = join(abs, "..", `.${segs.at(-1).slice(0, 200)}.sb-write-${process.pid}-${now()}`);
      try {
        const fd = fsx.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, cur ? Number(cur.mode) & 0o777 : 0o644);
        try { fsx.writeSync(fd, bytes); fsx.fsyncSync(fd); } finally { fsx.closeSync(fd); }
        fsx.renameSync(tmp, abs);
      } catch (e) { try { fsx.unlinkSync(tmp); } catch {} if (e instanceof FilesError) throw e; no("io"); }
      return statEntry(p.path, abs);
    },
    "workspace.mkdir"(p) {
      if (!exactKeys(p, ["path"])) no("bad_form");
      const { segs, abs } = at(p.path);
      if (segs.length === 0) return statEntry("/", root);
      const cur = lstat(abs);
      if (cur && !cur.isDirectory()) no("exists");
      try { fsx.mkdirSync(abs, { recursive: true, mode: 0o755 }); } catch { no("io"); }
      resolveUnder(root, segs, fsx); // (made under no link: checked again now that every component exists)
      return statEntry(p.path, abs);
    },
    "workspace.rename"(p) {
      if (!exactKeys(p, ["from", "to"])) no("bad_form");
      const a = at(p.from), b = at(p.to);
      if (a.segs.length === 0 || b.segs.length === 0) no("bad_form");
      if (b.segs.length > a.segs.length && a.segs.every((x, i) => b.segs[i] === x)) no("bad_form"); // (into itself)
      if (!lstat(a.abs)) no("not_found");
      if (lstat(b.abs)) no("exists");
      const parent = lstat(join(b.abs, ".."));
      if (!parent || !parent.isDirectory()) no("not_found");
      try { fsx.renameSync(a.abs, b.abs); } catch { no("io"); }
      return statEntry(p.to, b.abs);
    },
    "workspace.remove"(p) {
      if (!exactKeys(p, ["path"])) no("bad_form");
      const { segs, abs } = at(p.path);
      if (segs.length === 0 || (segs[0] === TRASH && segs.length === 1)) no("bad_form");
      if (!lstat(abs)) no("not_found");
      const trash = join(root, TRASH);
      const t = lstat(trash);
      if (t && !t.isDirectory()) no("io");
      if (t === null) { try { fsx.mkdirSync(trash, { mode: 0o700 }); } catch { no("io"); } }
      // (each removal gets its own new folder in the trash, made exclusively (mkdir fails if the name exists, and another
      //  is tried), and the item goes into it: two removals of the same path, even in the same millisecond, keep both)
      let slot = null;
      for (let i = 0; i < 8 && slot === null; i++) {
        const s = `${now()}-${randomBytes(4).toString("hex")}`;
        try { fsx.mkdirSync(join(trash, s), { mode: 0o700 }); slot = s; } catch (e) { if (e?.code !== "EEXIST") no("io"); }
      }
      if (slot === null) no("io");
      const name = segs.join("__").slice(0, 200);
      try { fsx.renameSync(abs, join(trash, slot, name)); } catch { try { fsx.rmdirSync(join(trash, slot)); } catch { /* (left empty) */ } no("io"); }
      return { trashed: `/${TRASH}/${slot}/${name}` };
    },
  };
  function staged(p, st, bytes) {
    sweep();
    let g = stages.get(st.id);
    if (st.part === 0) {
      if (g) no("bad_form", "stage open");
      if (stages.size >= STAGE_OPEN) no("too_large", { open_max: STAGE_OPEN });
      const { segs, abs, cur } = target(p.path, p.base);
      const tmp = join(abs, "..", `.${segs.at(-1).slice(0, 200)}.sb-stage-${process.pid}-${randomBytes(6).toString("hex")}`);
      let fd;
      try { fd = fsx.openSync(tmp, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, cur ? Number(cur.mode) & 0o777 : 0o644); } catch { no("io"); }
      g = { path: p.path, base: p.base, abs, tmp, fd, size: 0, next: 0, t: now() };
      stages.set(st.id, g);
    } else {
      if (!g || g.path !== p.path || p.base !== undefined) no("bad_form", "no such stage");
      if (st.part !== g.next) { drop(st.id); no("bad_form", "out of order"); }
    }
    if (g.size + bytes.length > stageMax) { drop(st.id); no("too_large", { size: g.size + bytes.length, stage_max: stageMax }); }
    try {
      for (let off = 0; off < bytes.length; ) off += fsx.writeSync(g.fd, bytes, off, bytes.length - off, g.size + off);
      if (st.last) fsx.fsyncSync(g.fd);
    } catch { drop(st.id); no("io"); }
    g.size += bytes.length; g.next += 1; g.t = now();
    if (!st.last) return { stage: st.id, size: g.size, next: g.next };
    try {
      const { abs } = target(g.path, g.base); // (checked again: the file may have changed while the parts came)
      const a = fsx.fstatSync(g.fd), b = fsx.lstatSync(g.tmp);
      if (a.dev !== b.dev || a.ino !== b.ino) no("io"); // (the name no longer the file written)
      fsx.renameSync(g.tmp, abs);
      stages.delete(st.id);
      try { fsx.closeSync(g.fd); } catch { /* (closed) */ }
      return statEntry(g.path, abs);
    } catch (e) { drop(st.id); if (e instanceof FilesError) throw e; no("io"); }
  }
  const call = (verb, params) => {
    if (!VERBS.has(verb)) no("bad_form", "unknown verb");
    return verbs[verb](params);
  };
  call.close = () => { for (const id of [...stages.keys()]) drop(id); };
  return call;
}

/**
 * The hub's "files" provider (hub-streams.mjs: providers.set("files", ...)). o: { root() (the host-scope root: the
 * person's home), agentRoot(agent) (an agent's workspace), agentExists(agent), log(line), fsx, now }.
 */
export function filesProvider(o) {
  const enc = (m) => new TextEncoder().encode(JSON.stringify(m));
  return (session) => ({
    async run(stream, meta) {
      // (the same agent dispatch decided on: the record's for agent scope, the named one for host scope, else none)
      const view = { scope: session.scope, agent: session.scope === "agent" ? session.record?.agent : undefined };
      const a = agentOf(meta?.agent, view, { agentExists: o.agentExists }, { required: session.scope === "agent" });
      if (!a.ok) { stream.close("error", "no such agent"); return; }
      const root = a.agent ? o.agentRoot(a.agent) : o.root();
      try { fs.mkdirSync(root, { recursive: true, mode: 0o700 }); } catch { /* (an unreadable root answers io per request) */ }
      const call = filesAt(root, { fsx: o.fsx, now: o.now, ...(o.stageMax ? { stageMax: o.stageMax } : {}), ...(o.listMax ? { listMax: o.listMax } : {}) });
      try {
        for await (const bytes of stream) {
          let req;
          try { req = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)); } catch { req = null; }
          const id = typeof req?.id === "string" && req.id.length <= 64 ? req.id : Number.isSafeInteger(req?.id) ? req.id : null;
          let out;
          if (!req || typeof req !== "object" || id === null) out = { ok: false, error: "bad_form" };
          else {
            try { out = { ok: true, result: call(req.verb, req.params) }; } catch (e) {
              out = e instanceof FilesError ? { ok: false, error: e.code, ...(e.detail !== undefined ? { detail: e.detail } : {}) } : { ok: false, error: "io" };
              if (!(e instanceof FilesError)) o.log?.(`files: ${String(e?.message ?? e).slice(0, 200)}`);
            }
          }
          try { await stream.send(enc({ id, ...out })); } catch { break; }
        }
      } finally { call.close(); }
    },
  });
}
