// One way this agent gets a vendor's pinned program on first use (the coordinator's GO, Dec 4 2026: Claude Code, Codex
// and OpenCode installed just in time): each one npm platform tarball, pinned by size, sha256, integrity and every
// file (lib/<tool>-pin.json), fetched by the reviewed path in lib/codex-fetch.mjs (https to registry.npmjs.org only,
// bounded download and unpack, only the manifest's regular files), installed atomically into a private per-account
// cache, and checked again, every file, at every use. The pinned Codex, the Delegate runner's Deno and engine, and the
// pinned Claude Code all come through ensurePinned.
//
// Nothing here reads, copies or changes a program's login, keys or settings: the cache holds only the vendor's files,
// and the program runs with the person's own credential, as before.
//
// Out of scope: someone who can already write the person's files or this process; the cache is not an OS boundary.

import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, realpathSync, readFileSync, readlinkSync, renameSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { dirname, join, sep, win32 } from "node:path";
import { CodexFetchError, fetchInto, treeMatches, windowsLocalAppData } from "./codex-fetch.mjs";
import { windowsPrivateProblem } from "./win-acl.mjs";

/** Whether this is Linux without glibc (musl, as Alpine): the pins' Linux builds are glibc's, so none runs here. */
export function isMusl() {
  if (process.platform !== "linux") return false;
  try { return !process.report?.getReport?.().header?.glibcVersionRuntime; } catch { return false; }
}

/** An install-on-first-use failure: `code` is `<prefix>_platform | _cache | _download | _archive`. */
export class ToolFetchError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

/** Where one tool's pinned releases are kept: ~/Library/Caches/sagebrush-agent/<tool> on macOS, %LOCALAPPDATA% (an
 *  absolute path, else ~\AppData\Local) then sagebrush-agent\<tool> on Windows, else $XDG_CACHE_HOME (absolute) or
 *  ~/.cache, then sagebrush-agent/<tool>. On macOS and Linux, $SB_TOOL_CACHE (absolute) replaces that base: for a home
 *  on a filesystem mounted noexec (a container's tmpfs, a hardened /home), where the pinned programs couldn't run; the
 *  same private-directory checks apply there. It should be a directory the person owns (or a sticky one, as /tmp): in
 *  a shared, non-sticky one another account could swap sagebrush-agent/ between the check and its use. */
export function toolCacheRoot(tool, env = process.env, platform = process.platform, home = homedir()) {
  if (platform === "win32") return win32.join(windowsLocalAppData(env, home), "sagebrush-agent", tool);
  const own = env.SB_TOOL_CACHE, xdg = env.XDG_CACHE_HOME;
  // (an existing SB_TOOL_CACHE by its real path: join would collapse "link/.." by name, where the kernel follows the link
  //  first, and the cache would land on another mount than the one asked for)
  const real = (p) => { try { return realpathSync.native(p); } catch { return p; } };
  const base = own && own.startsWith(sep) ? real(own) : platform === "darwin" ? join(home, "Library", "Caches") : xdg && xdg.startsWith(sep) ? xdg : join(home, ".cache");
  return join(base, "sagebrush-agent", tool);
}

/** The cache's own two directories (sagebrush-agent/ and its tool's): made 0700 if missing; lstat'ed, so a link (or a
 *  junction) is refused, as is another owner. Private on POSIX by mode; on Windows by owner and access list. */
/**
 * Whether gid is this account's own private group (the usual Linux "user private group", which a umask of 0002 makes
 * group-writable folders for): named after this account, no other account has it as its primary group, and no one
 * else is listed in it. Read from /etc/passwd and /etc/group; a group not there (accounts from LDAP or SSSD, whose
 * shared primary groups such as "users" list no members locally) and anything that can't be read is no.
 */
export function ownPrivateGroup(gid, { uid = process.getuid?.(), user = (() => { try { return userInfo().username; } catch { return null; } })(), read = (f) => readFileSync(f, "utf8") } = {}) {
  if (!Number.isSafeInteger(gid) || !Number.isSafeInteger(uid) || process.getgid?.() !== gid) return false;
  try {
    for (const l of read("/etc/passwd").split("\n")) {
      const f = l.split(":");
      if (f.length >= 4 && Number(f[3]) === gid && Number(f[2]) !== uid) return false;
    }
    let named = false;
    for (const l of read("/etc/group").split("\n")) {
      const f = l.split(":");
      if (f.length < 4 || Number(f[2]) !== gid) continue;
      if (f[3].split(",").some((m) => m && m !== user)) return false;
      if (user && f[0] === user) named = true;
    }
    return named;
  } catch { return false; }
}

/**
 * Every folder the system looks a name up in on its way to the absolute POSIX path `p`, following each link one hop at a
 * time from where it is: the folders above p, the folders a link's target passes through (however many links, in any
 * folder along the way), and the real place itself. Whoever can change any of them can change where p leads.
 */
export function lookupDirs(p, { lstat = lstatSync, readlink = readlinkSync } = {}) {
  const seen = new Set(["/"]);
  let cur = "/", rest = p.split("/").filter(Boolean), hops = 0;
  while (rest.length) {
    const name = rest.shift();
    if (name === ".") continue;
    if (name === "..") { cur = dirname(cur); seen.add(cur); continue; }
    const next = cur === "/" ? `/${name}` : `${cur}/${name}`;
    if (lstat(next).isSymbolicLink()) {
      if (++hops > 40) throw Object.assign(new Error(`too many links on the way to ${p}`), { code: "ELOOP" });
      const t = readlink(next);
      if (t.startsWith("/")) cur = "/";
      rest = [...t.split("/").filter(Boolean), ...rest];
      continue;
    }
    cur = next;
    seen.add(cur);
  }
  return [...seen];
}

export function privateCache(root, { what, prefix, Fail = ToolFetchError, platform = process.platform, acl = windowsPrivateProblem, privateGroup = ownPrivateGroup, lookup = lookupDirs }) {
  const dirs = [dirname(root), root];
  const ours = (s) => !process.getuid || s.uid === process.getuid();
  // (the base they're in, ~/.cache or $XDG_CACHE_HOME, and every folder the system passes through to reach it: those
  //  above it, and through every link on the way, wherever its target is (lookupDirs). No one else may rename
  //  sagebrush-agent/, a folder holding it, or a link leading to it, and put another in its place, so each is this
  //  account's or root's, and writable by no one else unless sticky, as /tmp)
  const base = dirname(dirname(root));
  if (platform !== "win32") {
    let path;
    try { path = lookup(base); } catch { throw new Fail(`${prefix}_cache`, `the ${what} cache directory's folder can't be resolved: ${base}`); }
    for (const d of path) {
      let b;
      try { b = lstatSync(d); } catch { b = null; }
      // (group-writable is fine when the group is this account's own private group: a login umask of 0002 makes ~/.cache so)
      const groupOk = !(b?.mode & 0o020) || privateGroup(b.gid);
      if (!b || !b.isDirectory() || !(ours(b) || b.uid === 0) || (((b.mode & 0o002) || !groupOk) && !(b.mode & 0o1000))) {
        throw new Fail(`${prefix}_cache`, `the ${what} cache directory is in a folder others can change: ${d}`);
      }
    }
  }
  for (const d of dirs) {
    try { mkdirSync(d, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; }
    const s = lstatSync(d);
    if (!s.isDirectory() || (platform !== "win32" && (!ours(s) || (s.mode & 0o077)))) throw new Fail(`${prefix}_cache`, `the ${what} cache directory isn't a private directory of this account`);
  }
  // (on Windows, the base too (%LOCALAPPDATA%): an account that may delete its children could put another
  //  sagebrush-agent in place of ours)
  if (platform === "win32") {
    const why = acl([base, ...dirs]);
    if (why) throw new Fail(`${prefix}_cache`, `the ${what} cache directory isn't a private directory of this account: ${why}`);
  }
}

// (the shared fetcher's errors, in this tool's words: codex_* codes as <prefix>_*, "Codex" as what was fetched)
const reword = (e, what, prefix, Fail) => {
  if (!(e instanceof CodexFetchError) || prefix === "codex") return e;
  return new Fail(e.code.replace(/^codex_/, `${prefix}_`), e.message.replace(/Codex/g, what));
};

/**
 * One pinned entry, ready: its verified directory `root/name`. Fetched the first time (onProgress(got, size) as it
 * downloads); a cached copy that no longer matches is moved aside (never deleted: it may not be ours) and fetched once
 * more. Failures are `Fail(code, message)` with the codes `<prefix>_cache | _cache_noexec | _download | _archive`.
 */
export async function ensurePinned({ root, name, entry, what, prefix, Fail = ToolFetchError, signal, onProgress, fetchFn, limits, cache = privateCache }) {
  // (the cache's base, ~/.cache or $XDG_CACHE_HOME, made if missing, as any program would: a fresh account has none.
  //  Only sagebrush-agent/ and the tool's own folder below it are ours, private and checked)
  try { mkdirSync(dirname(dirname(root)), { recursive: true, mode: 0o700 }); } catch { /* (the check below says why) */ }
  cache(root, { what, prefix, Fail });
  execProbe(root, { what, prefix, Fail });
  const final = join(root, name);
  const present = () => { try { lstatSync(final); return true; } catch { return false; } };
  if (present()) {
    if (treeMatches(final, entry.files)) return final;
    try { renameSync(final, `${final}.bad-${randomBytes(4).toString("hex")}`); } catch { throw new Fail(`${prefix}_cache`, `the cached ${what} doesn't match its pin and can't be moved aside`); }
  }
  let temp;
  try { temp = await fetchInto(root, entry, { signal, onProgress, fetchFn, ...(limits ? { limits } : {}) }); } catch (e) { throw reword(e, what, prefix, Fail); }
  try { renameSync(temp, final); } catch {
    // (another agent put one in place first: kept if it matches, never replaced; ours goes)
    try { if (lstatSync(temp).isDirectory()) rmSync(temp, { recursive: true, force: true }); } catch {}
    if (!present()) throw new Fail(`${prefix}_cache`, `the fetched ${what} couldn't be put in place`);
  }
  if (!treeMatches(final, entry.files)) throw new Fail(`${prefix}_archive`, `the cached ${what} doesn't match its pin`);
  return final;
}

/** The mount a path is on, from /proc/self/mountinfo (Linux): { point, options }, or null when it can't be read. */
export function mountOf(path, mountinfo = () => readFileSync("/proc/self/mountinfo", "utf8")) {
  let best = null;
  try {
    for (const line of mountinfo().split("\n")) {
      const f = line.split(" ");
      if (f.length < 6) continue;
      const point = f[4].replace(/\\(\d{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));
      if ((path === point || path.startsWith(point === "/" ? "/" : `${point}/`)) && (!best || point.length >= best.point.length)) best = { point, options: f[5] };
    }
  } catch { return null; }
  return best;
}

/**
 * Whether programs can run from the cache: a tiny script is written there and run. A filesystem mounted noexec (a
 * container's tmpfs HOME, a hardened /home) refuses it with EACCES or EPERM: that's `<prefix>_cache_noexec`, naming the
 * mount and the way out ($SB_TOOL_CACHE), instead of a pinned program that would later fail to start with no reason
 * given. Skipped on Windows, and when the probe itself can't be written or there's no /bin/sh: those aren't this.
 */
export function execProbe(root, { what, prefix, Fail = ToolFetchError, platform = process.platform, run = spawnSync, mountinfo } = {}) {
  if (platform === "win32") return;
  const probe = join(root, `.exec-probe-${randomBytes(4).toString("hex")}`);
  // (mode set explicitly: writeFileSync's mode goes through the umask, and 0177 would leave the probe unrunnable on a
  //  filesystem that runs programs fine)
  try { writeFileSync(probe, "#!/bin/sh\nexit 0\n", { mode: 0o700, flag: "wx" }); } catch { return; }
  try { chmodSync(probe, 0o700); } catch { try { unlinkSync(probe); } catch { /* (gone) */ } return; }
  let r;
  try { r = run(probe, [], { timeout: 10_000, stdio: "ignore" }); } finally { try { unlinkSync(probe); } catch { /* (gone) */ } }
  const code = r?.error?.code;
  if (code !== "EACCES" && code !== "EPERM") return;
  const m = mountOf(root, mountinfo);
  const where = m ? `${m.point} is mounted ${/(^|,)noexec(,|$)/.test(m.options) ? "noexec" : `(${m.options})`}` : "its filesystem doesn't allow running programs";
  throw new Fail(`${prefix}_cache_noexec`, `the ${what} can't run from its cache at ${root}: ${where}. Set SB_TOOL_CACHE to an absolute directory where programs can run`);
}

/** A pin older than this many days is stale: the host says so (cli_bin's stale), and the weekly pin bump moves it. */
export const STALE_DAYS = 30;
/** How many whole days since the pin's pinnedAt (YYYY-MM-DD, a real calendar day, not in the future), or null when it
 *  has none that can be read (callers count that as stale). */
export function pinAgeDays(pin, now = Date.now()) {
  const d = typeof pin?.pinnedAt === "string" && /^\d{4}-\d{2}-\d{2}$/.test(pin.pinnedAt) ? new Date(`${pin.pinnedAt}T00:00:00Z`) : null;
  // (a day that doesn't exist, 2026-02-30, rolls over in Date: refused by reading it back)
  if (!d || Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== pin.pinnedAt) return null;
  const age = Math.floor((now - d.getTime()) / 86_400_000);
  return age < 0 ? null : age;
}
