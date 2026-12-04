// The Delegate runner's Deno and engine (lib/runner-pin.json): each one pinned npm tarball, fetched by the same
// reviewed path as the pinned Codex (lib/codex-fetch.mjs: https to registry.npmjs.org only, bounded download and
// unpack, only the manifest's regular files, an atomic install into a private cache), and checked again, every file,
// at every use.  Never a `deno` or `sagebrush` on PATH or in node_modules/.bin.  Nothing here runs either of them.

import { lstatSync, mkdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, sep, win32 } from "node:path";
import { platformKey, windowsLocalAppData } from "./codex-fetch.mjs";
import { ensurePinned } from "./tool-fetch.mjs";
import { windowsPrivateProblem } from "./win-acl.mjs";

export const RUNNER_PIN = JSON.parse(readFileSync(new URL("./runner-pin.json", import.meta.url), "utf8"));

/** Where the runner's pinned files are kept: as the Codex cache, with runner/ in place of codex/. */
export function runnerCacheRoot(env = process.env, platform = process.platform, home = homedir()) {
  if (platform === "win32") return win32.join(windowsLocalAppData(env, home), "sagebrush-agent", "runner");
  const xdg = env.XDG_CACHE_HOME;
  const base = platform === "darwin" ? join(home, "Library", "Caches") : xdg && xdg.startsWith(sep) ? xdg : join(home, ".cache");
  return join(base, "sagebrush-agent", "runner");
}

export class RunnerFetchError extends Error {
  constructor(code, message) { super(message); this.code = code; }
}

// (sagebrush-agent/ and sagebrush-agent/runner/: made 0700 if missing; lstat'ed, so a link is refused, as is a folder
//  of another account or open to others: on Windows, by its owner and access list (win-acl.mjs), as the Codex cache)
export function privateDirs(root, { platform = process.platform, acl = windowsPrivateProblem } = {}) {
  const dirs = [join(root, ".."), root];
  for (const d of dirs) {
    try { mkdirSync(d, { mode: 0o700 }); } catch (e) { if (e.code !== "EEXIST") throw e; }
    const s = lstatSync(d);
    if (!s.isDirectory() || (platform !== "win32" && ((process.getuid && s.uid !== process.getuid()) || (s.mode & 0o077)))) throw new RunnerFetchError("runner_cache", "the runner's cache folder isn't a private folder of this account");
  }
  if (platform === "win32") {
    const why = acl(dirs);
    if (why) throw new RunnerFetchError("runner_cache", `the runner's cache folder isn't a private folder of this account: ${why}`);
  }
}

/** One pinned entry, ready: its verified folder under `root`, as `name` (the one install-on-first-use path,
 * lib/tool-fetch.mjs, in the runner's codes and words). */
export function ensureEntry(root, name, entry, what, { signal, fetchFn } = {}) {
  return ensurePinned({ root, name, entry, what, prefix: "runner", Fail: RunnerFetchError, signal, fetchFn, cache: (r) => privateDirs(r) });
}

/** Why runs can't use this computer's pins at all, or null: the platform, and an engine pinned. */
export function pinProblem(pin = RUNNER_PIN, platform = platformKey()) {
  if (!platform || !pin.deno?.platforms?.[platform]) return `runs aren't available on ${process.platform}-${process.arch} in this version`;
  if (!pin.engine) return "no engine with confinement is pinned yet";
  return null;
}

/** The pinned Deno and engine, verified: absolute paths of the `deno` executable and the engine's entry file. */
export async function ensureRunner({ pin = RUNNER_PIN, root = runnerCacheRoot(), platform = platformKey(), signal, fetchFn } = {}) {
  const why = pinProblem(pin, platform);
  if (why) throw new RunnerFetchError("runner_platform", why);
  const d = pin.deno.platforms[platform], e = pin.engine;
  const denoDir = await ensureEntry(root, `deno-${pin.deno.version}-${platform}`, d, "Deno", { signal, fetchFn });
  const engineDir = await ensureEntry(root, `engine-${e.version}`, e, "engine", { signal, fetchFn });
  return { deno: join(denoDir, d.bin), engine: join(engineDir, e.entry), denoDir, engineDir };
}
