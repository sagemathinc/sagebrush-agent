// Which binary an agent's CLI runs on this host (the coordinator's GO on install on first use, Dec 4 2026): the pinned
// release by default, installed on first use when the person starts that agent (lib/tool-fetch.mjs: npm only, every
// file pinned, a private per-account cache, re-verified at each use); the CLI's name on PATH only when the agent's
// runtime opts in with "bin": "path". Either way the host says which binary and which version ran (a cli_bin line), so
// a person who chose PATH sees it.
//
// Nothing here reads or touches a CLI's login, keys or settings: the CLI runs with the person's own credential, as
// before. The cache is outside the saved workspace (re-fetched on first use, never saved and restored).

import { spawn } from "node:child_process";
import { accessSync, constants, readFileSync, statSync } from "node:fs";
import { CLAUDE_PIN, CLAUDE_PINNED, ensureClaude } from "../../claude-cli.mjs";
import { PIN as CODEX_PIN, ensureCodex, platformKey } from "../../codex-fetch.mjs";
import { ensurePinned, pinAgeDays, STALE_DAYS, toolCacheRoot } from "../../tool-fetch.mjs";
import { delimiter, isAbsolute, join } from "node:path";

export const OPENCODE_PIN = JSON.parse(readFileSync(new URL("../../opencode-pin.json", import.meta.url), "utf8"));

/** The pinned OpenCode, installed on first use: { bin, version }. */
export async function ensureOpencode({ env = process.env, pin = OPENCODE_PIN, platform = platformKey(), signal, onProgress, fetchFn } = {}) {
  const entry = platform && pin.platforms?.[platform];
  if (!entry) throw Object.assign(new Error(`no pinned OpenCode for ${process.platform}-${process.arch}`), { code: "opencode_platform" });
  const dir = await ensurePinned({ root: toolCacheRoot("opencode", env), name: `${pin.version}-${platform}`, entry, what: "OpenCode", prefix: "opencode", signal, onProgress, fetchFn });
  return { bin: join(dir, entry.bin), version: pin.version };
}

/** Each CLI's pin, for its date (pinnedAt). */
export const PINS = Object.freeze({ claude: CLAUDE_PINNED, codex: CODEX_PIN, opencode: OPENCODE_PIN });

/** The pinned install of each CLI: { bin, version }. Claude Code's own version is asked as well (the binary may be the
 *  one installed with the agent, from node_modules, not only a hash-checked copy): another is refused, claude_version. */
export const PINNED = Object.freeze({
  claude: async (o) => {
    const bin = await ensureClaude(o);
    const said = await (o.probe ?? probeVersion)(bin, { env: o.env });
    if (said !== `${CLAUDE_PIN} (Claude Code)`) throw Object.assign(new Error(`the Claude Code here says ${JSON.stringify(said)}, not the pinned ${CLAUDE_PIN}`), { code: "claude_version" });
    return { bin, version: CLAUDE_PIN };
  },
  codex: async (o) => { const c = await ensureCodex(o); return { bin: c.bin, version: c.version }; },
  opencode: (o) => ensureOpencode(o),
});

/** The CLI's absolute path on PATH: absolute entries only (a relative one would mean another file in the agent's own
 *  folder), an executable regular file; or null. */
export function onPath(cli, env = process.env) {
  for (const d of String(env.PATH ?? "").split(delimiter)) {
    if (!d || !isAbsolute(d)) continue;
    const p = join(d, cli);
    try { if (statSync(p).isFile()) { accessSync(p, constants.X_OK); return p; } } catch { /* (not this one) */ }
  }
  return null;
}

/** What a binary says its version is (its first line, cut), or null. Asked without blocking, and killed at limitMs:
 *  the host stays responsive whatever it does. Named, never trusted for anything but the check above. */
export function probeVersion(bin, { env = process.env, limitMs = 10_000, spawnFn = spawn } = {}) {
  return new Promise((resolve) => {
    let out = "", done = false, t = null;
    const finish = (v) => { if (done) return; done = true; clearTimeout(t); resolve(v); };
    let p;
    try { p = spawnFn(bin, ["--version"], { env, stdio: ["ignore", "pipe", "ignore"], windowsHide: true }); } catch { finish(null); return; }
    t = setTimeout(() => { try { p.kill("SIGKILL"); } catch { /* (gone) */ } finish(null); }, limitMs);
    p.stdout?.on("data", (d) => { if (out.length < 4096) out += d; });
    p.on("error", () => finish(null));
    p.on("close", (code) => { const line = out.trim().split("\n")[0]; finish(code === 0 && line ? line.slice(0, 80) : null); });
  });
}

/**
 * The binary this agent's turns run: { bin, version, source: "pinned" | "path" }. The pinned one is installed now if
 * it isn't yet (onProgress(got, size) as it downloads); PATH's by its absolute path, so what's asked and what runs are
 * the same file. A failure throws with a closed code: <cli>_platform | _cache | _download | _archive (the install),
 * _version (Claude Code not the pinned release), _missing (opted into PATH, and none there).
 */
export async function resolveCli(runtime, { env = process.env, signal, onProgress, pinned = PINNED, pins = PINS, probe = probeVersion, which = onPath, now = Date.now() } = {}) {
  if (runtime.bin === "path") {
    const bin = which(runtime.cli, env);
    if (!bin) throw Object.assign(new Error(`no ${runtime.cli} on PATH, which this agent's runtime chose ("bin": "path")`), { code: `${runtime.cli}_missing` });
    return { bin, version: await probe(bin, { env }), source: "path" };
  }
  const r = await pinned[runtime.cli]({ env, signal, onProgress, probe });
  // (the pin's date, and stale past STALE_DAYS or with no date that can be read: said with which binary runs, so a
  //  stale pin is seen where it runs)
  const age = pinAgeDays(pins[runtime.cli], now);
  return { bin: r.bin, version: r.version, source: "pinned", ...(age !== null ? { pinned_at: pins[runtime.cli].pinnedAt } : {}), ...(age === null || age > STALE_DAYS ? { stale: true } : {}) };
}
