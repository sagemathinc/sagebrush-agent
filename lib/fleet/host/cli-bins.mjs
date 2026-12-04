// Which binary an agent's CLI runs on this host (the coordinator's GO on install on first use, Dec 4 2026): the pinned
// release by default, installed on first use when the person starts that agent (lib/tool-fetch.mjs: npm only, every
// file pinned, a private per-account cache, re-verified at each use); the CLI's name on PATH only when the agent's
// runtime opts in with "bin": "path". Either way the host says which binary and which version ran (a cli_bin line), so
// a person who chose PATH sees it.
//
// Nothing here reads or touches a CLI's login, keys or settings: the CLI runs with the person's own credential, as
// before. The cache is outside the saved workspace (re-fetched on first use, never saved and restored).

import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { CLAUDE_PIN, CLAUDE_PINNED, ensureClaude } from "../../claude-cli.mjs";
import { PIN as CODEX_PIN, ensureCodex, platformKey } from "../../codex-fetch.mjs";
import { ensurePinned, pinAgeDays, STALE_DAYS, toolCacheRoot } from "../../tool-fetch.mjs";
import { join } from "node:path";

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

/** The pinned install of each CLI: { bin, version }. */
export const PINNED = Object.freeze({
  claude: async (o) => ({ bin: await ensureClaude(o), version: CLAUDE_PIN }),
  codex: async (o) => { const c = await ensureCodex(o); return { bin: c.bin, version: c.version }; },
  opencode: (o) => ensureOpencode(o),
});

/** What a CLI on PATH says its version is (its first line, cut), or null: named, never trusted for anything. */
export function pathVersion(cli, { env = process.env, run = spawnSync } = {}) {
  const r = run(cli, ["--version"], { env, encoding: "utf8", timeout: 10_000, windowsHide: true });
  const line = String(r.stdout ?? "").trim().split("\n")[0];
  return r.error || r.status !== 0 || !line ? null : line.slice(0, 80);
}

/**
 * The binary this agent's turns run: { bin, version, source: "pinned" | "path" }. The pinned one is installed now if
 * it isn't yet (onProgress(got, size) as it downloads). A failed install throws with the closed code
 * <cli>_platform | _cache | _download | _archive.
 */
export async function resolveCli(runtime, { env = process.env, signal, onProgress, pinned = PINNED, pins = PINS, version = pathVersion, now = Date.now() } = {}) {
  if (runtime.bin === "path") return { bin: runtime.cli, version: version(runtime.cli, { env }), source: "path" };
  const r = await pinned[runtime.cli]({ env, signal, onProgress });
  // (the pin's date, and stale past STALE_DAYS: said with which binary ran, so a stale pin is seen where it runs)
  const age = pinAgeDays(pins[runtime.cli], now);
  return { bin: r.bin, version: r.version, source: "pinned", ...(age !== null ? { pinned_at: pins[runtime.cli].pinnedAt, ...(age > STALE_DAYS ? { stale: true } : {}) } : {}) };
}
