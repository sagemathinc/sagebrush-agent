#!/usr/bin/env node
// The pin step for one release of an agent CLI installed on first use (lib/tool-fetch.mjs), as scripts/codex-pin.mjs
// is for Codex: for each platform, the vendor's npm platform tarball, checked against the registry's integrity, then
// read by the agent's own tar reader (lib/codex-fetch.mjs) into a manifest of every file. Writes a PROPOSAL; it never
// writes a lib/<tool>-pin.json, which changes only by a reviewed edit.
//
//   node scripts/tool-pin.mjs <tool> <version> <out.json> [platform]
//   tools: claude (the Claude Agent SDK's platform package that ships Claude Code; <version> is the SDK's), opencode

import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { tarSink } from "../lib/codex-fetch.mjs";

// (the platforms lib/codex-fetch.mjs platformKey names: glibc Linux, macOS and Windows on x64; Linux and macOS on arm64)
export const PLATFORMS = ["linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64", "win32-x64"];
const win = (p) => p.startsWith("win32-");

/** Each tool: its npm platform package, the executable in it, and its reviewed pin file. */
export const TOOLS = Object.freeze({
  claude: { pkg: (p) => `@anthropic-ai/claude-agent-sdk-${p}`, bin: (p) => (win(p) ? "claude.exe" : "claude"), versionKey: "sdkVersion" },
  opencode: { pkg: (p) => `opencode-${p.replace(/^win32-/, "windows-")}`, bin: (p) => (win(p) ? "bin/opencode.exe" : "bin/opencode"), versionKey: "version" },
});
export const pinFile = (tool) => fileURLToPath(new URL(`../lib/${tool}-pin.json`, import.meta.url));

export function checkOut(tool, out, pin = pinFile(tool)) {
  const target = resolve(out);
  let same = target === pin;
  try { same ||= realpathSync(target) === realpathSync(pin); } catch {}
  // (the same file by another name too: a hard link)
  try { const a = statSync(target), b = statSync(pin); same ||= a.dev === b.dev && a.ino === b.ino; } catch {}
  if (same) throw new Error(`the proposal can't be written over lib/${tool}-pin.json: that file changes only by a reviewed edit`);
  return target;
}

/** The proposal written to `target`: a new file put in place by rename (whatever else shares the old one's bytes keeps
 *  them), from a temp name of its own made exclusively (never a file already there by that name). */
export function writeProposal(target, obj) {
  const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", { flag: "wx" });
  renameSync(tmp, target);
}

/** A registry answer, only when it is a success: an error status is never a release to pin, whatever its body. */
export async function okFetch(url, fetchFn = fetch) {
  const res = await fetchFn(url);
  if (!res.ok) throw new Error(`${url}: the registry answered ${res.status}`);
  return res;
}

export async function entry(tool, version, platform, work, fetchFn = fetch) {
  const t = TOOLS[tool], name = t.pkg(platform);
  const meta = await (await okFetch(`https://registry.npmjs.org/${name}/${version}`, fetchFn)).json();
  if (meta.version !== version) throw new Error(`${platform}: the registry has no ${name}@${version}`);
  const url = meta.dist.tarball;
  if (!url.startsWith("https://registry.npmjs.org/")) throw new Error(`${platform}: the tarball isn't on registry.npmjs.org: ${url}`);
  const bytes = Buffer.from(await (await okFetch(url, fetchFn)).arrayBuffer());
  const dir = mkdtempSync(join(work, `${platform}-`));
  const sink = tarSink(dir, null);
  sink.write(gunzipSync(bytes));
  const files = sink.end();
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const integrity = "sha512-" + createHash("sha512").update(bytes).digest("base64");
  if (integrity !== meta.dist.integrity) throw new Error(`${platform}: npm integrity mismatch`);
  const bin = t.bin(platform);
  if (!files[bin] || (!win(platform) && !files[bin].exec)) throw new Error(`${platform}: no executable ${bin}`);
  return { url, size: bytes.length, sha256, integrity, bin, binSha256: files[bin].sha256, files };
}

async function main([tool, version, out, only]) {
  if (!TOOLS[tool] || !/^\d+\.\d+\.\d+$/.test(version ?? "") || !out || (only && !PLATFORMS.includes(only))) {
    console.error(`usage: node scripts/tool-pin.mjs <${Object.keys(TOOLS).join("|")}> <version> <out.json> [platform]`);
    process.exit(2);
  }
  const target = checkOut(tool, out);
  const work = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "tool-pin-"));
  try {
    const platforms = {};
    for (const p of PLATFORMS) {
      if (only && p !== only) continue;
      platforms[p] = await entry(tool, version, p, work);
      console.log(`${p}: ${platforms[p].size} B, ${Object.keys(platforms[p].files).length} files, ${platforms[p].bin} ${platforms[p].binSha256}`);
    }
    writeProposal(target, { proposal: true, tool, [TOOLS[tool].versionKey]: version, platforms });
  } finally { rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main(process.argv.slice(2));
