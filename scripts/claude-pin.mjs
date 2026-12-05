#!/usr/bin/env node
// The pin step for one Claude Code release, as scripts/codex-pin.mjs is for Codex: for each platform, npm's platform
// tarball of the Claude Agent SDK this repository depends on (@anthropic-ai/claude-agent-sdk-<platform>@<version>,
// the package that carries the `claude` binary), checked against the registry's integrity, then read by the agent's
// own tar reader (lib/codex-fetch.mjs) into a manifest of every file. Writes a PROPOSAL; it never writes
// lib/claude-pin.json, which changes only by a reviewed edit (lib/tool-fetch.mjs installs from it on first use).
//
//   node scripts/claude-pin.mjs <sdk-version> <out.json> [platform]   (one platform only, to add it to an existing pin)

import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { tarSink } from "../lib/codex-fetch.mjs";

// (the platforms lib/codex-fetch.mjs platformKey names: glibc Linux, macOS and Windows on x64; Linux and macOS on arm64)
export const PLATFORMS = ["linux-x64", "linux-arm64", "darwin-x64", "darwin-arm64", "win32-x64"];
const PIN_FILE = fileURLToPath(new URL("../lib/claude-pin.json", import.meta.url));
const PACKAGE = "@anthropic-ai/claude-agent-sdk";

export function checkOut(out, pinFile = PIN_FILE) {
  const target = resolve(out);
  let same = target === pinFile;
  try { same ||= realpathSync(target) === realpathSync(pinFile); } catch {}
  // (the same file by another name too: a hard link)
  try { const a = statSync(target), b = statSync(pinFile); same ||= a.dev === b.dev && a.ino === b.ino; } catch {}
  if (same) throw new Error("the proposal can't be written over lib/claude-pin.json: that file changes only by a reviewed edit");
  return target;
}

/** The proposal written to `target`: a new file put in place by rename (whatever else shares the old one's bytes keeps
 *  them), from a temp name of its own made exclusively (never a file already there by that name). */
export function writeProposal(target, obj) {
  const tmp = `${target}.${randomBytes(6).toString("hex")}.tmp`;
  writeFileSync(tmp, JSON.stringify(obj, null, 2) + "\n", { flag: "wx" });
  renameSync(tmp, target);
}

async function entry(version, platform, work) {
  const meta = await (await fetch(`https://registry.npmjs.org/${PACKAGE}-${platform}/${version}`)).json();
  if (meta.version !== version) throw new Error(`${platform}: the registry has no ${version}`);
  const url = meta.dist.tarball;
  if (!url.startsWith("https://registry.npmjs.org/")) throw new Error(`${platform}: the tarball isn't on registry.npmjs.org: ${url}`);
  const bytes = Buffer.from(await (await fetch(url)).arrayBuffer());
  const dir = mkdtempSync(join(work, `${platform}-`));
  const sink = tarSink(dir, null);
  sink.write(gunzipSync(bytes));
  const files = sink.end();
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const integrity = "sha512-" + createHash("sha512").update(bytes).digest("base64");
  if (integrity !== meta.dist.integrity) throw new Error(`${platform}: npm integrity mismatch`);
  const win = platform.startsWith("win32-");
  const bin = win ? "claude.exe" : "claude";
  if (!files[bin] || (!win && !files[bin].exec)) throw new Error(`${platform}: no executable ${bin}`);
  return { url, size: bytes.length, sha256, integrity, bin, binSha256: files[bin].sha256, files };
}

async function main([version, out, only]) {
  if (!/^\d+\.\d+\.\d+$/.test(version ?? "") || !out || (only && !PLATFORMS.includes(only))) {
    console.error("usage: node scripts/claude-pin.mjs <sdk-version> <out.json> [platform]");
    process.exit(2);
  }
  const target = checkOut(out);
  const work = mkdtempSync(join(process.env.TMPDIR || tmpdir(), "claude-pin-"));
  try {
    const platforms = {};
    for (const p of PLATFORMS) {
      if (only && p !== only) continue;
      platforms[p] = await entry(version, p, work);
      console.log(`${p}: ${platforms[p].size} B, ${Object.keys(platforms[p].files).length} files, claude ${platforms[p].binSha256}`);
    }
    writeProposal(target, { proposal: true, sdkVersion: version, platforms });
  } finally { rmSync(work, { recursive: true, force: true }); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main(process.argv.slice(2));
