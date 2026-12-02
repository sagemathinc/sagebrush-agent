// `sagebrush-agent say` (lib/fleet/client/say.mjs) end to end on loopback: the real host listener with a fixture fleet,
// the inbox bridge (channel-inbox.mjs attachChat) on each browser session, and a fake host side that acks the inbox
// file and appends a reply and the turn's end. Through openChannel, through the command (one-shot --json, in process and
// as the real bin), a stale host_gen reported as the client's error, and the config file's mode and owner checks.
import assert from "node:assert/strict";
import fs, { mkdtempSync, readdirSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore } from "../lib/fleet/channel/accept.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { startListener } from "../lib/fleet/host/listener.mjs";
import { appendLine } from "../lib/fleet/host/user-turns.mjs";
import { attachChat } from "../lib/fleet/host/channel-inbox.mjs";
import { main, openChannel, readConfig } from "../lib/fleet/client/say.mjs";

const AUD = "https://dev.sagebrush.space";
const BIN = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
const HOST_GEN = 3;
const until = async (f, ms = 10_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 10); }); } };

/**
 * A fleet (one native device, one host), the listener on an ephemeral loopback port admitting records whose host_gen
 * is HOST_GEN, the bridge on every browser session, and a fake turn runner: each inbox file is acked (removed), then a
 * reply to it and the turn's end are appended. Writes the client config (0600). Resolves { port, config, path, s }.
 */
async function setup(t) {
  const fleet = newId(), agent = newId(), seed = Buffer.alloc(32, 77);
  const N = keyFromSeed(seed), nId = newId(), rec = keyFromSeed(Buffer.alloc(32, 78));
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), { aud: AUD, fleet })).state;
  const host = newId(), H = keyFromSeed(Buffer.alloc(32, 79)), encKey = x25519Generate();
  const fp = await hostFingerprint(host, H.raw, encKey.raw);
  const cert = await verifyHostCert(seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N), { aud: AUD, fleet, chain });
  const s = mkdtempSync(join(tmpdir(), "sb-say-"));
  fs.chmodSync(s, 0o700);
  fs.mkdirSync(join(s, "channels"), { mode: 0o700 });
  const lock = await lockDir(join(s, "channels"));
  const bridges = [];
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host, aud: AUD, fleet }, encKey, cert, chain: () => chain, store: openChannelStore(join(s, "channels"), lock),
    live: (r) => { if (r.host_gen !== HOST_GEN) throw Object.assign(new Error("stale"), { code: "stale_generation" }); }, peerLive: () => {},
    onSession: (sess) => { if (sess.kind === "browser") bridges.push(attachChat(sess, { stateDir: s, pollMs: 10 })); } });
  // (the fake turn runner)
  const inbox = join(s, "inbox", agent), home = join(s, "agents", agent);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  const runner = setInterval(() => {
    let names = [];
    try { names = readdirSync(inbox).filter((n) => n.endsWith(".json")); } catch { /* (none yet) */ }
    for (const n of names) {
      const m = JSON.parse(fs.readFileSync(join(inbox, n), "utf8"));
      unlinkSync(join(inbox, n));
      appendLine(join(home, "replies.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), type: "reply", seq_in_reply_to: m.seq, text: `echo: ${m.body} (from ${m.from.name})` })}\n`);
      appendLine(join(home, "replies.jsonl"), `${JSON.stringify({ at: new Date().toISOString(), type: "turn_ended" })}\n`);
    }
  }, 10);
  t.after(async () => { clearInterval(runner); for (const b of bridges) b.stop(); await L.close(); await lock.release(); rmSync(s, { recursive: true, force: true }); });
  const config = { aud: AUD, fleet, agent, host, host_enc_key: b64(encKey.raw), host_gen: HOST_GEN, device: { id: nId, seed: seed.toString("hex") } };
  const path = join(s, "client.json");
  writeFileSync(path, JSON.stringify(config), { mode: 0o600 });
  return { port: L.addresses()[0].port, config, path, s };
}

const collect = () => { const o = { text: "", write(t) { o.text += t; return true; } }; return o; };
const lines = (o) => o.text.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));
const shape = (ls) => ls.map((m) => (m.type === "receipt" ? `receipt ${m.state}` : m.type));

test("openChannel: the message, accepted, the receipt, the reply and the turn's end", async (t) => {
  const x = await setup(t);
  const ch = await openChannel(readConfig(x.path), `127.0.0.1:${x.port}`);
  ch.send({ thread: "t-1", body: "hello" });
  const got = [];
  for await (const m of ch.messages) { got.push(m); if (m.type === "turn_ended") break; }
  assert.deepEqual(shape(got).sort(), ["accepted", "receipt delivered", "reply", "turn_ended"].sort());
  assert.equal(got[0].type, "accepted");
  const reply = got.find((m) => m.type === "reply");
  assert.equal(reply.seq_in_reply_to, got[0].seq);
  assert.equal(reply.text, "echo: hello (from mac)"); // (the signer's device name in the chain, display only)
  ch.close();
});

test("say <text> --json: the host's lines, exit 0 at the turn's end (in process, and as the bin)", async (t) => {
  const x = await setup(t);
  const out = collect(), err = collect();
  const code = await main(["--config", x.path, "--to", `127.0.0.1:${x.port}`, "--thread", "t-2", "--json", "hi", "there"], { stdout: out, stderr: err });
  assert.equal(code, 0, err.text);
  const got = lines(out);
  assert.deepEqual(shape(got).sort(), ["accepted", "receipt delivered", "reply", "turn_ended"].sort());
  assert.equal(got.find((m) => m.type === "reply").text, "echo: hi there (from mac)");
  // (the real command: the bin's `say`)
  const p = spawn(process.execPath, [BIN, "say", "--config", x.path, "--to", `127.0.0.1:${x.port}`, "--json", "again"], { stdio: ["ignore", "pipe", "pipe"] });
  const bout = collect();
  p.stdout.on("data", (d) => bout.write(d.toString()));
  const bcode = await new Promise((r) => { p.on("exit", r); });
  assert.equal(bcode, 0);
  assert.equal(lines(bout).find((m) => m.type === "reply").text, "echo: again (from mac)");
  // (without --json: the reply's text and the two status lines)
  const plain = collect();
  assert.equal(await main(["--config", x.path, "--to", `127.0.0.1:${x.port}`, "plain"], { stdout: plain, stderr: err }), 0);
  assert.deepEqual(plain.text.trim().split("\n").sort(), ["[delivered]", "[turn ended]", "echo: plain (from mac)"].sort());
});

test("say: a stale host_gen is the client's error, exit 1; a refused message exits 1", async (t) => {
  const x = await setup(t);
  const stale = join(x.s, "stale.json");
  writeFileSync(stale, JSON.stringify({ ...x.config, host_gen: HOST_GEN - 1 }), { mode: 0o600 });
  const out = collect();
  assert.equal(await main(["--config", stale, "--to", `127.0.0.1:${x.port}`, "--json", "hi"], { stdout: out, stderr: collect() }), 1);
  const [e] = lines(out);
  assert.equal(e.type, "cli_error");
  assert.match(e.message, /host_gen/);
  const big = collect();
  assert.equal(await main(["--config", x.path, "--to", `127.0.0.1:${x.port}`, "--json", "x".repeat(40_000)], { stdout: big, stderr: collect() }), 1);
  assert.deepEqual(lines(big), [{ type: "refused", reason: "body" }]);
});

test("the config: refused unless a 0600 regular file of this user; key material never in the error", (t) => {
  const d = mkdtempSync(join(tmpdir(), "sb-say-config-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  const seed = "ab".repeat(32);
  const cfg = { aud: AUD, fleet: newId(), agent: newId(), host: newId(), host_enc_key: b64(x25519Generate().raw), host_gen: 1, device: { id: newId(), seed } };
  const p = join(d, "client.json");
  writeFileSync(p, JSON.stringify(cfg), { mode: 0o644 });
  fs.chmodSync(p, 0o644);
  assert.throws(() => readConfig(p), (e) => e.code === "config" && /0644/.test(e.message) && !e.message.includes(seed));
  fs.chmodSync(p, 0o600);
  assert.equal(readConfig(p).agent, cfg.agent);
  assert.throws(() => readConfig(p, { uid: process.getuid() + 1 }), { code: "config", message: /owned/ });
  fs.symlinkSync(p, join(d, "link.json"));
  assert.throws(() => readConfig(join(d, "link.json")), { code: "config", message: /regular file/ });
  assert.throws(() => readConfig(join(d, "none.json")), { code: "config" });
  writeFileSync(join(d, "bad.json"), JSON.stringify({ ...cfg, device: { id: cfg.device.id, seed: "short" } }), { mode: 0o600 });
  assert.throws(() => readConfig(join(d, "bad.json")), (e) => e.code === "config" && !e.message.includes("short"));
});

test("say without <text>: one message per input line over one channel; at the input's end, the turns' ends awaited", async (t) => {
  const x = await setup(t);
  const { Readable } = await import("node:stream");
  const out = collect();
  const code = await main(["--config", x.path, "--to", `127.0.0.1:${x.port}`, "--json"], { stdout: out, stderr: collect(), stdin: Readable.from(["first\n", "\n", "second\n"]) });
  assert.equal(code, 0);
  const got = lines(out);
  assert.deepEqual(got.filter((m) => m.type === "reply").map((m) => m.text).sort(), ["echo: first (from mac)", "echo: second (from mac)"]);
  assert.equal(got.filter((m) => m.type === "accepted").length, 2);
  assert.equal(got.at(-1).type, "turn_ended");
});
