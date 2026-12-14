// `sagebrush-agent fleet dev-init | dev-add-device` (lib/fleet/dev-init.mjs), the DEV / M0 identity fixture: its bundle
// has the host's dev-import shape and verifies (the chain replays, the certificate names the given host keys, the grant
// names the agent with both rights, for each client), it holds no private key, the client file is 0600 in the shape
// `say` reads, a wrong host key is refused, and a second device (--client-only, dev-add-device, --complete) is enrolled
// by an entry the first signed.
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, statSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";
import { b64, canonText, enc, FleetError, seal, signedBytes, hostFingerprint, isId, keyFromSeed, newId, replayChain, unb64, verifyGrant, verifyHostCert, deviceKey } from "../lib/fleet/index.mjs";
import { DEV_AUD, devAddDevice, devClientOnly, devComplete, devInit, main, verifyBundle } from "../lib/fleet/dev-init.mjs";
import { verifyCertFor } from "../lib/fleet/host/identity.mjs";
import { hostScopeAllowed } from "../lib/fleet/channel/accept.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const BIN = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
const dirs = [];
const tmp = () => { const d = tmpDir("sb-dev-init-"); dirs.push(d); return d; };
after(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const code = async (p) => { try { await p; return "ok"; } catch (e) { if (e instanceof FleetError) return e.code; throw e; } };
const mode = (p) => statSync(p).mode & 0o777;
const posix = process.platform !== "win32";

/** A host as `host --user dev-keys` gives it: { v: 1, host, sign_key, enc_key, fingerprint }, and its keys. */
async function hostKeys() {
  const sign = keyFromSeed(new Uint8Array(randomBytes(32)));
  const encRaw = unb64(generateKeyPairSync("x25519").publicKey.export({ format: "jwk" }).x, 32);
  const host = newId();
  return { keys: { sign: { raw: sign.raw }, enc: { raw: encRaw } }, out: { v: 1, host, sign_key: b64(sign.raw), enc_key: b64(encRaw), fingerprint: b64(await hostFingerprint(host, sign.raw, encRaw)) } };
}
const init = (out, h, extra = {}) => devInit({ out, hostKeys: h.out, agent: "hello", client: "claude", ...extra });
const chainOf = (b) => replayChain(b.entries.map(enc), { aud: b.aud, fleet: b.fleet });

/**
 * The host's dev-import, in its order (user-dev.mjs devImport): the bundle's shape (parseBundle's rule, restated here
 * on purpose, so a change on either side shows), the chain replayed, the certificate checked against THIS host's keys
 * at that head (identity.mjs verifyCertFor) and its id.
 */
async function hostImports(text, h) {
  const b = JSON.parse(text);
  const keys = b && typeof b === "object" && !Array.isArray(b) ? Object.keys(b).sort().join() : "";
  assert.ok(keys === "aud,cert,entries,fleet,grant,v" && b.v === 1 && typeof b.aud === "string" && isId(b.fleet) && typeof b.cert === "string"
    && Array.isArray(b.entries) && b.entries.length > 0 && b.entries.every((e) => typeof e === "string") && typeof b.grant === "string", "dev-import's bundle shape");
  const chain = await chainOf(b);
  const pin = { fleet: b.fleet, aud: b.aud, seq: chain.seq, hash: chain.head };
  const cert = await verifyCertFor(unb64(b.cert), h.keys, pin, chain);
  if (cert.body.host !== h.out.host) throw new FleetError("not_granted", "another host id");
  return { b, chain, cert };
}

/**
 * The client file as `say` reads it (client/say.mjs checkConfig's rules, restated: the fields and their forms), and
 * its device as the host resolves a session record's signer: a plain device key, enrolled in the chain at chain_seq.
 */
function clientReads(c, chain) {
  assert.deepEqual(Object.keys(c).sort(), ["agent", "aud", "chain_seq", "device", "fleet", "host", "host_enc_key", "host_gen"]);
  assert.equal(typeof c.aud, "string");
  for (const k of ["fleet", "agent", "host"]) assert.ok(isId(c[k]), k);
  assert.ok(Number.isSafeInteger(c.host_gen) && c.host_gen >= 0);
  assert.ok(Number.isSafeInteger(c.chain_seq) && c.chain_seq >= 0);
  assert.deepEqual(Object.keys(c.device).sort(), ["id", "seed"]);
  assert.ok(isId(c.device.id));
  assert.equal(unb64(c.host_enc_key, 32).length, 32);
  const key = keyFromSeed(unb64(c.device.seed, 32));
  const d = deviceKey(chain, { kind: "device", id: c.device.id, alg: "ed25519", key: key.key }, c.chain_seq);
  assert.equal(d.tier, "native");
  return key;
}

for (const [client, model] of [["claude", undefined], ["codex", "gpt-5-codex"], ["opencode", "ollama/qwen2.5:7b"]]) {
  test(`dev-init (${client}): the host imports the bundle, its grant names the agent with both rights, and say reads the client file`, async () => {
    const out = tmp(), h = await hostKeys();
    await init(out, h, { client, model, agent: `${client}-agent`, tag: client === "codex" ? "course" : undefined });
    const { b: bundle, chain, cert } = await hostImports(readFileSync(join(out, "bundle.json"), "utf8"), h);
    assert.equal(bundle.aud, DEV_AUD);
    assert.equal(bundle.entries.length, 1);
    assert.equal(chain.seq, 0);
    assert.equal(JSON.parse(bundle.entries[0]).body.op, "genesis");
    const c = json(join(out, "client.json"));
    clientReads(c, chain);
    // the certificate, through the core too: this host, exactly the given keys and fingerprint, signed by the device
    const vc = await verifyHostCert(unb64(bundle.cert), { aud: bundle.aud, fleet: bundle.fleet, chain });
    assert.equal(vc.hash, cert.hash);
    assert.deepEqual([vc.body.host, vc.body.sign_key, vc.body.enc_key, vc.body.fingerprint], [h.out.host, h.out.sign_key, h.out.enc_key, h.out.fingerprint]);
    assert.equal(vc.device.id, c.device.id);
    // the grant, by the host's grant verifier (as `host run` admits it): this certificate, one agent, this client, both rights
    const { grant: g } = await verifyBundle(bundle);
    assert.equal(g.body.cert, cert.hash);
    assert.equal(g.body.gen, 1);
    assert.equal(g.body.agents.length, 1);
    const a = g.body.agents[0];
    assert.equal(a.name, `${client}-agent`);
    assert.equal(a.client, client);
    assert.equal(a.model, model);
    assert.deepEqual([...a.broker].sort(), ["browser", "messages"]);
    assert.deepEqual(a.tags, client === "codex" ? [g.body.tags[0].tag] : []);
    assert.equal(JSON.parse(bundle.grant).signer.id, c.device.id);
    // the client file names this host, agent and generation
    assert.deepEqual({ ...c, device: null }, { aud: bundle.aud, fleet: bundle.fleet, agent: a.agent, host: h.out.host, host_enc_key: h.out.enc_key, host_gen: 1, chain_seq: 0, device: null });
  });
}

test("dev-init --config-empty: the shared schema's {} config, and the grant verifies through the core's verifyGrant", async () => {
  const out = tmp(), h = await hostKeys();
  await init(out, h, { configEmpty: true, client: "opencode" });
  const bundle = json(join(out, "bundle.json"));
  const chain = await chainOf(bundle);
  const ctx = { aud: bundle.aud, fleet: bundle.fleet, chain };
  const cert = await verifyHostCert(unb64(bundle.cert), ctx);
  const g = await verifyGrant(enc(bundle.grant), { ...ctx, cert, current: null, now: Date.now() });
  assert.deepEqual(g.body.agents[0].config, {});
  assert.deepEqual([...g.body.agents[0].broker].sort(), ["browser", "messages"]);
  // (the split it documents: the host's verifier wants its config_schema 1 config; the default grant has it, {} doesn't)
  assert.equal(await code(verifyBundle(bundle)), "bad_form");
});

test("dev-init --host-engine: the grant says host_engine: true and still verifies; without it the field is absent (false)", async () => {
  const h = await hostKeys();
  const plain = tmp(), on = tmp();
  await init(plain, h);
  const keysFile = join(tmp(), "host-keys.json");
  writeFileSync(keysFile, JSON.stringify(h.out));
  const quiet = { write: () => true };
  assert.equal(await main(["dev-init", "--out", on, "--host-keys", keysFile, "--agent", "hello", "--client", "codex", "--host-engine", "--client-config", join(on, "c.json")], { stdout: quiet, stderr: quiet, env: { SB_FLEET_DEV: "1" } }), 0);
  const body = (dir) => JSON.parse(json(join(dir, "bundle.json")).grant).body;
  assert.equal("host_engine" in body(plain), false);
  assert.equal(hostScopeAllowed(body(plain)), false);
  assert.equal(body(on).host_engine, true);
  assert.equal(hostScopeAllowed(body(on)), true);
  // (the whole bundle, the grant with it, verifies as the host checks it)
  await verifyBundle(json(join(on, "bundle.json")));
});

/** Assert that none of `secrets` (bytes) is in `raw` (a Buffer), as bytes, base64, base64url or hex. */
function noSecret(raw, secrets, what) {
  const text = raw.toString("utf8");
  for (const s of secrets) {
    assert.equal(raw.indexOf(s), -1, `${what}: the raw bytes`);
    for (const form of [s.toString("base64"), s.toString("base64").replace(/=+$/, ""), s.toString("base64url"), s.toString("hex")]) assert.ok(!text.includes(form), `${what}: ${form.length} chars`);
  }
}

test("dev-init: bundle.json holds no private key (the device seed, the recovery code: bytes, base64, base64url)", async () => {
  const out = tmp(), h = await hostKeys();
  await init(out, h);
  const c = json(join(out, "client.json"));
  const seed = Buffer.from(unb64(c.device.seed, 32));
  const secrets = [seed, Buffer.from(enc(json(join(out, "recovery.json")).code))];
  const raw = readFileSync(join(out, "bundle.json"));
  noSecret(raw, secrets, "bundle.json");
  // (the certificate is carried as base64url: its decoded bytes too)
  noSecret(Buffer.from(unb64(JSON.parse(raw).cert)), secrets, "the certificate");
  assert.ok(!/"seed"|"code"|"private"/.test(raw.toString()));
  // (the device's public key is there, as the control: the scan would see a key)
  assert.ok(raw.toString().includes(b64(keyFromSeed(seed).raw)));
});

test("dev-init: the client file and recovery.json are mode 0600 (--client-config: there alone, its directory 0700), and a key is never replaced", { skip: !posix }, async () => {
  const out = tmp(), h = await hostKeys();
  await init(out, h);
  assert.equal(mode(join(out, "client.json")), 0o600);
  assert.equal(mode(join(out, "recovery.json")), 0o600);
  const before = readFileSync(join(out, "client.json"));
  assert.equal(await code(init(out, h)), "bad_form");
  assert.deepEqual(readFileSync(join(out, "client.json")), before);
  const out2 = tmp(), cfg = join(tmp(), "sub", "client.json");
  await init(out2, h, { clientConfig: cfg });
  assert.equal(mode(cfg), 0o600);
  assert.equal(mode(join(cfg, "..")), 0o700);
  assert.ok(!readFileSync(join(out2, "bundle.json"), "utf8").includes(json(cfg).device.seed));
  assert.throws(() => statSync(join(out2, "client.json")), /ENOENT/, "one copy of the seed");
});

test("dev-init: a wrong host key in the certificate is refused by the verifiers", async () => {
  const out = tmp(), h = await hostKeys(), other = await hostKeys();
  await init(out, h);
  const bundle = json(join(out, "bundle.json"));
  const chain = await chainOf(bundle);
  // another sign or enc key written into the signed certificate: its signature no longer holds
  for (const field of ["sign_key", "enc_key"]) {
    const env = JSON.parse(new TextDecoder().decode(unb64(bundle.cert)));
    env.body[field] = other.out[field];
    assert.equal(await code(verifyHostCert(enc(canonText(env)), { aud: bundle.aud, fleet: bundle.fleet, chain })), "bad_signature", field);
  }
  // the host's own check (dev-import): a valid certificate, but not this host's keys or id
  await assert.rejects(hostImports(JSON.stringify(bundle), { ...h, keys: { ...h.keys, sign: other.keys.sign } }), /not these keys/);
  await assert.rejects(hostImports(JSON.stringify(bundle), { ...h, keys: { ...h.keys, enc: other.keys.enc } }), /not these keys/);
  await assert.rejects(hostImports(JSON.stringify(bundle), { ...h, out: { ...h.out, host: other.out.host } }), (e) => e.code === "not_granted");
  // and dev-init refuses keys that aren't the host's: a fingerprint of other keys, a zero X25519 key, a sign key that
  // isn't a canonical point, another dev-keys version, an audience the core doesn't know
  assert.equal(await code(init(tmp(), { out: { ...h.out, fingerprint: other.out.fingerprint } })), "bad_form");
  assert.equal(await code(init(tmp(), { out: { ...h.out, enc_key: b64(new Uint8Array(32)), fingerprint: null } })), "bad_form");
  assert.equal(await code(init(tmp(), { out: { ...h.out, sign_key: b64(new Uint8Array(32).fill(255)), fingerprint: null } })), "bad_form");
  assert.equal(await code(init(tmp(), { out: { ...h.out, v: 2 } })), "bad_form");
  assert.equal(await code(init(tmp(), h, { aud: "dev.local" })), "bad_form");
});

test("dev-add-device: the laptop's device (--client-only) is enrolled by an entry the first device signed, the chain still replays, and --complete makes its client file", async () => {
  const project = tmp(), h = await hostKeys();
  await init(project, h, { client: "codex" });
  // 1. on the laptop: a copy of the public bundle only
  const laptopCfg = join(tmp(), "cfg", "client.json");
  const { line, device: second } = await devClientOnly({ path: laptopCfg, bundle: json(join(project, "bundle.json")), deviceName: "laptop" });
  const partial = json(laptopCfg);
  assert.deepEqual(Object.keys(partial), ["device"]);
  if (posix) assert.equal(mode(laptopCfg), 0o600);
  noSecret(Buffer.from(line), [Buffer.from(unb64(partial.device.seed, 32))], "the public line");
  assert.ok(!line.includes("\n"), "one line");
  // 2. on the project machine
  const r = await devAddDevice({ out: project, line });
  noSecret(Buffer.from(canonText(r.completion)), [Buffer.from(unb64(partial.device.seed, 32)), Buffer.from(unb64(json(join(project, "client.json")).device.seed, 32))], "the completion");
  const bundle = json(join(project, "bundle.json"));
  assert.equal(bundle.entries.length, 2);
  const first = json(join(project, "client.json")).device.id;
  const entry = JSON.parse(bundle.entries[1]);
  assert.equal(entry.body.op, "add");
  assert.equal(entry.signer.id, first);
  assert.equal(entry.body.device.id, second);
  assert.ok(entry.sig2);
  const { chain } = await hostImports(JSON.stringify(bundle), h);
  assert.equal(chain.seq, 1);
  assert.equal(chain.devices.get(second).added, 1);
  await verifyBundle(bundle); // (the certificate and grant, at chain_seq 0, against the longer chain)
  // 3. on the laptop: the client file completed, read as say reads it, enrolled at seq 1
  devComplete({ path: laptopCfg, completion: JSON.parse(canonText(r.completion)) });
  const lc = json(laptopCfg);
  clientReads(lc, chain);
  assert.equal(lc.chain_seq, 1);
  assert.equal(lc.device.id, second);
  assert.deepEqual({ ...lc, device: null, chain_seq: null }, { ...json(join(project, "client.json")), device: null, chain_seq: null });
  if (posix) assert.equal(mode(laptopCfg), 0o600);
  // the same line again: the chain has moved since (its seq is taken); a line for another fleet's device to sign
  assert.equal(await code(devAddDevice({ out: project, line })), "bad_form");
  const stranger = tmp();
  await init(stranger, h);
  assert.equal(await code(devAddDevice({ out: stranger, line })), "bad_form");
  // --complete for another fleet than the file's is refused
  assert.throws(() => devComplete({ path: laptopCfg, completion: { ...r.completion, fleet: newId() } }), (e) => e.code === "bad_form");
});

test("the CLI: dev-init --host-keys, --client-only, dev-add-device and --complete through bin/sagebrush-agent.mjs; never a seed printed; --help says DEV", async () => {
  const project = tmp(), h = await hostKeys(), home = tmp();
  const keysFile = join(tmp(), "host-keys.json");
  writeFileSync(keysFile, JSON.stringify(h.out));
  const run = (args, input) => spawnSync(process.execPath, [BIN, "fleet", ...args], { encoding: "utf8", input, env: { ...process.env, HOME: home, USERPROFILE: home, SB_FLEET_DEV: "1" } });
  const projectCfg = join(project, "cfg", "client.json");
  const r = run(["dev-init", "--out", project, "--host-keys", "-", "--agent", "hello", "--client", "claude", "--aud", DEV_AUD, "--client-config", projectCfg], JSON.stringify(h.out));
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /DEV fleet/);
  assert.match(r.stdout, /copy bundle\.json to the VM and run: host --user dev-import bundle\.json/);
  const c = run(["dev-init", "--client-only", "--bundle", join(project, "bundle.json")]);
  assert.equal(c.status, 0, c.stderr);
  const laptopCfg = join(home, ".config", "sagebrush", "client.json");
  if (posix) { assert.equal(mode(laptopCfg), 0o600); assert.equal(mode(join(laptopCfg, "..")), 0o700); }
  const a = run(["dev-add-device", "--out", project, "--client-config", projectCfg, `--device=${c.stdout.trim()}`]);
  assert.equal(a.status, 0, a.stderr);
  assert.equal(json(join(project, "bundle.json")).entries.length, 2);
  const d = run(["dev-init", "--client-only", `--complete=${a.stdout.trim()}`]);
  assert.equal(d.status, 0, d.stderr);
  assert.equal(json(laptopCfg).chain_seq, 1);
  for (const out of [r, c, a, d]) for (const s of [json(projectCfg).device.seed, json(laptopCfg).device.seed]) assert.ok(!out.stdout.includes(s) && !out.stderr.includes(s));
  // the keys apart, as flags, are the same input; both at once is a usage error
  const k = run(["dev-init", "--out", tmp(), `--host-id=${h.out.host}`, `--host-sign-key=${h.out.sign_key}`, `--host-enc-key=${h.out.enc_key}`, "--agent", "w", "--client", "opencode"]);
  assert.equal(k.status, 0, k.stderr);
  assert.equal(run(["dev-init", "--out", tmp(), "--host-keys", keysFile, "--host-id", h.out.host, "--agent", "w", "--client", "claude"]).status, 2);
  assert.equal(run(["dev-init", "--out", tmp()]).status, 2);
  const help = execFileSync(process.execPath, [BIN, "fleet", "dev-init", "--help"], { encoding: "utf8" });
  assert.match(help, /DEV \/ M0 TOOLING ONLY/);
  assert.match(help, /pairs through the service/);
  assert.match(execFileSync(process.execPath, [BIN, "fleet", "dev-add-device", "--help"], { encoding: "utf8" }), /no private key ever leaves its machine/);
});

test("dev-init --aud https://sagebrush.space (production) exits 2, names the reason and writes nothing", async () => {
  const out = join(tmp(), "fleet"), cfg = join(tmp(), "cfg", "client.json"), h = await hostKeys();
  const r = spawnSync(process.execPath, [BIN, "fleet", "dev-init", "--out", out, "--host-keys", "-", "--agent", "hello", "--client", "claude",
    "--aud", "https://sagebrush.space", "--client-config", cfg], { encoding: "utf8", input: JSON.stringify(h.out), env: { ...process.env, SB_FLEET_DEV: "1" } });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /dev audience https:\/\/dev\.sagebrush\.space only/);
  assert.match(r.stderr, /never for the production audience/);
  assert.throws(() => statSync(out), /ENOENT/);
  assert.throws(() => statSync(join(cfg, "..")), /ENOENT/);
});

test("a second dev-init into the same --out with another --client-config is refused; recovery.json and bundle.json byte-unchanged", async () => {
  const out = tmp(), h = await hostKeys();
  await init(out, h, { clientConfig: join(tmp(), "a", "client.json") });
  const before = ["recovery.json", "bundle.json"].map((f) => readFileSync(join(out, f)));
  const other = join(tmp(), "b", "client.json");
  assert.equal(await code(init(out, h, { clientConfig: other })), "bad_form");
  assert.deepEqual(["recovery.json", "bundle.json"].map((f) => readFileSync(join(out, f))), before);
  assert.throws(() => statSync(other), /ENOENT/, "nothing written");
  // (either file alone refuses)
  rmSync(join(out, "bundle.json"));
  assert.equal(await code(init(out, h, { clientConfig: other })), "bad_form");
  assert.deepEqual(readFileSync(join(out, "recovery.json")), before[0]);
});

test("the keys apart: a key beginning with \"-\" passes in the = form (--host-sign-key=<k>, --host-enc-key=<k>)", async () => {
  let sign;
  do sign = keyFromSeed(new Uint8Array(randomBytes(32))); while (!b64(sign.raw).startsWith("-"));
  const encRaw = unb64(generateKeyPairSync("x25519").publicKey.export({ format: "jwk" }).x, 32);
  encRaw[0] = 0xf8; // (its first base64url character "-": any 32 non-zero bytes are an X25519 public key to a certificate)
  const host = newId(), out = tmp();
  assert.ok(b64(sign.raw).startsWith("-") && b64(encRaw).startsWith("-"));
  const r = spawnSync(process.execPath, [BIN, "fleet", "dev-init", "--out", out, `--host-id=${host}`, `--host-sign-key=${b64(sign.raw)}`, `--host-enc-key=${b64(encRaw)}`,
    "--agent", "hello", "--client", "claude"], { encoding: "utf8", env: { ...process.env, SB_FLEET_DEV: "1" } });
  assert.equal(r.status, 0, r.stderr);
  const c = json(join(out, "bundle.json"));
  const v = await verifyBundle(c);
  assert.equal(v.cert.body.sign_key, b64(sign.raw));
  assert.equal(v.cert.body.enc_key, b64(encRaw));
});

test("D1: --client-only refuses a bundle naming the production audience, and --complete refuses production fields", async () => {
  const project = tmp(), h = await hostKeys();
  await init(project, h);
  const bundle = json(join(project, "bundle.json"));
  const path = join(tmp(), "cfg", "client.json");
  const r = await devClientOnly({ path, bundle: { ...bundle, aud: "https://sagebrush.space" } }).then(() => null, (e) => e);
  assert.equal(r?.code, "bad_form");
  assert.match(r.message, /dev audience/);
  assert.throws(() => statSync(path), /ENOENT/, "nothing written");
  const { line } = await devClientOnly({ path, bundle });
  const { completion } = await devAddDevice({ out: project, line });
  const before = readFileSync(path);
  assert.throws(() => devComplete({ path, completion: { ...completion, aud: "https://sagebrush.space" } }), (e) => e.code === "bad_form" && /dev audience/.test(e.message));
  assert.deepEqual(readFileSync(path), before);
});

test("T2: dev-add-device refuses a line whose signature doesn't hold (bad_signature), bundle.json byte-unchanged", async () => {
  const project = tmp(), h = await hostKeys();
  await init(project, h);
  const { line } = await devClientOnly({ path: join(tmp(), "c.json"), bundle: json(join(project, "bundle.json")) });
  const before = readFileSync(join(project, "bundle.json"));
  const req = JSON.parse(line);
  const other = keyFromSeed(new Uint8Array(randomBytes(32)));
  // the device's key swapped after sig2 (the first device signs the swapped body; sig2 was over the original)
  const swapped = { v: 1, dev_add: { ...req.dev_add, body: { ...req.dev_add.body, device: { ...req.dev_add.body.device, key: b64(other.raw) } } } };
  // sig2 replaced by another key's signature over the same bytes
  const forged = { v: 1, dev_add: { ...req.dev_add, sig2: b64(other.sign(signedBytes("sb.device-chain.v1", req.dev_add.signer, req.dev_add.body))) } };
  for (const [name, x] of [["key swapped", swapped], ["another key's sig2", forged]]) {
    assert.equal(await code(devAddDevice({ out: project, line: canonText(x) })), "bad_signature", name);
    assert.deepEqual(readFileSync(join(project, "bundle.json")), before, name);
  }
  // (the honest line, as the control)
  await devAddDevice({ out: project, line });
  if (posix) assert.equal(mode(join(project, "bundle.json")), 0o644, "bundle.json: not group- or world-writable");
});

test("--client-only with --signer naming a removed device is refused", async () => {
  const project = tmp(), h = await hostKeys();
  await init(project, h);
  const { line, device: second } = await devClientOnly({ path: join(tmp(), "c.json"), bundle: json(join(project, "bundle.json")) });
  await devAddDevice({ out: project, line });
  // the first device removes the second (the core's own seal, as the fixtures make a remove)
  const b = json(join(project, "bundle.json"));
  const chain = await chainOf(b);
  const me = json(join(project, "client.json")).device;
  const K = keyFromSeed(unb64(me.seed, 32));
  const now = Date.now();
  const rm = seal("sb.device-chain.v1", { kind: "device", id: me.id, alg: "ed25519", key: K.key },
    { fleet: b.fleet, aud: b.aud, seq: chain.seq + 1, prev: chain.head, at_ms: now, auth_time_ms: now, op: "remove", remove: second, regrants: [] }, K);
  const grown = { ...b, entries: [...b.entries, new TextDecoder().decode(rm)] };
  assert.equal((await chainOf(grown)).devices.get(second).removed, 2);
  const path = join(tmp(), "c2.json");
  const r = await devClientOnly({ path, bundle: grown, signer: second }).then(() => null, (e) => e);
  assert.equal(r?.code, "bad_form");
  assert.match(r.message, /live native device/);
  assert.throws(() => statSync(path), /ENOENT/);
});

test("H3: dev-add-device refuses a production-audience bundle (otherwise valid, with its client file) before signing; bundle.json byte-identical", async () => {
  // a bundle built as the fixtures build one, signed for the production audience (dev-init itself refuses to make it)
  const AUD = "https://sagebrush.space", h = await hostKeys(), out = tmp(), now = Date.now();
  const fleet = newId(), nId = newId(), N = keyFromSeed(new Uint8Array(randomBytes(32))), R = keyFromSeed(new Uint8Array(randomBytes(32)));
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const genesis = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", at_ms: now, auth_time_ms: now, op: "genesis",
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "project", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(R.raw) } }, N);
  const certBody = { fleet, aud: AUD, chain_seq: 0, host: h.out.host, sign_key: h.out.sign_key, enc_key: h.out.enc_key, fingerprint: h.out.fingerprint, name: "vm", at_ms: now };
  const cert = seal("sb.host-cert.v1", sN, certBody, N);
  const grant = seal("sb.host-grant.v1", sN, { fleet, aud: AUD, chain_seq: 0, host: h.out.host, gen: 1, cert: b64(new Uint8Array(32)), at_ms: now, not_before_ms: now,
    not_after_ms: now + 3_600_000, auth_time_ms: now, agents: [], tags: [], subscriptions: [], offline: { revocation_check_s: 900, horizon_s: 3600 } }, N);
  const bundle = { v: 1, aud: AUD, fleet, entries: [new TextDecoder().decode(genesis)], cert: b64(cert), grant: new TextDecoder().decode(grant) };
  const chain = await chainOf(bundle);
  await verifyHostCert(cert, { aud: AUD, fleet, chain }); // (valid, for its audience)
  writeFileSync(join(out, "bundle.json"), JSON.stringify(bundle, null, 2) + "\n");
  writeFileSync(join(out, "client.json"), JSON.stringify({ aud: AUD, fleet, agent: newId(), host: h.out.host, host_enc_key: h.out.enc_key, host_gen: 1, device: { id: nId, seed: "x" }, chain_seq: 0 }), { mode: 0o600 });
  // (a matching line: the new key's countersignature over the next entry)
  const K = keyFromSeed(new Uint8Array(randomBytes(32))), kId = newId();
  const body = { fleet, aud: AUD, seq: 1, prev: chain.head, at_ms: now, auth_time_ms: now, op: "add", device: { id: kId, alg: "ed25519", key: b64(K.raw), name: "laptop", tier: "native" } };
  const line = canonText({ v: 1, dev_add: { signer: sN, body, sig2: b64(K.sign(signedBytes("sb.device-chain.v1", sN, body))) } });
  const before = readFileSync(join(out, "bundle.json"));
  // (the client file's seed is deliberately unusable: the refusal comes before the device key is loaded)
  const e = await devAddDevice({ out, line }).then(() => null, (x) => x);
  assert.equal(e?.code, "bad_form");
  assert.match(e.message, /dev audience/);
  assert.deepEqual(readFileSync(join(out, "bundle.json")), before);
  const sink = { text: "", write(s) { this.text += s; } };
  assert.equal(await main(["dev-add-device", "--out", out, `--device=${line}`], { stdout: sink, stderr: sink, env: { SB_FLEET_DEV: "1" } }), 2);
  assert.deepEqual(readFileSync(join(out, "bundle.json")), before);
});

test("the client file is never replaced: dev-init into a FRESH --out with the same --client-config, and --client-only twice on one path", async () => {
  const h = await hostKeys(), cfg = join(tmp(), "cfg", "client.json");
  const first = tmp();
  await init(first, h, { clientConfig: cfg });
  if (posix) assert.equal(mode(join(first, "bundle.json")), 0o644, "bundle.json right after dev-init: not group- or world-writable");
  const before = readFileSync(cfg);
  const fresh = tmp();
  assert.equal(await code(init(fresh, h, { clientConfig: cfg })), "bad_form");
  assert.deepEqual(readFileSync(cfg), before);
  for (const f of ["bundle.json", "recovery.json"]) assert.throws(() => statSync(join(fresh, f)), /ENOENT/, `${f}: nothing written`);
  // the laptop: --client-only twice on the same path
  const laptop = join(tmp(), "laptop", "client.json");
  const bundle = json(join(first, "bundle.json"));
  await devClientOnly({ path: laptop, bundle });
  const laptopBefore = readFileSync(laptop);
  assert.equal(await code(devClientOnly({ path: laptop, bundle })), "bad_form");
  assert.deepEqual(readFileSync(laptop), laptopBefore);
});

test("dev-init refuses an --out holding only bundle.json (no recovery.json); the bundle byte-unchanged", async () => {
  const out = tmp(), h = await hostKeys();
  await init(out, h, { clientConfig: join(tmp(), "a", "client.json") });
  rmSync(join(out, "recovery.json"));
  const before = readFileSync(join(out, "bundle.json"));
  const other = join(tmp(), "b", "client.json");
  assert.equal(await code(init(out, h, { clientConfig: other })), "bad_form");
  assert.deepEqual(readFileSync(join(out, "bundle.json")), before);
  assert.throws(() => statSync(join(out, "recovery.json")), /ENOENT/);
  assert.throws(() => statSync(other), /ENOENT/);
});

test("main: an unknown fleet command is a usage error", async () => {
  const sink = { text: "", write(s) { this.text += s; } };
  assert.equal(await main(["nope"], { stdout: sink, stderr: sink }), 2);
  assert.match(sink.text, /dev-init/);
});

test("0.9.0 release review: fleet dev-init and dev-add-device run only with SB_FLEET_DEV=1 (not reachable from a plain install); --help still answers", async () => {
  const out = [];
  const sink = { write: (s) => { out.push(String(s)); return true; } };
  for (const cmd of ["dev-init", "dev-add-device"]) {
    out.length = 0;
    assert.equal(await main([cmd, "--out", tmp()], { stdout: sink, stderr: sink, env: {} }), 2, cmd);
    assert.match(out.join(""), /SB_FLEET_DEV=1/, cmd);
    out.length = 0;
    assert.equal(await main([cmd, "--out", tmp()], { stdout: sink, stderr: sink, env: { SB_FLEET_DEV: "0" } }), 2, `${cmd} with SB_FLEET_DEV=0`);
    assert.match(out.join(""), /SB_FLEET_DEV=1/, `${cmd} with SB_FLEET_DEV=0: the gate's own message, not a missing argument`);
    out.length = 0;
    assert.equal(await main([cmd, "--help"], { stdout: sink, stderr: sink, env: {} }), 0, `${cmd} --help`);
  }
});
