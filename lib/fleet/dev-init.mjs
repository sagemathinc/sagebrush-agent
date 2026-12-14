// DEV / M0 TOOLING ONLY: `sagebrush-agent fleet dev-init | dev-add-device`. A local identity fixture, so a user-mode
// host on a VM (`host --user dev-keys`, `host --user dev-import`, lib/fleet/host/user-dev.mjs) can be reached through
// an ssh forward by a client (`sagebrush-agent say`, lib/fleet/client/say.mjs) with no server: a fleet of one person,
// its first device, a host certificate and one grant, all built here and verified before anything is written. A real
// fleet pairs through the service (its app enrolls the devices, certifies the host and issues the grants); nothing
// here is a pairing flow, and `host run` and the chat agent never load it.
//
// No new cryptography: every object is built exactly as test/make-fleet-fixtures.mjs builds it, with the core's own
// signers (keyFromSeed, seal, sealAdd, signedBytes, hostFingerprint, recoveryKey) and checked with the core's verifiers
// (replayChain, applyChainEntry, verifyHostCert) and the grant verifier of the host that admits it (host/grant.mjs).
//
// Files:
//   <out>/bundle.json     PUBLIC, the shape dev-import parses: { v: 1, aud, fleet, entries, cert, grant }: each chain
//                         entry and the grant as its envelope's exact canonical text (the chain service's transport
//                         form, core/chain-service.mjs), the certificate as base64url of its envelope's bytes.
//   <out>/client.json     SECRET (0600), the shape `say` reads: { aud, fleet, agent, host, host_enc_key, host_gen,
//                         device: { id, seed }, chain_seq }: a plain device key (signer kind "device", Ed25519 seed,
//                         base64url). Never printed. --client-config <path> writes it there instead (say's default:
//                         ~/.config/sagebrush/client.json), so the seed has one copy; dev-add-device takes the same flag.
//   <out>/recovery.json   SECRET (0600): the fleet's recovery code (the genesis names the key it derives).

import { closeSync, constants, existsSync, fchmodSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { FleetError, b64, enc, isId, newId, random, unb64 } from "./bytes.mjs";
import { applyChainEntry, canonText, checkPublicKey, deviceKey, hostFingerprint, keyFromSeed, newRecoveryCode, recoveryKey,
  replayChain, seal, sealAdd, sha256b64, signedBytes, verifyGrant, verifyHostCert } from "./index.mjs";
import { verifyGrant as hostVerifyGrant } from "./host/grant.mjs";

export const DEV_AUD = "https://dev.sagebrush.space"; // (the core's dev audience, core/envelope.mjs AUDIENCES; dev-init accepts no other)
/** `say`'s default client config path. */
export const clientConfigPath = (home = homedir()) => join(home, ".config", "sagebrush", "client.json");
const CHAIN = "sb.device-chain.v1";
const DAY = 24 * 3600_000;
const GRANT_DAYS = 30;
const SKEW_MS = 5 * 60_000; // (not_before a little in the past: the VM's clock may be behind this machine's)
const NAME = /^[a-z0-9][a-z0-9-]{0,31}$/; // (the schema's $defs/name)
const CLIENTS = ["claude", "codex", "opencode"];
/** The public fields --complete fills in a --client-only file (dev-add-device prints them). */
const COMPLETION = ["aud", "fleet", "agent", "host", "host_enc_key", "host_gen", "chain_seq"];

const txt = (bytes) => new TextDecoder().decode(bytes);
const fail = (msg) => { throw new FleetError("bad_form", msg); };
const signerOf = (k, id) => ({ kind: "device", id, alg: "ed25519", key: k.key });
const device = (k, id, name) => ({ id, alg: "ed25519", key: b64(k.raw), name, tier: "native" });
const readJson = (p) => JSON.parse(readFileSync(p, "utf8"));
const exact = (o, keys) => !!o && typeof o === "object" && !Array.isArray(o) && Object.keys(o).sort().join() === [...keys].sort().join();
/**
 * Write `value` (JSON) to `path` whole and durably: a temp file beside it (created exclusively), every byte written,
 * its mode set, fsynced on that write handle, closed, renamed into place, then the directory fsynced. On Windows the
 * directory step is skipped: it refuses to fsync a directory handle (EPERM), and a rename there is already durable
 * as far as Node can ask. (Not host/store.mjs writeDurable: that is the root host's Linux-only helper.)
 */
const write = (path, value, mode) => {
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const buf = Buffer.from(JSON.stringify(value, null, 2) + "\n");
  const tmp = `${path}.${process.pid}.${Date.now().toString(36)}.tmp`;
  const fd = openSync(tmp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), mode);
  try {
    fchmodSync(fd, mode); // (open's mode is filtered by the umask)
    for (let off = 0; off < buf.length;) {
      const n = writeSync(fd, buf, off, buf.length - off);
      if (!(n > 0)) throw Object.assign(new Error("short write"), { code: "EIO" });
      off += n;
    }
    fsyncSync(fd);
  } catch (e) { closeSync(fd); try { unlinkSync(tmp); } catch {} throw e; }
  closeSync(fd);
  renameSync(tmp, path);
  if (process.platform !== "win32") {
    const dfd = openSync(dir, constants.O_RDONLY);
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  }
};
const refuseExisting = (path) => { if (existsSync(path)) fail(`${path} exists: a device key is never replaced`); };

/**
 * The host daemon's config_schema 1 agent config (lib/fleet/host/config.mjs), which the host's grant verifier requires.
 * A dev default: the network open (the client reaches its model's API), no extra files, modest resources. (The shared
 * schema's `config` is still only {}, fleet.schema.json $defs/config: --config-empty makes that form instead, which the
 * core's verifyGrant accepts and the host refuses.)
 */
export const DEV_HOST_CONFIG = Object.freeze({
  files: { rw: [], ro: [] }, network: { mode: "full", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 100, wall_s: 7200 },
});

function newDeviceKey() {
  const seed = random(32);
  return { seed, key: keyFromSeed(seed) };
}

/** A client file's device: { id, key }. */
function loadDevice(path) {
  const c = readJson(path);
  if (!isId(c?.device?.id)) fail(`${path}: no device`);
  return { id: c.device.id, key: keyFromSeed(unb64(c.device.seed, 32)) };
}

/**
 * `host --user dev-keys`' output, { v: 1, host, sign_key, enc_key, fingerprint }, checked: the id, the Ed25519 key a
 * canonical point, the X25519 key non-zero, and the fingerprint recomputed exactly as the host does (null: the keys
 * were given apart, as flags). Returns { host, signRaw, encRaw }.
 */
export async function readHostKeys(k) {
  if (!exact(k, ["v", "host", "sign_key", "enc_key", "fingerprint"]) || k.v !== 1) fail("the host keys are dev-keys' { v: 1, host, sign_key, enc_key, fingerprint }");
  if (!isId(k.host)) fail("the host id is a fleet id: 26 lowercase base32 characters");
  let signRaw, encRaw;
  try { signRaw = checkPublicKey(unb64(k.sign_key, 32)); } catch { fail("the host's sign key is an Ed25519 public key, 32 bytes base64url"); }
  try { encRaw = unb64(k.enc_key, 32); } catch { fail("the host's enc key is an X25519 public key, 32 bytes base64url"); }
  if (encRaw.every((x) => x === 0)) fail("the host's enc key is zero");
  if (k.fingerprint !== null && b64(await hostFingerprint(k.host, signRaw, encRaw)) !== k.fingerprint) fail("the fingerprint isn't this host id's and keys'");
  return { host: k.host, signRaw, encRaw };
}

/** A bundle's shape, exactly as the host's dev-import parses it (user-dev.mjs parseBundle). */
export function checkBundleShape(b) {
  if (!exact(b, ["v", "aud", "fleet", "entries", "cert", "grant"]) || b.v !== 1 || typeof b.aud !== "string" || !isId(b.fleet) || typeof b.cert !== "string"
    || !Array.isArray(b.entries) || b.entries.length === 0 || !b.entries.every((e) => typeof e === "string") || typeof b.grant !== "string") {
    fail("the bundle's shape: { v: 1, aud, fleet, entries: [string], cert, grant }");
  }
  return b;
}

/** Replay a bundle's chain through the core: the chain state. */
export async function replayBundle(bundle) {
  checkBundleShape(bundle);
  return replayChain(bundle.entries.map((e) => enc(e)), { aud: bundle.aud, fleet: bundle.fleet });
}

/**
 * Verify a whole bundle: the chain replays (core), the certificate verifies against it (core), and the grant against
 * both, by the host's grant verifier (host/grant.mjs, as `host run` admits it), or with `core: true` (a --config-empty
 * grant) by the core's verifyGrant. Resolves { state, cert, grant }.
 */
export async function verifyBundle(bundle, { now = Date.now(), core = false } = {}) {
  const state = await replayBundle(bundle);
  const ctx = { aud: bundle.aud, fleet: bundle.fleet, chain: state };
  const cert = await verifyHostCert(unb64(bundle.cert), ctx);
  const grant = core
    ? await verifyGrant(enc(bundle.grant), { ...ctx, cert, current: null, now })
    : hostVerifyGrant(enc(bundle.grant), { aud: bundle.aud, fleet: bundle.fleet, host: cert.body.host, cert: cert.hash, now,
      resolveKey: (signer, _t, body) => deviceKey(state, signer, body?.chain_seq).raw });
  return { state, cert, grant };
}

/** The public fields a client of `bundle` dials with, at `chainSeq` (where its device is enrolled). */
function completion(bundle, chainSeq) {
  const cert = JSON.parse(txt(unb64(bundle.cert))).body;
  const g = JSON.parse(bundle.grant).body;
  return { aud: bundle.aud, fleet: bundle.fleet, agent: g.agents[0].agent, host: cert.host, host_enc_key: cert.enc_key, host_gen: g.gen, chain_seq: chainSeq };
}

/**
 * dev-init: a new fleet, its first device (native), a host certificate and one grant. `opts`: { out, hostKeys (dev-keys'
 * JSON), agent, client, model?, tag?, aud?, hostName?, deviceName?, workspace?, configEmpty?, hostEngine? (the grant's
 * host_engine: true, so the person may open host-scope sessions on this host), clientConfig? (the client file's path
 * instead of <out>/client.json), now? }. Resolves { bundle, client (its public fields), fleet, device }. Writes nothing
 * until everything verified.
 */
export async function devInit(opts) {
  const now = opts.now ?? Date.now();
  // (an identity already made here: its recovery code, bundle and key are never replaced; checked before anything is
  // read, generated or written)
  const out = resolve(opts.out);
  const clientPath = opts.clientConfig ? resolve(opts.clientConfig) : join(out, "client.json");
  for (const f of ["recovery.json", "bundle.json"]) if (existsSync(join(out, f))) fail(`${join(out, f)} exists: dev-init never replaces a fleet; use a new --out`);
  refuseExisting(clientPath);
  const aud = opts.aud ?? DEV_AUD;
  // (DEV only: never the production audience, so no fixture made here is ever valid against the real service's fleets)
  if (aud !== DEV_AUD) fail(`--aud is the dev audience ${DEV_AUD} only: this is DEV tooling, never for the production audience`);
  const { host, signRaw, encRaw } = await readHostKeys(opts.hostKeys);
  if (!NAME.test(opts.agent ?? "")) fail("--agent: 1 to 32 of a-z, 0-9 and -, starting with a letter or digit");
  if (!CLIENTS.includes(opts.client)) fail(`--client is one of ${CLIENTS.join(", ")}`);
  const hostName = opts.hostName ?? "dev-host";
  if (!NAME.test(hostName)) fail("--host-name: 1 to 32 of a-z, 0-9 and -");
  if (opts.tag !== undefined && !NAME.test(opts.tag)) fail("--tag: 1 to 32 of a-z, 0-9 and -");

  // the fleet: its id, the recovery code (the genesis names the key it derives), the first device
  const fleet = newId();
  const code = newRecoveryCode();
  const R = await recoveryKey(code, fleet);
  const { seed, key: N } = newDeviceKey();
  const nId = newId();
  const deviceName = opts.deviceName ?? "dev-device-1";
  const genesis = seal(CHAIN, signerOf(N, nId), { fleet, aud, seq: 0, prev: "", at_ms: now, auth_time_ms: now, op: "genesis",
    device: device(N, nId, deviceName), recovery_key: { alg: "ed25519", key: b64(R.raw) } }, N);

  // the host certificate (§3.1), signed by that device at chain_seq 0
  const certBody = { fleet, aud, chain_seq: 0, host, sign_key: b64(signRaw), enc_key: b64(encRaw),
    fingerprint: b64(await hostFingerprint(host, signRaw, encRaw)), name: hostName, at_ms: now };
  const cert = seal("sb.host-cert.v1", signerOf(N, nId), certBody, N);
  const certHash = sha256b64(signedBytes("sb.host-cert.v1", signerOf(N, nId), certBody));

  // the grant (§3.2): one agent, the messages and browser rights
  const tag = opts.tag === undefined ? null : { tag: newId(), name: opts.tag };
  const agent = { agent: newId(), name: opts.agent, client: opts.client, ...(opts.model === undefined ? {} : { model: opts.model }), root: false,
    tags: tag ? [tag.tag] : [], workspace: [{ path: opts.workspace ?? "/work", access: "write" }], broker: ["browser", "messages"], spend_cap_cents: 0,
    config_schema: 1, config: opts.configEmpty ? {} : DEV_HOST_CONFIG };
  const grantBody = { fleet, aud, chain_seq: 0, host, gen: 1, cert: certHash, at_ms: now, not_before_ms: now - SKEW_MS,
    not_after_ms: now + GRANT_DAYS * DAY, auth_time_ms: now, agents: [agent], tags: tag ? [tag] : [], subscriptions: [],
    offline: { revocation_check_s: 900, horizon_s: 3600 }, ...(opts.hostEngine === true ? { host_engine: true } : {}) };
  const grant = seal("sb.host-grant.v1", signerOf(N, nId), grantBody, N);

  const bundle = { v: 1, aud, fleet, entries: [txt(genesis)], cert: b64(cert), grant: txt(grant) };
  const v = await verifyBundle(bundle, { now, core: !!opts.configEmpty });
  if (b64(v.cert.signRaw) !== b64(signRaw) || b64(v.cert.encRaw) !== b64(encRaw) || v.cert.body.host !== host) fail("the certificate doesn't name the given host");

  const client = completion(bundle, 0);
  write(clientPath, { ...client, device: { id: nId, seed: b64(seed) } }, 0o600);
  write(join(out, "recovery.json"), { v: 1, dev: true, fleet, code }, 0o600);
  write(join(out, "bundle.json"), bundle, 0o644);
  return { bundle, client, fleet, device: nId, clientPath };
}

/**
 * dev-init --client-only, on the NEW machine (a laptop): its own device key in a client file holding only
 * { device: { id, seed } } (0600; --complete fills the rest), and its public line: the chain's next "add" entry
 * enrolling it, countersigned by the new key. The core's add rule wants both signatures over that entry (the enrolling
 * device's and the new one's), and the entry names the chain's fleet, next seq and head: so this needs a copy of the
 * project's bundle.json (public). `opts`: { path (the client file), bundle (its JSON), signer? (a device id; default
 * the genesis device, dev-init's), deviceName?, now? }. Resolves { line (one JSON text, public), device }.
 */
export async function devClientOnly(opts) {
  const now = opts.now ?? Date.now();
  const path = resolve(opts.path);
  refuseExisting(path);
  const bundle = opts.bundle;
  if (bundle?.aud !== DEV_AUD) fail(`the bundle's aud must be the dev audience ${DEV_AUD}: this is DEV tooling, never for the production audience`);
  const state = await replayBundle(bundle);
  const first = state.devices.get(opts.signer ?? JSON.parse(bundle.entries[0]).body.device.id);
  if (!first || first.removed !== null || first.tier !== "native") fail("the signer isn't a live native device of the bundle's chain");
  const { seed, key: K } = newDeviceKey();
  const kId = newId();
  const signer = { kind: "device", id: first.id, alg: "ed25519", key: first.keyId };
  const body = { fleet: bundle.fleet, aud: bundle.aud, seq: state.seq + 1, prev: state.head, at_ms: now, auth_time_ms: now, op: "add",
    device: device(K, kId, opts.deviceName ?? "dev-device-2") };
  const line = canonText({ v: 1, dev_add: { signer, body, sig2: b64(K.sign(signedBytes(CHAIN, signer, body))) } });
  write(path, { device: { id: kId, seed: b64(seed) } }, 0o600);
  return { line, device: kId };
}

/**
 * dev-init --client-only --complete: fill a --client-only file's public fields from what dev-add-device printed
 * ({ aud, fleet, agent, host, host_enc_key, host_gen, chain_seq }). `opts`: { path, completion (its JSON) }.
 */
export function devComplete(opts) {
  const path = resolve(opts.path);
  const c = readJson(path);
  const x = opts.completion;
  if (!exact(x, COMPLETION)) fail(`--complete is dev-add-device's { ${COMPLETION.join(", ")} }`);
  if (x.aud !== DEV_AUD) fail(`--complete's aud must be the dev audience ${DEV_AUD}: this is DEV tooling, never for the production audience`);
  if (!isId(x.fleet) || !isId(x.agent) || !isId(x.host) || !Number.isSafeInteger(x.host_gen) || x.host_gen < 1
    || !Number.isSafeInteger(x.chain_seq) || x.chain_seq < 0) fail("--complete's fields");
  unb64(x.host_enc_key, 32);
  if (!isId(c?.device?.id)) fail(`${path} has no device: run --client-only first`);
  for (const k of COMPLETION) if (c[k] !== undefined && c[k] !== x[k] && k !== "chain_seq" && k !== "host_gen") fail(`${path} is already for another ${k}`);
  write(path, { ...x, device: c.device }, 0o600);
  return { ...x, device: c.device.id };
}

/**
 * dev-add-device, on the project machine: sign the public line's "add" entry with this machine's device (sealAdd, the
 * new device's countersignature as given), check it extends the chain (applyChainEntry: both signatures, the tier, the
 * seq), and re-emit bundle.json with it appended. `opts`: { out (the dev-init directory), line (the public line's
 * text), clientConfig? (this machine's client file, if dev-init wrote it elsewhere than <out>/client.json) }. Resolves { bundle, device, completion (the new device's public client fields, for --complete) }.
 */
export async function devAddDevice(opts) {
  const out = resolve(opts.out);
  const bundle = readJson(join(out, "bundle.json"));
  // (DEV only: a bundle of any other audience is refused before this machine's device key is even loaded)
  if (bundle?.aud !== DEV_AUD) fail(`the bundle's aud must be the dev audience ${DEV_AUD}: this is DEV tooling, never for the production audience`);
  const me = loadDevice(opts.clientConfig ? resolve(opts.clientConfig) : join(out, "client.json"));
  let req;
  try { req = JSON.parse(opts.line); } catch { fail("--device is the public line --client-only printed (JSON)"); }
  if (!exact(req, ["v", "dev_add"]) || req.v !== 1 || !exact(req.dev_add, ["signer", "body", "sig2"])) fail("--device is the public line --client-only printed");
  const { signer, body } = req.dev_add;
  const state = await replayBundle(bundle);
  if (canonText(signer) !== canonText(signerOf(me.key, me.id))) fail("the line isn't for this machine's device to sign");
  if (body?.op !== "add" || body.fleet !== bundle.fleet || body.aud !== bundle.aud) fail("the line isn't an add entry of this fleet");
  if (body.seq !== state.seq + 1 || body.prev !== state.head) fail("the chain has moved since the line was made: run --client-only again with the current bundle.json");
  const sig2 = unb64(req.dev_add.sig2, 64);
  const bytes = sealAdd(signer, body, me.key, { sign: () => sig2 });
  await applyChainEntry(state, bytes, { aud: bundle.aud, fleet: bundle.fleet });
  const next = { ...bundle, entries: [...bundle.entries, txt(bytes)] };
  await verifyBundle(next, { core: canonText(JSON.parse(next.grant).body.agents[0].config) === "{}" });
  write(join(out, "bundle.json"), next, 0o644);
  return { bundle: next, device: body.device.id, completion: completion(next, body.seq) };
}

// ---- the command line

const INIT_USAGE = `usage: sagebrush-agent fleet dev-init --out <dir> --host-keys <file|-> --agent <name> --client claude|codex|opencode
         [--model <m>] [--tag <name>] [--aud <aud>] [--host-name <name>] [--device-name <name>] [--workspace </path>]
         [--config-empty] [--host-engine] [--client-config <path>]
       sagebrush-agent fleet dev-init --out <dir> --host-id=<id> --host-sign-key=<b64url> --host-enc-key=<b64url> ...  (keys apart)
       sagebrush-agent fleet dev-init --client-only --bundle <bundle.json> [--client-config <path>] [--device-name <name>]
       sagebrush-agent fleet dev-init --client-only --complete <json|file|-> [--client-config <path>]

  DEV / M0 TOOLING ONLY: a local identity fixture for a user-mode host reached over an ssh forward, with no server.
  A real fleet pairs through the service.

  On the VM:       host --user dev-keys > host-keys.json   (public: { v: 1, host, sign_key, enc_key, fingerprint })
  In the project:  dev-init --out <dir> --host-keys host-keys.json --agent <name> --client <client> makes a new fleet
  (random id) whose first device (Ed25519, native tier) is this machine's, a certificate for that host id and keys (the
  fingerprint checked as the host computes it), and a grant giving one agent the messages and browser rights (with
  --host-engine, also host_engine: true: the person may open host-scope sessions there), all signed by that device and
  verified before anything is written:
    <dir>/bundle.json    public: { v: 1, aud, fleet, entries, cert, grant }: for the host
    <dir>/client.json    secret (0600): { aud, fleet, agent, host, host_enc_key, host_gen, device: { id, seed }, chain_seq }:
                         for \`sagebrush-agent say --config\`; --client-config <path> writes it there instead (say's
                         default: ~/.config/sagebrush/client.json). The seed is never printed.
    <dir>/recovery.json  secret (0600): the fleet's recovery code
  Give base64url values with "=" (--host-sign-key=<k>): a key may begin with "-", which a separate argument can't.
  --aud is ${DEV_AUD}, its default and the only value accepted (never the production audience).
  The agent's config is the host daemon's (config_schema 1, a dev default); --config-empty makes the shared schema's {}
  instead (the core's verifier accepts it, the host's refuses it).
  Next: copy bundle.json to the VM and run: host --user dev-import bundle.json

  A second machine (a laptop), in three steps; no private key ever leaves its machine:
    1. laptop:   dev-init --client-only --bundle <a copy of the project's bundle.json, public>
                 makes this machine's device key in the client file (default ~/.config/sagebrush/client.json, 0600, its
                 directory 0700) and prints its public line: the chain's next entry enrolling it, countersigned by the
                 new key (the core's add entry carries both devices' signatures, so it needs the chain's head).
    2. project:  sagebrush-agent fleet dev-add-device --out <dir> --device='<public line>'
                 prints the laptop's public fields.
    3. laptop:   dev-init --client-only --complete='<those fields>'`;

const ADD_USAGE = `usage: sagebrush-agent fleet dev-add-device --out <dev-init dir> --device <public line | file | -> [--client-config <path>]

  DEV / M0 TOOLING ONLY (a real fleet enrolls devices through the service). Enrolls a second machine at native tier;
  no private key ever leaves its machine:
    1. On the new machine, with a copy of the project's bundle.json (public):
         sagebrush-agent fleet dev-init --client-only --bundle bundle.json      (prints its public line)
    2. Here, on the project machine (the dev-init directory's device signs):
         sagebrush-agent fleet dev-add-device --out <dev-init dir> --device='<public line>'
       (--client-config: where dev-init wrote this machine's client file, if not <dev-init dir>/client.json)
       checks the chain replays with the entry, re-emits <dev-init dir>/bundle.json with it, and prints the new
       device's public client fields { aud, fleet, agent, host, host_enc_key, host_gen, chain_seq }.
    3. On the new machine: sagebrush-agent fleet dev-init --client-only --complete='<those fields>'
  And give the VM the new bundle.json (the host re-reads its kept dev bundle, so its chain grows without a re-pair).`;

const USAGE = `usage: SB_FLEET_DEV=1 sagebrush-agent fleet dev-init ... | dev-add-device ...   (DEV / M0 tooling; --help on each)`;
// (DEV tooling isn't reachable from a plain install: it runs only with SB_FLEET_DEV=1 in the environment; --help still
//  says what it is)
const DEV_GATE = "sagebrush-agent fleet is DEV / M0 tooling (a dev.sagebrush.space identity fixture), not part of a normal install. Set SB_FLEET_DEV=1 to run it.";

const readArg = (v) => (v === "-" ? readFileSync(0, "utf8") : v.trimStart().startsWith("{") ? v : readFileSync(v, "utf8"));

/** `sagebrush-agent fleet <command>`: resolves the exit status. */
export async function main(argv, { stdout = process.stdout, stderr = process.stderr, home = homedir(), env = process.env } = {}) {
  const [cmd, ...rest] = argv;
  const say = (s) => stdout.write(`${s}\n`);
  const note = (s) => stderr.write(`${s}\n`);
  const usage = { "dev-init": INIT_USAGE, "dev-add-device": ADD_USAGE }[cmd];
  if (!usage) { const help = cmd === "--help" || cmd === "-h"; (help ? stdout : stderr).write(`${USAGE}\n`); return help ? 0 : 2; }
  if (env.SB_FLEET_DEV !== "1" && !rest.includes("--help") && !rest.includes("-h")) { note(DEV_GATE); return 2; }
  const options = cmd === "dev-init"
    ? { out: {}, "host-keys": {}, "host-id": {}, "host-sign-key": {}, "host-enc-key": {}, agent: {}, client: {}, model: {}, tag: {}, aud: {}, "host-name": {},
      "device-name": {}, workspace: {}, "config-empty": { type: "boolean" }, "host-engine": { type: "boolean" }, "client-config": {}, "client-only": { type: "boolean" }, bundle: {}, complete: {},
      signer: {}, help: { type: "boolean", short: "h" } }
    : { out: {}, device: {}, "client-config": {}, help: { type: "boolean", short: "h" } };
  for (const o of Object.values(options)) o.type ??= "string";
  let v;
  try { v = parseArgs({ args: rest, options, strict: true, allowPositionals: false }).values; } catch (e) { note(`${e.message}\n${usage}`); return 2; }
  if (v.help) { say(usage); return 0; }
  const need = (...ks) => { const k = ks.find((x) => v[x] === undefined); if (k) note(`--${k} is required\n${usage}`); return !k; };
  try {
    if (cmd === "dev-add-device") {
      if (!need("out", "device")) return 2;
      const r = await devAddDevice({ out: v.out, line: readArg(v.device), clientConfig: v["client-config"] });
      note(`DEV device ${r.device} enrolled at seq ${r.completion.chain_seq}; ${join(resolve(v.out), "bundle.json")} re-emitted (public). Give the VM this bundle.json.`);
      note(`On the new machine run: sagebrush-agent fleet dev-init --client-only --complete='<the line below>'`);
      say(canonText(r.completion));
      return 0;
    }
    if (v["client-only"]) {
      const path = v["client-config"] ?? clientConfigPath(home);
      if ((v.bundle === undefined) === (v.complete === undefined)) { note(`--client-only takes --bundle (step 1) or --complete (step 3)\n${usage}`); return 2; }
      if (v.complete !== undefined) {
        const r = devComplete({ path, completion: JSON.parse(readArg(v.complete)) });
        say(`DEV client ${resolve(path)} complete: device ${r.device}, fleet ${r.fleet}, host ${r.host}, agent ${r.agent}, chain_seq ${r.chain_seq}.`);
        return 0;
      }
      const r = await devClientOnly({ path, bundle: readJson(v.bundle), signer: v.signer, deviceName: v["device-name"] });
      note(`DEV device ${r.device} (native) made in ${resolve(path)} (0600). On the project machine run:`);
      note(`  sagebrush-agent fleet dev-add-device --out <dev-init dir> --device='<the line below>'`);
      say(r.line);
      return 0;
    }
    const apart = v["host-id"] !== undefined || v["host-sign-key"] !== undefined || v["host-enc-key"] !== undefined;
    if (v["host-keys"] !== undefined && apart) { note(`--host-keys, or --host-id, --host-sign-key and --host-enc-key, not both\n${usage}`); return 2; }
    if (!need("out", ...(apart ? ["host-id", "host-sign-key", "host-enc-key"] : ["host-keys"]), "agent", "client")) return 2;
    let hostKeys;
    if (apart) hostKeys = { v: 1, host: v["host-id"], sign_key: v["host-sign-key"], enc_key: v["host-enc-key"], fingerprint: null };
    else {
      try { hostKeys = JSON.parse(readArg(v["host-keys"])); } catch (e) { note(`--host-keys: ${e.message}`); return 2; }
    }
    const r = await devInit({ out: v.out, hostKeys, agent: v.agent, client: v.client, model: v.model, tag: v.tag, aud: v.aud, hostName: v["host-name"],
      deviceName: v["device-name"], workspace: v.workspace, configEmpty: v["config-empty"], hostEngine: v["host-engine"], clientConfig: v["client-config"] });
    const out = resolve(v.out);
    say(`DEV fleet ${r.fleet} (${r.bundle.aud}): device ${r.device} (native), host ${r.client.host}, agent ${v.agent} ${r.client.agent} (${v.client}${v.model ? `, ${v.model}` : ""}; browser, messages), grant gen ${r.client.host_gen}`);
    say(`  ${join(out, "bundle.json")}  (public)`);
    say(`  ${r.clientPath}, ${join(out, "recovery.json")}  (secret, 0600; stay on this machine)`);
    say(`Next: copy bundle.json to the VM and run: host --user dev-import bundle.json`);
    return 0;
  } catch (e) {
    note(`${cmd}: ${e instanceof FleetError ? `${e.code}: ${e.message}` : e.message}`);
    return e instanceof FleetError ? 2 : 1;
  }
}
