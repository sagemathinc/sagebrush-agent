// The fleet schema set (schema/fleet/fleet.schema.json, reasons.json, purpose-codes.json) against O6/O7 r2.4: every
// definition compiles; a valid body of each type passes and each kind of mistake is refused; the reason registry is
// closed and covers every code the library raises; the purpose codes agree with their display list.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { compile, FleetError, newId, keyFromSeed, sha256b64, FREEZE } from "../lib/fleet/index.mjs";
import { GRANT_AGENTS_MAX } from "../lib/fleet/core/agent-bounds.mjs";

const read = (f) => JSON.parse(readFileSync(new URL(`../schema/fleet/${f}`, import.meta.url), "utf8"));
const doc = read("fleet.schema.json");
const body = (name) => compile({ $defs: doc.$defs, $ref: `#/$defs/${name}` });
const refused = (v, x) => { try { v(x); } catch (e) { if (e instanceof FleetError) return e.code === "bad_form"; throw e; } return false; };

const AUD = "https://dev.sagebrush.space";
const fleet = newId(), host = newId(), agent = newId(), tag = newId();
const k = keyFromSeed(new Uint8Array(32).fill(7));
const key32 = Buffer.from(k.raw).toString("base64url"), h = sha256b64(new Uint8Array([1]));

const samples = {
  "host-cert": { fleet, aud: AUD, host, sign_key: key32, enc_key: key32, fingerprint: h, name: "lab-box", chain_seq: 3, at_ms: 1 },
  "host-grant": {
    fleet, aud: AUD, host, gen: 1, cert: h, chain_seq: 3, at_ms: 1, not_before_ms: 1, not_after_ms: 2, auth_time_ms: 1,
    agents: [{ agent, name: "worker-1", client: "claude", root: false, tags: [tag], workspace: [{ path: "/Algebra", access: "write" }],
      broker: ["messages", "workspace"], spend_cap_cents: 0, config_schema: 1, config: {} }],
    tags: [{ tag, name: "course-1" }], subscriptions: [{ sub: newId(), provider: "codex", use: [agent], home: false }],
    offline: { revocation_check_s: 900, horizon_s: 3600 },
  },
  "grant-ack": { fleet, aud: AUD, host, gen: 2, at_ms: 1, narrowed: true, restarted: [agent] },
  "host-op": { fleet, aud: AUD, op_id: newId(), op: "pause", host, agent: "all", gen: 1, chain_seq: 3, at_ms: 1, not_after_ms: 2 },
  "revocation": { fleet, aud: AUD, what: "agent", id: agent, host, gen: 1, chain_seq: 3, at_ms: 1 },
  "approval": { fleet, aud: AUD, approval: newId(), kind: "spend", requester: { host, agent }, gen: 1, life: 0, question: newId(),
    subject: { agent, amount_cents: 500, currency: "USD", purpose_code: "cloud-compute", payee: { kind: "provider", id: "gcp" } },
    subject_hash: h, chain_seq: 3, at_ms: 1, not_after_ms: 2, auth_time_ms: 1 },
  "sealed-package": { fleet, aud: AUD, package: newId(), host, enc_key: "A".repeat(22), fingerprint: h, sub: newId(), provider: "codex",
    purpose: "codex-access-token", gen: 1, chain_seq: 3, at_ms: 1, not_after_ms: 2, enc: key32, ct: "AAAA" },
  "device-chain": { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: newId(), alg: "ed25519", key: key32, name: "William's laptop", tier: "browser" }, recovery_key: { alg: "ed25519", key: key32 } },
  "agent-transfer": { fleet, aud: AUD, agent, from_host: newId(), to_host: host, to_host_key: h, gen: 4, grant: h, nonce: "A".repeat(22),
    chain_seq: 3, at_ms: 1, not_after_ms: 2, auth_time_ms: 1 },
  "agent-transfer-receipt": { fleet, aud: AUD, agent, from_host: newId(), to_host: host, to_host_key: h, gen: 4, nonce: "A".repeat(22), transfer: h,
    chain_seq: 3, at_ms: 1 },
  "agent-fence-ack": { fleet, aud: AUD, agent, host, gen: 2, transfer: h, boot_id: "0f6c2b5e-8d3a-4c1e-9b7f-2a4d6e8f0a1c", proven_empty: true, at_ms: 1 },
};

test("fleet.schema.json: pinned to r2.4; every definition compiles; one valid body of each type passes", () => {
  assert.ok(doc.$comment.includes(FREEZE.sha256));
  for (const t of Object.keys(doc.$defs)) body(t);
  for (const [t, x] of Object.entries(samples)) assert.equal(body(t)(x), true, t);
});

test("fleet bodies: an extra field, a missing one, a wrong id, a non-canonical value or a bound breach is refused", () => {
  const g = body("host-grant"), s = samples["host-grant"];
  const a0 = s.agents[0];
  for (const x of [
    { ...s, extra: 1 }, (({ cert, ...r }) => r)(s), { ...s, host: "X".repeat(26) }, { ...s, gen: 0 }, { ...s, cert: h.slice(0, 42) + "B" },
    { ...s, aud: "https://evil.example" }, { ...s, agents: [{ ...a0, config: { shell: "full" } }] }, { ...s, agents: [{ ...a0, config_schema: 2 }] },
    { ...s, agents: [{ ...a0, name: "own" }] }, { ...s, agents: [{ ...a0, tags: [tag, tag] }] }, { ...s, agents: [{ ...a0, workspace: [] }] },
    { ...s, agents: [{ ...a0, broker: ["root"] }] }, { ...s, agents: Array(GRANT_AGENTS_MAX + 1).fill(a0) }, { ...s, no_expiry_ack: false },
    { ...s, offline: { revocation_check_s: 0, horizon_s: 3600 } },
  ]) assert.ok(refused(g, x), JSON.stringify(x).slice(0, 120));
  assert.equal(g({ ...s, not_after_ms: null, no_expiry_ack: true }), true, "no expiry, acknowledged");
  const ap = body("approval"), A = samples.approval;
  assert.ok(refused(ap, { ...A, requester: { pairing: newId() } }), "a spend with a pairing requester");
  assert.ok(refused(ap, (({ gen, ...r }) => r)(A)), "an agent's approval without gen");
  assert.equal(ap({ fleet, aud: AUD, approval: newId(), kind: "host-pair", requester: { pairing: newId() },
    subject: { host, sign_key: key32, enc_key: key32, fingerprint: h, name: "lab-box" }, subject_hash: h, chain_seq: 3, at_ms: 1, not_after_ms: 2, auth_time_ms: 1 }), true);
  assert.ok(refused(ap, { ...A, subject: { ...A.subject, purpose_code: "gift" } }));
  const dc = body("device-chain"), G = samples["device-chain"];
  assert.ok(refused(dc, { ...G, op: "reset" }), "there is no service reset");
  assert.ok(refused(dc, { ...G, op: "recover", recovery_key: undefined }), "recover carries its rotation");
  assert.ok(refused(dc, { ...G, device: { ...G.device, tier: "keychain" } }));
  assert.ok(refused(dc, { ...G, prev: "x" }));
  // moving an agent (r2.4 §3.7): each body closed; the fence ack only ever says proven_empty: true
  const tr = body("agent-transfer"), T = samples["agent-transfer"];
  for (const x of [{ ...T, extra: 1 }, (({ grant, ...r }) => r)(T), { ...T, gen: 0 }, { ...T, nonce: "A".repeat(21) + "B" }, { ...T, to_host_key: h.slice(0, 42) + "B" }])
    assert.ok(refused(tr, x), JSON.stringify(x).slice(0, 80));
  const rc = body("agent-transfer-receipt"), Rc = samples["agent-transfer-receipt"];
  for (const x of [{ ...Rc, grant: h }, (({ transfer, ...r }) => r)(Rc), { ...Rc, auth_time_ms: 1 }]) assert.ok(refused(rc, x), JSON.stringify(x).slice(0, 80));
  const fa = body("agent-fence-ack"), F = samples["agent-fence-ack"];
  for (const x of [{ ...F, proven_empty: false }, (({ proven_empty, ...r }) => r)(F), { ...F, boot_id: "0F6C2B5E-8D3A-4C1E-9B7F-2A4D6E8F0A1C" },
    { ...F, boot_id: "not-a-uuid" }, { ...F, transfer: "x" }]) assert.ok(refused(fa, x), JSON.stringify(x).slice(0, 80));
});

test("reasons.json: closed, unique, and every code the fleet library raises is in it", () => {
  const reg = read("reasons.json");
  assert.equal(reg.freeze, FREEZE.sha256);
  const names = reg.reasons.map((r) => r.name);
  assert.equal(new Set(names).size, names.length);
  for (const n of names) assert.match(n, /^[a-z][a-z0-9_]{0,47}$/);
  // (every module under lib/fleet/, browser/ included, recursively)
  const dir = new URL("../lib/fleet/", import.meta.url);
  for (const f of readdirSync(dir, { recursive: true }).filter((f) => String(f).endsWith(".mjs"))) {
    for (const [, c] of readFileSync(new URL(String(f), dir), "utf8").matchAll(/refuse\("([a-z_]+)"/g)) assert.ok(names.includes(c), `${f}: ${c}`);
  }
  for (const c of ["not_found", "limit", "in_progress", "idem_expired", "device_tier", "browser_gen_stale", "preflight_missing", "audit_full", "program_mismatch", "stale_handle"]) assert.ok(names.includes(c), c);
});

test("purpose codes: the schema's enum and the display list agree", () => {
  const list = read("purpose-codes.json").purpose_codes.map((p) => p.code);
  assert.deepEqual([...doc.$defs.purpose_code.enum].sort(), [...list].sort());
});

test("no Claude subscription, right, package or purpose: a grant's subscriptions and a sealed package name codex only, no broker right names claude; an agent's client may be claude", () => {
  const g = body("host-grant"), p = body("sealed-package"), G = samples["host-grant"], P = samples["sealed-package"];
  assert.ok(refused(g, { ...G, subscriptions: [{ ...G.subscriptions[0], provider: "claude" }] }), "a claude subscription");
  assert.equal(g({ ...G, agents: [{ ...G.agents[0], client: "claude" }] }), true, "an agent whose client is claude");
  assert.ok(refused(g, { ...G, agents: [{ ...G.agents[0], broker: ["claude-subscription"] }] }), "a claude-subscription right");
  assert.ok(refused(g, { ...G, agents: [{ ...G.agents[0], broker: ["messages", "claude-subscription"] }] }), "a claude-subscription right among others");
  assert.equal(g({ ...G, agents: [{ ...G.agents[0], broker: ["messages", "codex-access-token"] }] }), true, "the other rights, as a control");
  assert.ok(refused(p, { ...P, provider: "claude", purpose: "claude-setup-token" }), "a claude-setup-token package");
  assert.ok(refused(p, { ...P, purpose: "claude-setup-token" }), "the claude-setup-token purpose under codex");
  assert.ok(refused(body("package_plaintext"), { v: 1, provider: "claude", purpose: "claude-setup-token", secret: "x", issued_ms: 1 }), "a claude plaintext");
  assert.equal(body("package_plaintext")({ v: 1, provider: "codex", purpose: "codex-access-token", secret: "x", issued_ms: 1 }), true, "the codex plaintext, as a control");
});
