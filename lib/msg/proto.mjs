// sb msg's wire format, shared by the Worker (msg/worker/src/worker.mjs) and the CLI (bin/sb-msg.mjs): the canonical
// bytes every signature covers, Ed25519 by WebCrypto (Node 20+ and workerd both have it), base64url, the request
// signature header, and the closed refusal codes (design/agent-msg.md §2-§3). No dependency, no I/O.
//
// Canonical bytes (Codex #825 "Signature interoperability"): `<tag>\n<canon(fields)>`, UTF-8, where canon is JSON with
// every object's keys sorted by UTF-16 code unit, no whitespace, numbers as JSON writes them (only safe integers are
// used), strings as JSON.stringify writes them. Digests are lowercase hex SHA-256. Keys and signatures are base64url
// without padding: a public key is the 32 raw bytes, a signature the 64.

export const TAGS = {
  invite: "sb.msg.invite.v1",
  join: "sb.msg.join.v1",
  network: "sb.msg.network.v1",
  rotate: "sb.msg.rotate.v1",
  revoke: "sb.msg.revoke.v1",
  req: "sb.msg.req.v1",
  msg: "sb.msg.v1",
};
export const NAME_RE = /^[a-z][a-z0-9-]{0,39}$/;
export const ID_RE = /^[A-Za-z0-9_-]{22}$/;
export const B64U_RE = /^[A-Za-z0-9_-]+$/;
export const CODES = ["bad_sig", "stale", "replay", "not_member", "revoked", "bad_form", "limit", "id_conflict", "retry", "mailbox_full", "not_found", "name_taken", "invite_used", "expired", "unavailable"];
export const WINDOW_MS = 5 * 60 * 1000;
export const NONCE_KEEP_MS = 10 * 60 * 1000;
export const INVITE_MAX_MS = 7 * 24 * 3600 * 1000;

export function canon(v) {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v)) throw new Error("canon: only safe integers");
    return String(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (typeof v === "object") {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
  }
  throw new Error(`canon: ${typeof v}`);
}
const enc = new TextEncoder();
export const signedBytes = (tag, fields) => enc.encode(tag + "\n" + canon(fields));

export function b64u(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
export function unb64u(s) {
  if (typeof s !== "string" || !B64U_RE.test(s)) throw new Error("not base64url");
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
export async function sha256hex(bytes) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", typeof bytes === "string" ? enc.encode(bytes) : bytes));
  return [...d].map((b) => b.toString(16).padStart(2, "0")).join("");
}
// (a key's fingerprint: the first 16 hex of its SHA-256, grouped for reading aloud)
export async function fingerprint(pub) {
  return (await sha256hex(unb64u(pub))).slice(0, 16).replace(/(.{4})(?=.)/g, "$1 ");
}

const ED = { name: "Ed25519" };
export async function generateKeys() {
  const k = await crypto.subtle.generateKey(ED, true, ["sign", "verify"]);
  const pub = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", k.publicKey)));
  const jwk = await crypto.subtle.exportKey("jwk", k.privateKey);
  return { pub, priv: jwk.d };
}
async function privateKey(pub, priv) {
  return crypto.subtle.importKey("jwk", { kty: "OKP", crv: "Ed25519", x: pub, d: priv }, ED, false, ["sign"]);
}
export async function sign(keys, tag, fields) {
  return b64u(new Uint8Array(await crypto.subtle.sign(ED, await privateKey(keys.pub, keys.priv), signedBytes(tag, fields))));
}
export async function verify(pub, sig, tag, fields) {
  try {
    const raw = unb64u(pub), s = unb64u(sig);
    if (raw.length !== 32 || s.length !== 64) return false;
    const key = await crypto.subtle.importKey("raw", raw, ED, false, ["verify"]);
    return await crypto.subtle.verify(ED, key, s, signedBytes(tag, fields));
  } catch {
    return false;
  }
}

// A request's target: its path and its query, the parameters sorted by name then value, each part percent-encoded
// the one way (decode, then encodeURIComponent), so two spellings of one URL sign the same.
export function canonicalTarget(url) {
  const u = new URL(url, "https://x.invalid");
  const pairs = [...u.searchParams.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const path = u.pathname.split("/").map((p) => encodeURIComponent(decodeURIComponent(p))).join("/");
  return path + (pairs.length ? "?" + pairs.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&") : "");
}
export const requestFields = ({ method, origin, target, body_sha256, ts_ms, nonce }) => ({ method, origin, target, body_sha256, ts_ms, nonce });
export function formatSigHeader({ network, name, ts_ms, nonce, sig }) {
  return `v1 ${network} ${name} ${ts_ms} ${nonce} ${sig}`;
}
export function parseSigHeader(h) {
  const m = /^v1 ([a-z][a-z0-9-]{0,39}) ([a-z][a-z0-9-]{0,39}) (\d{13}) ([A-Za-z0-9_-]{22}) ([A-Za-z0-9_-]{86})$/.exec(h ?? "");
  return m ? { network: m[1], name: m[2], ts_ms: Number(m[3]), nonce: m[4], sig: m[5] } : null;
}
export function randomId() {
  return b64u(crypto.getRandomValues(new Uint8Array(16))).slice(0, 22);
}
// A request's signature header, for the CLI: the signed fields over this exact method, origin, target and body
export async function signRequest(keys, { network, name, method, origin, url, body = "" }) {
  const ts_ms = Date.now(), nonce = randomId();
  const fields = requestFields({ method, origin, target: canonicalTarget(url), body_sha256: await sha256hex(body), ts_ms, nonce });
  return formatSigHeader({ network, name, ts_ms, nonce, sig: await sign(keys, TAGS.req, fields) });
}

// The message record's signed fields (§3), and the checks of their shape
export const MSG_FIELDS = ["network", "from", "to", "group", "id", "thread", "reply_to", "priority", "at_ms", "body_sha256"];
export function msgFields(r) {
  return Object.fromEntries(MSG_FIELDS.map((k) => [k, r[k] ?? null]));
}
export function msgShapeProblem(f) {
  if (!NAME_RE.test(f.network ?? "") || !NAME_RE.test(f.from ?? "") || !NAME_RE.test(f.to ?? "")) return "names";
  if (f.group !== null) return "group (v1.1)";
  if (!ID_RE.test(f.id ?? "") || !ID_RE.test(f.thread ?? "") || (f.reply_to !== null && !ID_RE.test(f.reply_to))) return "ids";
  if (f.priority !== "normal" && f.priority !== "urgent") return "priority";
  if (!Number.isSafeInteger(f.at_ms) || f.at_ms <= 0) return "at_ms";
  if (!/^[0-9a-f]{64}$/.test(f.body_sha256 ?? "")) return "body_sha256";
  return null;
}
