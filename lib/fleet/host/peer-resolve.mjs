// Host to host: where a peer host is reached, for the sender (sender.mjs). resolve(host) answers { certBytes, urls } or
// null (not known: the sender skips the host and tries again later); it throws only when a source is corrupt.
//
// The first source is peers.json in the host's state directory, written by the person or their tooling:
//
//   { "v": 1, "peers": { "<host id>": { "cert": "<the host's sb.host-cert.v1 bytes, base64url>", "urls": ["ws://10.0.0.5:7780", ...] } } }
//
// It is a LOOKUP, never a trust root: dialPeer verifies the certificate against the pinned chain and takes the Noise key
// from it, so a wrong, stale or hostile entry only fails the dial (closed). The file must be a plain file owned by this
// daemon's uid with mode 0600, at most PEERS_MAX bytes; anything else is a corrupt source (a throw: logged, never dialed
// from). It is read afresh at every resolve, so an edit takes effect at the next attempt. A url the dial would refuse
// (anything but ws:// or wss:// with host and port only) is dropped, in order otherwise (preference order).
//
// More sources (the signed sb.host-candidates.v1 lists) come later behind the same function: firstOf(...) takes the
// first non-null answer, peers.json first.

import fs from "node:fs";
import { join } from "node:path";
import { isId, refuse, unb64 } from "../index.mjs";
import { CANDIDATE_URL } from "./listener.mjs";

export const PEERS_FILE = "peers.json";
/** peers.json's bound: room for every host of a fleet, each with its certificate and a few urls. */
export const PEERS_MAX = 1024 * 1024;
const CERT_MAX = 16 * 1024;
const URLS_MAX = 16;

const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
const corrupt = (why) => refuse("bad_form", `${PEERS_FILE}: ${why}`);

/** The file's bytes, or null when there is none. Throws (bad_form) on anything but this uid's plain 0600 file within the bound. */
function readPeersFile(path, uid, fsx = fs) {
  let before;
  try { before = fsx.lstatSync(path); } catch (e) { if (e?.code === "ENOENT") return null; throw e; }
  if (!before.isFile()) corrupt("not a plain file");
  let fd;
  try { fd = fsx.openSync(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK); } catch (e) {
    if (e?.code === "ENOENT") return null;
    corrupt("changed while opened");
  }
  try {
    const st = fsx.fstatSync(fd);
    if (!st.isFile() || st.dev !== before.dev || st.ino !== before.ino) corrupt("not the file that was looked at");
    if (st.uid !== uid || (st.mode & 0o777) !== 0o600) corrupt(`not a ${uid}-owned 0600 file`);
    if (st.size > PEERS_MAX) corrupt("longer than it can be");
    const buf = Buffer.alloc(st.size);
    for (let off = 0; off < buf.length;) {
      const k = fsx.readSync(fd, buf, off, buf.length - off, off);
      if (k <= 0) corrupt("changed while read");
      off += k;
    }
    return buf;
  } finally { fsx.closeSync(fd); }
}

/** One host's entry: { certBytes, urls } (bad urls dropped), or a throw when the entry itself is malformed. */
function entryOf(host, e) {
  if (!e || typeof e !== "object" || Array.isArray(e)) corrupt(`${host}: an entry`);
  const keys = Object.keys(e).sort().join();
  if (keys !== "cert,urls") corrupt(`${host}: exactly cert and urls`);
  if (typeof e.cert !== "string" || e.cert.length === 0 || e.cert.length > Math.ceil(CERT_MAX / 3) * 4) corrupt(`${host}: cert`);
  let certBytes;
  try { certBytes = unb64(e.cert); } catch { corrupt(`${host}: cert isn't base64url`); }
  if (!Array.isArray(e.urls) || e.urls.length > URLS_MAX || !e.urls.every((u) => typeof u === "string")) corrupt(`${host}: urls`);
  // (the dial's own form, and a url that parses: a port over 65535 matches the form but no dial takes it)
  const usable = (u) => { if (!CANDIDATE_URL.test(u)) return false; try { new URL(u); return true; } catch { return false; } };
  return { certBytes, urls: e.urls.filter(usable) };
}

/**
 * The peers.json source. o: { stateDir, uid (this daemon's: the file's required owner), fsx (the rows only) }.
 * Returns resolve(host) -> Promise<{ certBytes, urls } | null>.
 */
export function peersFile({ stateDir, uid = process.getuid(), fsx = fs }) {
  const path = join(stateDir, PEERS_FILE);
  return async (host) => {
    if (!isId(host)) return null;
    const bytes = readPeersFile(path, uid, fsx);
    if (bytes === null) return null;
    let doc;
    try { doc = JSON.parse(bytes.toString("utf8")); } catch { corrupt("not JSON"); }
    if (!doc || typeof doc !== "object" || Array.isArray(doc) || doc.v !== 1 || Object.keys(doc).sort().join() !== "peers,v") corrupt("{ v: 1, peers }");
    if (!doc.peers || typeof doc.peers !== "object" || Array.isArray(doc.peers)) corrupt("peers");
    for (const h of Object.keys(doc.peers)) if (!isId(h)) corrupt(`a host id: ${h.slice(0, 64)}`);
    return Object.hasOwn(doc.peers, host) ? entryOf(host, doc.peers[host]) : null;
  };
}

/** Several sources behind one resolve(host): the first non-null answer wins, in order; a source that throws throws. */
export function firstOf(...sources) {
  return async (host) => {
    for (const s of sources) {
      const r = await s(host);
      if (r !== null && r !== undefined) return r;
    }
    return null;
  };
}
