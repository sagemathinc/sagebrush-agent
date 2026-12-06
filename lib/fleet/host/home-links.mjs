// GPU layout C's home links after a restore (DESIGN.md 5.0): ~/local is the member's link to its scratch outside the
// home, and the save leaves ~/local out by its literal path. A snapshot saved before layout C can hold a REAL ~/local
// (a directory of the member's work, or a file); moved in by the restore, the next save would drop it. So, right after
// the restore's move-in and before the host serves, each named entry that isn't our link is set aside under a new
// name (which the save keeps) and our link is put in its place. As the member, in the member's own home: no root.
// Nothing is ever deleted or replaced: no member process runs yet, a directory rename can only replace an EMPTY
// directory, and a non-directory is moved by link() (EEXIST when the name is taken) then unlink().

import * as fs from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";

/** `<name>.saved-<date>`, then `-2` … up to this suffix; every one taken fails the rescue (closed). */
export const SAVED_SUFFIX_MAX = 16;

const lst = (p, fsx) => { try { return fsx.lstatSync(p); } catch (e) { if (e?.code === "ENOENT") return null; throw e; } };
const refuse = (why) => Object.assign(new Error(why), { code: "home_link_rescue" });

/** Set `<home>/<name>` aside under the first free `<name>.saved-<YYYY-MM-DD>[-n]` (UTC). Returns that name. */
function setAside(home, name, st, date, fsx) {
  const from = join(home, name);
  for (let i = 1; i <= SAVED_SUFFIX_MAX; i++) {
    const saved = `${name}.saved-${date}${i === 1 ? "" : `-${i}`}`;
    const to = join(home, saved);
    if (lst(to, fsx)) continue;
    if (st.isDirectory()) {
      fsx.renameSync(from, to);
    } else {
      try { fsx.linkSync(from, to); } catch (e) { if (e?.code === "EEXIST") continue; throw e; }
      fsx.unlinkSync(from);
    }
    return saved;
  }
  throw refuse(`every ${name}.saved-${date} name is taken`);
}

/**
 * kept: the host's own paths (its state and cache, each as it resolves and as configured): an entry at or above one of
 * them is never touched, the rescue refuses instead (the restore then fails, the host's lock still where it was).
 * links: [{ name, target }] (host.json's local_link as { name: "local", target }). For each: our link (exactly
 * `target`) is kept; a real entry of any other kind is set aside; then, unless it was ours, our link is made under a
 * temporary name in the home and renamed over the name (only an absent name or a link is ever replaced). Returns
 * { [name]: savedName } for each entry set aside. Throws on anything it can't do safely: the restore then fails.
 */
export function rescueHomeLinks({ home, links = [], kept = [], now = Date.now, fsx = fs }) {
  const date = new Date(now()).toISOString().slice(0, 10);
  const saved = {};
  for (const { name, target } of links) {
    const p = join(home, name);
    if (kept.some((k) => k === p || k.startsWith(`${p}/`))) throw refuse(`the host's own state is under ~/${name}`);
    const st = lst(p, fsx);
    // (ours compared by its bytes: a target that isn't UTF-8 must never read as ours through U+FFFD)
    if (st?.isSymbolicLink() && fsx.readlinkSync(p, { encoding: "buffer" }).equals(Buffer.from(target))) continue;
    // (an entry the host's state or cache reaches by any route (a link elsewhere into it) is never moved or replaced)
    let rp = null;
    try { rp = fsx.realpathSync(p); } catch { /* absent, or a dangling link: nothing resolves through it */ }
    if (rp && kept.some((k) => k === rp || k.startsWith(`${rp.replace(/\/$/, "")}/`))) throw refuse(`the host's own state resolves under ~/${name}`);
    try {
      if (st && !st.isSymbolicLink()) saved[name] = setAside(home, name, st, date, fsx);
      linkInto(home, name, target, p, fsx);
    } catch (e) {
      // (set aside but our link not made (a quota, say): the failure names where the member's entry now is)
      if (saved[name]) e.saved = { ...saved };
      throw e;
    }
  }
  return saved;
}

/** Our link to `target`, made under a temporary name in the home and renamed over `p` (only an absent name or a link). */
function linkInto(home, name, target, p, fsx) {
  const tmp = join(home, `.${name}.link-${randomBytes(6).toString("hex")}`);
  fsx.symlinkSync(target, tmp);
  try {
    const now2 = lst(p, fsx);
    if (now2 && !now2.isSymbolicLink()) throw refuse(`~/${name} changed during the rescue`);
    fsx.renameSync(tmp, p);
  } catch (e) {
    try { fsx.unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
}
