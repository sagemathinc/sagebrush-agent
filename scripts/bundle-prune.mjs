// The pod flavor of the agent bundle (scripts/bundle.sh FLAVOR=pod): the packed package without the dependencies a pod
// doesn't use (the Claude Agent SDK and its platform binaries, about 390 of the bundle's 426 MB). Edits the packed copy
// in place, never the checkout: each named dependency is dropped from package.json, and npm-shrinkwrap.json keeps only
// the packages still reachable from what package.json names (dependencies, devDependencies, optional and peer), so
// `npm ci` installs the rest at exactly the versions the shrinkwrap pinned.
//   node scripts/bundle-prune.mjs PACKAGE_DIR NAME...
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const KINDS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];

/** The lock's entry a package at `from` gets for `name`: node's lookup, nearest node_modules first; or null. */
function resolveIn(packages, from, name) {
  let dir = from;
  for (;;) {
    const at = `${dir ? `${dir}/` : ""}node_modules/${name}`;
    if (packages[at]) return at;
    if (!dir) return null;
    const i = dir.lastIndexOf("/node_modules/");
    dir = i < 0 ? "" : dir.slice(0, i);
  }
}

/** The shrinkwrap's packages reachable from its root, as a set of lock keys (the root, "", included). */
export function reachable(lock) {
  const packages = lock.packages;
  const seen = new Set();
  const visit = (key) => {
    if (key === null || seen.has(key)) return;
    seen.add(key);
    const entry = packages[key];
    for (const kind of KINDS) for (const name of Object.keys(entry[kind] ?? {})) visit(resolveIn(packages, key, name));
  };
  visit("");
  return seen;
}

/** Drops `names` from the package and its shrinkwrap; returns the lock keys removed. Throws on a name not depended on. */
export function prune(dir, names) {
  const pkgPath = path.join(dir, "package.json");
  const lockPath = path.join(dir, "npm-shrinkwrap.json");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8"));
  if (lock.lockfileVersion !== 3 || !lock.packages?.[""]) throw new Error("bundle-prune: npm-shrinkwrap.json is not a lockfileVersion 3 lock");
  for (const name of names) {
    if (!pkg.dependencies || !Object.hasOwn(pkg.dependencies, name)) throw new Error(`bundle-prune: package.json has no dependency ${name}`);
    delete pkg.dependencies[name];
    delete lock.packages[""].dependencies?.[name];
  }
  const keep = reachable(lock);
  const removed = Object.keys(lock.packages).filter((k) => !keep.has(k));
  for (const k of removed) delete lock.packages[k];
  fs.writeFileSync(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`);
  fs.writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
  return removed;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [dir, ...names] = process.argv.slice(2);
  if (!dir || names.length === 0) { console.error("usage: node scripts/bundle-prune.mjs PACKAGE_DIR NAME..."); process.exit(2); }
  const removed = prune(dir, names);
  console.log(`bundle-prune: ${names.join(" ")} dropped; ${removed.length} packages left the shrinkwrap`);
}
