// The packages under a node_modules directory that need an install step the agent bundle skips (scripts/bundle-build.sh
// runs npm with --ignore-scripts): a preinstall, install or postinstall script, or a binding.gyp (or "gypfile": true)
// with no install script, for which npm would run node-gyp rebuild. Prints their names, one line, space-separated; none,
// nothing.
//   node scripts/bundle-install-scripts.mjs NODE_MODULES
import fs from "node:fs";
import path from "node:path";

export function needingInstall(dir) {
  const out = [];
  const walk = (d) => {
    let names = [];
    try { names = fs.readdirSync(d); } catch { return; }
    for (const n of names) {
      if (n.startsWith(".")) continue;
      const p = path.join(d, n);
      if (n.startsWith("@")) { walk(p); continue; }
      let j;
      try { j = JSON.parse(fs.readFileSync(path.join(p, "package.json"), "utf8")); } catch { continue; }
      const s = j.scripts ?? {};
      const gyp = j.gypfile === true || fs.existsSync(path.join(p, "binding.gyp"));
      if (s.preinstall || s.install || s.postinstall || gyp) out.push(j.name ?? n);
      walk(path.join(p, "node_modules"));
    }
  };
  walk(dir);
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) process.stdout.write(needingInstall(process.argv[2]).join(" "));
