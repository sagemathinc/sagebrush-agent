// scripts/host-user-docker.sh: telling podman from Docker. Podman (as `docker`) gets the tmpfs's U and keep-id; Docker
// gets uid=/gid= and no --userns, which it would refuse. Only a format query that succeeds with one version-shaped
// line is podman. Run with a stand-in `docker` that answers `info` as each case does and records `run`'s arguments.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { tmpDir } from "./tmp-dirs.mjs";

const script = fileURLToPath(new URL("../scripts/host-user-docker.sh", import.meta.url));

// (each case: what `docker info --format '{{.Host.BuildahVersion}}'` prints on stdout, and its exit status)
const CASES = {
  "Docker (the template fails)": { out: "", status: 1, podman: false },
  "Docker with buildahVersion in its daemon labels": { out: "", status: 1, labels: true, podman: false },
  "no daemon": { out: "", status: 1, podman: false },
  "a wrapper's banner on stdout, the query failing": { out: "Emulate Docker CLI using podman.\n", status: 1, podman: false },
  "a banner and a version on two lines": { out: "Emulate Docker CLI using podman.\n1.33.7\n", status: 0, podman: false },
  "a word, not a version": { out: "unknown\n", status: 0, podman: false },
  "a version, the query failing": { out: "1.33.7\n", status: 1, podman: false },
  "a version, then a warning line": { out: "1.33.7\nwarning\n", status: 0, podman: false },
  "podman": { out: "1.33.7\n", status: 0, podman: true },
  "podman with a suffixed version": { out: "1.39.0-dev\n", status: 0, podman: true },
};

const stub = (dir, c) => {
  const bin = join(dir, "docker");
  const out = join(dir, "out"), argv = join(dir, "argv");
  writeFileSync(out, c.out);
  writeFileSync(bin, `#!/bin/sh
if [ "$1" = info ]; then
  case "$3" in *json*) ${c.labels ? `echo '{"Labels":["buildahVersion=1.33.7"]}'; exit 0;;` : "exit 1;;"} esac
  cat '${out}'; exit ${c.status}
fi
printf '%s\\n' "$@" > '${argv}'
`);
  chmodSync(bin, 0o755);
  return argv;
};

for (const [name, c] of Object.entries(CASES)) {
  test(`${name}: ${c.podman ? "podman's U and keep-id" : "Docker's uid=/gid= and no --userns"}`, { skip: process.platform === "win32" && "a bash script" }, () => {
    const dir = tmpDir("sb-docker-detect-");
    const argvFile = stub(dir, c);
    const r = spawnSync("bash", [script], { env: { ...process.env, PATH: `${dir}:${process.env.PATH}` }, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    const argv = readFileSync(argvFile, "utf8").split("\n");
    const tmpfs = argv[argv.indexOf("--tmpfs") + 1];
    assert.equal(argv[0], "run");
    if (c.podman) {
      assert.ok(argv.includes("--userns=keep-id"), argv.join(" "));
      assert.match(tmpfs, /^\/tmp\/home:U,mode=0700,exec$/);
    } else {
      assert.ok(!argv.some((a) => a.startsWith("--userns")), argv.join(" "));
      assert.match(tmpfs, /^\/tmp\/home:uid=\d+,gid=\d+,mode=0700,exec$/);
    }
    // (the lockdown is the same either way)
    for (const f of ["--cap-drop", "ALL", "no-new-privileges", "--network", "none"]) assert.ok(argv.includes(f), f);
  });
}
