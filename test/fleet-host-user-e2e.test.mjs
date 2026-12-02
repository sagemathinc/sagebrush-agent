// The user-mode host end to end, in process, as an ordinary user with no systemd (test/fixtures/host-user/
// fixture-fleet.mjs): `host pair --user` on a state directory that has no keys yet, `host run --user` against the
// fixtures' chain and a device-signed grant for this host listing one claude agent: PAIRED and serving (the unanchored
// audit warning shown), the grant applied, the agent active, a message from the person answered by its turn (the fake
// CLI), then SIGTERM's drain: exit 0, no turn left running.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { runUserHost } from "./fixtures/host-user/fixture-fleet.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));

test("user mode end to end: pair on a keyless state directory, run, receive a grant, start the agent, answer a message, drain on SIGTERM", async () => {
  const s = tmpDir("sb-user-e2e-");
  const said = [];
  const r = await runUserHost({ s, message: "hello from the person", log: (l) => said.push(l), spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], o) });
  assert.deepEqual(r.paired, { v: 1, paired: true });
  assert.ok(said.includes("Paired. Start the host: sagebrush-agent host --user run"), "the user mode's own next step, not systemctl");
  assert.ok(r.lines.some((l) => l.warning === "audit_unanchored"), "the unanchored audit warning shown");
  assert.ok(r.lines.some((l) => l.state === "PAIRED" && l.serving));
  assert.match(r.replies.find((x) => x.type === "reply").text, /^echo: hello from the person /);
  assert.ok(r.replies.some((x) => x.type === "turn_ended"));
  assert.equal(r.code, 0, JSON.stringify(r.lines));
  assert.equal(r.left, 0, "no turn left running");
});
