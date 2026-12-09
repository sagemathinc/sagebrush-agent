// Run by bun (test/fleet-host-terminal-provider.test.mjs): openPty with the slave's open failing (EACCES) leaves no
// /dev/ptmx descriptor behind. Prints one JSON line: { before, after, threw }.
import { readdirSync, readlinkSync } from "node:fs";
import { openPty } from "../../lib/fleet/host/pty-linux.mjs";

const masters = () => readdirSync("/proc/self/fd").filter((fd) => { try { return readlinkSync(`/proc/self/fd/${fd}`) === "/dev/ptmx"; } catch { return false; } }).length;
const before = masters();
let threw = null;
try {
  openPty(80, 24, { openSlave: () => { throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" }); } });
} catch (error) {
  threw = error.code ?? String(error.message);
}
process.stdout.write(JSON.stringify({ before, after: masters(), threw }) + "\n");
