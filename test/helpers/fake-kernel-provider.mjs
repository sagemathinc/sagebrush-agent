// A minimal host kernel provider for the eval rows (test/fleet-client-eval.test.mjs), under the kernel stream's
// contract; the production provider is the host's own (host.json `kernel_cmd`), not this. Per kernel stream: spawn
// `command` + ["--gateway-fd", "3"] (+ ["--dir", dir] when given) in its own process group (detached), stdio
// ["ignore", "pipe", "pipe", "pipe"]; each stream message is one line on fd 3 (a message holding a newline byte ends
// the stream "error"), each fd 3 line one stream message. The child's {close, reason} line ends the stream ("done" for 1000, else "error"), and so does
// its exit without one ("error"). The stream's end (the client's close, the session's end) ends fd 3's input; a child
// still there after graceMs gets SIGTERM to its group, and SIGKILL graceMs later (`kill` injected: the rows pass a
// fake). stdout and stderr go to log(line), at most LOG_CAP bytes each.

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

export const LOG_CAP = 64 * 1024;
const NL = 0x0a;

/** The hub provider for "kernel": (session) => { run(stream, meta), accept(meta) }. o: { command, dir, kill(pid,
 *  sig), log(line), graceMs, onSpawn(child, meta) }. */
export function kernelProvider({ command = ["npx", "--no-install", "sagebrush"], dir = null, kill = (pid, sig) => process.kill(pid, sig), log = () => {}, graceMs = 2000, onSpawn = () => {} } = {}) {
  const run = async (stream, meta) => {
    const child = spawn(command[0], [...command.slice(1), "--gateway-fd", "3", ...(dir ? ["--dir", dir] : [])], { stdio: ["ignore", "pipe", "pipe", "pipe"], detached: true });
    onSpawn(child, meta);
    let exited = false, done;
    const gone = new Promise((r) => { done = r; });
    child.once("exit", () => { exited = true; done(); });
    child.once("error", () => { exited = true; stream.close("error"); done(); }); // (it never started)
    for (const [name, s] of [["stdout", child.stdout], ["stderr", child.stderr]]) {
      let left = LOG_CAP;
      createInterface({ input: s }).on("line", (line) => {
        if (left <= 0) return;
        const t = line.slice(0, left);
        left -= Buffer.byteLength(t) + 1;
        log(`${name}: ${t}`);
        if (left <= 0) log(`${name}: (more not logged)`);
      });
    }
    const fd3 = child.stdio[3];
    fd3.on("error", () => {});
    // (the child's lines to the stream; its close line, or its exit, ends it)
    let closedBy = null;
    const out = (async () => {
      for await (const line of createInterface({ input: fd3, crlfDelay: Infinity })) {
        let m = null;
        try { m = JSON.parse(line); } catch { /* (not JSON: carried as it is; the client refuses it) */ }
        if (m && typeof m === "object" && !Array.isArray(m) && "close" in m && !("id" in m)) { closedBy = m.close === 1000 ? "done" : "error"; break; }
        try { await stream.send(new TextEncoder().encode(line)); } catch { break; }
      }
      stream.close(closedBy ?? "error");
    })();
    gone.then(() => setTimeout(() => stream.close(closedBy ?? "error"), 50));
    // (the stream's messages to the child, one line each; the stream's end ends fd 3's input)
    try {
      for await (const bytes of stream) {
        if (bytes.includes(NL)) { stream.close("error"); break; }
        if (!fd3.write(Buffer.concat([bytes, Buffer.from("\n")]))) await new Promise((r) => fd3.once("drain", r));
      }
    } catch { /* (the stream ended under us) */ }
    try { fd3.end(); } catch { /* (gone) */ }
    // (then the group: SIGTERM after graceMs, SIGKILL graceMs later, each only if the child is still there)
    const signal = (sig) => { if (!exited) { try { kill(-child.pid, sig); } catch { /* (gone) */ } } };
    const t1 = setTimeout(() => { signal("SIGTERM"); t2 = setTimeout(() => signal("SIGKILL"), graceMs); }, graceMs);
    let t2 = null;
    await gone;
    clearTimeout(t1); clearTimeout(t2);
    await out;
  };
  const accept = (meta) => (["sage", "python", "magma", "matlab"].includes(meta?.lang) ? true : "forbidden");
  return () => ({ run, accept });
}
