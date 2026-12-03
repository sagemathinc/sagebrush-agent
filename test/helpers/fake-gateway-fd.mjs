// A stand-in for `sagebrush --gateway-fd 3` (tests only): one JSON message per line on fd 3.
//   {"echo": x}  -> {"echoed": x}
//   {"bye": 1}   -> {"close": 1000, "reason": "bye"}, exit 0
//   {"fail": 1}  -> {"close": 1013, "reason": "slow"}, exit 1
//   {"die": n}   -> exit n with no close line
//   {"spawn": 1} -> starts a `sleep 600` in its group and says {"child": pid}
//   {"loud": n}  -> n bytes on stdout
//   {"burst": n, "then_bye"?: 1, "then_fail"?: 1} -> n messages {"n": k} in one write (then the close line and exit 0,
//                    or close 1013 "slow" and exit 1)
//   {"big": n}   -> one line of about n bytes
//   {"reply_then_bye": n} -> one n-byte reply and the close line in one write, then exit 0
//   {"bigclose": n} -> a close record of about n bytes, its newline in a later write
//   {"utf8": n}  -> n two-byte characters on stdout and on stderr
//   {"spawn_stubborn": 1} -> a subprocess in its group that ignores SIGTERM, {"child": pid}
//   {"exit_on_term": 1} -> from now on SIGTERM ends this process (its default)
//   {"write_file": name, "bytes": n} -> a (sparse) n-byte file `name` in its working directory, then {"wrote": n}
import { Socket } from "node:net";
import { spawn } from "node:child_process";
const io = new Socket({ fd: Number(process.argv[process.argv.indexOf("--gateway-fd") + 1]), readable: true, writable: true });
const out = (m) => io.write(JSON.stringify(m) + "\n");
process.stdout.write("fake gateway up\n");
let buf = "";
io.setEncoding("utf8");
io.on("data", (c) => {
  buf += c;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const m = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    if ("echo" in m) out({ echoed: m.echo });
    else if (m.bye) { out({ close: 1000, reason: "bye" }); io.end(() => process.exit(0)); }
    else if (m.fail) { out({ close: 1013, reason: "slow" }); io.end(() => process.exit(1)); }
    else if ("die" in m) process.exit(m.die);
    else if (m.spawn) { const s = spawn("sleep", ["600"], { stdio: "ignore" }); out({ child: s.pid }); }
    else if (m.loud) process.stdout.write("x".repeat(m.loud) + "\n");
    else if (m.burst) io.write(Array.from({ length: m.burst }, (_, k) => JSON.stringify({ n: k }) + "\n").join("") + (m.then_bye ? JSON.stringify({ close: 1000, reason: "bye" }) + "\n" : m.then_fail ? JSON.stringify({ close: 1013, reason: "slow" }) + "\n" : ""), () => { if (m.then_bye || m.then_fail) io.end(() => process.exit(m.then_fail ? 1 : 0)); });
    else if (m.big) io.write(JSON.stringify({ big: "x".repeat(m.big) }) + "\n");
    else if (m.reply_then_bye) io.write(JSON.stringify({ reply: "y".repeat(m.reply_then_bye) }) + "\n" + JSON.stringify({ close: 1000, reason: "bye" }) + "\n", () => io.end(() => process.exit(0)));
    else if (m.bigclose) { const line = JSON.stringify({ close: 1000, reason: "z".repeat(m.bigclose) }); io.write(line.slice(0, -1)); setTimeout(() => io.write(line.slice(-1) + "\n"), 50); }
    else if (m.raw_line) { io.write(m.raw_line + "\n", () => { if (m.then_exit) io.end(() => process.exit(0)); }); }
    else if (m.ascii_then_e) process.stdout.write("a".repeat(m.ascii_then_e) + "\u00e9");
    else if (m.utf8) { process.stdout.write("\u00e9".repeat(m.utf8)); process.stderr.write("\u00e9".repeat(m.utf8)); }
    else if (m.spawn_stubborn) { const s = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{}); setInterval(()=>{},1000)"], { stdio: "ignore" }); out({ child: s.pid }); }
    else if (m.write_file) { const f = fsmod.openSync(m.write_file, "w"); fsmod.ftruncateSync(f, m.bytes); fsmod.closeSync(f); out({ wrote: m.bytes }); }
    else if (m.exit_on_term) { process.removeAllListeners("SIGTERM"); out({ ok: 1 }); }
  }
});
io.on("end", () => { if (process.env.FAKE_GW_IGNORE_END !== "1") process.exit(0); });
process.on("SIGTERM", () => {
  // (FAKE_GW_FORK_ON_TERM: a subprocess forked after the SIGTERM, in the group, its pid in FAKE_GW_FORK_FILE)
  if (process.env.FAKE_GW_FORK_ON_TERM === "1") {
    const s = spawn(process.execPath, ["-e", "process.on('SIGTERM',()=>{}); setInterval(()=>{},1000)"], { stdio: "ignore" });
    if (process.env.FAKE_GW_FORK_FILE) require_fs().writeFileSync(process.env.FAKE_GW_FORK_FILE, String(s.pid));
    return;
  }
  if (process.env.FAKE_GW_IGNORE_TERM !== "1") process.exit(143);
});
import * as fsmod from "node:fs";
function require_fs() { return fsmod; }
if (process.env.FAKE_GW_IGNORE_TERM === "1") setInterval(() => {}, 1000); // (stays up until SIGKILL)
if (process.env.FAKE_GW_IGNORE_END === "1") setInterval(() => {}, 1000); // (stays up after its input ends, as an engine busy with a run would)
