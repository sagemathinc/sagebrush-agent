// A stand-in for `sagebrush --gateway-fd 3` (tests only): one JSON message per line on fd 3.
//   {"echo": x}  -> {"echoed": x}
//   {"bye": 1}   -> {"close": 1000, "reason": "bye"}, exit 0
//   {"fail": 1}  -> {"close": 1013, "reason": "slow"}, exit 1
//   {"die": n}   -> exit n with no close line
//   {"spawn": 1} -> starts a `sleep 600` in its group and says {"child": pid}
//   {"loud": n}  -> n bytes on stdout
//   {"burst": n, "then_bye"?: 1} -> n messages {"n": k} in one write (then the close line and exit 0)
//   {"big": n}   -> one line of about n bytes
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
    else if (m.burst) io.write(Array.from({ length: m.burst }, (_, k) => JSON.stringify({ n: k }) + "\n").join("") + (m.then_bye ? JSON.stringify({ close: 1000, reason: "bye" }) + "\n" : ""), () => { if (m.then_bye) io.end(() => process.exit(0)); });
    else if (m.big) io.write(JSON.stringify({ big: "x".repeat(m.big) }) + "\n");
  }
});
io.on("end", () => { if (process.env.FAKE_GW_IGNORE_END !== "1") process.exit(0); });
process.on("SIGTERM", () => { if (process.env.FAKE_GW_IGNORE_TERM !== "1") process.exit(143); });
if (process.env.FAKE_GW_IGNORE_TERM === "1") setInterval(() => {}, 1000); // (stays up until SIGKILL)
