// A stand-in for `sagebrush --gateway-fd 3 --pages` (tests only): the shared session's lines on fd 3.
//   {p, open: {actor}}      -> remembered; {p, m: {opened: actor}}
//   {p, m: {echo: x}}       -> {p, m: {echoed: x, actor}}
//   {p, m: {bye: 1}}        -> {p, close: {code: 1000, reason: "bye"}}
//   {p, m: {slow: 1}}       -> {p, close: {code: 1013, reason: "slow"}}
//   {p, m: {flood: n}}      -> n messages of about 1 MB to that page, in one write
//   {p, m: {seen: 1}}       -> {p, m: {seen: [every line received, in order, without the seen requests]}}
//   {p, m: {die: n}}        -> exit n with no close line
//   {p, m: {late_die: ms}}  -> a process holding fd 3 writes {p, m: {late: true}} after ms; this one exits 5 at once
//   {p, m: {endall: 1}}     -> {close: 1000, reason: "bye"}, exit 0
//   {p, m: {deaf: 1}}       -> {p, m: {deaf: true}}, then fd 3 is never read again
//   {p, m: {sip: 1}}        -> {p, m: {sip: true}}, then fd 3 is read in short bursts, paused between them
//   {p, close: {reason}}    -> remembered (in seen)
import { Socket } from "node:net";
import { spawn } from "node:child_process";
const fd = Number(process.argv[process.argv.indexOf("--gateway-fd") + 1]);
const io = new Socket({ fd, readable: true, writable: true });
const out = (m) => io.write(JSON.stringify(m) + "\n");
process.stdout.write(`fake pages gateway up${process.argv.includes("--pages") ? " (--pages)" : ""}\n`);
const actors = new Map(), seen = [];
let buf = "";
io.setEncoding("utf8");
io.on("data", (c) => {
  buf += c;
  let i;
  while ((i = buf.indexOf("\n")) >= 0) {
    const x = JSON.parse(buf.slice(0, i));
    buf = buf.slice(i + 1);
    if (!x.m?.seen) seen.push(x);
    const p = x.p;
    if (x.open) { actors.set(p, x.open.actor); out({ p, m: { opened: x.open.actor } }); continue; }
    if (x.close) continue;
    const m = x.m ?? {};
    if ("echo" in m) out({ p, m: { echoed: m.echo, actor: actors.get(p) } });
    else if (m.bye) out({ p, close: { code: 1000, reason: "bye" } });
    else if (m.slow) out({ p, close: { code: 1013, reason: "slow" } });
    else if (m.flood) io.write(Array.from({ length: m.flood }, (_, k) => JSON.stringify({ p, m: { n: k, pad: "z".repeat(1024 * 1024) } }) + "\n").join(""));
    else if (m.seen) out({ p, m: { seen } });
    else if ("die" in m) process.exit(m.die);
    else if (m.late_die) {
      const code = `setTimeout(() => require("fs").writeSync(3, ${JSON.stringify(JSON.stringify({ p, m: { late: true } }) + "\n")}), ${Number(m.late_die)})`;
      spawn(process.execPath, ["-e", code], { stdio: ["ignore", "ignore", "ignore", fd] }).unref();
      process.exit(5);
    }
    else if (m.endall) { out({ close: 1000, reason: "bye" }); io.end(() => process.exit(0)); }
    else if (m.sip) { out({ p, m: { sip: true } }); setInterval(() => { io.resume(); setTimeout(() => io.pause(), 2); }, 25); io.pause(); }
    else if (m.deaf) { out({ p, m: { deaf: true } }); io.pause(); io.removeAllListeners("data"); setInterval(() => {}, 1 << 30); return; }
  }
});
io.on("end", () => process.exit(0));
