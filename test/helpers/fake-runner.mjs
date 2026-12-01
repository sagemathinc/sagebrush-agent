// A FAKE `sagebrush remote --relay-fd 3` for the host relay's end-to-end rows (no Python): it speaks the runner leg
// over fd 3 with its OWN copy of #7a's framing (a 4-byte big-endian word, top bit binary, low 31 bits the length, then
// the payload; written here independently of lib/fleet/host/remote-frame.mjs, so the rows test the wire format, not
// one module against itself).
// argv: <report.json> [--bad-frame] [--relay-fd 3]. At start it writes { env: [names], fd3Socket, fd3 } to report.json
// and pings; each pong is appended to <report.json>.pong. Answers: page-open (kept by gen), page-close, receipt (acked);
// a kernel page's {"execute":"a+b"} with {"result":"<sum>"} and its {"close":true} with {"relay":"close","gen"}; a
// terminal page's message echoed back.
import fs from "node:fs";
import net from "node:net";

const report = process.argv[2];
fs.writeFileSync(report, JSON.stringify({ env: Object.keys(process.env), fd3Socket: fs.fstatSync(3).isSocket(), fd3: fs.readlinkSync("/proc/self/fd/3"), pid: process.pid }));
const sock = new net.Socket({ fd: 3, readable: true, writable: true });
const send = (text) => { const b = Buffer.from(text, "utf8"); const h = Buffer.alloc(4); h.writeUInt32BE(b.length); sock.write(Buffer.concat([h, b])); };
const pages = new Map();
let buf = Buffer.alloc(0);
sock.on("data", (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4) {
    const w = buf.readUInt32BE(0);
    const n = w & 0x7fffffff;
    if (buf.length < 4 + n) break;
    const body = buf.subarray(4, 4 + n);
    buf = buf.subarray(4 + n);
    if (w & 0x80000000) process.exit(5); // (no binary on these pages)
    onMessage(body.toString("utf8"));
  }
});
sock.on("close", () => process.exit(0));
sock.on("error", () => process.exit(1));

function onMessage(text) {
  if (text.startsWith('{"relay":"')) {
    const c = JSON.parse(text);
    if (c.relay === "page-open") pages.set(c.gen, c);
    else if (c.relay === "page-close") pages.delete(c.gen);
    else if (c.relay === "receipt") send(JSON.stringify({ relay: "ack", r: c.r }));
    else if (c.relay === "pong") fs.appendFileSync(`${report}.pong`, "pong\n");
    return;
  }
  const m = /^([1-9][0-9]*)\n/.exec(text);
  const gen = Number(m[1]);
  const body = text.slice(m[0].length);
  const p = pages.get(gen);
  if (!p) return;
  if (p.chan === "terminal") return send(`${gen}\n${body}`);
  const v = JSON.parse(body);
  if (v.close) return send(JSON.stringify({ relay: "close", gen }));
  const [a, b] = String(v.execute).split("+").map(Number);
  send(`${gen}\n${JSON.stringify({ result: String(a + b), chan: p.chan })}`);
}
if (process.argv.includes("--bad-frame")) sock.write(Buffer.alloc(4)); // (a length of 0: the host must end the leg)
else send('{"relay":"ping"}');
