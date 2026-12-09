// TEST (run with bun: `bun host/test/inprocess-terminal-check.mjs`): the in-process terminal provider
// (lib/fleet/host/terminal-inprocess.mjs) against a fake stream, as test/fleet-host-terminal-provider.test.mjs drives
// the helper-based one: no byte dropped under withheld credit (the producer blocks), the controlling tty and the
// shell's fds, and a page close ending the shell. Prints one JSON line; exits 1 if any check fails.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { inProcessTerminalProvider } from "../../lib/fleet/host/terminal-inprocess.mjs";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const data = (text) => new Uint8Array([0, ...encoder.encode(text)]);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function fakeStream() {
  const inbox = [];
  const waiters = [];
  let done = false;
  let closedResolve;
  const chunks = [];
  const stream = {
    id: 1,
    ctrls: [],
    closes: [],
    credit: Infinity,
    held: [],
    closed: new Promise((resolve) => (closedResolve = resolve)),
    get out() {
      return Buffer.concat(chunks).toString("utf8");
    },
    push(message) {
      if (waiters.length) waiters.shift()({ value: message, done: false });
      else inbox.push(message);
    },
    end() {
      done = true;
      closedResolve();
      while (waiters.length) waiters.shift()({ value: undefined, done: true });
    },
    async send(bytes) {
      while (stream.credit <= 0)
        await new Promise((resolve) => stream.held.push(resolve));
      stream.credit--;
      if (bytes[0] === 0) chunks.push(Buffer.from(bytes.subarray(1)));
      else stream.ctrls.push(JSON.parse(decoder.decode(bytes.subarray(1))));
    },
    give(count) {
      stream.credit = count;
      while (stream.held.length) stream.held.shift()();
    },
    close(reason, detail) {
      stream.closes.push(detail === undefined ? [reason] : [reason, detail]);
      stream.end();
    },
    [Symbol.asyncIterator]() {
      return {
        next: () =>
          inbox.length
            ? Promise.resolve({ value: inbox.shift(), done: false })
            : done
              ? Promise.resolve({ value: undefined, done: true })
              : new Promise((resolve) => waiters.push(resolve)),
      };
    },
  };
  return stream;
}
const running = (argv) => {
  const want = argv.join("\0") + "\0";
  return readdirSync("/proc").some((entry) => {
    try {
      return (
        /^\d+$/.test(entry) &&
        readFileSync(`/proc/${entry}/cmdline`, "utf8") === want
      );
    } catch {
      return false;
    }
  });
};
const provider = (options = {}) =>
  inProcessTerminalProvider({
    cmd: ["/bin/bash", "--norc", "--noprofile", "-i"],
    ...options,
  })({});
const results = {};

// 1. every byte, at the page's pace; with no credit the producer waits
{
  const stream = fakeStream();
  stream.credit = 0;
  const lines = 2_500_000;
  stream.push(
    data(`echo B$((1))GIN; seq 1 ${lines}; echo E$((1))ND; exit 0\n`),
  );
  const run = provider().run(stream);
  await sleep(2000);
  results.nothing_without_credit = stream.out === "";
  results.producer_blocked = running(["seq", "1", String(lines)]);
  const feeder = setInterval(() => stream.give(8), 2);
  await run;
  clearInterval(feeder);
  const text = stream.out.replace(/\r\n/g, "\n");
  const body = text.slice(
    text.indexOf("B1GIN\n") + 6,
    text.indexOf("\nE1ND\n"),
  );
  const expected = Array.from({ length: lines }, (_, index) => index + 1).join(
    "\n",
  );
  const digest = (value) => createHash("sha256").update(value).digest("hex");
  results.every_byte =
    body.length === expected.length && digest(body) === digest(expected);
  results.closes_1 = stream.closes;
}
// 2. the controlling tty, and every fd of the shell is that terminal
{
  const stream = fakeStream();
  stream.push(
    data(
      "echo CT=$(ps -o tty= -p $$ | tr -d ' ') TT=$(tty); ls -l /proc/$$/fd; exit 0\n",
    ),
  );
  await provider().run(stream);
  const text = stream.out.replace(/\r/g, "");
  const found = text.match(/CT=(\S+) TT=(\S+)\n/);
  const fds = [...text.matchAll(/ (\d+) -> (\S+)\n/g)].map((match) => match[2]);
  results.controlling_tty = !!found && `/dev/${found[1]}` === found[2];
  results.fds_all_terminal =
    fds.length >= 3 &&
    fds.every((target) => found && target === `/dev/${found[1]}`);
  results.closes_2 = stream.closes;
}
// 3. the page's close ends the shell (and what it started)
{
  const stream = fakeStream();
  stream.push(data("sleep 4242\n"));
  const run = provider().run(stream);
  await sleep(1500);
  results.sleeping_before_close = running(["sleep", "4242"]);
  stream.end();
  await run;
  await sleep(200);
  results.gone_after_close = !running(["sleep", "4242"]);
}
const ok =
  results.nothing_without_credit &&
  results.producer_blocked &&
  results.every_byte &&
  results.controlling_tty &&
  results.fds_all_terminal &&
  results.sleeping_before_close &&
  results.gone_after_close;
console.log(JSON.stringify({ ok, ...results }));
process.exit(ok ? 0 : 1);
