// TEST ONLY, never released: the host as a compiled binary against the test fixtures' fleet (a fake service in
// process), so the bundled code (the same modules as host/main.ts) can be driven end to end.
// argv: <stateDir> <port> <pythonBinary> <pair|run>
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseChainTarget } from "../../lib/fleet/core/chain-service.mjs";
import { grantReadBody } from "../../lib/fleet/core/grant-service.mjs";
import {
  SELF_PTY_EXEC,
  SELF_TERMINAL_HELPER,
} from "../../lib/fleet/host/compiled.mjs";
import { hostRun } from "../../lib/fleet/host/host-main.mjs";
import { classify } from "../../lib/fleet/host/identity.mjs";
import { pairCommand } from "../../lib/fleet/host/pair.mjs";
import { userDeps, userPairDeps } from "../../lib/fleet/host/user-mode.mjs";
import {
  b64,
  canonBytes,
  fleetFingerprint,
  hostFingerprint,
  keyFromSeed,
  newId,
  replayChain,
  seal,
  showFingerprint,
  unb64,
} from "../../lib/fleet/index.mjs";
import fixtures from "../../test/fixtures/fleet-fixtures.json" with { type: "json" };

// (as host/main.ts: the binary is its own terminal helper; the helper ends the process itself)
if (process.argv[2] === SELF_PTY_EXEC) {
  await (await import("../../lib/fleet/host/pty-exec.mjs")).main();
}
if (process.argv[2] === SELF_TERMINAL_HELPER) {
  process.argv.splice(2, 1);
  const { ptyExecCommand } = await import("../../lib/fleet/host/pty-linux.mjs");
  ptyExecCommand.argv = () => [process.execPath, SELF_PTY_EXEC];
  await (await import("../../lib/fleet/host/terminal-helper.mjs")).main();
  await new Promise(() => {});
}

const [stateDir, port, pythonBinary, mode] = process.argv.slice(2);
const importedMs = performance.now();
const encodeText = (text: string) => new TextEncoder().encode(text);
const AUDIENCE = fixtures.aud;
const FLEET = fixtures.ids.fleet;
const CHAIN_ENTRIES = fixtures.objects.chain.map(encodeText);
const nativeKey = keyFromSeed(
  Buffer.from(fixtures.keys["device-native"].seed, "hex"),
);
const nativeSigner = {
  kind: "device",
  id: fixtures.ids.device_native,
  alg: "ed25519",
  key: nativeKey.key,
};
const chainPage = (target: string) =>
  canonBytes({
    entries: CHAIN_ENTRIES.slice(parseChainTarget(target) + 1).map((entry) =>
      Buffer.from(entry).toString("utf8"),
    ),
    head: CHAIN_ENTRIES.length - 1,
  });
const report = (value: unknown) =>
  process.stdout.write(JSON.stringify(value) + "\n");

if (mode === "pair") {
  const service: any = { request: null, pairing: newId() };
  service.pair = async (_origin: string, body: Uint8Array) => {
    service.request = JSON.parse(Buffer.from(body).toString("utf8"));
    return {
      status: 200,
      json: {
        pairing: service.pairing,
        code: "abcdefgh",
        expires_at_ms: Date.now() + 600_000,
      },
    };
  };
  service.result = async () => {
    const chain = await replayChain(CHAIN_ENTRIES, {
      aud: AUDIENCE,
      fleet: FLEET,
    });
    const request = service.request;
    const certBody = {
      fleet: FLEET,
      aud: AUDIENCE,
      chain_seq: chain.seq,
      host: request.host,
      sign_key: request.sign_key,
      enc_key: request.enc_key,
      fingerprint: b64(
        await hostFingerprint(
          request.host,
          unb64(request.sign_key, 32),
          unb64(request.enc_key, 32),
        ),
      ),
      name: request.name,
      at_ms: Date.now(),
    };
    return {
      status: 200,
      json: {
        state: "approved",
        fleet: FLEET,
        cert: b64(seal("sb.host-cert.v1", nativeSigner, certBody, nativeKey)),
      },
    };
  };
  service.chainPage = async (_origin: string, target: string) => ({
    bytes: chainPage(target),
  });
  const silentTty = { write: () => {}, ask: async () => null, close: () => {} };
  const fleetPrint = showFingerprint(
    await fleetFingerprint(FLEET, CHAIN_ENTRIES[0]),
  );
  const paired: any = await pairCommand(
    ["--fleet", fleetPrint, "--service", AUDIENCE],
    {
      ...userPairDeps(stateDir),
      tty: silentTty,
      service,
      sleep: async () => {},
      signal: new AbortController().signal,
    },
  );
  report({ paired: paired.line });
  process.exit(0);
}

const pairDeps = userPairDeps(stateDir);
const identity: any = await classify(pairDeps.paths, {
  machineId: pairDeps.machineId,
  brokerUid: pairDeps.rootUid,
  rootUid: pairDeps.rootUid,
});
mkdirSync(join(stateDir, "work"), { recursive: true });
writeFileSync(
  join(stateDir, "host.json"),
  JSON.stringify({
    kernel_cmd: [pythonBinary, "-m", "sagebrush.remote.fd"],
    kernel_workdir: join(stateDir, "work"),
  }),
  { mode: 0o600 },
);
const now = Date.now();
const chain = await replayChain(CHAIN_ENTRIES, { aud: AUDIENCE, fleet: FLEET });
const grantText = Buffer.from(
  seal(
    "sb.host-grant.v1",
    nativeSigner,
    {
      agents: [],
      host_engine: true,
      at_ms: now - 2000,
      aud: AUDIENCE,
      auth_time_ms: now - 1000,
      cert: identity.cert.hash,
      chain_seq: chain.seq,
      fleet: FLEET,
      gen: 1,
      host: identity.cert.body.host,
      not_after_ms: now + 36_000_000,
      not_before_ms: now - 2000,
      offline: { horizon_s: 3600, revocation_check_s: 900 },
      subscriptions: [],
      tags: [],
    },
    nativeKey,
  ),
).toString("utf8");
const fleetServiceFetch = async (url: string) => {
  const requested = new URL(url);
  if (requested.pathname === "/api/fleet/v1/host/chain")
    return new Response(chainPage(`${requested.pathname}${requested.search}`), {
      status: 200,
    });
  if (requested.pathname === "/api/fleet/v1/host/grant")
    return new Response(
      grantReadBody({ gen: 1, bytes: grantText, result: null }),
      { status: 200 },
    );
  return new Response("{}", { status: 404 });
};
let endHost: () => void = () => {};
const terminated = new Promise<void>((resolve) => {
  endHost = resolve;
});
process.on("SIGTERM", () => endHost());
const hostDeps = await userDeps(stateDir, {
  fetch: fleetServiceFetch,
  terminated,
  out: (line: string) => {
    const event = JSON.parse(line);
    if (event.serving) {
      report({
        serving: true,
        ms_since_start: Math.round(performance.now()),
        import_ms: Math.round(importedMs),
        host: identity.cert.body.host,
        enc_key: identity.cert.body.enc_key,
        chain_seq: chain.seq,
      });
    } else {
      report({ log: event });
    }
  },
  listen: [`127.0.0.1:${port}`],
  shm: join(stateDir, "handoff"),
  caCheck: () => true,
});
const { code } = await hostRun(hostDeps);
report({ exit: code });
process.exit(code ?? 0);
