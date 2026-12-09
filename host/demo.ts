// `sagebrush-host demo`: DEMO ONLY (Dec 2026 walking skeleton, design plans/sagebrush-host-design.md). A host and a
// one-person fleet on this machine, with no fleet service: the fleet's first device ("the demo authority") lives in
// this machine's demo state, and stands in for the Keys page and the fleet Worker. The browser side is a page on a
// loopback origin (sagebrush branch host-demo, web/host-demo/): the person types the code printed here, the page makes
// its OWN Ed25519 device key (WebCrypto, never leaves the browser), the authority enrolls it in the chain (the page
// countersigns the add entry, as the core requires), and the page opens a terminal on this host over the real browser
// channel (Noise IK, a device-signed session record), exactly the wire protocol the real path uses.
//
// What is real: the host (lib/fleet/host, user mode), its listener, Noise, the device chain and grant verification,
// host-scope dispatch, the terminal (its own PTY, paused rather than dropping output). What is a stand-in: the fleet
// service (chain and grant reads are answered in process from the authority's state) and pairing (a printed code
// instead of the Keys page). The audience is DEV's, and the listener binds 127.0.0.1 only. Nothing here is the real
// pairing path.
import { randomInt } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from "node:fs";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { homedir, hostname } from "node:os";
import { join } from "node:path";
import { b64, newId, random, unb64 } from "../lib/fleet/bytes.mjs";
import { parseChainTarget } from "../lib/fleet/core/chain-service.mjs";
import { grantReadBody } from "../lib/fleet/core/grant-service.mjs";
import { hostRun } from "../lib/fleet/host/host-main.mjs";
import { classify } from "../lib/fleet/host/identity.mjs";
import { pairCommand } from "../lib/fleet/host/pair.mjs";
import { userDeps, userPairDeps } from "../lib/fleet/host/user-mode.mjs";
import { ensurePythonEnv } from "./python-env.ts";
import {
  applyChainEntry,
  canonBytes,
  fleetFingerprint,
  hostFingerprint,
  keyFromSeed,
  newRecoveryCode,
  recoveryKey,
  replayChain,
  seal,
  sealAdd,
  showFingerprint,
  signedBytes,
} from "../lib/fleet/index.mjs";

const AUDIENCE = "https://dev.sagebrush.space";
const CHAIN_TYPE = "sb.device-chain.v1";
const CODE_LIFETIME_MS = 10 * 60_000;
const PAIRING_ATTEMPT_MS = 120_000;
const DAY_MS = 86_400_000;
const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const USAGE = `usage: sagebrush-host demo [--port 7780] [--page http://127.0.0.1:8770] [--verbose]

  DEMO ONLY. Runs a host and a one-person demo fleet on this machine, with no fleet service, and prints a pairing
  code. Open the demo page (sagebrush branch host-demo: web/host-demo/), type the code, and a terminal opens here over
  the real browser channel. The host listens on 127.0.0.1:<port> only; pairing answers on 127.0.0.1:<port+1>.
  State: $XDG_STATE_HOME/sagebrush-host-demo (default ~/.local/state/sagebrush-host-demo). Delete it to start over.`;

/** The demo authority's state on disk: the fleet, its first device's seed, the chain, the host certificate, the grant. */
interface Authority {
  v: 1;
  fleet: string;
  root: { id: string; seed: string };
  recovery: string;
  entries: string[];
  cert: string | null;
  grant_gen: number;
  grant?: string;
  grant_until?: number;
}

interface Options {
  port: number;
  pageOrigin: string;
  verbose: boolean;
}

const decodeText = (bytes: Uint8Array) => new TextDecoder().decode(bytes);
const encodeText = (text: string) => new TextEncoder().encode(text);
const say = (line: string) => process.stdout.write(line + "\n");
const fail = (message: string): never => {
  process.stderr.write(`sagebrush-host demo: ${message}\n`);
  process.exit(2);
};
const showCode = (code: string) => `${code.slice(0, 4)}-${code.slice(4)}`;
const labelOf = (text: string, fallback: string) =>
  text
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, "-")
    .replace(/^-+/, "")
    .slice(0, 32) || fallback;

function writeJson(path: string, value: unknown) {
  const temporary = `${path}.${process.pid}.tmp`;
  writeFileSync(temporary, JSON.stringify(value, null, 2) + "\n", {
    mode: 0o600,
  });
  renameSync(temporary, path);
}

function parseOptions(argv: string[]): Options {
  const options: Options = {
    port: 7780,
    pageOrigin: "http://127.0.0.1:8770",
    verbose: false,
  };
  for (let index = 0; index < argv.length; index++) {
    const [flag, inlineValue] = argv[index].split("=", 2);
    if (flag === "--verbose") {
      options.verbose = true;
    } else if (flag === "--help" || flag === "-h") {
      say(USAGE);
      process.exit(0);
    } else if (flag === "--port" || flag === "--page") {
      const value = inlineValue ?? argv[++index] ?? "";
      if (flag === "--port") {
        options.port = Number(value);
        if (
          !Number.isInteger(options.port) ||
          options.port < 1024 ||
          options.port > 65534
        )
          fail("--port is 1024..65534");
      } else {
        if (!/^http:\/\/(127\.0\.0\.1|localhost):\d+$/.test(value))
          fail("--page is http://127.0.0.1:<port> or http://localhost:<port>");
        options.pageOrigin = value;
      }
    } else {
      fail(`unknown argument ${argv[index]}\n${USAGE}`);
    }
  }
  return options;
}

/** The demo fleet: its genesis, made once (the fleet id, a recovery code, the authority's device key). */
async function ensureFleet(path: string): Promise<Authority> {
  if (existsSync(path)) return JSON.parse(readFileSync(path, "utf8"));
  const now = Date.now();
  const fleet = newId();
  const recoveryCode = newRecoveryCode();
  const recovery = await recoveryKey(recoveryCode, fleet);
  const seed = random(32);
  const rootKey = keyFromSeed(seed);
  const rootId = newId();
  const signer = {
    kind: "device",
    id: rootId,
    alg: "ed25519",
    key: rootKey.key,
  };
  const genesis = seal(
    CHAIN_TYPE,
    signer,
    {
      fleet,
      aud: AUDIENCE,
      seq: 0,
      prev: "",
      at_ms: now,
      auth_time_ms: now,
      op: "genesis",
      device: {
        id: rootId,
        alg: "ed25519",
        key: b64(rootKey.raw),
        name: "demo-authority",
        tier: "native",
      },
      recovery_key: { alg: "ed25519", key: b64(recovery.raw) },
    },
    rootKey,
  );
  const authority: Authority = {
    v: 1,
    fleet,
    root: { id: rootId, seed: b64(seed) },
    recovery: recoveryCode,
    entries: [decodeText(genesis)],
    cert: null,
    grant_gen: 0,
  };
  writeJson(path, authority);
  return authority;
}

export async function demoMain(argv: string[]) {
  const options = parseOptions(argv);
  const baseDir = join(
    process.env.XDG_STATE_HOME || join(homedir(), ".local", "state"),
    "sagebrush-host-demo",
  );
  const stateDir = join(baseDir, "host");
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  chmodSync(baseDir, 0o700);
  chmodSync(stateDir, 0o700);
  const authorityPath = join(baseDir, "authority.json");
  const authority = await ensureFleet(authorityPath);
  const rootKey = keyFromSeed(unb64(authority.root.seed, 32));
  const rootSigner = {
    kind: "device",
    id: authority.root.id,
    alg: "ed25519",
    key: rootKey.key,
  };
  const chainEntries = () => authority.entries.map(encodeText);
  const replay = () =>
    replayChain(chainEntries(), { aud: AUDIENCE, fleet: authority.fleet });
  const chainPage = (target: string) =>
    canonBytes({
      entries: authority.entries.slice(parseChainTarget(target) + 1),
      head: authority.entries.length - 1,
    });
  const hostName = labelOf(hostname(), "demo-host");

  // ---- pairing the host into the demo fleet (once): today's pair command, the authority answering as the service
  const pairDeps = userPairDeps(stateDir);
  if (!existsSync(join(stateDir, "identity", "host-cert"))) {
    const service: any = { request: null, pairing: newId() };
    service.pair = async (_origin: string, body: Uint8Array) => {
      service.request = JSON.parse(decodeText(body));
      return {
        status: 200,
        json: {
          pairing: service.pairing,
          code: "demodemo",
          expires_at_ms: Date.now() + 600_000,
        },
      };
    };
    service.result = async () => {
      const chain = await replay();
      const request = service.request;
      const certBody = {
        fleet: authority.fleet,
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
        name: hostName,
        at_ms: Date.now(),
      };
      authority.cert = b64(
        seal("sb.host-cert.v1", rootSigner, certBody, rootKey),
      );
      writeJson(authorityPath, authority);
      return {
        status: 200,
        json: {
          state: "approved",
          fleet: authority.fleet,
          cert: authority.cert,
        },
      };
    };
    service.chainPage = async (_origin: string, target: string) => ({
      bytes: chainPage(target),
    });
    const silentTty = {
      write: () => {},
      ask: async () => null,
      close: () => {},
    };
    const fleetPrint = showFingerprint(
      await fleetFingerprint(authority.fleet, chainEntries()[0]),
    );
    const paired: any = await pairCommand(
      ["--fleet", fleetPrint, "--service", AUDIENCE, "--name", hostName],
      {
        ...pairDeps,
        tty: silentTty,
        service,
        sleep: async () => {},
        signal: new AbortController().signal,
      },
    );
    if (paired.line?.paired !== true)
      fail(
        `pairing the host into the demo fleet failed: ${JSON.stringify(paired.line)}`,
      );
  }
  const identity: any = await classify(pairDeps.paths, {
    machineId: pairDeps.machineId,
    brokerUid: pairDeps.rootUid,
    rootUid: pairDeps.rootUid,
  });
  const hostId: string = identity.cert.body.host;
  const hostKey: string = identity.cert.body.enc_key;

  // ---- host.json: loopback listener, the demo page's origin admitted (DEV only)
  const configPath = join(stateDir, "host.json");
  const config = existsSync(configPath)
    ? JSON.parse(readFileSync(configPath, "utf8"))
    : {};
  Object.assign(config, {
    listen: [`127.0.0.1:${options.port}`],
    dev_page_origins: [options.pageOrigin],
  });
  // (the Python kernel: its own environment, made once; without it the terminal and files still work)
  try {
    const pythonEnv = await ensurePythonEnv(say);
    config.kernel_cmd = pythonEnv.kernelCommand;
  } catch (error: any) {
    delete config.kernel_cmd;
    say(
      `No Python kernel this time (${String(error?.message ?? error).slice(0, 200)}); the terminal and files still work.`,
    );
  }
  writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", {
    mode: 0o600,
  });
  chmodSync(configPath, 0o600);

  // ---- the grant: host_engine (the person may open terminals), no agents. Kept across restarts while it has a day
  //      left, so a paired page's host_gen stays current (/demo/status says it anyway)
  const now = Date.now();
  if (
    !authority.grant ||
    !authority.grant_until ||
    authority.grant_until - now < DAY_MS
  ) {
    authority.grant_gen += 1;
    const chain = await replay();
    authority.grant_until = now + 30 * DAY_MS;
    authority.grant = decodeText(
      seal(
        "sb.host-grant.v1",
        rootSigner,
        {
          agents: [],
          host_engine: true,
          at_ms: now - 2000,
          aud: AUDIENCE,
          auth_time_ms: now - 1000,
          cert: identity.cert.hash,
          chain_seq: chain.seq,
          fleet: authority.fleet,
          gen: authority.grant_gen,
          host: hostId,
          not_after_ms: authority.grant_until,
          not_before_ms: now - 300_000,
          offline: { horizon_s: 3600, revocation_check_s: 900 },
          subscriptions: [],
          tags: [],
        },
        rootKey,
      ),
    );
    writeJson(authorityPath, authority);
  }
  const grantGeneration = authority.grant_gen;
  const grantText = authority.grant;
  const fleetServiceFetch = async (url: string) => {
    const requested = new URL(url);
    if (requested.pathname === "/api/fleet/v1/host/chain")
      return new Response(
        chainPage(`${requested.pathname}${requested.search}`),
        { status: 200 },
      );
    if (requested.pathname === "/api/fleet/v1/host/grant")
      return new Response(
        grantReadBody({ gen: grantGeneration, bytes: grantText, result: null }),
        { status: 200 },
      );
    return new Response("{}", { status: 404 });
  };

  // ---- the host itself
  let endHost: () => void = () => {};
  const terminated = new Promise<void>((resolve) => {
    endHost = resolve;
  });
  let pairingServer: ReturnType<typeof createServer> | null = null;
  const stop = () => {
    try {
      pairingServer?.close();
    } catch {
      /* (closed) */
    }
    endHost();
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  let chainSync: any = null;
  let serving = false;
  const hostDeps: any = await userDeps(stateDir, {
    fetch: fleetServiceFetch,
    terminated,
    caCheck: () => true,
    out: (line: string) => {
      if (options.verbose) process.stderr.write(line + "\n");
      const event = JSON.parse(line);
      if (event.serving) serving = true;
      if (event.refused === "busy")
        fail(
          "another sagebrush-host demo is already running on this machine's demo state (stop it first)",
        );
      if (event.refused) fail(`the host refused to start: ${event.refused}`);
      if (event.warning === "listener_failed")
        fail(
          `the listener couldn't start on 127.0.0.1:${options.port} (${event.code}): is another host running? use --port`,
        );
    },
  });
  const makeSync = hostDeps.makeSync;
  hostDeps.makeSync = (syncOptions: any) => (chainSync = makeSync(syncOptions));

  // ---- pairing a browser: a code, then the page's own key enrolled by the authority (the page countersigns)
  let code = "";
  let codeUntil = 0;
  const newCode = () => {
    code = Array.from(
      { length: 8 },
      () => CODE_ALPHABET[randomInt(CODE_ALPHABET.length)],
    ).join("");
    codeUntil = Date.now() + CODE_LIFETIME_MS;
  };
  newCode();
  const pendingAdds = new Map<string, { body: any; until: number }>();
  const channelUrl = `ws://127.0.0.1:${options.port}/fleet/v1/channel`;
  const hostFacts = () => ({
    url: channelUrl,
    aud: AUDIENCE,
    fleet: authority.fleet,
    host: hostId,
    hostKey,
    host_gen: grantGeneration,
    host_name: hostName,
  });

  const reply = (response: ServerResponse, status: number, value: unknown) => {
    response.writeHead(status, {
      "content-type": "application/json",
      "access-control-allow-origin": options.pageOrigin,
      "cache-control": "no-store",
    });
    response.end(JSON.stringify(value));
  };
  const readJson = (request: IncomingMessage) =>
    new Promise<any>((resolve, reject) => {
      let text = "";
      request.on("data", (chunk) => {
        text += chunk;
        if (text.length > 4096) request.destroy();
      });
      request.on("end", () => {
        try {
          resolve(JSON.parse(text));
        } catch (error) {
          reject(error);
        }
      });
    });

  const beginPairing = async (request: any) => {
    const typed = String(request.code ?? "")
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "");
    if (Date.now() > codeUntil) {
      newCode();
      say(`The code expired. New pairing code: ${showCode(code)}`);
      return [
        410,
        {
          error:
            "That code expired. Use the new one printed in the host's terminal.",
        },
      ] as const;
    }
    if (typed !== code)
      return [
        403,
        { error: "That isn't the code printed by sagebrush-host demo." },
      ] as const;
    const deviceKey = unb64(String(request.device_key ?? ""), 32);
    const chain = await replay();
    const at = Date.now();
    const body = {
      fleet: authority.fleet,
      aud: AUDIENCE,
      seq: chain.seq + 1,
      prev: chain.head,
      at_ms: at,
      auth_time_ms: at,
      op: "add",
      device: {
        id: newId(),
        alg: "ed25519",
        key: b64(deviceKey),
        name: labelOf(String(request.name ?? ""), "demo-browser"),
        tier: "native",
      },
    };
    const pendingId = newId();
    pendingAdds.set(pendingId, { body, until: at + PAIRING_ATTEMPT_MS });
    return [
      200,
      {
        pending: pendingId,
        to_sign: b64(signedBytes(CHAIN_TYPE, rootSigner, body)),
      },
    ] as const;
  };

  const finishPairing = async (request: any) => {
    const pendingId = String(request.pending);
    const pendingAdd = pendingAdds.get(pendingId);
    pendingAdds.delete(pendingId);
    if (!pendingAdd || Date.now() > pendingAdd.until)
      return [
        410,
        { error: "That pairing attempt expired: start again." },
      ] as const;
    const pageSignature = unb64(String(request.sig ?? ""), 64);
    const entryBytes = sealAdd(rootSigner, pendingAdd.body, rootKey, {
      sign: () => pageSignature,
    });
    // (both signatures, the seq and the head are checked here: a bad entry throws, and nothing is recorded)
    await applyChainEntry(await replay(), entryBytes, {
      aud: AUDIENCE,
      fleet: authority.fleet,
    });
    authority.entries.push(decodeText(entryBytes));
    writeJson(authorityPath, authority);
    if (chainSync) await chainSync.sync().catch(() => {});
    newCode(); // (single use)
    say(
      `Paired a browser (${pendingAdd.body.device.name}). Next pairing code: ${showCode(code)}`,
    );
    return [
      200,
      {
        ...hostFacts(),
        chain_seq: pendingAdd.body.seq,
        device_id: pendingAdd.body.device.id,
      },
    ] as const;
  };

  pairingServer = createServer(async (request, response) => {
    if (request.headers.origin !== options.pageOrigin)
      return reply(response, 403, {
        error: "this page's origin isn't the demo page's (--page)",
      });
    if (request.method === "OPTIONS") {
      response.writeHead(204, {
        "access-control-allow-origin": options.pageOrigin,
        "access-control-allow-methods": "POST",
        "access-control-allow-headers": "content-type",
        "access-control-max-age": "600",
      });
      return response.end();
    }
    if (request.method !== "POST")
      return reply(response, 405, { error: "POST only" });
    try {
      const body = await readJson(request);
      // (/demo/status: public facts only, what a paired page needs to open a session now; no code, no key)
      if (request.url === "/demo/status")
        return reply(response, 200, hostFacts());
      if (request.url === "/demo/pair/begin")
        return reply(response, ...(await beginPairing(body)));
      if (request.url === "/demo/pair/finish")
        return reply(response, ...(await finishPairing(body)));
      return reply(response, 404, { error: "no such route" });
    } catch (error: any) {
      return reply(response, 400, {
        error: `refused: ${String(error?.message ?? error).slice(0, 160)}`,
      });
    }
  });
  await new Promise<void>((resolve) => {
    pairingServer!.once("error", (error: any) =>
      fail(
        `pairing can't listen on 127.0.0.1:${options.port + 1} (${error.code})`,
      ),
    );
    pairingServer!.listen(options.port + 1, "127.0.0.1", () => resolve());
  });

  const running = hostRun(hostDeps);
  const startedAt = Date.now();
  while (!serving && Date.now() - startedAt < 30_000)
    await new Promise((resolve) => setTimeout(resolve, 50));
  if (!serving) fail("the host didn't start serving within 30 s");
  say(
    `sagebrush-host demo: serving on 127.0.0.1:${options.port} as "${hostName}" (DEMO: a local fleet, no Sagebrush account involved).`,
  );
  say(
    `Open ${options.pageOrigin}/ and type this pairing code: ${showCode(code)}`,
  );
  say("Ctrl-C stops the host.");
  const result: any = await running;
  pairingServer.close();
  process.exit(result?.code ?? 0);
}
