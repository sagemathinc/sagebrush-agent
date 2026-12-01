// The freshness receipt: a missing wall clock is a caller's error at verify and at finalize, never a pass.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { finalizeFleetHead, replayChain, verifyFleetHead } from "../lib/fleet/index.mjs";

const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
const FH = F.fleet_heads, enc = (s) => new TextEncoder().encode(s), ctx = { aud: F.aud, fleet: F.ids.fleet };

test("verifyFleetHead and finalizeFleetHead throw without ctx.now", async () => {
  const chain = await replayChain(FH.chain.map(enc), ctx), plain = await replayChain(FH.finalize.chains.plain.map(enc), ctx);
  const c = FH.finalize.cases[0], bytes = enc(c.bytes);
  const base = { ...ctx, host: FH.host, nonce: FH.nonce, nonceSeen: () => false };
  await assert.rejects(verifyFleetHead(bytes, { ...base, chain, known: FH.known }), TypeError);
  await assert.rejects(finalizeFleetHead(bytes, plain, { ...base, grant: { gen: FH.known.grant_gen, digest: FH.known.grant_digest } }), TypeError);
  const r = await finalizeFleetHead(bytes, plain, { ...base, now: FH.now_ms, grant: { gen: FH.known.grant_gen, digest: FH.known.grant_digest } });
  assert.equal(r.finalized_at_ms, FH.now_ms);
});
