// The hub's streams sessions (reachability M1): one channel/streams.mjs server session per admitted browser session of
// mode "streams", carried across that session's transports, with dispatch.mjs as the one gate on every open.
//
// - A drive session, or a peer, gets none: only a signed streams record opens streams (core allowsStreams, dispatch).
// - Every open passes decideOpen (audited, every refusal included) BEFORE open_ok, and then the type's provider's own
//   accept, if it has one. A provider can add conditions, never skip the dispatch gate: the hub registers the handler.
// - A type no provider serves isn't registered, so its opens are refused "unknown-type".
// - One streams session per slot (`<agent>#streams`, or "@host"): a resume (the same session and browser_gen, the listener's next
//   resume_n) attaches its new transport to the SAME streams session; a fresh session under the key supersedes the old
//   one, which ends at once (close "superseded").
// - A transport that drops (or that a resume replaced, 4009) is lost, resumable within RESUME_MS; a session the listener
//   ended for revocation, expiry, host scope switched off or staleness (4001), or the listener's own shutdown, ends the
//   streams session at once, every stream with it (session.close).

import { streams as streamsSession } from "../channel/streams.mjs";
import { REFUSE_REASONS } from "../channel/frames.mjs";
import { ENGINE_TYPES, OWNER_TYPES, PERSON_TYPES, auditLine, decideOpen } from "./dispatch.mjs";

/** The listener's close codes that end a streams session for good (4001: revoked, expired, stale or host scope off). */
export const FATAL_CLOSE = Object.freeze([1001, 4001]);
/** The host's keepalive on each browser streams session: an encrypted ctl ping this often (RunPod's proxy cuts a
 * socket idle for about 100 s; gpu2's probe, Dec 3 2026: 30 s held 300 s both ways). */
export const KEEPALIVE_MS = 30_000;

/**
 * A dispatch refusal as a streams refuse reason (frames.mjs REFUSE_REASONS): engine-off as itself; a kernel or terminal
 * refused for its scope or its owner as no-engine-right; everything else forbidden.
 */
export function refuseReason(type, reason) {
  if (reason === "engine-off") return "engine-off";
  if ((type === "kernel" || type === "terminal") && (reason === "scope" || reason === "not-owner")) return "no-engine-right";
  return "forbidden";
}

/**
 * Serve the hub's streams sessions. hub: user-mode's hub (on, sessions, isOwnerLive, engineOn); o: { providers: Map
 * type -> (session) => { run(stream, meta), accept?(meta, type) }, agentExists(agent), audit(line), host, streamsOpts
 * (tests: clock, resumeMs) }. Returns { live() (slot -> streams session), stop() }.
 */
export function serveStreams(hub, o) {
  const byKey = new Map(); // slot -> { session, browser_gen, l }
  const audit = o.audit ?? (() => {});
  const serve = (sess) => {
    if (sess.kind !== "browser" || sess.mode !== "streams") return;
    const cur = byKey.get(sess.slot);
    let entry;
    if (cur && sess.resume_n > 0 && cur.session === sess.record.session && cur.browser_gen === sess.record.browser_gen) entry = cur;
    else {
      if (cur) { cur.ended = true; cur.l.close("superseded"); }
      entry = { session: sess.record.session, browser_gen: sess.record.browser_gen, current: sess, ended: false };
      entry.l = build(entry);
      byKey.set(sess.slot, entry);
      entry.l.closed.then(() => { if (byKey.get(sess.slot) === entry) byKey.delete(sess.slot); });
    }
    entry.current = sess;
    const link = entry.l.attach({ cipher: sess.cipher, sink: sess.sink });
    sess.deliver((ct) => link.deliver(ct));
    sess.onClose(() => {
      if (FATAL_CLOSE.includes(sess.closeCode)) entry.l.close(sess.closeCode === 4001 ? "revoked" : "closed");
      else link.lost();
    });
  };
  const build = (entry) => {
    // (KEEPALIVE_MS: the host's encrypted ctl ping on every browser session, under a proxy's idle cut)
    const l = streamsSession({ role: "server", keepaliveMs: KEEPALIVE_MS, ...(o.streamsOpts ?? {}) });
    const first = entry.current;
    l.closed.then(() => { entry.ended = true; });
    // (the dispatch context reads the session's state at each open: the current transport of THIS streams session,
    //  never a later session's that took the slot after it was superseded)
    const view = () => entry.current;
    const ctx = {
      hostEngine: () => hub.engineOn() === true,
      restoring: () => hub.restoring === true,
      ownerLive: () => hub.isOwnerLive(view()) === true,
      agentExists: (a) => o.agentExists?.(a) === true,
    };
    // (what a provider holds as its session: always the CURRENT transport's, so after a resume it sees the live one,
    //  never the dropped transport it was first built with; once its streams session ended (superseded, closed) it
    //  stays with its own last transport and reads closed)
    const liveSession = new Proxy({}, {
      get: (_t, k) => { const s = view(); if (k === "closed" && entry.ended) return true; const v = s[k]; return typeof v === "function" ? v.bind(s) : v; },
      has: (_t, k) => k in view(),
    });
    for (const [type, provide] of o.providers ?? []) {
      const p = provide(liveSession);
      if (!p || typeof p.run !== "function") continue;
      // (the "open" line is written when the open is committed (open_ok sent, the handler about to run), never at the
      //  decision: an open accepted but dropped before that (the session ended, the client cancelled) is audited as the
      //  refusal "closed")
      const committed = (outcome, reason) => { try { const s = view(); audit(auditLine({ device: s.signer?.device ?? null, host: o.host ?? null, scope: s.scope ?? null, type: type.slice(0, 16), outcome, reason })); } catch { /* (the audit's own fault) */ } };
      l.handle(type, (stream, meta) => { committed("open", null); return p.run(stream, meta); }, {
        dropped: () => committed("refuse", "closed"),
        accept: async (meta) => {
          try { return await decide(meta); } catch {
            // (a fault in the decision itself (an agent lookup that throws, ...) is a refusal like any other, audited)
            try { const s = view(); audit(auditLine({ device: s.signer?.device ?? null, host: o.host ?? null, scope: s.scope ?? null, type: type.slice(0, 16), outcome: "refuse", reason: "error" })); } catch { /* (the audit's own fault) */ }
            return "forbidden";
          }
        },
      });
      const decide = async (meta) => {
          const at = () => { const s = view(); return { s, sess: { mode: s.mode, scope: s.scope, record: s.record, agent: s.scope === "agent" ? s.record.agent : undefined, suspended: s.suspended } }; };
          const { s, sess } = at();
          const line = (outcome, reason) => audit(auditLine({ device: s.signer?.device ?? null, host: o.host ?? null, scope: s.scope ?? null, type: type.slice(0, 16), outcome, reason }));
          const d = decideOpen(type, sess, ctx, meta);
          if (!d.ok) { line("refuse", d.reason); return refuseReason(type, d.reason); }
          // (an engine open, a repokey put, and a host-scope files open (it can write anywhere in the home, ~/.bashrc included),
          //  re-verifies the signer against the chain NOW, not the session's last minute-loop recheck: a device removed
          //  since then gets none of them; the decision below is taken again after it)
          const rechecked = ENGINE_TYPES.includes(type) || OWNER_TYPES.includes(type) || PERSON_TYPES.includes(type) || (type === "files" && s.scope === "host");
          if (rechecked) {
            let live = false;
            try { live = (await hub.recheckOne?.(view())) === true; } catch { live = false; }
            if (!live) { line("refuse", "not-owner"); return refuseReason(type, "not-owner"); }
          }
          // (the provider's own check, then the dispatch decision again: an async check may have outlived a grant change,
          //  e.g. host_engine turned off, which refuses the open rather than accept on the old decision)
          // (a provider that throws or rejects is a refusal like any other, audited; its answer is audited as the reason
          //  the client is sent, streams.mjs's refusal(): one of the wire's reasons, else forbidden, never its own text)
          let pa;
          try { pa = p.accept ? await p.accept(meta, type) : true; } catch { pa = "forbidden"; }
          if (pa !== true) {
            const wire = typeof pa === "string" && pa !== "unknown-type" && REFUSE_REASONS.includes(pa) ? pa : "forbidden";
            line("refuse", wire);
            return wire;
          }
          // (and the signer again, for those: the provider's await may have outlived the device's removal)
          if (rechecked) {
            let live = false;
            try { live = (await hub.recheckOne?.(view())) === true; } catch { live = false; }
            if (!live) { line("refuse", "not-owner"); return refuseReason(type, "not-owner"); }
          }
          const again = decideOpen(type, at().sess, ctx, meta);
          if (!again.ok) { line("refuse", again.reason); return refuseReason(type, again.reason); }
          // (a streams session superseded, or ended, while the provider decided: streams.mjs drops the open with it, and
          //  it's audited as that refusal, never "open")
          if (byKey.get(first.slot)?.l !== l) { line("refuse", "closed"); return "forbidden"; }
          // (one line per open, with its final outcome: an accepted open's line is written when it commits, above)
          return true;
      };
    }
    return l;
  };
  const off = hub.on(serve);
  return {
    live: () => new Map([...byKey].map(([k, e]) => [k, e.l])),
    stop() { off(); for (const e of byKey.values()) { e.ended = true; e.l.close("closed"); } byKey.clear(); },
  };
}
