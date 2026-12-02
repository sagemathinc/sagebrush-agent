// The listener's freshness (fleet reachability r2.2 F3 and SEC's ruling 2): with no admit route, the host itself must
// know that what it admits against is current. The chain and grant heads are re-read at every handshake and resume,
// and every intervalMs (60 s) while a channel is live. A channel is closed on revocation (its live check fails against
// the new state) and the host fails closed once its last fresh read is older than staleMs (5 minutes).
//
// What counts as fresh, today: a chain read that ended "current" (chain-sync.mjs ChainSync.sync) and a grant cycle that
// completed (current or applied; a handshake's must be its own, admit()). SEC's ruling 2 tightens this: only a nonce-bound, Worker-signed checkpoint over (head hash, seq, gen,
// epoch), at most 5 minutes old, makes the heads fresh, so a re-served old signed head can never reset last_fresh. That
// checkpoint is the Worker's (auth, PR #2); `checkpoint` is its seam here, and until it exists this is the weaker
// rule above, stated as such wherever it's used.

export const INTERVAL_MS = 60_000;
export const STALE_MS = 5 * 60_000;

/**
 * deps: { readChain() -> { status }, readGrant() -> { status } (a completed grant intake cycle: current or applied is
 * fresh), checkpoint?(nonce) -> boolean (SEC's signed checkpoint, once it exists), now }. fresh() is synchronous: whether the last good read is recent enough.
 */
export class Freshness {
  #last = -Infinity; #inflight = null;
  constructor({ readChain, readGrant = async () => ({ status: "current" }), checkpoint = null, now = Date.now, staleMs = STALE_MS }) {
    Object.assign(this, { readChain, readGrant, checkpoint, now, staleMs });
  }

  get lastFresh() { return this.#last; }
  fresh() { return this.now() - this.#last <= this.staleMs; }

  /** One re-read (concurrent callers share it). Resolves whether the heads are fresh now (the loop's: a failed read
   *  is tolerated until the last good one is staleMs old). */
  refresh() { return this.#read().then(() => this.fresh()); }

  /**
   * A handshake's re-read (SEC B at b0faba2): one that starts after this call (a read already in flight saw the heads
   * before it, so it's waited out first), and true only when that read itself succeeded: a grant cycle that can't
   * complete, or that ends anything but current or applied, refuses the handshake however recent the last good read.
   */
  admit() {
    const prior = this.#inflight;
    return (prior ?? Promise.resolve()).then(() => this.#read()).then((ok) => ok && this.fresh());
  }

  #read() {
    this.#inflight ??= (async () => {
      const started = this.now();
      let ok = false;
      try {
        const c = await this.readChain();
        const g = await this.readGrant();
        // (an allow-list: a grant cycle that stopped, timed out or answered anything unknown isn't fresh)
        ok = c?.status === "current" && ["current", "applied"].includes(g?.status)
          && (this.checkpoint === null || (await this.checkpoint()) === true);
        if (ok) this.#last = started; // (the read's start: what it saw was current then)
      } catch { ok = false; /* (not fresh) */ }
      return ok;
    })().finally(() => { this.#inflight = null; });
    return this.#inflight;
  }
}
