// Sustained-rate flow control for a terminal's output (a flood is slowed at its source, so the page can draw it and a
// Ctrl-C stays responsive). Ported from cocalc-ai's src/packages/util/throttle.ts createTerminalFlowControl (commit
// 080fa31e71, "terminal/output: add sustained-rate pty flow control for floods", Mar 16 2026; Copyright Sagemath, Inc.;
// cocalc-ai code relicensed for Sagebrush by William Stein, sagebrush/william-cocalc-ai-relicense), with its defaults
// from src/packages/conat/project/terminal/index.ts. Its pause stops reading the PTY (terminal-helper.mjs), so the
// command's writes block: nothing is dropped.

/** cocalc-ai's defaults (COCALC_TERMINAL_FLOW_CONTROL_*). */
export const FLOW_DEFAULTS = Object.freeze({
  sampleMs: 50,
  pauseMs: 120,
  minBytes: 24_576,
  maxBytesPerSecond: 196_608,
  maxEventsPerSecond: 3500,
});

/**
 * Every `sampleMs`, the output's rate over the window: with at least `minBytes` in it and a rate at or above
 * `maxBytesPerSecond` (or `maxEventsPerSecond` reads), `pause()`, then `resume()` after `pauseMs`. `now` and the timer
 * functions are for tests. Returns { onData(data), close(), paused() }.
 */
export function createTerminalFlowControl({ sampleMs, pauseMs, minBytes, maxBytesPerSecond, maxEventsPerSecond, pause, resume,
  now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout }) {
  let windowStart = now();
  let bytes = 0;
  let events = 0;
  let paused = false;
  let timer = null;

  const resetWindow = () => {
    windowStart = now();
    bytes = 0;
    events = 0;
  };

  const releasePause = () => {
    timer = null;
    paused = false;
    resume();
    resetWindow();
  };

  const maybePause = () => {
    if (paused) return;
    const elapsed = now() - windowStart;
    if (elapsed < sampleMs) return;
    const byteRate = (bytes * 1000) / elapsed;
    const eventRate = (events * 1000) / elapsed;
    const shouldPause = bytes >= minBytes && (byteRate >= maxBytesPerSecond || eventRate >= maxEventsPerSecond);
    resetWindow();
    if (!shouldPause) return;
    paused = true;
    pause();
    timer = setTimer(releasePause, pauseMs);
  };

  return {
    onData(data) {
      bytes += data.length;
      events += 1;
      maybePause();
    },
    close() {
      if (timer !== null) {
        clearTimer(timer);
        timer = null;
      }
      paused = false;
      resetWindow();
    },
    paused() {
      return paused;
    },
  };
}
