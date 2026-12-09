// The time between 2 reads of the twin list.

/** The wait in ms while a twin builds, and after a local "Collect now". */
export const POLL_FAST_MS = 2_000;

/** The wait in ms of a visible page with no build. */
export const POLL_IDLE_MS = 30_000;

/** The time in ms after a local "Collect now" in which the wait is `POLL_FAST_MS`. */
export const COLLECT_WATCH_MS = 60_000;

/**
 * The wait in ms before the next read of the twin list, or null for a
 * hidden page, which reads no list. `collectAt` is the time of the last
 * local "Collect now" in ms, or null.
 */
export function pollDelay(s: { hidden: boolean; loading: boolean; now: number; collectAt: number | null }): number | null {
  if (s.hidden) return null;
  if (s.loading) return POLL_FAST_MS;
  if (s.collectAt !== null && s.now - s.collectAt < COLLECT_WATCH_MS) return POLL_FAST_MS;
  return POLL_IDLE_MS;
}
