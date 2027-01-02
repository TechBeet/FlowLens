/** Bookmark helpers: stable row keys and next-bookmark resolution. */
import type { TrafficEvent } from "./eventStore.svelte";

/** Stable key for a captured row (persisted across reloads/sessions). */
export function eventKey(ev: TrafficEvent): string {
  return [
    ev.meta.timestamp_micros,
    ev.type,
    ev.meta.session_id ?? "",
    ev.meta.process?.pid ?? "",
  ].join(":");
}

/**
 * Index (within `events`) of the next bookmark strictly after `current`,
 * wrapping around to the first bookmark. Returns -1 when there are none.
 */
export function nextBookmarkIndex(
  events: readonly TrafficEvent[],
  bookmarks: readonly TrafficEvent[],
  current: TrafficEvent | undefined,
): number {
  if (events.length === 0 || bookmarks.length === 0) return -1;
  const marks = bookmarks
    .map((b) => events.indexOf(b))
    .filter((i) => i >= 0)
    .sort((a, b) => a - b);
  if (marks.length === 0) return -1;
  const cur = current ? events.indexOf(current) : -1;
  const next = marks.find((i) => i > cur);
  return next ?? marks[0];
}
