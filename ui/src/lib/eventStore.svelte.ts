/**
 * Batched event store (ADR 0003): ingest -> coalesce buffer -> timed flush ->
 * ring buffer append -> single stats pass, with hard backpressure.
 *
 * Runes live in a `.svelte.ts` module so the Svelte compiler applies the
 * runes transform (ADR 0002).
 */

/** One `traffic-event` payload from the service (schema_version = 1). */
export interface TrafficEvent {
  direction: "inbound" | "outbound";
  engine: string;
  len: number;
  preview_hex: string;
  schema_version: number;
  session_id: number;
  timestamp_micros: number;
}

export interface EventStoreStats {
  packets: number;
  bytes: number;
  droppedEvents: number;
}

export const BATCH_FLUSH_MS = 50;
export const MAX_EVENTS = 10_000;
export const MAX_PENDING = 5_000;

export interface EventStoreOptions {
  flushMs?: number;
  maxEvents?: number;
  maxPending?: number;
}

export function createEventStore(options: EventStoreOptions = {}) {
  const flushMs = options.flushMs ?? BATCH_FLUSH_MS;
  const maxEvents = options.maxEvents ?? MAX_EVENTS;
  const maxPending = options.maxPending ?? MAX_PENDING;

  let events = $state<TrafficEvent[]>([]);
  let stats = $state<EventStoreStats>({ packets: 0, bytes: 0, droppedEvents: 0 });

  let pending: TrafficEvent[] = [];
  let pendingDropped = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;

  /** Commit the coalesced batch in one reactive update. */
  function flush(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    const batch = pending;
    const dropped = pendingDropped;
    pending = [];
    pendingDropped = 0;
    if (batch.length === 0 && dropped === 0) return;

    let overflow = 0;
    if (batch.length > 0) {
      events.push(...batch);
      overflow = events.length - maxEvents;
      if (overflow > 0) events.splice(0, overflow);
    }

    // One stats pass per batch instead of one per event.
    let bytes = 0;
    for (const ev of batch) bytes += ev.len;
    stats.packets += batch.length;
    stats.bytes += bytes;
    stats.droppedEvents += dropped + Math.max(0, overflow);
  }

  function schedule(): void {
    if (timer === null) timer = setTimeout(flush, flushMs);
  }

  /** Receive one event. Never throws; overflow is accounted, not fatal. */
  function ingest(ev: TrafficEvent): void {
    pending.push(ev);
    // Hard backpressure: the pending buffer is capped, oldest dropped first.
    while (pending.length > maxPending) {
      pending.shift();
      pendingDropped += 1;
    }
    schedule();
  }

  /** Drop everything (used on capture reset / probe setup). */
  function reset(): void {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    pending = [];
    pendingDropped = 0;
    events = [];
    stats = { packets: 0, bytes: 0, droppedEvents: 0 };
  }

  /** Stop timers and empty buffers so nothing leaks after teardown. */
  function dispose(): void {
    reset();
  }

  return {
    get events(): TrafficEvent[] {
      return events;
    },
    get stats(): EventStoreStats {
      return stats;
    },
    ingest,
    flush,
    reset,
    dispose,
  };
}

export type EventStore = ReturnType<typeof createEventStore>;
