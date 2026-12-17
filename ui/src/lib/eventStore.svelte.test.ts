import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createEventStore, type PacketEvent } from "./eventStore.svelte";

function ev(i: number): PacketEvent {
  return {
    type: "packet",
    meta: {
      schema_version: 1,
      session_id: 0,
      timestamp_micros: i,
      direction: i % 2 === 0 ? "inbound" : "outbound",
    },
    engine: "mock",
    len: 10,
    preview_hex: "00",
  };
}

describe("createEventStore", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("coalesces a burst into one flush after the batch window", () => {
    const store = createEventStore();
    for (let i = 0; i < 5; i++) store.ingest(ev(i));
    expect(store.events.length).toBe(0); // nothing committed yet
    vi.advanceTimersByTime(50);
    expect(store.events.map((e) => e.meta.timestamp_micros)).toEqual([0, 1, 2, 3, 4]);
    expect(store.stats.packets).toBe(5);
    expect(store.stats.bytes).toBe(50);
    expect(store.stats.droppedEvents).toBe(0);
  });

  it("counts packet rows only in stats but keeps lifecycle rows visible", () => {
    const store = createEventStore();
    store.ingest({
      type: "connection",
      meta: {
        schema_version: 1,
        session_id: 1,
        timestamp_micros: 0,
        direction: "outbound",
      },
      client: { ip: "10.0.0.1", port: 1234 },
      server: { ip: "10.0.0.2", port: 80 },
      mid_stream: false,
      engine: "mock",
    });
    store.ingest(ev(1));
    store.flush();
    expect(store.events.length).toBe(2);
    expect(store.stats.packets).toBe(1);
    expect(store.stats.bytes).toBe(10);
  });

  it("drops the oldest pending events under backpressure and counts them", () => {
    const store = createEventStore({ maxPending: 3 });
    for (let i = 0; i < 6; i++) store.ingest(ev(i));
    store.flush();
    // Only the newest 3 survived the pending cap.
    expect(store.events.map((e) => e.meta.timestamp_micros)).toEqual([3, 4, 5]);
    expect(store.stats.droppedEvents).toBe(3);
  });

  it("caps the ring buffer, dropping oldest committed events", () => {
    const store = createEventStore({ maxEvents: 4 });
    for (let i = 0; i < 6; i++) store.ingest(ev(i));
    store.flush();
    expect(store.events.map((e) => e.meta.timestamp_micros)).toEqual([2, 3, 4, 5]);
    expect(store.stats.droppedEvents).toBe(2);
  });

  it("reset clears rows, stats and the pending timer", () => {
    const store = createEventStore();
    store.ingest(ev(0));
    store.reset();
    vi.advanceTimersByTime(100);
    expect(store.events.length).toBe(0);
    expect(store.stats).toEqual({ packets: 0, bytes: 0, droppedEvents: 0 });
  });

  it("dispose leaves nothing scheduled", () => {
    const store = createEventStore();
    store.ingest(ev(0));
    store.dispose();
    vi.advanceTimersByTime(200);
    expect(store.events.length).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  });
});
