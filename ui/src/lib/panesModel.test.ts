import { describe, expect, it } from "vitest";
import type { HdpDetail, HttpEvent, SseEvent, TrafficEvent } from "./eventStore.svelte";
import {
  contentStats,
  domainStats,
  durationStats,
  fmtByteSize,
  fmtDurationAdaptive,
  filterableHosts,
  fmtMs,
  isHttpEvent,
  mainContentType,
  nextStatSort,
  phaseDurations,
  ruleKey,
  sizeStats,
  structureGroups,
  sortStatRows,
  statsClickTarget,
  summarySizes,
  summaryTimings,
  waterfallSegments,
  waterfallSpan,
  type TimelineRowInput,
} from "./panesModel";

function hdp(over: Partial<HdpDetail> = {}): HdpDetail {
  return {
    request_content: [],
    response_content: [],
    request_web_socket_bytes_on_wire: 0,
    response_web_socket_bytes_on_wire: 0,
    sse_events: [],
    sse_total_events: 0,
    sse_captured_bytes: 0,
    sse_ended_cleanly: false,
    sse_was_truncated: false,
    sse_summary_received: false,
    sse_final_response_state_received: false,
    is_websocket: false,
    is_sse: false,
    is_grpc: false,
    content_size: 0,
    total_size: 0,
    total_sent_size: 0,
    total_recv_size: 0,
    timings: { con_start: 0, con_end: 0, send_start: 0, send_end: 0, recv_start: 0, recv_end: 0 },
    server_addr: "",
    server_name: "",
    url_path: "",
    extra_info: "",
    status_code: "",
    version: "",
    application: "",
    user: "",
    is_error: false,
    ...over,
  };
}

function httpEvent(over: Partial<HttpEvent> = {}): HttpEvent {
  return {
    type: "http",
    meta: { schema_version: 1, session_id: 1, timestamp_micros: 1_000_000, direction: "outbound" },
    host: "api.example.com",
    method: "GET",
    path: "/items",
    status: 200,
    content_type: "application/json",
    request_bytes: 100,
    response_bytes: 200,
    duration_micros: 50_000,
    engine: "mock",
    ...over,
  };
}

describe("summary phase timings", () => {
  const timings = {
    con_start: 1_000_000,
    con_end: 1_004_000,
    send_start: 1_005_000,
    send_end: 1_008_000,
    recv_start: 1_014_000,
    recv_end: 1_024_000,
  };

  it("derives connect/send/wait/receive and total durations", () => {
    expect(phaseDurations(timings)).toEqual({
      connect: 4_000,
      send: 3_000,
      wait: 6_000,
      receive: 10_000,
      total: 24_000,
    });
    const rows = summaryTimings(httpEvent({ detail: { request_headers: [], response_headers: [], hdp: hdp({ timings }) } }));
    expect(rows).toEqual({
      connect: "4.0 ms",
      send: "3.0 ms",
      wait: "6.0 ms",
      receive: "10.0 ms",
      total: "24.0 ms",
    });
  });

  it("formats long durations in seconds (adaptive unit)", () => {
    expect(fmtDurationAdaptive(1_500_000)).toBe("1.50 s");
    expect(fmtDurationAdaptive(24_000)).toBe("24.0 ms");
    expect(fmtMs(24_000)).toBe("24.0 ms");
    expect(fmtMs(1_500_000)).toBe("1500.0 ms");
    const long = summaryTimings(
      httpEvent({
        detail: {
          request_headers: [],
          response_headers: [],
          hdp: hdp({
            timings: { ...timings, recv_end: 2_500_000 },
          }),
        },
      }),
    );
    expect(long.total).toBe("1.50 s");
  });

  it("returns dashes without timings or event", () => {
    expect(phaseDurations(undefined)).toBeNull();
    const empty = { connect: "—", send: "—", wait: "—", receive: "—", total: "—" };
    expect(summaryTimings(undefined)).toEqual(empty);
    expect(summaryTimings(httpEvent())).toEqual(empty);
  });
});

describe("summary raw/unzip sizes", () => {
  it("formats tx raw and unzip sizes", () => {
    const ev = httpEvent({
      tx: {
        status_line: "HTTP/1.1 200 OK",
        ip_addr: "1.2.3.4",
        is_64bit: true,
        is_client: false,
        timings: "",
        request_raw_size: 2048,
        request_unzip_size: 500,
        response_raw_size: 1_048_576,
        response_unzip_size: 12_345,
        protocol_version: 11,
        connection_id: 1,
        stream_id: 0,
        is_grpc: false,
        request_message_count: 0,
        response_message_count: 0,
      },
    });
    expect(summarySizes(ev)).toEqual({
      requestRaw: "2.0 KB",
      requestUnzip: "500 B",
      responseRaw: "1.00 MB",
      responseUnzip: "12.1 KB",
    });
  });

  it("returns dashes when tx is missing", () => {
    const empty = { requestRaw: "—", requestUnzip: "—", responseRaw: "—", responseUnzip: "—" };
    expect(summarySizes(undefined)).toEqual(empty);
    expect(summarySizes(httpEvent())).toEqual(empty);
    expect(fmtByteSize(undefined)).toBe("—");
    expect(fmtByteSize(-1)).toBe("—");
  });
});

describe("pane helpers", () => {
  it("guards HTTP rows and derives stable rule keys", () => {
    expect(isHttpEvent(httpEvent())).toBe(true);
    expect(isHttpEvent(undefined)).toBe(false);
    expect(
      isHttpEvent({
        type: "sse",
        meta: { schema_version: 1, timestamp_micros: 2_000_000, direction: "inbound" },
        offset: 0,
        data: "hi",
        engine: "mock",
      } as SseEvent),
    ).toBe(false);
    expect(ruleKey({ id: 7, name: "a", kind: "filter", hits: 0 })).toBe("7");
    expect(ruleKey({ name: "a", kind: "filter", hits: 0 })).toBe("filter:a");
  });
});

describe("timeline waterfall", () => {
  const row: TimelineRowInput = {
    ts: 1_000_000,
    durMicros: 10_000,
    timings: {
      con_start: 1_000_000,
      con_end: 1_002_000,
      send_start: 1_002_000,
      send_end: 1_004_000,
      recv_start: 1_006_000,
      recv_end: 1_010_000,
    },
  };
  const plain: TimelineRowInput = { ts: 1_005_000, durMicros: 5_000 };

  it("computes the span across all rows", () => {
    expect(waterfallSpan([row, plain])).toEqual({ start: 1_000_000, end: 1_010_000 });
    expect(waterfallSpan([])).toEqual({ start: 0, end: 0 });
  });

  it("draws connect/send/wait/receive segments as percentages of the span", () => {
    const span = waterfallSpan([row, plain]);
    expect(waterfallSegments(row, span)).toEqual([
      { phase: "connect", left: 0, width: 20 },
      { phase: "send", left: 20, width: 20 },
      { phase: "wait", left: 40, width: 20 },
      { phase: "receive", left: 60, width: 40 },
    ]);
  });

  it("falls back to a single duration bar when timings are absent", () => {
    const span = waterfallSpan([row, plain]);
    const segments = waterfallSegments(plain, span);
    expect(segments).toHaveLength(1);
    expect(segments[0].phase).toBe("other");
    expect(segments[0].left).toBeCloseTo(50);
    expect(segments[0].width).toBeCloseTo(50);
  });

  it("returns no segments when the span is empty", () => {
    expect(waterfallSegments(plain, { start: 0, end: 0 })).toEqual([]);
  });
});

describe("statistics aggregations", () => {
  const events: TrafficEvent[] = [
    httpEvent({ host: "api.example.com", content_type: "application/json; charset=utf-8", duration_micros: 30_000 }),
    httpEvent({ host: "api.example.com", content_type: "application/json", duration_micros: 10_000, request_bytes: 300 }),
    httpEvent({ host: "cdn.example.com", path: "/a.js", content_type: "application/javascript", duration_micros: 90_000 }),
    {
      type: "sse",
      meta: { schema_version: 1, timestamp_micros: 2_000_000, direction: "inbound" },
      offset: 0,
      data: "hi",
      host: "events.example.com",
      engine: "mock",
    } as SseEvent,
  ];

  it("groups domain stats by host with count/size/average and sample event", () => {
    const rows = domainStats(events);
    expect(rows.map((r) => r.key)).toEqual(["api.example.com", "cdn.example.com", "events.example.com"]);
    const api = rows[0];
    expect(api.count).toBe(2);
    expect(api.size).toBe(800);
    expect(api.avg).toBe(20_000);
    expect(api.event.type).toBe("http");
  });

  it("groups content stats by main content type", () => {
    expect(mainContentType(httpEvent())).toBe("application/json");
    expect(mainContentType(httpEvent({ content_type: undefined }))).toBe("(无)");
    const rows = contentStats(events);
    const json = rows.find((r) => r.key === "application/json");
    expect(json?.count).toBe(2);
    expect(rows.find((r) => r.key === "text/html")).toBeUndefined();
  });

  it("sorts duration/size top lists descending and caps them", () => {
    expect(durationStats(events).map((r) => r.value)).toEqual([90_000, 30_000, 10_000]);
    expect(sizeStats(events)[0].value).toBe(500);
    expect(sizeStats(events)[0].url).toBe("api.example.com/items");
  });

  it("aggregates structure hosts/paths and filterable hosts", () => {
    const groups = structureGroups(events);
    expect(groups.map((g) => g.host)).toEqual([
      "api.example.com",
      "cdn.example.com",
      "events.example.com",
    ]);
    expect(groups[0].size).toBe(800);
    expect(groups[0].children[0]).toEqual({ path: "/items", count: 2, size: 800 });
    expect(filterableHosts(events)).toEqual([
      "api.example.com",
      "cdn.example.com",
      "events.example.com",
    ]);
  });
});

describe("stats sorting and click targets", () => {
  const rows = [
    { key: "b", count: 2 },
    { key: "a", count: 10 },
    { key: "c", count: 2 },
  ];

  it("sorts numeric columns asc/desc and keeps ties stable", () => {
    expect(sortStatRows(rows, (r) => r.count, "desc").map((r) => r.count)).toEqual([10, 2, 2]);
    expect(sortStatRows(rows, (r) => r.count, "asc").map((r) => r.key)).toEqual(["b", "c", "a"]);
    expect(sortStatRows(rows, (r) => r.key, "asc").map((r) => r.key)).toEqual(["a", "b", "c"]);
    expect(sortStatRows(rows, (r) => r.key, "desc").map((r) => r.key)).toEqual(["c", "b", "a"]);
  });

  it("puts missing values last regardless of direction", () => {
    const withNull = [{ v: null as number | null }, { v: 3 }, { v: null }];
    expect(sortStatRows(withNull, (r) => r.v, "asc").map((r) => r.v)).toEqual([3, null, null]);
    expect(sortStatRows(withNull, (r) => r.v, "desc").map((r) => r.v)).toEqual([3, null, null]);
  });

  it("toggles the sort direction on repeated header clicks", () => {
    expect(nextStatSort(null, { key: "count", numeric: true })).toEqual({ key: "count", dir: "desc" });
    expect(nextStatSort(null, { key: "key", numeric: false })).toEqual({ key: "key", dir: "asc" });
    expect(nextStatSort({ key: "count", dir: "desc" }, { key: "count", numeric: true })).toEqual({
      key: "count",
      dir: "asc",
    });
    expect(nextStatSort({ key: "key", dir: "asc" }, { key: "count", numeric: true })).toEqual({
      key: "count",
      dir: "desc",
    });
  });

  it("maps pane row clicks to domain/content-type/event targets", () => {
    const ev = httpEvent();
    expect(statsClickTarget("stats-domain", { key: "api.example.com", event: ev })).toEqual({
      kind: "domain",
      value: "api.example.com",
    });
    expect(statsClickTarget("stats-content", { key: "application/json", event: ev })).toEqual({
      kind: "content-type",
      value: "application/json",
    });
    expect(statsClickTarget("stats-duration", { event: ev })).toEqual({ kind: "event", event: ev });
    expect(statsClickTarget("stats-size", { event: ev })).toEqual({ kind: "event", event: ev });
  });
});
