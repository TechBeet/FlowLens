/**
 * Column model tests (P6.1 acceptance: the14 HDP-style columns are
 * defined and fed from the existing event model).
 */
import { describe, expect, it } from "vitest";
import {
  COLUMNS,
  buildRowContext,
  deriveFacets,
  fmtDuration,
  fmtOffset,
  fmtSize,
  fmtSpeed,
  rowCells,
  sortEvents,
  statusOf,
  type RowContext,
} from "./columns";
import type { TrafficEvent } from "./eventStore.svelte";

function httpEvent(over: Partial<Extract<TrafficEvent, { type: "http" }>> = {}): TrafficEvent {
  return {
    type: "http",
    meta: {
      schema_version: 1,
      session_id: 7,
      timestamp_micros: 1_700_000_000_500_000,
      direction: "outbound",
      process: {
        pid: 1234,
        name: "msedge.exe",
        user_sid: "S-1-5-21-1111-2222-3333-21306",
        arch: "x64",
        match_quality: "exact",
      },
    },
    host: "api.example.com",
    method: "GET",
    path: "/v1/items?limit=10",
    status: 200,
    content_type: "application/json; charset=utf-8",
    request_bytes: 512,
    response_bytes: 4096,
    duration_micros: 2500,
    protocol: "http2",
    engine: "windivert",
    ...over,
  } as TrafficEvent;
}

function connectionEvent(): TrafficEvent {
  return {
    type: "connection",
    meta: { schema_version: 1, session_id: 7, timestamp_micros: 1_700_000_000_100_000, direction: "outbound" },
    client: { ip: "10.0.0.5", port: 51000 },
    server: { ip: "93.184.216.34", port: 443 },
    mid_stream: false,
    engine: "windivert",
  } as TrafficEvent;
}

function packetEvent(): TrafficEvent {
  return {
    type: "packet",
    meta: { schema_version: 1, timestamp_micros: 1_700_000_000_200_000, direction: "inbound" },
    engine: "windivert",
    len: 1514,
    preview_hex: "4500003c",
  } as TrafficEvent;
}

const ctx: RowContext = {
  firstTs: 1_700_000_000_000_000,
  tlsHosts: new Set(["api.example.com"]),
  serverIps: new Map([[7, "93.184.216.34"]]),
};

describe("column model (HDP parity)", () => {
  it("defines exactly the14 columns in HDP order", () => {
    expect(COLUMNS.map((c) => c.key)).toEqual([
      "idx",
      "offset",
      "dur",
      "method",
      "ver",
      "url",
      "status",
      "type",
      "size",
      "speed",
      "app",
      "domain",
      "ip",
      "user",
    ]);
    expect(COLUMNS.map((c) => c.label)).toContain("应用程序");
    expect(COLUMNS.map((c) => c.label)).toContain("IP 地址");
  });

  it("fills every cell of an http row from the event model", () => {
    const cells = rowCells(httpEvent(), ctx);
    expect(cells.offset).toBe("0.500"); // offset from capture start, seconds
    expect(cells.dur).toBe("2.500 ms");
    expect(cells.method).toBe("GET");
    expect(cells.ver).toBe("HTTP/2");
    expect(cells.url).toBe("https://api.example.com/v1/items?limit=10"); // TLS host -> https
    expect(cells.status).toBe("200");
    expect(cells.type).toBe("application/json; charset=utf-8");
    expect(cells.size).toBe("4.500 KB"); //512+4096
    expect(cells.speed).toBe("1.758 MB/s"); //4608 B over2500 µs (binary MB)
    expect(cells.app).toBe("msedge.exe");
    expect(cells.domain).toBe("api.example.com");
    expect(cells.ip).toBe("93.184.216.34"); // from the connection of session7
    expect(cells.user).toBe("21306"); // SID RID tail, HDP style
    expect(statusOf(httpEvent())).toBe(200);
  });

  it("schemes follow the TLS view: a host never seen in a handshake is http", () => {
    const cells = rowCells(httpEvent({ host: "plain.example.org" }), ctx);
    expect(cells.url).toBe("http://plain.example.org/v1/items?limit=10");
    expect(statusOf(httpEvent({ status: undefined }))).toBeUndefined();
  });

  it("fills connection and packet rows with their own shape", () => {
    const conn = rowCells(connectionEvent(), ctx);
    expect(conn.url).toBe("93.184.216.34:443");
    expect(conn.ip).toBe("93.184.216.34");
    expect(conn.method).toBe("—");
    expect(conn.size).toBe("0 B");

    const pkt = rowCells(packetEvent(), ctx);
    expect(pkt.type).toBe("packet");
    expect(pkt.size).toBe("1.479 KB"); //1514 B, toFixed rounds
    expect(pkt.dur).toBe("—");
    // The packet's session is unknown -> no IP lookup.
    expect(pkt.ip).toBe("—");
  });

  it("formats offsets, durations, sizes and speeds", () => {
    expect(fmtOffset(1_700_000_001_500_000, 1_700_000_000_000_000)).toBe("1.500");
    expect(fmtDuration(undefined)).toBe("—");
    expect(fmtDuration(500)).toBe("0.500 ms");
    expect(fmtSize(0)).toBe("0 B");
    expect(fmtSize(1514)).toBe("1.479 KB");
    expect(fmtSize(5 * 1024 * 1024)).toBe("5.000 MB");
    expect(fmtSpeed(1024 * 1024, 1_000_000)).toBe("1.000 MB/s");
    expect(fmtSpeed(100, undefined)).toBe("—");
    expect(fmtSpeed(100, 0)).toBe("—");
  });

  it("sorts numerically, keeps nulls last and is stable in both directions", () => {
    const events: TrafficEvent[] = [
      httpEvent({ status: 500, meta: httpEvent().meta }),
      httpEvent({ status: 200, meta: { ...httpEvent().meta, timestamp_micros: 2 } }),
      httpEvent({ status: undefined, meta: { ...httpEvent().meta, timestamp_micros: 3 } }),
    ];
    const asc = sortEvents(events, "status", "asc", ctx);
    expect(asc.map((e) => (e.type === "http" ? (e.status ?? null) : null))).toEqual([200, 500, null]);
    const desc = sortEvents(events, "status", "desc", ctx);
    expect(desc.map((e) => (e.type === "http" ? (e.status ?? null) : null))).toEqual([500, 200, null]);
    // Identity: no key/dir returns the same reference (fps probe stability).
    expect(sortEvents(events, null, null, ctx)).toBe(events);
    // Timestamp sort orders by capture time (ts2 < ts3 < the default).
    const byTime = sortEvents(events, "offset", "asc", ctx);
    expect(byTime.map((e) => e.meta.timestamp_micros)).toEqual([2, 3, 1_700_000_000_500_000]);
    expect(byTime[2]).toBe(events[0]);
  });

  it("builds row context: capture start, TLS hosts and session IPs", () => {
    const ctx2 = buildRowContext([
      connectionEvent(),
      {
        type: "tls",
        meta: { schema_version: 1, session_id: 8, timestamp_micros: 1_699_999_999_000_000, direction: "outbound" },
        handshake: "client_hello",
        sni: "API.Example.COM",
        decrypted: false,
        engine: "windivert",
      } as TrafficEvent,
      httpEvent(),
    ]);
    // Capture start is the earliest timestamp (the TLS row precedes the default).
    expect(ctx2.firstTs).toBe(1_699_999_999_000_000);
    // SNI is normalized to lower case for scheme lookups.
    expect(ctx2.tlsHosts.has("api.example.com")).toBe(true);
    // The connection's server address is keyed by session id.
    expect(ctx2.serverIps.get(7)).toBe("93.184.216.34");
    // No events at all still yields a usable context.
    expect(buildRowContext([]).firstTs).toBe(0);
  });

  it("derives filter facets from the visible data", () => {
    const tlsRow = {
      type: "tls",
      meta: {
        schema_version: 1,
        session_id: 9,
        timestamp_micros: 1_700_000_000_300_000,
        direction: "outbound",
      },
      handshake: "client_hello",
      sni: "secure.example.net",
      decrypted: false,
      engine: "windivert",
    } as TrafficEvent;
    const facets = deriveFacets([
      connectionEvent(),
      httpEvent(),
      httpEvent({ host: "cdn.example.com", method: "POST", status: 404, content_type: "text/html" }),
      tlsRow,
    ]);
    expect(facets.apps).toEqual(["msedge.exe"]);
    expect(facets.domains).toEqual([
      "api.example.com",
      "cdn.example.com",
      "secure.example.net",
    ]);
    expect(facets.methods).toEqual(["GET", "POST"]);
    expect(facets.statuses).toEqual(["200", "404"]);
    expect(facets.types).toContain("text/html");
  });
});
