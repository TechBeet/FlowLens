/**
 * Column model tests (P6.1 acceptance: the 14 HDP-style columns are
 * defined and fed from the existing event model; HDP parity formatting).
 */
import { describe, expect, it } from "vitest";
import {
  COLUMNS,
  appLabel,
  buildRowContext,
  deriveFacets,
  fmtDuration,
  fmtKb,
  fmtOffset,
  fmtSize,
  fmtSpeed,
  fmtSummary,
  highlightStyle,
  hostOf,
  isErrorRow,
  isUndecryptedRow,
  kb,
  methodClass,
  rowCells,
  sizeOf,
  durationOf,
  sortEvents,
  statusClassOf,
  statusOf,
  summarize,
  versionOf,
  type RowContext,
} from "./columns";
import type { HdpDetail, HttpDetail, TrafficEvent } from "./eventStore.svelte";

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
    duration_micros: 250_000,
    protocol: "http2",
    engine: "netfilter",
    ...over,
  } as TrafficEvent;
}

function withDetail(detail: HttpDetail, over: Parameters<typeof httpEvent>[0] = {}): TrafficEvent {
  return httpEvent({ detail, ...over });
}

function connectionEvent(): TrafficEvent {
  return {
    type: "connection",
    meta: { schema_version: 1, session_id: 7, timestamp_micros: 1_700_000_000_100_000, direction: "outbound" },
    client: { ip: "10.0.0.5", port: 51000 },
    server: { ip: "93.184.216.34", port: 443 },
    mid_stream: false,
    engine: "netfilter",
  } as TrafficEvent;
}

function packetEvent(): TrafficEvent {
  return {
    type: "packet",
    meta: { schema_version: 1, timestamp_micros: 1_700_000_000_200_000, direction: "inbound" },
    engine: "netfilter",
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
  it("defines exactly the 14 columns in HDP order", () => {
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
    expect(COLUMNS.map((c) => c.label)).toEqual([
      "#",
      "偏移",
      "耗时",
      "方法",
      "版本",
      "URL",
      "状态",
      "类型",
      "大小",
      "速度",
      "应用程序",
      "域名",
      "IP 地址",
      "用户",
    ]);
  });

  it("fills every cell of an http row from the event model", () => {
    const cells = rowCells(httpEvent(), ctx);
    expect(cells.offset).toBe("0.500"); // offset from capture start, seconds
    expect(cells.dur).toBe("0.250"); // duration in seconds, 3 decimals
    expect(cells.method).toBe("GET");
    expect(cells.ver).toBe("HTTP/2");
    expect(cells.url).toBe("https://api.example.com/v1/items?limit=10"); // TLS host -> https
    expect(cells.status).toBe("200");
    expect(cells.type).toBe("application/json; charset=utf-8");
    expect(cells.size).toBe("4.500"); // plain KB number
    expect(cells.speed).toBe("18.000"); // 4608 B over 250 ms = 18 KB/s
    expect(cells.app).toBe("msedge.exe x64"); // name + arch suffix
    expect(cells.domain).toBe("api.example.com");
    expect(cells.ip).toBe("93.184.216.34"); // from the connection of session 7
    expect(cells.user).toBe("21306"); // SID RID tail, HDP style
    expect(statusOf(httpEvent())).toBe(200);
  });

  it("prefers hdp fields when present", () => {
    const detail: HttpDetail = {
      request_headers: [],
      response_headers: [],
      hdp: hdp({
        version: "HTTP/2",
        status_code: "404",
        response_content_type: "application/problem+json",
        content_size: 2048,
        server_addr: "93.184.216.34:443",
        server_name: "api.example.com",
        application: "ClassIn.exe x64",
        user: "SYSTEM",
      }),
    };
    const ev = withDetail(detail, { duration_micros: 684_000, status: 404 });
    const cells = rowCells(ev, ctx);
    expect(cells.dur).toBe("0.684");
    expect(cells.ver).toBe("HTTP/2");
    expect(cells.status).toBe("404");
    expect(cells.type).toBe("application/problem+json");
    expect(cells.size).toBe("2.000"); // 2048 / 1024
    expect(cells.speed).toBe("2.924"); // 2048 B / 0.684 s / 1024
    expect(cells.app).toBe("ClassIn.exe x64");
    expect(cells.ip).toBe("93.184.216.34:443");
    expect(cells.user).toBe("SYSTEM");
  });

  it("falls back to tx scalars for version, size and user", () => {
    const ev = httpEvent({
      duration_micros: 0,
      status: undefined,
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          version: "",
          status_code: "",
          is_error: true,
          content_size: 0,
          timings: { con_start: 0, con_end: 0, send_start: 0, send_end: 0, recv_start: 0, recv_end: 0 },
        }),
      },
      tx: {
        status_line: "",
        user: "txuser",
        ip_addr: "203.0.113.9",
        is_64bit: true,
        is_client: true,
        timings: "0:0:0:0:0:0",
        request_raw_size: 0,
        request_unzip_size: 1024,
        response_raw_size: 0,
        response_unzip_size: 3072,
        protocol_version: 20,
        connection_id: 7,
        stream_id: 1,
        is_grpc: false,
        request_message_count: 0,
        response_message_count: 0,
      },
    });
    const cells = rowCells(ev, ctx);
    expect(cells.ver).toBe("—"); // error row -> no version
    expect(cells.status).toBe("—");
    expect(cells.ip).toBe("203.0.113.9");
    // content_size is 0 (hdp present) -> 0.000, speed "—" on zero duration.
    expect(cells.size).toBe("0.000");
    expect(cells.speed).toBe("—");
    expect(cells.user).toBe("txuser");

    // Without hdp: tx protocol_version and unzip sizes drive version/size.
    const txOnly = httpEvent({
      duration_micros: 1_000_000,
      detail: { request_headers: [], response_headers: [] },
      tx: {
        status_line: "HTTP/2 200",
        user: "bob",
        ip_addr: "203.0.113.10",
        is_64bit: true,
        is_client: true,
        timings: "0:0:0:0:0:0",
        request_raw_size: 0,
        request_unzip_size: 1024,
        response_raw_size: 0,
        response_unzip_size: 3072,
        protocol_version: 20,
        connection_id: 7,
        stream_id: 1,
        is_grpc: false,
        request_message_count: 0,
        response_message_count: 0,
      },
    });
    const txCells = rowCells(txOnly, ctx);
    expect(txCells.ver).toBe("HTTP/2");
    expect(txCells.size).toBe("4.000"); // (1024 + 3072) / 1024
    expect(txCells.speed).toBe("4.000"); // 4 KB over 1 s
    expect(txCells.user).toBe("bob");
    expect(txCells.ip).toBe("203.0.113.10");
  });

  it("maps protocol_version and protocol enum to version labels", () => {
    const tx = (protocol_version: number) => ({
      status_line: "",
      ip_addr: "",
      is_64bit: true,
      is_client: true,
      timings: "0:0:0:0:0:0",
      request_raw_size: 0,
      request_unzip_size: 0,
      response_raw_size: 0,
      response_unzip_size: 0,
      protocol_version,
      connection_id: 7,
      stream_id: 0,
      is_grpc: false,
      request_message_count: 0,
      response_message_count: 0,
    });
    expect(versionOf(httpEvent({ tx: tx(20) }))).toBe("HTTP/2");
    expect(versionOf(httpEvent({ tx: tx(10) }))).toBe("HTTP/1.0");
    expect(versionOf(httpEvent({ tx: tx(11) }))).toBe("HTTP/1.1");
    expect(versionOf(httpEvent({ protocol: "http1" }))).toBe("HTTP/1.1");
    expect(versionOf(httpEvent({ protocol: "http2" }))).toBe("HTTP/2");
    expect(versionOf(connectionEvent())).toBe("—");
  });

  it("uses process.user_name before SID tail and arch suffix in app", () => {
    const ev = httpEvent({
      meta: {
        schema_version: 1,
        session_id: 7,
        timestamp_micros: 1_700_000_000_500_000,
        direction: "outbound",
        process: {
          pid: 9,
          name: "curl.exe",
          user_sid: "S-1-5-21-1-2-3-1001",
          user_name: "21306",
          arch: "x86",
          match_quality: "exact",
        },
      },
    });
    const cells = rowCells(ev, ctx);
    expect(cells.user).toBe("21306");
    expect(cells.app).toBe("curl.exe x86");
    expect(appLabel(undefined)).toBe("—");
    expect(appLabel({ pid: 1, name: "a.exe", arch: "arm64", match_quality: "exact" })).toBe(
      "a.exe arm64",
    );
  });

  it("renders CONNECT tunnel rows without duplicating the host in the URL", () => {
    const ev = withDetail(
      {
        request_headers: [],
        response_headers: [],
        hdp: hdp({ server_addr: "93.184.216.34:443", server_name: "secure.example.com" }),
      },
      {
        method: "CONNECT",
        host: "secure.example.com",
        path: "secure.example.com:443",
        status: 200,
        content_type: undefined,
        protocol: "http2",
        request_bytes: 0,
        response_bytes: 0,
      },
    );
    const cells = rowCells(ev, ctx);
    expect(cells.method).toBe("CONNECT");
    expect(cells.url).toBe("secure.example.com:443");
    expect(cells.domain).toBe("secure.example.com");
    expect(cells.ip).toBe("93.184.216.34:443");
    expect(cells.ver).toBe("HTTP/1.1");
    expect(cells.status).toBe("200");
    expect(cells.type).toBe("tunnel");
    expect(hostOf(ev)).toBe("secure.example.com");

    // Host missing: URL and domain fall back to the authority in path.
    const noHost = httpEvent({
      method: "CONNECT",
      host: undefined,
      path: "fallback.example.com:8443",
      status: 200,
    });
    expect(rowCells(noHost, ctx).url).toBe("fallback.example.com:8443");
    expect(rowCells(noHost, ctx).domain).toBe("fallback.example.com");
  });

  it("styles undecrypted error rows grey and keeps 5xx red", () => {
    const verifyError = withDetail(
      {
        request_headers: [],
        response_headers: [],
        hdp: hdp({ is_error: true, error: "tls handshake failed" }),
      },
      { status: undefined, content_type: undefined },
    );
    expect(isUndecryptedRow(verifyError)).toBe(true);
    expect(isErrorRow(verifyError)).toBe(false);
    expect(rowCells(verifyError, ctx).type).toBe("—");

    const serverError = httpEvent({ status: 502 });
    expect(isErrorRow(serverError)).toBe(true);
    expect(isUndecryptedRow(serverError)).toBe(false);

    const tlsUndecrypted = {
      type: "tls",
      meta: { schema_version: 1, session_id: 9, timestamp_micros: 1, direction: "outbound" },
      handshake: "client_hello",
      sni: "pin.example.com",
      decrypted: false,
      engine: "mock",
    } as TrafficEvent;
    const tlsDecrypted = { ...tlsUndecrypted, decrypted: true } as TrafficEvent;
    expect(isUndecryptedRow(tlsUndecrypted)).toBe(true);
    expect(isUndecryptedRow(tlsDecrypted)).toBe(false);
  });

  it("formats error rows with red status classes and method buckets", () => {
    const err = httpEvent({
      status: undefined,
      detail: { request_headers: [], response_headers: [], hdp: hdp({ is_error: true, error: "timeout" }) },
    });
    expect(rowCells(err, ctx).status).toBe("—");
    expect(rowCells(httpEvent({ status: 404 }), ctx).status).toBe("404");
    expect(methodClass("GET")).toBe("m-get");
    expect(methodClass("post")).toBe("m-post");
    expect(methodClass("OPTIONS")).toBe("m-options");
    expect(methodClass("PUT")).toBe("m-put");
    expect(methodClass("PATCH")).toBe("m-put");
    expect(methodClass("DELETE")).toBe("m-delete");
    expect(methodClass("HEAD")).toBe("");
  });

  it("schemes follow the TLS view: a host never seen in a handshake is http", () => {
    const cells = rowCells(httpEvent({ host: "plain.example.org" }), ctx);
    expect(cells.url).toBe("http://plain.example.org/v1/items?limit=10");
    expect(statusOf(httpEvent({ status: undefined }))).toBeUndefined();
  });

  it("fills connection and packet rows with their own shape", () => {
    const conn = rowCells(connectionEvent(), ctx);
    expect(conn.url).toBe("93.184.216.34:443");
    expect(conn.ip).toBe("93.184.216.34:443");
    expect(conn.method).toBe("—");
    expect(conn.size).toBe("0 B");

    const pkt = rowCells(packetEvent(), ctx);
    expect(pkt.type).toBe("packet");
    expect(pkt.size).toBe("1.479 KB"); // 1514 B, toFixed rounds
    expect(pkt.dur).toBe("—");
    // The packet's session is unknown -> no IP lookup.
    expect(pkt.ip).toBe("—");
  });

  it("formats offsets, durations, sizes and speeds", () => {
    expect(fmtOffset(1_700_000_001_500_000, 1_700_000_000_000_000)).toBe("1.500");
    expect(fmtDuration(undefined)).toBe("—");
    expect(fmtDuration(1_000)).toBe("0.001");
    expect(fmtDuration(684_000)).toBe("0.684");
    expect(fmtSize(0)).toBe("0 B");
    expect(fmtSize(1514)).toBe("1.479 KB");
    expect(fmtSize(5 * 1024 * 1024)).toBe("5.000 MB");
    expect(fmtKb(2048)).toBe("2.000");
    expect(fmtKb(1024)).toBe("1.000");
    expect(fmtSpeed(1024 * 1024, 1_000_000)).toBe("1024.000");
    expect(fmtSpeed(100, undefined)).toBe("—");
    expect(fmtSpeed(100, 0)).toBe("—");
  });

  it("shares hostOf / sizeOf / kb / durationOf semantics with the aux panes", () => {
    expect(hostOf(httpEvent())).toBe("api.example.com");
    expect(hostOf(connectionEvent())).toBe("93.184.216.34:443");
    expect(
      hostOf({
        type: "sse",
        meta: { schema_version: 1, timestamp_micros: 2_000_000, direction: "inbound" },
        offset: 0,
        data: "hi",
        host: "events.example.com",
        engine: "mock",
      } as TrafficEvent),
    ).toBe("events.example.com");
    expect(hostOf(packetEvent())).toBe("");
    expect(sizeOf(httpEvent())).toBe(4608);
    expect(sizeOf(packetEvent())).toBe(1514);
    expect(sizeOf(connectionEvent())).toBe(0);
    expect(kb(4608)).toBe("4.5");
    expect(kb(0)).toBe("0.0");
    expect(durationOf(httpEvent())).toBe(250_000);
    expect(durationOf(connectionEvent())).toBeUndefined();
  });

  it("summarizes requests, KB and summed durations for the status bar", () => {
    const s = summarize([
      httpEvent({ duration_micros: 250_000 }),
      withDetail(
        { request_headers: [], response_headers: [], hdp: hdp({ content_size: 4096 }) },
        { duration_micros: 150_000 },
      ),
      packetEvent(),
    ]);
    expect(s.requests).toBe(2);
    expect(s.bytes).toBe(4608 + 4096);
    expect(s.micros).toBe(400_000);
    const text = fmtSummary(s);
    expect(text.requests).toBe(2);
    expect(text.kb).toBe("8.5");
    expect(text.seconds).toBe("0.4");
    expect(fmtSummary({ requests: 0, bytes: 0, micros: 0 })).toEqual({
      requests: 0,
      kb: "0.0",
      seconds: "0.0",
    });
  });

  it("counts CONNECT, undecrypted errors, ws, sse and undecrypted tls as requests", () => {
    const connect = httpEvent({
      method: "CONNECT",
      host: "proxy.example.com",
      path: "proxy.example.com:443",
      status: 200,
      content_type: undefined,
      protocol: "http1",
      request_bytes: 0,
      response_bytes: 0,
      duration_micros: 5_000,
    });
    const verifyError = withDetail(
      {
        request_headers: [],
        response_headers: [],
        hdp: hdp({ is_error: true, error: "tls handshake failed", content_size: 0 }),
      },
      { status: undefined, duration_micros: undefined },
    );
    const ws = {
      type: "ws",
      meta: { schema_version: 1, session_id: 11, timestamp_micros: 3, direction: "inbound" },
      kind: "text",
      len: 12,
      preview: "hello",
      engine: "mock",
    } as TrafficEvent;
    const sse = {
      type: "sse",
      meta: { schema_version: 1, session_id: 12, timestamp_micros: 4, direction: "inbound" },
      offset: 0,
      data: "hello",
      host: "events.example.com",
      engine: "mock",
    } as TrafficEvent;
    const tlsUndecrypted = {
      type: "tls",
      meta: { schema_version: 1, session_id: 13, timestamp_micros: 5, direction: "outbound" },
      handshake: "client_hello",
      sni: "pin.example.com",
      decrypted: false,
      engine: "mock",
    } as TrafficEvent;
    const tlsDecrypted = { ...tlsUndecrypted, decrypted: true } as TrafficEvent;

    const s = summarize([
      connect,
      verifyError,
      ws,
      sse,
      tlsUndecrypted,
      tlsDecrypted,
      connectionEvent(),
      packetEvent(),
    ]);
    expect(s.requests).toBe(5); // CONNECT + error HTTP + ws + sse + undecrypted tls
    expect(s.bytes).toBe(17); // 0 + 0 + 12 (ws) + 5 (sse) + 0 + 0
    expect(s.micros).toBe(5_000); // only the HTTP durations count
  });

  it("maps HTTP status codes to the five HDP color tiers", () => {
    expect(statusClassOf(httpEvent({ status: 101 }))).toBe("s-101");
    expect(statusClassOf(httpEvent({ status: 200 }))).toBe("s-2xx");
    expect(statusClassOf(httpEvent({ status: 204 }))).toBe("s-2xx");
    expect(statusClassOf(httpEvent({ status: 302 }))).toBe("s-3xx");
    expect(statusClassOf(httpEvent({ status: 404 }))).toBe("s-4xx");
    expect(statusClassOf(httpEvent({ status: 503 }))).toBe("s-5xx");
    expect(statusClassOf(packetEvent())).toBe("");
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
        engine: "netfilter",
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
      engine: "netfilter",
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

describe("highlightStyle (F1 theme-aware row highlight)", () => {
  it("picks the theme-specific color with meta.highlight as fallback", () => {
    const meta = {
      highlight: "#ffe58f",
      highlight_dark: "#264f78",
      highlight_light: "#ffd966",
      highlight_bold: true,
      highlight_whole_row: true,
    };
    expect(highlightStyle(meta, "dark")).toEqual({
      background: "#264f78",
      bold: true,
      wholeRow: true,
      style: "background: #264f78",
    });
    expect(highlightStyle(meta, "light")).toEqual({
      background: "#ffd966",
      bold: true,
      wholeRow: true,
      style: "background: #ffd966",
    });
  });

  it("falls back to meta.highlight when the theme color is absent (legacy rows)", () => {
    expect(highlightStyle({ highlight: "#ffe58f" }, "light")?.background).toBe("#ffe58f");
    expect(highlightStyle({ highlight: "#ffe58f" }, "dark")?.background).toBe("#ffe58f");
    expect(highlightStyle({ highlight_light: "#abcdef" }, "light")?.background).toBe("#abcdef");
    // dark has no explicit color → falls back to legacy highlight
    expect(highlightStyle({ highlight: "#ffe58f", highlight_light: "#abcdef" }, "dark")?.background).toBe(
      "#ffe58f",
    );
  });

  it("returns null when the row has no highlight", () => {
    expect(highlightStyle(undefined, "light")).toBeNull();
    expect(highlightStyle({}, "dark")).toBeNull();
    const plain = highlightStyle({ highlight: "#112233" }, "light");
    expect(plain?.bold).toBe(false);
    expect(plain?.wholeRow).toBe(false);
  });
});
