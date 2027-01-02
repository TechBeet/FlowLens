import { describe, expect, it } from "vitest";
import type {
  HttpEvent,
  PacketEvent,
  SseEvent,
  TlsEvent,
  TrafficEvent,
  WsEvent,
} from "./eventStore.svelte";
import { EMPTY_FILTER, ROW_KINDS, filterEvents, isIdentityFilter, type RowFilter } from "./filter";
import { selection, store } from "./stores/selection.svelte";
import { ui } from "./stores/ui.svelte";

function packet(i: number): PacketEvent {
  return {
    type: "packet",
    meta: { schema_version: 1, session_id: i, timestamp_micros: i, direction: "inbound" },
    engine: "mock",
    len: 64,
    preview_hex: "4500003c",
  };
}

function http(overrides: Partial<HttpEvent>): HttpEvent {
  return {
    type: "http",
    meta: { schema_version: 1, session_id: 7, timestamp_micros: 1, direction: "outbound" },
    method: "GET",
    path: "/api/v1/users",
    host: "api.example.com",
    status: 200,
    request_bytes: 100,
    response_bytes: 200,
    engine: "mock",
    ...overrides,
  };
}

function tlsRow(): TlsEvent {
  return {
    type: "tls",
    meta: { schema_version: 1, session_id: 9, timestamp_micros: 2, direction: "outbound" },
    handshake: "client_hello",
    sni: "secure.test",
    cipher: "0x1301",
    version: "TLSv1.2",
    decrypted: false,
    engine: "mock",
  };
}

function wsRow(): WsEvent {
  return {
    type: "ws",
    meta: { schema_version: 1, session_id: 11, timestamp_micros: 3, direction: "inbound" },
    kind: "text",
    len: 5,
    preview: "hello",
    engine: "mock",
  };
}

function sseRow(): SseEvent {
  return {
    type: "sse",
    meta: { schema_version: 1, session_id: 12, timestamp_micros: 4, direction: "inbound" },
    offset: 42,
    event: "tick",
    data: "one",
    host: "events.test",
    engine: "mock",
  };
}

function filter(partial: Partial<RowFilter>): RowFilter {
  return { ...EMPTY_FILTER, ...partial };
}

const ROWS: TrafficEvent[] = [
  packet(1),
  http({}),
  http({ method: "POST", path: "/login", host: "auth.example.com", status: 404 }),
  { ...packet(2), meta: { ...packet(2).meta, direction: "outbound" } },
  http({ host: "cdn.example.net", status: 204 }),
  tlsRow(),
  wsRow(),
  sseRow(),
];

describe("filterEvents", () => {
  it("identity filter returns the same array reference", () => {
    expect(filterEvents(ROWS, EMPTY_FILTER)).toBe(ROWS);
    expect(isIdentityFilter(EMPTY_FILTER)).toBe(true);
    // Selecting every kind is still an identity.
    expect(isIdentityFilter(filter({ kinds: [...ROW_KINDS] }))).toBe(true);
  });

  it("kind filter keeps only the selected kinds", () => {
    const out = filterEvents(ROWS, filter({ kinds: ["packet"] }));
    expect(out).toHaveLength(2);
    expect(out.every((e) => e.type === "packet")).toBe(true);
  });

  it("query matches case-insensitively across fields", () => {
    expect(filterEvents(ROWS, filter({ query: "API.EXAMPLE" })).map((e) => e.type)).toEqual([
      "http",
    ]);
    expect(filterEvents(ROWS, filter({ query: "example.com" }))).toHaveLength(2);
    expect(filterEvents(ROWS, filter({ query: "/login" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "404" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "post" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "4500003c" }))).toHaveLength(2);
    expect(filterEvents(ROWS, filter({ query: "session 2 " })).map((e) => e.type)).toEqual([
      "packet",
    ]);
  });

  it("combines kind and query", () => {
    expect(filterEvents(ROWS, filter({ kinds: ["http"], query: "example.com" }))).toHaveLength(2);
    expect(filterEvents(ROWS, filter({ kinds: ["packet"], query: "example.com" }))).toHaveLength(0);
  });

  it("whitespace-only query behaves like no query", () => {
    expect(filterEvents(ROWS, filter({ query: "   " }))).toBe(ROWS);
    expect(isIdentityFilter(filter({ query: "   " }))).toBe(true);
  });

  it("no match yields an empty page, not the input", () => {
    const out = filterEvents(ROWS, filter({ query: "nothing-matches-this" }));
    expect(out).toEqual([]);
    expect(out).not.toBe(ROWS);
  });

  it("tls rows are filterable by kind and by sni text", () => {
    const byKind = filterEvents(ROWS, filter({ kinds: ["tls"] }));
    expect(byKind).toHaveLength(1);
    expect(byKind[0].type).toBe("tls");
    expect(filterEvents(ROWS, filter({ query: "secure.test" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "client_hello" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "0x1301" }))).toHaveLength(1);
  });

  it("ws and sse rows are filterable by kind and text (M5)", () => {
    const ws = filterEvents(ROWS, filter({ kinds: ["ws"] }));
    expect(ws).toHaveLength(1);
    expect(ws[0].type).toBe("ws");
    expect(filterEvents(ROWS, filter({ query: "ws text" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ kinds: ["sse"] }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "events.test" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "tick" }))).toHaveLength(1);
    expect(filterEvents(ROWS, filter({ query: "42" }))).toHaveLength(1);
    // Kinds compose: ws + tls keeps one of each.
    const both = filterEvents(ROWS, filter({ kinds: ["ws", "tls"] }));
    expect(both).toHaveLength(2);
  });

  it("structured facets filter by app/domain/type/status/method (P6.3)", () => {
    const withProc = http({
      meta: {
        schema_version: 1,
        session_id: 7,
        timestamp_micros: 1,
        direction: "outbound",
        process: { pid: 5, name: "curl.exe", arch: "x64", match_quality: "exact" },
      },
    });
    const rows: TrafficEvent[] = [
      withProc,
      http({ method: "POST", status: 404, host: "cdn.test", content_type: "text/html" }),
      tlsRow(),
      packet(1),
    ];
    const f = (over: Partial<RowFilter>): RowFilter => ({ ...EMPTY_FILTER, ...over });

    expect(filterEvents(rows, f({ app: "curl.exe" }))).toHaveLength(1);
    expect(filterEvents(rows, f({ domain: "cdn.test" }))).toHaveLength(1);
    // The domain facet also matches TLS SNI rows (HDP's domain tree).
    expect(filterEvents(rows, f({ domain: "secure.test" }))).toHaveLength(1);
    expect(filterEvents(rows, f({ type: "text/html" }))).toHaveLength(1);
    expect(filterEvents(rows, f({ status: "404" }))).toHaveLength(1);
    expect(filterEvents(rows, f({ method: "POST" }))).toHaveLength(1);
    expect(filterEvents(rows, f({ app: "nope" }))).toHaveLength(0);
    // Empty facets stay an identity filter (same reference, no churn).
    expect(isIdentityFilter(f({}))).toBe(true);
    expect(filterEvents(rows, f({}))).toBe(rows);
  });

  it("hideDecryptedTls hides decrypted tls rows only", () => {
    const decrypted = { ...tlsRow(), decrypted: true } as TrafficEvent;
    const undecrypted = tlsRow();
    const rows: TrafficEvent[] = [decrypted, undecrypted];
    expect(isIdentityFilter(filter({ hideDecryptedTls: true }))).toBe(false);
    expect(filterEvents(rows, filter({ hideDecryptedTls: true }))).toEqual([undecrypted]);
    expect(filterEvents(rows, filter({ hideDecryptedTls: false }))).toEqual([decrypted, undecrypted]);
  });

  it("default selection keeps tls/connection/ws/sse rows and hides raw/decrypted rows", () => {
    ui.showRaw = false;
    selection.kind = "";
    store.reset();
    expect(selection.rowFilter.kinds).toEqual(["connection", "http", "tls", "ws", "sse"]);
    expect(selection.rowFilter.hideDecryptedTls).toBe(true);

    const decrypted = {
      ...tlsRow(),
      decrypted: true,
      meta: { ...tlsRow().meta, timestamp_micros: 1 },
    } as TrafficEvent;
    const undecrypted = tlsRow();
    for (const ev of [decrypted, undecrypted, wsRow(), sseRow(), packet(1)]) store.ingest(ev);
    store.flush();
    const visible = selection.filtered.map((e) => e.type);
    expect(visible).toEqual(["tls", "ws", "sse"]);
    expect(selection.filtered[0]).toBe(undecrypted);

    // 「底层包」 shows all kinds and decrypted TLS rows again.
    ui.showRaw = true;
    expect(selection.rowFilter.kinds).toBeNull();
    expect(selection.rowFilter.hideDecryptedTls).toBe(false);
    expect(selection.filtered.map((e) => e.type)).toEqual(["tls", "tls", "ws", "sse", "packet"]);

    ui.showRaw = false;
    store.reset();
  });

  it("full-text search spans URL, header values and inline bodies (P-full)", () => {
    const withDetail = http({
      detail: {
        request_headers: [
          ["host", "api.example.com"],
          ["x-api-key", "SECRET123"],
        ],
        response_headers: [["content-type", "application/json"]],
        request_body: '{"query":"needle"}',
        response_body: '{"ok":true,"token":"GONEST"}',
      },
    });
    const plain = http({ path: "/other" });
    const rows: TrafficEvent[] = [withDetail, plain, packet(1)];
    const f = (q: string): RowFilter => ({ ...EMPTY_FILTER, query: q });

    // Header name AND value, case-insensitive on both sides.
    expect(filterEvents(rows, f("x-api-key"))).toEqual([withDetail]);
    expect(filterEvents(rows, f("secret123"))).toEqual([withDetail]);
    expect(filterEvents(rows, f("SECRET123"))).toEqual([withDetail]);
    // Request and response bodies.
    expect(filterEvents(rows, f("needle"))).toEqual([withDetail]);
    expect(filterEvents(rows, f("GONEST"))).toEqual([withDetail]);
    // A path-only hit still matches the other http row.
    expect(filterEvents(rows, f("/other"))).toEqual([plain]);
    expect(filterEvents(rows, f("no-such-text"))).toEqual([]);
    // Blank query keeps the identity fast path (same reference).
    expect(filterEvents(rows, f("   "))).toBe(rows);
    // The per-row cache must not change results across repeated runs.
    expect(filterEvents(rows, f("needle"))).toEqual(filterEvents(rows, f("needle")));
  });
});
