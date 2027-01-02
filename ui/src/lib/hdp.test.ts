import { describe, expect, it } from "vitest";
import type { ContentBlock, HdpDetail, HttpDetail, TrafficEvent } from "./eventStore.svelte";
import {
  base64ToBytes,
  blockBytes,
  buildMessages,
  buildStreamMessages,
  buildTimeline,
  bytesToHex,
  headerBytes,
  hexDump,
  parseFormData,
  parseQueryParams,
  prettyJson,
  rawHeaderText,
  rawText,
  requestFormPairs,
  requestQueryPairs,
  utf8ByteLength,
} from "./hdp";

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

function block(over: Partial<ContentBlock> = {}): ContentBlock {
  return {
    packet_id: 0,
    timing_micros: 0,
    content: "",
    is_text: true,
    payload_base64: false,
    is_websocket: false,
    compress: false,
    payload_decoded: true,
    ...over,
  };
}

function httpEvent(over: Partial<Extract<TrafficEvent, { type: "http" }>> = {}): TrafficEvent {
  const detail: HttpDetail = {
    request_headers: [["host", "api.example.com"]],
    response_headers: [["content-type", "application/json"]],
    request_body: '{"q":"hi"}',
    response_body: '{"ok":true}',
    ...(over.detail ?? {}),
  };
  return {
    type: "http",
    meta: {
      schema_version: 1,
      session_id: 1,
      timestamp_micros: 1_000_000,
      direction: "outbound",
    },
    host: "api.example.com",
    method: "POST",
    path: "/api/items?a=1&b=two",
    status: 200,
    content_type: "application/json",
    request_bytes: 100,
    response_bytes: 50,
    duration_micros: 250_000,
    protocol: "http1",
    engine: "mock",
    detail,
    ...over,
  } as TrafficEvent;
}

const FIRST_TS = 0;

describe("hdp byte helpers", () => {
  it("decodes base64 and dumps hex", () => {
    expect(Array.from(base64ToBytes("aGVsbG8="))).toEqual([104, 101, 108, 108, 111]);
    expect(Array.from(base64ToBytes("AQID"))).toEqual([1, 2, 3]);
    expect(bytesToHex(new Uint8Array([0, 15, 255]))).toBe("000fff");
    const dump = hexDump(new Uint8Array([0x47, 0x45, 0x54, 0x0a]));
    expect(dump).toContain("00000000");
    expect(dump).toContain("47 45 54 0a");
    expect(dump).toContain("|GET.|");
    expect(hexDump(new Uint8Array())).toBe("");
  });

  it("measures text and binary blocks", () => {
    expect(utf8ByteLength("你好")).toBe(6);
    expect(blockBytes(block({ content: "abc" }))).toBe(3);
    expect(blockBytes(block({ content: "AQID", is_text: false, payload_base64: true }))).toBe(3);
  });

  it("sums UTF-8 header bytes for pairs and header objects", () => {
    expect(headerBytes(undefined)).toBe(0);
    expect(headerBytes([["a", "b"]])).toBe(utf8ByteLength("a: b\r\n"));
    expect(headerBytes([{ name: "x", value: "1" }, { key: "y", val: "2" }])).toBe(
      utf8ByteLength("x: 1\r\n") + utf8ByteLength("y: 2\r\n"),
    );
    expect(headerBytes([{ header: "z" }])).toBe(utf8ByteLength("z: \r\n"));
  });

  it("pretty prints JSON only when valid", () => {
    expect(prettyJson('{"a":1}')).toBe('{\n  "a": 1\n}');
    expect(prettyJson("not json")).toBeNull();
    expect(prettyJson("  ")).toBeNull();
  });
});

describe("hdp query and form parsing", () => {
  it("parses query strings from extra_info or paths", () => {
    expect(parseQueryParams("?a=1&b=two%20words&flag")).toEqual([
      ["a", "1"],
      ["b", "two words"],
      ["flag", ""],
    ]);
    expect(parseQueryParams("/p?a=1&b=2#frag")).toEqual([
      ["a", "1"],
      ["b", "2"],
    ]);
    expect(parseQueryParams("/p")).toEqual([]);
    expect(requestQueryPairs(httpEvent())).toEqual([
      ["a", "1"],
      ["b", "two"],
    ]);
    expect(
      requestQueryPairs(httpEvent({ path: "/p", detail: { request_headers: [], response_headers: [], hdp: hdp({ extra_info: "?x=9" }) } })),
    ).toEqual([["x", "9"]]);
  });

  it("parses urlencoded form bodies", () => {
    expect(parseFormData("application/x-www-form-urlencoded; charset=utf-8", "user=bob&pass=a%2Bb")).toEqual([
      ["user", "bob"],
      ["pass", "a+b"],
    ]);
    expect(parseFormData("application/json", '{"a":1}')).toEqual([]);
    const ev = httpEvent({
      detail: {
        request_headers: [["content-type", "application/x-www-form-urlencoded"]],
        response_headers: [],
        request_body: "name=ada&role=admin",
      },
    });
    expect(requestFormPairs(ev)).toEqual([
      ["name", "ada"],
      ["role", "admin"],
    ]);
  });

  it("parses multipart form bodies", () => {
    const boundary = "----WebKitFormBoundaryX";
    const body =
      `--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n\r\nhello\r\n` +
      `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nabcde\r\n` +
      `--${boundary}--\r\n`;
    const pairs = parseFormData(`multipart/form-data; boundary=${boundary}`, body);
    expect(pairs[0]).toEqual(["title", "hello"]);
    expect(pairs[1][0]).toBe("file");
    expect(pairs[1][1]).toContain("a.txt");
    expect(pairs[1][1]).toContain("5");
  });
});

describe("hdp raw head/body reconstruction", () => {
  it("prefers raw hdp headers and falls back to constructed heads", () => {
    const ev = httpEvent({
      detail: {
        request_headers: [["host", "api.example.com"]],
        response_headers: [["content-type", "application/json"]],
        hdp: hdp({
          request_header_raw: "POST /api/items HTTP/1.1\r\nhost: api.example.com\r\n\r\n",
          response_header_raw: "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\r\n",
          request_content: [block({ content: '{"q":"hi"}', timing_micros: 1_000_000 })],
          response_content: [block({ content: '{"ok":true}', timing_micros: 1_250_000 })],
        }),
      },
    });
    expect(rawHeaderText(ev, "request")).toBe("POST /api/items HTTP/1.1\nhost: api.example.com");
    expect(rawText(ev, "request")).toBe(
      'POST /api/items HTTP/1.1\nhost: api.example.com\n\n{"q":"hi"}',
    );
    expect(rawText(ev, "response")).toContain('HTTP/1.1 200 OK\ncontent-type: application/json\n\n{"ok":true}');
    // Fallback without hdp.
    const plain = httpEvent();
    expect(rawHeaderText(plain, "request")).toBe("POST /api/items?a=1&b=two HTTP/1.1\nhost: api.example.com");
    expect(rawHeaderText(plain, "response")).toBe("HTTP/1.1 200\ncontent-type: application/json");
    expect(rawText(plain, "response")).toContain('HTTP/1.1 200\ncontent-type: application/json\n\n{"ok":true}');
  });
});

describe("hdp messages", () => {
  it("builds request + response messages for plain HTTP", () => {
    const msgs = buildMessages(httpEvent(), FIRST_TS);
    expect(msgs).toHaveLength(2);
    expect(msgs[0].direction).toBe("outbound");
    expect(msgs[0].directionLabel).toBe("出站请求");
    expect(msgs[0].type).toBe("HTTP/1.1");
    expect(msgs[0].offset).toBe("1.000");
    expect(msgs[0].preview).toContain("POST /api/items");
    expect(msgs[0].payload).toContain('{"q":"hi"}');
    expect(msgs[1].direction).toBe("inbound");
    expect(msgs[1].directionLabel).toBe("入站响应");
    expect(msgs[1].type).toBe("HTTP/1.1");
    expect(msgs[1].preview).toContain("HTTP/1.1 200");
    expect(msgs[1].payload).toContain('{"ok":true}');
  });

  it("adds WebSocket frame messages", () => {
    const ev = httpEvent({
      status: 101,
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          is_websocket: true,
          version: "HTTP/1.1",
          request_header_raw: "GET /ws HTTP/1.1\r\n\r\n",
          response_header_raw: "HTTP/1.1 101 Switching Protocols\r\n\r\n",
          request_content: [
            block({ content: "ping-text", is_websocket: true, op_code: 1, packet_id: 1, timing_micros: 1_100_000 }),
          ],
          response_content: [
            block({ content: "AQID", is_websocket: true, op_code: 2, is_text: false, payload_base64: true, packet_id: 1, timing_micros: 1_200_000 }),
          ],
        }),
      },
    });
    const msgs = buildMessages(ev, FIRST_TS);
    expect(msgs.map((m) => m.type)).toEqual(["HTTP/1.1", "HTTP/1.1", "WebSocket", "WebSocket"]);
    const ws = msgs.filter((m) => m.type === "WebSocket");
    expect(ws[0].direction).toBe("outbound");
    expect(ws[0].preview).toContain("文本");
    expect(ws[0].payload).toBe("ping-text");
    expect(ws[1].direction).toBe("inbound");
    expect(ws[1].binary).toBe(true);
    expect(ws[1].bytes).toBe(3);
    expect(ws[1].offset).toBe("1.200");
  });

  it("adds SSE event messages", () => {
    const ev = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          is_sse: true,
          version: "HTTP/1.1",
          sse_events: [
            { id: "1", event: "tick", data: '{"n":1}', offset: 0, timing_micros: 1_100_000 },
            { data: "plain", offset: 30, timing_micros: 1_500_000 },
          ],
          sse_total_events: 2,
        }),
      },
    });
    const msgs = buildMessages(ev, FIRST_TS);
    expect(msgs.map((m) => m.type)).toEqual(["HTTP/1.1", "HTTP/1.1", "SSE", "SSE"]);
    const sse = msgs.filter((m) => m.type === "SSE");
    expect(sse[0].preview).toBe('{"n":1}');
    expect(sse[0].offset).toBe("1.100");
    expect(sse[1].payload).toBe("plain");
    expect(sse[1].direction).toBe("inbound");
  });

  it("adds gRPC message rows", () => {
    const ev = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          is_grpc: true,
          version: "HTTP/2",
          request_content: [block({ content: '{"name":"a"}', packet_id: 0, timing_micros: 1_000_000 })],
          response_content: [block({ content: '{"message":"hi"}', packet_id: 0, timing_micros: 1_100_000 })],
        }),
      },
    });
    const msgs = buildMessages(ev, FIRST_TS);
    expect(msgs.map((m) => m.type)).toEqual(["HTTP/2", "HTTP/2", "gRPC", "gRPC"]);
    expect(msgs[2].direction).toBe("outbound");
    expect(msgs[3].direction).toBe("inbound");
    expect(msgs[3].payload).toContain("message");
  });

  it("builds a single message for non-HTTP events", () => {
    const wsEv = {
      type: "ws",
      meta: { schema_version: 1, session_id: 2, timestamp_micros: 2_000_000, direction: "inbound" },
      kind: "text",
      len: 5,
      preview: "hello",
      engine: "mock",
    } as TrafficEvent;
    const msgs = buildMessages(wsEv, 1_000_000);
    expect(msgs).toHaveLength(1);
    expect(msgs[0].type).toBe("WebSocket");
    expect(msgs[0].direction).toBe("inbound");
    expect(msgs[0].offset).toBe("1.000");
    expect(buildMessages(undefined, 0)).toEqual([]);
  });
});

describe("hdp timeline events", () => {
  it("builds timeline rows from hdp timings sorted by time", () => {
    const ev = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          version: "HTTP/1.1",
          server_addr: "1.2.3.4:443",
          timings: {
            con_start: 1_000_000,
            con_end: 1_010_000,
            send_start: 1_020_000,
            send_end: 1_030_000,
            recv_start: 1_100_000,
            recv_end: 1_250_000,
          },
        }),
      },
    });
    const items = buildTimeline(ev, 900_000);
    expect(items.map((i) => i.kind)).toEqual([
      "连接开始",
      "连接结束",
      "请求发送开始",
      "请求发送结束",
      "响应接收开始",
      "响应接收结束",
    ]);
    expect(items[0].offset).toBe("0.100");
    expect(items[5].offset).toBe("0.350");
    expect(items[0].index).toBe(1);
  });

  it("adds an error row and falls back when timings are absent", () => {
    const err = httpEvent({
      status: undefined,
      duration_micros: undefined,
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({ is_error: true, error: "连接超时", timings: { con_start: 0, con_end: 0, send_start: 1_000_000, send_end: 0, recv_start: 0, recv_end: 0 } }),
      },
    });
    const items = buildTimeline(err, 0);
    expect(items.map((i) => i.kind)).toEqual(["请求发送开始", "错误"]);
    expect(items[1].description).toBe("连接超时");

    const plain = buildTimeline(httpEvent(), 0);
    expect(plain.map((i) => i.kind)).toEqual(["请求发送开始", "响应接收结束"]);
    expect(plain[1].offset).toBe("1.250");
    expect(buildTimeline(undefined, 0)).toEqual([]);
  });
});

describe("hdp stream messages (shared MessagesPane source)", () => {
  it("collects stream frames from every event except the selected one", () => {
    const grpc = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          is_grpc: true,
          request_content: [block({ content: '{"a":1}', packet_id: 0, timing_micros: 1_000_000 })],
          response_content: [block({ content: '{"b":2}', packet_id: 1, timing_micros: 1_100_000 })],
        }),
      },
    });
    const wsEv = {
      type: "ws",
      meta: { schema_version: 1, session_id: 2, timestamp_micros: 2_000_000, direction: "inbound" },
      kind: "text",
      len: 5,
      preview: "hello",
      engine: "mock",
    } as TrafficEvent;
    const all = buildStreamMessages([grpc, wsEv], 0);
    expect(all.map((s) => s.message.type)).toEqual(["gRPC", "gRPC", "WebSocket"]);
    expect(all[0].source).toBe(grpc);
    expect(all[2].source).toBe(wsEv);
    // The selected event is excluded (buildMessages already rendered it).
    const withoutSelected = buildStreamMessages([grpc, wsEv], 0, grpc);
    expect(withoutSelected.map((s) => s.message.type)).toEqual(["WebSocket"]);
    expect(buildStreamMessages([], 0)).toEqual([]);
  });
});
