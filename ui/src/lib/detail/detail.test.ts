/** Detail panel pure helpers (split out of DetailPanel.svelte): vitest, no DOM. */
import { describe, expect, it } from "vitest";
import type {
  ContentBlock,
  HdpDetail,
  HttpDetail,
  HttpEvent,
  TrafficEvent,
} from "../eventStore.svelte";
import { hexToBase64 } from "../preview";
import {
  endpoint,
  formatTime,
  hasResponseOf,
  micros,
  protocolLabel,
  relativeTiming,
  replayNoteForError,
  replayNoteForResult,
  respStatusOf,
  transactionId,
} from "./format";
import { filterHeaderRows, headerRows, sideContentType } from "./headers";
import {
  BODY_VIEW_LABEL,
  asJson,
  blobBodyText,
  bodyViewsFor,
  chunkHex,
  imageSrcFor,
  isJsonLike,
  jsonBodyFor,
  looksJsonType,
  nextBodyView,
  rawTabText,
  sideBlocks,
  textToHex,
  xmlAvailable,
} from "./body";
import { REQ_TABS, RESP_TABS } from "./tabs";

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

function httpEvent(over: Partial<HttpEvent> = {}): HttpEvent {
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
  };
}

describe("detail/format", () => {
  it("formats wall-clock time with millisecond precision", () => {
    const d = new Date(2027, 0, 2, 3, 4, 5, 6);
    expect(formatTime(d.getTime() * 1000)).toBe("03:04:05.006");
  });

  it("formats endpoints and microsecond durations", () => {
    expect(endpoint({ ip: "10.0.0.1", port: 443 })).toBe("10.0.0.1:443");
    expect(micros(1200)).toBe("1200 µs");
    expect(micros(undefined)).toBe("—");
  });

  it("maps protocol enums to wire labels", () => {
    expect(protocolLabel("http2")).toBe("HTTP/2");
    expect(protocolLabel("grpc")).toBe("gRPC");
    expect(protocolLabel("http1")).toBe("HTTP/1.1");
    expect(protocolLabel(undefined)).toBe("HTTP/1.1");
  });

  it("detects captured response content for the 响应 tab", () => {
    expect(hasResponseOf(undefined)).toBe(false);
    expect(hasResponseOf({ ...httpEvent(), status: undefined, detail: undefined })).toBe(false);
    expect(hasResponseOf({ ...httpEvent(), status: undefined, detail: { ...httpEvent().detail!, response_headers: [], response_body: undefined } })).toBe(false);
    expect(hasResponseOf(httpEvent({ status: 204 }))).toBe(true);
    expect(
      hasResponseOf(
        httpEvent({
          status: undefined,
          detail: { request_headers: [], response_headers: [], response_body: "x" },
        }),
      ),
    ).toBe(true);
    expect(
      hasResponseOf(
        httpEvent({
          status: undefined,
          detail: {
            request_headers: [],
            response_headers: [],
            response_body_ref: { store_id: 1, offset: 0, len: 10 },
          },
        }),
      ),
    ).toBe(true);
    expect(
      hasResponseOf(
        httpEvent({
          status: undefined,
          detail: {
            request_headers: [],
            response_headers: [],
            hdp: hdp({ status_code: "201" }),
          },
        }),
      ),
    ).toBe(true);
    expect(
      hasResponseOf(
        httpEvent({
          status: undefined,
          detail: {
            request_headers: [],
            response_headers: [],
            hdp: hdp({ response_header_raw: "  \n" }),
          },
        }),
      ),
    ).toBe(false);
    expect(
      hasResponseOf(
        httpEvent({
          status: undefined,
          detail: {
            request_headers: [],
            response_headers: [],
            hdp: hdp({ response_content: [block({ content: "ok" })] }),
          },
        }),
      ),
    ).toBe(true);
  });

  it("prefers hdp.status_code for the response status text", () => {
    expect(respStatusOf(httpEvent())).toBe("200");
    expect(
      respStatusOf(
        httpEvent({
          status: 200,
          detail: { request_headers: [], response_headers: [], hdp: hdp({ status_code: "201" }) },
        }),
      ),
    ).toBe("201");
    expect(respStatusOf(httpEvent({ status: undefined, detail: undefined }))).toBeUndefined();
    expect(respStatusOf(undefined)).toBeUndefined();
  });

  it("builds the replay transaction id only for tx-bearing HTTP rows", () => {
    const ev = httpEvent({
      tx: {
        status_line: "HTTP/1.1 200 OK",
        ip_addr: "10.0.0.1",
        is_64bit: true,
        is_client: false,
        timings: "",
        request_raw_size: 0,
        request_unzip_size: 0,
        response_raw_size: 0,
        response_unzip_size: 0,
        protocol_version: 11,
        connection_id: 7,
        stream_id: 0,
        is_grpc: false,
        request_message_count: 0,
        response_message_count: 0,
      },
    });
    expect(transactionId(ev)).toBe("7-1000000");
    expect(transactionId(httpEvent())).toBeNull();
    expect(transactionId({ type: "connection", meta: ev.meta } as TrafficEvent)).toBeNull();
  });

  it("formats replay outcome notes", () => {
    expect(replayNoteForResult({ accepted: 1 })).toBe(
      "replay accepted (1); watch the table for the new row",
    );
    expect(replayNoteForResult({ accepted: 0 })).toBe(
      "replay was not accepted (unknown transaction id)",
    );
    expect(replayNoteForResult(null)).toBe("replay was not accepted (unknown transaction id)");
    expect(replayNoteForError(new Error("boom"))).toBe("replay failed: Error: boom");
  });

  it("computes relative SSE/block timings with clamp and fallbacks", () => {
    expect(relativeTiming(undefined, 1_500_000)).toBe("—");
    expect(relativeTiming(1_000_000, 0)).toBe("—");
    expect(relativeTiming(1_000_000, 1_500_000)).toBe("0.500");
    expect(relativeTiming(1_000_000, 500_000)).toBe("0.000");
  });
});

describe("detail/headers", () => {
  it("splits raw headers into rows with a head line", () => {
    const rows = headerRows("GET /x HTTP/1.1\r\nHost: a.com\r\nX-Empty: \r\n\r\n");
    expect(rows).toEqual([
      { name: "GET /x HTTP/1.1", value: "", head: true },
      { name: "Host", value: "a.com", head: false },
      { name: "X-Empty", value: "", head: false },
    ]);
    expect(headerRows(":method: GET\n:path: /x")).toEqual([
      { name: ":method", value: "GET", head: false },
      { name: ":path", value: "/x", head: false },
    ]);
    expect(headerRows("just-a-line")).toEqual([
      { name: "just-a-line", value: "", head: true },
    ]);
  });

  it("filters rows case-insensitively while always keeping the head line", () => {
    const rows = headerRows("GET / HTTP/1.1\nHost: Example.com\nAccept: */*");
    expect(filterHeaderRows(rows, "  ")).toBe(rows);
    expect(filterHeaderRows(rows, "EXAMPLE").map((r) => r.name)).toEqual([
      "GET / HTTP/1.1",
      "Host",
    ]);
    expect(filterHeaderRows(rows, "accept").map((r) => r.name)).toEqual([
      "GET / HTTP/1.1",
      "Accept",
    ]);
  });

  it("resolves side content types (response prefers the parsed event field)", () => {
    const ev = httpEvent({ content_type: "text/plain" });
    expect(sideContentType(ev, "response")).toBe("text/plain");
    expect(sideContentType({ ...ev, content_type: undefined }, "response")).toBe(
      "application/json",
    );
    expect(sideContentType(ev, "request")).toBeUndefined();
    expect(
      sideContentType(
        httpEvent({
          detail: {
            request_headers: [["Content-Type", "application/x-www-form-urlencoded"]],
            response_headers: [],
          },
        }),
        "request",
      ),
    ).toBe("application/x-www-form-urlencoded");
    expect(sideContentType(httpEvent({ detail: undefined }), "request")).toBeUndefined();
    expect(sideContentType(undefined, "response")).toBeUndefined();
    expect(
      sideContentType({ type: "ws", meta: httpEvent().meta } as TrafficEvent, "response"),
    ).toBeUndefined();
  });
});

describe("detail/body", () => {
  it("encodes UTF-8 text to hex and chunks hex lines", () => {
    expect(textToHex("Hi")).toBe("4869");
    expect(textToHex("é")).toBe("c3a9");
    expect(chunkHex("aabbccdd", 4)).toBe("aabb\nccdd");
    expect(chunkHex("abc", 64)).toBe("abc");
  });

  it("parses JSON only when valid", () => {
    expect(asJson('{"a":1}')).toEqual({ a: 1 });
    expect(asJson("not json")).toBeUndefined();
    expect(asJson(undefined)).toBeUndefined();
    expect(asJson("")).toBeUndefined();
  });

  it("exposes the view label table", () => {
    expect(BODY_VIEW_LABEL).toEqual({
      text: "文本",
      hex: "十六进制",
      tree: "JSON 树",
      xml: "XML 树",
      code: "代码",
      image: "图片",
    });
  });

  it("decides XML availability from mime or prolog sniff", () => {
    const xmlEv = httpEvent({
      content_type: "application/xml",
      detail: { request_headers: [], response_headers: [], response_body: "<a/>" },
    });
    expect(xmlAvailable(xmlEv, "response")).toBe(true);
    const sniffEv = httpEvent({
      content_type: undefined,
      detail: { request_headers: [], response_headers: [], response_body: "<?xml version='1.0'?><a/>" },
    });
    expect(xmlAvailable(sniffEv, "response")).toBe(true);
    const plainEv = httpEvent({
      content_type: "text/plain",
      detail: {
        request_headers: [],
        response_headers: [["content-type", "text/plain"]],
        response_body: "<?xml version='1.0'?><a/>",
      },
    });
    expect(xmlAvailable(plainEv, "response")).toBe(false);
    expect(xmlAvailable(httpEvent({ detail: undefined }), "request")).toBe(false);
  });

  it("cycles body views per side content type", () => {
    const plain = httpEvent({
      content_type: "text/plain",
      detail: { request_headers: [], response_headers: [], response_body: "hi" },
    });
    expect(bodyViewsFor(plain, "response")).toEqual(["text", "hex", "tree"]);
    expect(nextBodyView(plain, "response", "text")).toBe("hex");
    expect(nextBodyView(plain, "response", "tree")).toBe("text");
    // A type-specific view selected on the other side wraps back to text.
    expect(nextBodyView(plain, "response", "code")).toBe("text");

    const xml = httpEvent({
      content_type: "application/xml",
      detail: { request_headers: [], response_headers: [], response_body: "<a/>" },
    });
    expect(bodyViewsFor(xml, "response")).toEqual(["text", "hex", "tree", "xml"]);
    expect(nextBodyView(xml, "response", "tree")).toBe("xml");
    expect(nextBodyView(xml, "response", "xml")).toBe("text");

    const html = httpEvent({
      content_type: "text/html",
      detail: { request_headers: [], response_headers: [] },
    });
    expect(bodyViewsFor(html, "response")).toEqual(["text", "hex", "tree", "code"]);
    expect(nextBodyView(html, "response", "tree")).toBe("code");

    const png = httpEvent({
      content_type: "image/png",
      detail: { request_headers: [], response_headers: [] },
    });
    expect(bodyViewsFor(png, "response")).toEqual(["text", "hex", "tree", "image"]);
    expect(nextBodyView(png, "response", "tree")).toBe("image");
  });

  it("builds image data URLs from blob pages or inline SVG", () => {
    const png = httpEvent({
      content_type: "image/png",
      detail: { request_headers: [], response_headers: [] },
    });
    expect(
      imageSrcFor(png, "response", {
        data_hex: "89504e47",
        page_offset: 0,
        page_len: 4,
        total_len: 4,
      }),
    ).toBe("data:image/png;base64,iVBORw==");
    // Binary preview without its blob page says so (undefined).
    expect(imageSrcFor(png, "response", undefined)).toBeUndefined();

    const svg = httpEvent({
      content_type: "image/svg+xml",
      detail: { request_headers: [], response_headers: [], response_body: "<svg/>" },
    });
    expect(imageSrcFor(svg, "response", undefined)).toBe(
      `data:image/svg+xml;base64,${hexToBase64("3c7376672f3e")}`,
    );

    const plain = httpEvent({ content_type: "text/plain" });
    expect(imageSrcFor(plain, "response", undefined)).toBeUndefined();
    expect(imageSrcFor(undefined, "response", undefined)).toBeUndefined();
  });

  it("decodes blob text and raw tab text", () => {
    const page = { data_hex: "6869", page_offset: 0, page_len: 2, total_len: 2 };
    expect(blobBodyText(undefined)).toBeUndefined();
    expect(blobBodyText({ ...page, data_hex: "" })).toBeUndefined();
    expect(blobBodyText(page)).toBe("hi");

    const ev = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        request_body: "hello",
        hdp: hdp({ request_header_raw: "GET /x HTTP/1.1\r\nHost: a\r\n" }),
      },
    });
    expect(rawTabText(ev, "request", undefined)).toBe("GET /x HTTP/1.1\nHost: a\n\nhello");
    const blobEv = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        request_body_ref: { store_id: 1, offset: 0, len: 2 },
        hdp: hdp({ request_header_raw: "GET /x HTTP/1.1\r\n" }),
      },
    });
    expect(rawTabText(blobEv, "request", page)).toBe("GET /x HTTP/1.1\n\nhi");
    expect(rawTabText(undefined, "request", undefined)).toBe("");
  });

  it("collects JSON bodies from blocks, inline body or blob page", () => {
    const blockEv = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        response_body: '{"inline":true}',
        hdp: hdp({
          response_content: [
            block({ content: '{"a":1}' }),
            block({ content: "binary", is_text: false }),
            block({ content: "ws", is_websocket: true }),
            block({ content: "B64", payload_base64: true }),
          ],
        }),
      },
    });
    expect(jsonBodyFor(blockEv, "response", undefined)).toBe('{"a":1}');

    const inlineEv = httpEvent();
    expect(jsonBodyFor(inlineEv, "response", undefined)).toBe('{"ok":true}');
    expect(jsonBodyFor(inlineEv, "request", undefined)).toBe('{"q":"hi"}');

    const blobEv = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        response_body_ref: { store_id: 1, offset: 0, len: 2 },
      },
    });
    expect(
      jsonBodyFor(blobEv, "response", {
        data_hex: "6869",
        page_offset: 0,
        page_len: 2,
        total_len: 2,
      }),
    ).toBe("hi");
    expect(jsonBodyFor(blobEv, "response", undefined)).toBe("");
    expect(jsonBodyFor(undefined, "response", undefined)).toBe("");
  });

  it("sniffs JSON-like bodies", () => {
    expect(looksJsonType("application/json")).toBe(true);
    expect(looksJsonType("application/problem+JSON")).toBe(true);
    expect(looksJsonType(undefined)).toBe(false);
    expect(looksJsonType("text/plain")).toBe(false);
    expect(isJsonLike('  {"a":1}')).toBe(true);
    expect(isJsonLike("[1,2]")).toBe(true);
    expect(isJsonLike("plain")).toBe(false);
  });

  it("returns HDP content blocks per side", () => {
    const ev = httpEvent({
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: hdp({
          request_content: [block({ content: "req" })],
          response_content: [block({ content: "resp" })],
        }),
      },
    });
    expect(sideBlocks(ev, "request").map((b) => b.content)).toEqual(["req"]);
    expect(sideBlocks(ev, "response").map((b) => b.content)).toEqual(["resp"]);
    expect(sideBlocks(undefined, "response")).toEqual([]);
    expect(
      sideBlocks({ type: "ws", meta: httpEvent().meta } as TrafficEvent, "request"),
    ).toEqual([]);
  });
});

describe("detail/tabs", () => {
  it("keeps the HDP tab order and labels", () => {
    expect(REQ_TABS.map((t) => [t.key, t.label])).toEqual([
      ["headers", "头部"],
      ["content", "内容"],
      ["raw", "原始"],
      ["json", "JSON"],
      ["form", "表单数据"],
      ["query", "URL 参数"],
    ]);
    expect(RESP_TABS.map((t) => [t.key, t.label])).toEqual([
      ["headers", "头部"],
      ["content", "内容"],
      ["raw", "原始"],
      ["json", "JSON"],
    ]);
  });
});
