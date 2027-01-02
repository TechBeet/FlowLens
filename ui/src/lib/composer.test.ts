import { describe, expect, it } from "vitest";
import type { EventMeta, HdpDetail, HttpEvent } from "./eventStore.svelte";
import type { SentResponse } from "./request";
import {
  buildEditSendForm,
  composerSendRequest,
  formatRequestHeaders,
  inferRequestUrl,
  methodOptions,
  protoToWire,
  responseBodyView,
  responseSavePayload,
  responseStatusText,
  statusTone,
  updateComposerField,
} from "./composer";
import { bytesToHex, utf8Bytes } from "./hdp";

function meta(timestamp_micros: number): EventMeta {
  return {
    schema_version: 1,
    session_id: 1,
    timestamp_micros,
    direction: "outbound",
    process: { pid: 100, name: "chrome.exe", arch: "x64", match_quality: "exact" },
  };
}

function http(over: Partial<HttpEvent> = {}): HttpEvent {
  return {
    type: "http",
    meta: meta(1_700_000_000_000_000),
    host: "api.example.com",
    method: "POST",
    path: "/v1/items?x=1",
    status: 200,
    request_bytes: 100,
    response_bytes: 200,
    engine: "proxy",
    ...over,
  };
}

function sent(over: Partial<SentResponse> = {}): SentResponse {
  return {
    status: 200,
    status_text: "OK",
    proto: "HTTP/1.1",
    headers: [
      ["content-type", "application/json"],
      ["x-trace", "abc"],
    ],
    body: '{"ok":true,"n":1}',
    body_b64: false,
    truncated: false,
    duration_ms: 12.34,
    ...over,
  };
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

describe("composer field mapping", () => {
  it("keeps headers and body independent while switching tabs", () => {
    let fields = { headers: "", body: "" };
    fields = updateComposerField(fields, "headers", "Accept: */*\nX-Test: 1");
    expect(fields).toEqual({ headers: "Accept: */*\nX-Test: 1", body: "" });

    fields = updateComposerField(fields, "body", '{"a":1}');
    expect(fields).toEqual({ headers: "Accept: */*\nX-Test: 1", body: '{"a":1}' });

    // Editing headers again after switching back must not drop the body.
    fields = updateComposerField(fields, "headers", "X-Test: 2");
    expect(fields).toEqual({ headers: "X-Test: 2", body: '{"a":1}' });
  });

  it("maps editor proto labels to wire protos and send options", () => {
    expect(protoToWire("HTTP/1.1")).toBe("http/1.1");
    expect(protoToWire("HTTP/2")).toBe("http/2");
    expect(protoToWire("自动")).toBe("auto");
    expect(
      composerSendRequest({
        method: "GET",
        url: "http://example.com/",
        proto: "HTTP/2",
        body: "",
        headers: "X: 1",
      }),
    ).toEqual({
      method: "GET",
      url: "http://example.com/",
      proto: "http/2",
      headers: "X: 1",
      body: undefined,
    });
  });
});

describe("edit-send form prefill", () => {
  it("formats request headers and skips pseudo headers / content-length", () => {
    const text = formatRequestHeaders([
      [":method", "GET"],
      [":path", "/"],
      ["accept", "application/json"],
      ["Content-Length", "42"],
      ["x-token", "a: b"],
    ]);
    expect(text).toBe("accept: application/json\nx-token: a: b");
    expect(formatRequestHeaders(undefined)).toBe("");
  });

  it("infers full URL from scheme + host + path", () => {
    const ev = http();
    expect(inferRequestUrl(ev, "http")).toBe("http://api.example.com/v1/items?x=1");
    expect(inferRequestUrl(ev, "https")).toBe("https://api.example.com/v1/items?x=1");
    expect(inferRequestUrl(ev, "https")).not.toContain("https://https");
    const hdpOnly = http({
      host: undefined,
      path: "",
      detail: {
        request_headers: [],
        response_headers: [],
        hdp: {
          server_name: "hdp.example.com",
          url_path: "/p",
          extra_info: "?q=1",
        } as unknown as HdpDetail,
      },
    });
    expect(inferRequestUrl(hdpOnly, "https")).toBe("https://hdp.example.com/p?q=1");
  });

  it("prefills method / url / headers / body of an HTTP row", () => {
    const ev = http({
      method: "post",
      detail: {
        request_headers: [
          ["accept", "application/json"],
          ["content-type", "application/json"],
        ],
        response_headers: [],
        request_body: '{"hello":"world"}',
      },
    });
    expect(buildEditSendForm(ev, "https")).toEqual({
      method: "POST",
      url: "https://api.example.com/v1/items?x=1",
      headers: "accept: application/json\ncontent-type: application/json",
      body: '{"hello":"world"}',
    });
    expect(buildEditSendForm(undefined)).toEqual({
      method: "GET",
      url: "",
      headers: "",
      body: "",
    });
    expect(methodOptions("POST")).toContain("PATCH");
    expect(methodOptions("TRACE")[0]).toBe("TRACE");
  });
});

describe("SentResponse display formatting", () => {
  it("pretty-prints JSON bodies and labels status", () => {
    const res = sent();
    const view = responseBodyView(res);
    expect(view.pretty).toBe(true);
    expect(view.binary).toBe(false);
    expect(view.display).toBe('{\n  "ok": true,\n  "n": 1\n}');
    expect(view.bytes).toBe('{"ok":true,"n":1}'.length);
    expect(responseStatusText(res)).toBe("200 OK");
    expect(responseBodyView(sent({ body: "<html>ok</html>" })).pretty).toBe(false);
    expect(responseBodyView(sent({ body: "<html>ok</html>" })).display).toBe("<html>ok</html>");
  });

  it("hints binary bodies and renders a hex dump", () => {
    const raw = bytesToBase64(new Uint8Array([0x00, 0x01, 0xfe, 0xff]));
    const view = responseBodyView(sent({ body: raw, body_b64: true }));
    expect(view.binary).toBe(true);
    expect(view.pretty).toBe(false);
    expect(view.bytes).toBe(4);
    expect(view.notice).toContain("二进制");
    expect(view.notice).toContain("4 字节");
    expect(view.display).toContain("00000000");
    expect(view.display).toContain("00 01 fe ff");
    expect(view.display).toContain("|....|");
    expect(bytesToHex(utf8Bytes("ab"))).toBe("6162");
  });

  it("builds timestamped save payloads (.json for JSON, .txt otherwise)", () => {
    const fixed = new Date(2027, 0, 2, 15, 30, 0);
    const json = responseSavePayload(sent(), fixed);
    expect(json.filename).toBe("flowlens-response-20270102-153000.json");
    expect(json.content).toBe('{\n  "ok": true,\n  "n": 1\n}');

    const text = responseSavePayload(sent({ body: "plain" }), fixed);
    expect(text.filename).toBe("flowlens-response-20270102-153000.txt");
    expect(text.content).toBe("plain");

    const binBody = bytesToBase64(new Uint8Array([1, 2, 3]));
    const bin = responseSavePayload(sent({ body: binBody, body_b64: true }), fixed);
    expect(bin.filename).toBe("flowlens-response-20270102-153000.txt");
    expect(bin.content).toBe(binBody);
  });

  it("maps status codes to status tone tokens", () => {
    expect(statusTone(101)).toBe("s-101");
    expect(statusTone(200)).toBe("s-2xx");
    expect(statusTone(302)).toBe("s-3xx");
    expect(statusTone(404)).toBe("s-4xx");
    expect(statusTone(503)).toBe("s-5xx");
    expect(statusTone(0)).toBe("");
  });
});
