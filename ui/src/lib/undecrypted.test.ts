import { describe, expect, it } from "vitest";
import type { HttpEvent, TlsEvent, TrafficEvent } from "./eventStore.svelte";
import { findUndecryptedHttps } from "./undecrypted";

function tls(over: Partial<TlsEvent> = {}): TlsEvent {
  return {
    type: "tls",
    meta: {
      schema_version: 1,
      session_id: 1,
      timestamp_micros: 1,
      direction: "outbound",
      process: { pid: 1, name: "app.exe", arch: "x64", match_quality: "exact" },
    },
    handshake: "client_hello",
    sni: "pin.example.com",
    decrypted: false,
    engine: "mock",
    ...over,
  };
}

function http(over: Partial<HttpEvent> = {}): HttpEvent {
  return {
    type: "http",
    meta: {
      schema_version: 1,
      session_id: 2,
      timestamp_micros: 2,
      direction: "outbound",
      process: { pid: 2, name: "app.exe", arch: "x64", match_quality: "exact" },
    },
    host: "pin.example.com",
    method: "GET",
    path: "/",
    status: 200,
    request_bytes: 0,
    response_bytes: 0,
    engine: "mock",
    ...over,
  };
}

function verifyError(error: string, over: Partial<HttpEvent> = {}): HttpEvent {
  return http({
    status: undefined,
    detail: {
      request_headers: [],
      response_headers: [],
      hdp: {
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
        server_name: "pin.example.com",
        url_path: "",
        extra_info: "",
        status_code: "",
        version: "",
        application: "",
        user: "",
        is_error: true,
        error,
      },
    },
    ...over,
  });
}

function connect(over: Partial<HttpEvent> = {}): HttpEvent {
  return http({
    method: "CONNECT",
    host: "pin.example.com",
    path: "pin.example.com:443",
    status: 200,
    ...over,
  });
}

describe("findUndecryptedHttps", () => {
  it("raises the banner for passthrough TLS rows (decrypted=false)", () => {
    expect(findUndecryptedHttps([tls()])).toEqual({
      process: "app.exe",
      host: "pin.example.com",
    });
    const events: TrafficEvent[] = [tls({ decrypted: true })];
    expect(findUndecryptedHttps(events)).toBeNull();
  });

  it("raises the banner for VerifyError HTTP rows with a TLS-related error", () => {
    for (const error of [
      "tls handshake failed",
      "certificate verify failed",
      "SSL alert",
      "client handshake pinned",
      "https not decrypted",
    ]) {
      expect(findUndecryptedHttps([verifyError(error)])).toMatchObject({ host: "pin.example.com" });
    }
    // Non-TLS errors do not claim an undecrypted HTTPS host.
    expect(findUndecryptedHttps([verifyError("connection timeout")])).toBeNull();
  });

  it("ignores CONNECT tunnel rows so they neither clear nor raise the banner", () => {
    // CONNECT after an undecrypted TLS row must not hide it.
    expect(findUndecryptedHttps([tls(), connect()])).toMatchObject({
      host: "pin.example.com",
    });
    // CONNECT alone (status 200) is not evidence either.
    expect(findUndecryptedHttps([connect()])).toBeNull();
  });

  it("lets a later decrypted HTTP transaction clear an older undecrypted TLS row", () => {
    expect(findUndecryptedHttps([tls(), http()])).toBeNull();
  });
});
