/**
 * 提交器（F10）与「编辑并发送」（F11）纯函数：请求编辑状态映射、表单预填、
 * URL 推断，以及已发送响应（`SentResponse`）的展示/保存格式化。
 */
import type { TrafficEvent } from "./eventStore.svelte";
import type { HttpProto, SentResponse } from "./request";
import { base64ToBytes, bodyText, hexDump, prettyJson, utf8ByteLength } from "./hdp";
import { exportStamp } from "./export";

/** Methods offered by the 「编辑并发送」editor. */
export const EDIT_METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"] as const;

export type ComposerTab = "headers" | "body";

/** The two composer text fields (头部 tab / 内容 tab). */
export interface ComposerFields {
  headers: string;
  body: string;
}

/**
 * Apply one tab edit while keeping the other tab's text intact. Switching
 * tabs therefore never loses data.
 */
export function updateComposerField(
  fields: ComposerFields,
  tab: ComposerTab,
  value: string,
): ComposerFields {
  return tab === "headers" ? { ...fields, headers: value } : { ...fields, body: value };
}

/** Editor protocol label (`自动`/`HTTP/1.1`/`HTTP/2`) -> wire proto. */
export function protoToWire(proto: string): HttpProto {
  if (proto === "HTTP/1.1") return "http/1.1";
  if (proto === "HTTP/2") return "http/2";
  return "auto";
}

/** Request headers as multi-line editor text: one `名称: 值` per line. */
export function formatRequestHeaders(pairs: [string, string][] | undefined): string {
  const lines: string[] = [];
  for (const pair of pairs ?? []) {
    if (!Array.isArray(pair) || pair.length < 2) continue;
    const name = String(pair[0] ?? "").trim();
    // HTTP/2 pseudo headers (:method/:path/:authority/:scheme) are not
    // settable request headers; Content-Length is recomputed by the sender.
    if (!name || name.startsWith(":")) continue;
    if (name.toLowerCase() === "content-length") continue;
    lines.push(`${name}: ${String(pair[1] ?? "")}`);
  }
  return lines.join("\n");
}

/** Full request URL for a captured HTTP row: `scheme://host + path`. */
export function inferRequestUrl(
  ev: TrafficEvent | undefined,
  scheme: "http" | "https" = "http",
): string {
  if (!ev || ev.type !== "http") return "";
  const hdp = ev.detail?.hdp;
  const host = ev.host || hdp?.server_name || "";
  const path = ev.path || (hdp ? `${hdp.url_path}${hdp.extra_info}` : "") || "/";
  return `${scheme}://${host}${path}`;
}

/** Prefilled form fields for the 「编辑并发送」editor. */
export interface EditSendForm {
  method: string;
  url: string;
  headers: string;
  body: string;
}

export function buildEditSendForm(
  ev: TrafficEvent | undefined,
  scheme: "http" | "https" = "http",
): EditSendForm {
  if (!ev || ev.type !== "http") {
    return { method: "GET", url: "", headers: "", body: "" };
  }
  return {
    method: (ev.method || "GET").toUpperCase(),
    url: inferRequestUrl(ev, scheme),
    headers: formatRequestHeaders(ev.detail?.request_headers),
    body: bodyText(ev, "request"),
  };
}

/** Selectable methods, keeping an uncommon captured method selectable. */
export function methodOptions(current: string): string[] {
  const list: string[] = [...EDIT_METHODS];
  const m = (current || "").toUpperCase();
  if (m && !list.includes(m)) list.unshift(m);
  return list;
}

export interface ResponseBodyView {
  /** Text shown in the response body box (pretty JSON / raw text / hex dump). */
  display: string;
  /** True when `display` is pretty-printed JSON. */
  pretty: boolean;
  /** True for base64-encoded binary bodies. */
  binary: boolean;
  /** Byte length of the response body. */
  bytes: number;
  /** Hint line: binary notice, truncation notice, or "". */
  notice: string;
}

const BINARY_PREVIEW_BYTES = 4096;

export function responseBodyView(res: SentResponse): ResponseBodyView {
  if (res.body_b64) {
    const bytes = base64ToBytes(res.body ?? "");
    const head = bytes.subarray(0, BINARY_PREVIEW_BYTES);
    const cut = bytes.length > head.length;
    return {
      display: hexDump(head),
      pretty: false,
      binary: true,
      bytes: bytes.length,
      notice: `二进制内容（${bytes.length} 字节）${cut ? `，仅显示前 ${BINARY_PREVIEW_BYTES} 字节` : ""}${
        res.truncated ? "，响应体已截断" : ""
      }`,
    };
  }
  const raw = res.body ?? "";
  const bytes = utf8ByteLength(raw);
  const trimmed = raw.trim();
  const pretty =
    trimmed.startsWith("{") || trimmed.startsWith("[") ? prettyJson(raw) : null;
  return {
    display: pretty ?? raw,
    pretty: pretty !== null,
    binary: false,
    bytes,
    notice: res.truncated ? `响应内容已截断（${bytes} 字节）` : "",
  };
}

export interface ResponseSavePayload {
  content: string;
  filename: string;
}

/** Timestamped save payload (`.json` for pretty JSON, `.txt` otherwise). */
export function responseSavePayload(
  res: SentResponse,
  now: Date = new Date(),
): ResponseSavePayload {
  const view = responseBodyView(res);
  const ext = view.pretty ? "json" : "txt";
  // Binary bodies are saved verbatim as base64 so no bytes are lost.
  const content = view.binary ? (res.body ?? "") : view.display;
  return {
    content,
    filename: `flowlens-response-${exportStamp(now)}.${ext}`,
  };
}

/** Status color tone token: 101 / 2xx / 3xx / 4xx / 5xx (unknown -> ""). */
export function statusTone(status: number): string {
  if (status === 101) return "s-101";
  if (status >= 500) return "s-5xx";
  if (status >= 400) return "s-4xx";
  if (status >= 300) return "s-3xx";
  if (status >= 200) return "s-2xx";
  return "";
}

/** `"<status> <status_text>"` label for a SentResponse. */
export function responseStatusText(res: SentResponse): string {
  return `${res.status} ${res.status_text ?? ""}`.trim();
}

/** Composer values passed up to App (`onsend`). */
export interface ComposerSendVals {
  method: string;
  url: string;
  proto: string;
  body: string;
  headers?: string;
}

/** Composer/editor values -> `sendRequest` options. */
export function composerSendRequest(vals: ComposerSendVals): {
  method: string;
  url: string;
  proto: HttpProto;
  headers: string;
  body?: string;
} {
  return {
    method: vals.method,
    url: vals.url,
    proto: protoToWire(vals.proto),
    headers: vals.headers ?? "",
    body: vals.body || undefined,
  };
}
