/** Tauri wrapper for the compositor's real HTTP sender (`send_request`). */
import { invoke } from "@tauri-apps/api/core";

/** Wire protocol the sender must use. `auto` = reqwest negotiates (h2 first). */
export type HttpProto = "auto" | "http/1.1" | "http/2";

export interface SendRequestOptions {
  method: string;
  url: string;
  proto: HttpProto;
  /** Multi-line editor text, one `名称: 值` per line (passed verbatim;
   * blank/illegal lines are skipped by the shell). */
  headers: string;
  body?: string;
}

/** JSON the shell's `send_request` command returns (as a string). */
export interface SentResponse {
  status: number;
  status_text: string;
  /** Negotiated version: `HTTP/1.1` | `HTTP/2` | ... */
  proto: string;
  headers: [string, string][];
  /** UTF-8 body, or base64 of the first 64 KB when `body_b64` is true. */
  body: string;
  body_b64: boolean;
  /** Response body hit the 10 MB cap and was cut. */
  truncated: boolean;
  duration_ms: number;
}

/** Send one request from the compositor and decode the shell's JSON reply.
 *
 * Rejections: bad URL/method, non-http(s) scheme, unknown `proto`,
 * connect/timeout (30 s), or transport errors — all surfaced as `Error`. */
export async function sendRequest(opts: SendRequestOptions): Promise<SentResponse> {
  const json = await invoke<string>("send_request", {
    method: opts.method,
    url: opts.url,
    proto: opts.proto,
    headers: opts.headers,
    body: opts.body ?? null,
  });
  return JSON.parse(json) as SentResponse;
}
