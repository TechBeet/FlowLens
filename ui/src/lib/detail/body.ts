/**
 * Body view / decoding helpers for the detail panel (pure, node-tested):
 * view cycling, hex dumps, JSON bodies, image data URLs and blob paging text.
 */
import type { BlobPage } from "../bridge";
import { hexToText } from "../bridge";
import type { ContentBlock, TrafficEvent } from "../eventStore.svelte";
import { langFor } from "../highlight";
import { rawText } from "../hdp";
import { hexToBase64, isImageMime, mimeOf } from "../preview";
import { isXmlMime, looksLikeXml } from "../xml";
import { sideContentType } from "./headers";

// Body view mode for the inline-body fallback: plain text, hex, JSON
// tree, XML tree, code highlighting, or image preview.
export type BodyViewMode = "text" | "hex" | "tree" | "xml" | "code" | "image";

export const BODY_VIEW_LABEL: Record<BodyViewMode, string> = {
  text: "文本",
  hex: "十六进制",
  tree: "JSON 树",
  xml: "XML 树",
  code: "代码",
  image: "图片",
};

export function textToHex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/** Split a contiguous hex string into fixed-width lines (行号视图). */
export function chunkHex(hex: string, perLine = 64): string {
  const out: string[] = [];
  for (let i = 0; i < hex.length; i += perLine) out.push(hex.slice(i, i + perLine));
  return out.join("\n");
}

/** Parse a body as JSON for the tree view; `undefined` when it isn't JSON. */
export function asJson(text: string | undefined): unknown {
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/** Decoded HDP content blocks of one side. */
export function sideBlocks(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): ContentBlock[] {
  if (ev?.type !== "http") return [];
  const hdp = ev.detail?.hdp;
  return (which === "request" ? hdp?.request_content : hdp?.response_content) ?? [];
}

/** Whether this side offers an XML tree view (type or prolog sniff). */
export function xmlAvailable(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): boolean {
  const ct = sideContentType(ev, which);
  if (isXmlMime(ct)) return true;
  if (ct) return false;
  const detail = ev?.type === "http" ? ev.detail : undefined;
  const body = which === "request" ? detail?.request_body : detail?.response_body;
  return looksLikeXml(body);
}

/** Views the cycle offers for one side (xml/code/image by content-type). */
export function bodyViewsFor(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
): BodyViewMode[] {
  const views: BodyViewMode[] = ["text", "hex", "tree"];
  const ct = sideContentType(ev, which);
  if (xmlAvailable(ev, which)) views.push("xml");
  if (langFor(ct)) views.push("code");
  if (isImageMime(ct)) views.push("image");
  return views;
}

/**
 * Next view in the cycle; indexOf -1 (a type-specific view selected,
 * other side lacks it) wraps back to text.
 */
export function nextBodyView(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  current: BodyViewMode,
): BodyViewMode {
  const views = bodyViewsFor(ev, which);
  return views[(views.indexOf(current) + 1) % views.length];
}

/**
 * Data URL for the image view: blob bytes when the body offloaded,
 * inline text for SVG (the only image type whose inline form survives
 * UTF-8 intact); binary previews without their blob say so instead.
 */
export function imageSrcFor(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  page: BlobPage | undefined,
): string | undefined {
  const ct = sideContentType(ev, which);
  if (!ct || !isImageMime(ct)) return undefined;
  if (page?.data_hex) return `data:${mimeOf(ct)};base64,${hexToBase64(page.data_hex)}`;
  const detail = ev?.type === "http" ? ev.detail : undefined;
  const body = which === "request" ? detail?.request_body : detail?.response_body;
  if (body && mimeOf(ct) === "image/svg+xml") {
    return `data:image/svg+xml;base64,${hexToBase64(textToHex(body))}`;
  }
  return undefined;
}

/** Decoded body text of a paged blob (undefined until the first page loads). */
export function blobBodyText(page: BlobPage | undefined): string | undefined {
  return page?.data_hex ? hexToText(page.data_hex) : undefined;
}

/** Raw tab text: head + blank line + raw/decoded body. */
export function rawTabText(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  page: BlobPage | undefined,
): string {
  return rawText(ev, which, blobBodyText(page));
}

/** Decoded body for the JSON tab (hdp blocks → inline → blob). */
export function jsonBodyFor(
  ev: TrafficEvent | undefined,
  which: "request" | "response",
  page: BlobPage | undefined,
): string {
  if (!ev || ev.type !== "http") return "";
  const blocks = sideBlocks(ev, which).filter(
    (b) => !b.is_websocket && b.is_text && !b.payload_base64,
  );
  if (blocks.length > 0) return blocks.map((b) => b.content).join("\n");
  const inline = which === "request" ? ev.detail?.request_body : ev.detail?.response_body;
  if (inline) return inline;
  return blobBodyText(page) ?? "";
}

export function looksJsonType(ct: string | undefined): boolean {
  return (ct ?? "").toLowerCase().includes("json");
}

export function isJsonLike(body: string): boolean {
  const head = body.trimStart();
  return head.startsWith("{") || head.startsWith("[");
}
