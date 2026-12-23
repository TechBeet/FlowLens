/**
 * Body preview helpers for the detail panel (P-viewers gap: image preview).
 *
 * Pure functions only (vitest runs without a DOM): content-type sniffing
 * and the hex -> base64 conversion that turns a blob page into a data URL.
 */

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** Lower-case MIME type of a Content-Type value (parameters dropped). */
export function mimeOf(contentType: string | undefined | null): string {
  if (!contentType) return "";
  return contentType.split(";")[0].trim().toLowerCase();
}

/** Whether a Content-Type renders in the image preview. */
export function isImageMime(contentType: string | undefined | null): boolean {
  return mimeOf(contentType).startsWith("image/");
}

/**
 * Hex payload -> base64. Processes six hex chars (three bytes) per round
 * so the 24-bit intermediate never approaches the 32-bit signed limit;
 * the 1- and 2-byte tails pad per RFC 4648.
 */
export function hexToBase64(hex: string): string {
  let out = "";
  let i = 0;
  for (; i + 6 <= hex.length; i += 6) {
    const n = parseInt(hex.slice(i, i + 6), 16);
    out +=
      B64[(n >>> 18) & 63] +
      B64[(n >>> 12) & 63] +
      B64[(n >>> 6) & 63] +
      B64[n & 63];
  }
  const rest = hex.length - i;
  if (rest === 2) {
    const n = parseInt(hex.slice(i), 16);
    out += B64[(n >>> 2) & 63] + B64[(n << 4) & 63] + "==";
  } else if (rest === 4) {
    const n = parseInt(hex.slice(i), 16);
    out += B64[(n >>> 10) & 63] + B64[(n >>> 4) & 63] + B64[(n << 2) & 63] + "=";
  }
  return out;
}

/** Build a data URL for an image body from its hex bytes. */
export function imageDataUrl(contentType: string, hex: string): string {
  const mime = mimeOf(contentType) || "application/octet-stream";
  return `data:${mime};base64,${hexToBase64(hex)}`;
}
