/** Image preview helpers (P-viewers): content-type sniffing + data URLs. */
import { describe, expect, it } from "vitest";
import { hexToBase64, imageDataUrl, isImageMime, mimeOf } from "./preview";

describe("content-type sniffing", () => {
  it("strips parameters and lower-cases the MIME", () => {
    expect(mimeOf("image/PNG")).toBe("image/png");
    expect(mimeOf("image/svg+xml; charset=utf-8")).toBe("image/svg+xml");
    expect(mimeOf(undefined)).toBe("");
    expect(mimeOf(null)).toBe("");
  });

  it("recognises image types and rejects everything else", () => {
    expect(isImageMime("image/png")).toBe(true);
    expect(isImageMime("image/jpeg; quality=90")).toBe(true);
    expect(isImageMime("image/svg+xml")).toBe(true);
    expect(isImageMime("text/html")).toBe(false);
    expect(isImageMime("application/json")).toBe(false);
    expect(isImageMime(undefined)).toBe(false);
    // "images/" or "imagefoo" must not sneak through.
    expect(isImageMime("images/png")).toBe(false);
    expect(isImageMime("imagefoo")).toBe(false);
  });
});

describe("hex -> base64", () => {
  it("matches RFC 4648 vectors for every tail length", () => {
    expect(hexToBase64("")).toBe(""); //0 bytes
    expect(hexToBase64("68")).toBe("aA=="); //1 byte "H"
    expect(hexToBase64("6869")).toBe("aGk="); //2 bytes "Hi"
    expect(hexToBase64("68696a")).toBe("aGlq"); //3 bytes "Hij"
    expect(hexToBase64("68696a6b")).toBe("aGlqaw=="); //4 bytes "Hijk"
    expect(hexToBase64("48656c6c6f")).toBe("SGVsbG8="); //5 bytes "Hello"
  });

  it("handles PNG magic bytes (the common preview case)", () => {
    expect(hexToBase64("89504e47")).toBe("iVBORw=="); // first4 of a PNG
  });

  it("builds a typed data URL", () => {
    expect(imageDataUrl("image/png", "89504e47")).toBe("data:image/png;base64,iVBORw==");
    expect(imageDataUrl("IMAGE/SVG+xml; charset=utf-8", "3c737667")).toBe(
      "data:image/svg+xml;base64,PHN2Zw==",
    );
    // Unknown content type still yields a usable URL.
    expect(imageDataUrl("", "68")).toBe("data:application/octet-stream;base64,aA==");
  });
});
