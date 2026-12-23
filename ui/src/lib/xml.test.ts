/** XML parser tests (P-viewers: the XML tree view of a response body). */
import { describe, expect, it } from "vitest";
import { isXmlMime, looksLikeXml, parseXml } from "./xml";

describe("parseXml", () => {
  it("parses a simple element with attributes", () => {
    const root = parseXml(`<note id="42" kind='memo'><to>Ada</to></note>`);
    expect(root).not.toBeNull();
    expect(root!.name).toBe("note");
    expect(root!.attrs).toEqual({ id: "42", kind: "memo" });
    expect(root!.children).toHaveLength(1);
    expect(root!.children[0].name).toBe("to");
    expect(root!.children[0].text).toBe("Ada");
    expect(root!.text).toBe("");
  });

  it("handles self-closing tags, nesting and mixed text", () => {
    const root = parseXml(`<a><b/><c>mid<d>deep</d></c>tail</a>`);
    expect(root!.children.map((c) => c.name)).toEqual(["b", "c"]);
    expect(root!.children[1].children.map((c) => c.name)).toEqual(["d"]);
    expect(root!.children[1].children[0].text).toBe("deep");
    expect(root!.text).toBe("tail"); // text after a child, trimmed
  });

  it("decodes entities in text and attributes", () => {
    const root = parseXml(`<r title="a &amp; b &lt;x&gt;">5 &gt; 3 &#65; &#x42;</r>`);
    expect(root!.attrs.title).toBe("a & b <x>");
    expect(root!.text).toBe("5 > 3 A B");
  });

  it("keeps CDATA verbatim and skips comments/declarations/doctype", () => {
    const xml = `<?xml version="1.0"?><!DOCTYPE r><!-- hi --><r><![CDATA[<raw> & stuff]]></r>`;
    const root = parseXml(xml);
    expect(root!.name).toBe("r");
    expect(root!.text).toBe("<raw> & stuff");
  });

  it("rejects malformed input with null", () => {
    expect(parseXml("<a><b></a>")).toBeNull(); // mismatched close
    expect(parseXml("<a>unclosed")).toBeNull(); // never closed
    expect(parseXml("<a attr=noquote>x</a>")).toBeNull(); // bad quote
    expect(parseXml("plain text")).toBeNull(); // no root element
    expect(parseXml("<a></a><b></b>")).toBeNull(); // two roots (trailing junk)
    expect(parseXml("")).toBeNull();
  });

  it("accepts whitespace around the root", () => {
    expect(parseXml("  \n <r/>  \n")!.name).toBe("r");
  });
});

describe("content sniffing", () => {
  it("recognises XML content types (with parameters and +xml suffixes)", () => {
    expect(isXmlMime("application/xml")).toBe(true);
    expect(isXmlMime("TEXT/XML; charset=utf-8")).toBe(true);
    expect(isXmlMime("application/atom+xml")).toBe(true);
    expect(isXmlMime("text/html")).toBe(false);
    expect(isXmlMime(undefined)).toBe(false);
  });

  it("falls back to a prolog when no content-type exists", () => {
    expect(looksLikeXml('<?xml version="1.0"?><r/>')).toBe(true);
    expect(looksLikeXml("<!DOCTYPE html><html></html>")).toBe(true);
    expect(looksLikeXml('{"json":true}')).toBe(false);
    expect(looksLikeXml(undefined)).toBe(false);
  });
});
