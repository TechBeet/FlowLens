/** Syntax highlighter tests (P-viewers: HTML/CSS/JS body view). */
import { describe, expect, it } from "vitest";
import { highlight, langFor, type Token } from "./highlight";

function joined(tokens: Token[]): string {
  return tokens.map((t) => t.text).join("");
}

function types(tokens: Token[]): string[] {
  return tokens.filter((t) => t.text.trim()).map((t) => t.type);
}

describe("langFor", () => {
  it("maps content types to tokenizers", () => {
    expect(langFor("text/html")).toBe("html");
    expect(langFor("application/xhtml+xml")).toBe("html");
    expect(langFor("text/javascript; charset=utf-8")).toBe("js");
    expect(langFor("application/json")).toBe("js"); // JSON is JS-shaped
    expect(langFor("text/css")).toBe("css");
    expect(langFor("image/png")).toBeNull();
    expect(langFor(undefined)).toBeNull();
  });
});

describe("js tokenizer", () => {
  it("classifies keywords, strings, comments and numbers", () => {
    const code = 'const x = 42; // note\nlet s = "hi";';
    const tokens = highlight(code, "js");
    expect(joined(tokens)).toBe(code); // lossless round trip
    expect(types(tokens)).toContain("keyword"); // const/let
    expect(types(tokens)).toContain("number"); // 42
    expect(types(tokens)).toContain("comment"); // // note
    expect(types(tokens)).toContain("string"); // "hi"
  });

  it("keeps template literals and block comments intact", () => {
    const code = "f(`a${b}c`) /* multi\nline */";
    const tokens = highlight(code, "js");
    expect(joined(tokens)).toBe(code);
    expect(types(tokens)).toContain("comment");
    // the template literal stays one string token (with ${} inside)
    expect(tokens.some((t) => t.type === "string" && t.text.startsWith("`"))).toBe(true);
  });

  it("does not treat non-keywords as keywords", () => {
    const tokens = highlight("console.log(1)", "js");
    expect(types(tokens)).not.toContain("keyword");
  });
});

describe("html tokenizer", () => {
  it("classifies tags, attributes, strings, text and comments", () => {
    const code = '<a href="/x">hi</a><!-- c -->';
    const tokens = highlight(code, "html");
    expect(joined(tokens)).toBe(code);
    expect(tokens.some((t) => t.type === "tag" && t.text === "<a")).toBe(true);
    expect(tokens.some((t) => t.type === "attr" && t.text === "href")).toBe(true);
    expect(tokens.some((t) => t.type === "string" && t.text === '"/x"')).toBe(true);
    expect(types(tokens)).toContain("comment");
    expect(tokens.some((t) => t.type === "plain" && t.text.includes("hi"))).toBe(true);
  });

  it("handles doctype and self-closing tags", () => {
    const code = "<!DOCTYPE html><img src='a.png'/>";
    const tokens = highlight(code, "html");
    expect(joined(tokens)).toBe(code);
    expect(tokens.some((t) => t.type === "keyword" && t.text.startsWith("<!DOCTYPE"))).toBe(true);
    expect(tokens.some((t) => t.type === "tag" && t.text === "/>")).toBe(true);
  });

  it("is lossless on a lone '<'", () => {
    const tokens = highlight("1 < 2", "html");
    expect(joined(tokens)).toBe("1 < 2");
  });
});

describe("css tokenizer", () => {
  it("classifies selectors, properties, values and comments", () => {
    const code = "p.cls { color: #fff; /* c */ margin: 0 auto; }";
    const tokens = highlight(code, "css");
    expect(joined(tokens)).toBe(code);
    expect(tokens.some((t) => t.type === "sel" && t.text === "p.cls")).toBe(true);
    expect(tokens.some((t) => t.type === "prop" && t.text === "color")).toBe(true);
    expect(tokens.some((t) => t.type === "value" && t.text === "#fff")).toBe(true);
    expect(types(tokens)).toContain("comment");
  });

  it("keeps at-rules and strings intact", () => {
    const code = '@import "a.css"; a::before{content:"x";}';
    const tokens = highlight(code, "css");
    expect(joined(tokens)).toBe(code);
    expect(tokens.some((t) => t.type === "keyword" && t.text === "@import")).toBe(true);
    expect(tokens.some((t) => t.type === "string")).toBe(true);
  });
});
