/**
 * Syntax highlighting for the detail panel's code view (P-viewers:
 * HTML/CSS/JS body highlighting). Three small linear tokenizers — good
 * enough for a debug view, dependency-free and node-testable.
 */

export type HighlightLang = "html" | "js" | "css";

export type TokenType =
  | "tag"
  | "attr"
  | "string"
  | "comment"
  | "keyword"
  | "number"
  | "sel"
  | "prop"
  | "value"
  | "plain";

export interface Token {
  type: TokenType;
  text: string;
}

/** Pick the tokenizer from a Content-Type (null = plain text view). */
export function langFor(contentType: string | undefined | null): HighlightLang | null {
  const m = (contentType ?? "").split(";")[0].trim().toLowerCase();
  if (m === "text/html" || m === "application/xhtml+xml") return "html";
  if (
    m === "text/javascript" ||
    m === "application/javascript" ||
    m === "application/x-javascript" ||
    m === "application/json" ||
    m.endsWith("+json") ||
    m === "text/ecmascript"
  )
    return "js";
  if (m === "text/css") return "css";
  return null;
}

const JS_KEYWORDS = new Set([
  "const", "let", "var", "function", "return", "if", "else", "for", "while", "do",
  "class", "extends", "super", "new", "import", "export", "from", "as", "async",
  "await", "try", "catch", "finally", "throw", "switch", "case", "break",
  "continue", "typeof", "instanceof", "delete", "void", "this", "null",
  "undefined", "true", "false", "in", "of", "yield", "static", "get", "set",
]);

function isIdentStart(c: string): boolean {
  return /[A-Za-z_$]/.test(c);
}
function isIdent(c: string): boolean {
  return /[\w$]/.test(c);
}

/** Shared string scanner: consumes a quoted run (escapes included). */
function scanString(code: string, i: number, quote: string): number {
  i++;
  while (i < code.length) {
    if (code[i] === "\\") {
      i += 2;
      continue;
    }
    if (code[i] === quote) return i + 1;
    i++;
  }
  return i; // unterminated: consume to the end
}

function tokenizeJs(code: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  const push = (type: TokenType, text: string) => {
    if (text) out.push({ type, text });
  };
  while (i < code.length) {
    const c = code[i];
    if (c === "/" && code[i + 1] === "/") {
      const end = code.indexOf("\n", i);
      push("comment", code.slice(i, end < 0 ? code.length : end));
      i = end < 0 ? code.length : end;
    } else if (c === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      push("comment", code.slice(i, end < 0 ? code.length : end + 2));
      i = end < 0 ? code.length : end + 2;
    } else if (c === '"' || c === "'" || c === "`") {
      const end = scanString(code, i, c);
      push("string", code.slice(i, end));
      i = end;
    } else if (/[0-9]/.test(c)) {
      let j = i;
      while (j < code.length && /[\w.]/.test(code[j])) j++;
      push("number", code.slice(i, j));
      i = j;
    } else if (isIdentStart(c)) {
      let j = i;
      while (j < code.length && isIdent(code[j])) j++;
      const word = code.slice(i, j);
      push(JS_KEYWORDS.has(word) ? "keyword" : "plain", word);
      i = j;
    } else {
      push("plain", c);
      i++;
    }
  }
  return out;
}

function tokenizeHtml(code: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  const push = (type: TokenType, text: string) => {
    if (text) out.push({ type, text });
  };
  while (i < code.length) {
    if (code.startsWith("<!--", i)) {
      const end = code.indexOf("-->", i);
      push("comment", code.slice(i, end < 0 ? code.length : end + 3));
      i = end < 0 ? code.length : end + 3;
    } else if (code[i] === "<") {
      // tag open (or doctype/closing tag)
      let j = i + 1;
      if (code[j] === "!" || code[j] === "?") {
        const end = code.indexOf(">", j);
        push("keyword", code.slice(i, end < 0 ? code.length : end + 1));
        i = end < 0 ? code.length : end + 1;
        continue;
      }
      const closing = code[j] === "/";
      if (closing) j++;
      const nameMatch = /^[A-Za-z][\w:-]*/.exec(code.slice(j));
      if (!nameMatch) {
        push("plain", "<");
        i++;
        continue;
      }
      push("tag", code.slice(i, j) + nameMatch[0]);
      i = j + nameMatch[0].length;
      // attributes until '>'
      for (;;) {
        while (i < code.length && /\s/.test(code[i])) {
          push("plain", code[i]);
          i++;
        }
        if (i >= code.length) break;
        if (code[i] === ">") {
          push("tag", ">");
          i++;
          break;
        }
        if (code[i] === "/" && code[i + 1] === ">") {
          push("tag", "/>");
          i += 2;
          break;
        }
        const attrMatch = /^[^\s=/>]+/.exec(code.slice(i));
        if (!attrMatch) {
          push("plain", code[i]);
          i++;
          continue;
        }
        push("attr", attrMatch[0]);
        i += attrMatch[0].length;
        while (i < code.length && /\s/.test(code[i])) {
          push("plain", code[i]);
          i++;
        }
        if (code[i] === "=") {
          push("plain", "=");
          i++;
          const q = code[i];
          if (q === '"' || q === "'") {
            const end = scanString(code, i, q);
            push("string", code.slice(i, end));
            i = end;
          }
        }
      }
    } else {
      const next = code.indexOf("<", i);
      push("plain", code.slice(i, next < 0 ? code.length : next));
      i = next < 0 ? code.length : next;
    }
  }
  return out;
}

function tokenizeCss(code: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let inBlock = false; // inside { … } = declaration context
  const push = (type: TokenType, text: string) => {
    if (text) out.push({ type, text });
  };
  while (i < code.length) {
    const c = code[i];
    if (c === "/" && code[i + 1] === "*") {
      const end = code.indexOf("*/", i + 2);
      push("comment", code.slice(i, end < 0 ? code.length : end + 2));
      i = end < 0 ? code.length : end + 2;
    } else if (c === '"' || c === "'") {
      const end = scanString(code, i, c);
      push("string", code.slice(i, end));
      i = end;
    } else if (c === "{") {
      inBlock = true;
      push("plain", "{");
      i++;
    } else if (c === "}") {
      inBlock = false;
      push("plain", "}");
      i++;
    } else if (inBlock && c === ":") {
      // property/value separator: everything to ';' or '}' is the value
      push("plain", ":");
      i++;
      let j = i;
      while (j < code.length && code[j] !== ";" && code[j] !== "}") {
        if (code[j] === "/" && code[j + 1] === "*") break; // comment inside value
        j++;
      }
      if (j === i) {
        push("plain", code[i]); // never stall (defensive)
        i++;
        continue;
      }
      // Split surrounding whitespace into plain tokens so the value
      // itself is trimmed (colour never paints spaces) yet the join of
      // all tokens stays byte-identical to the source.
      const raw = code.slice(i, j);
      const lead = raw.length - raw.trimStart().length;
      const trail = raw.length - raw.trimEnd().length;
      if (raw.trim() === "") {
        push("plain", raw); // all whitespace: one token, no overlap
      } else {
        if (lead > 0) push("plain", raw.slice(0, lead));
        push("value", raw.trim());
        if (trail > 0) push("plain", raw.slice(raw.length - trail));
      }
      i = j;
      if (code[i] === ";") {
        push("plain", ";");
        i++;
      }
    } else if (inBlock) {
      // property name up to ':' (whitespace split out, join stays lossless)
      let j = i;
      while (j < code.length && code[j] !== ":" && code[j] !== "}" && code[j] !== ";") {
        if (code[j] === "/" && code[j + 1] === "*") break; // comment between decls
        j++;
      }
      if (j === i) {
        push("plain", code[i]); // never stall (defensive)
        i++;
        continue;
      }
      const word = code.slice(i, j);
      const trimmed = word.trim();
      const lead = word.length - word.trimStart().length;
      const trail = word.length - word.trimEnd().length;
      if (trimmed === "") {
        push("plain", word); // all whitespace: one token, no overlap
      } else {
        if (lead > 0) push("plain", word.slice(0, lead));
        push("prop", trimmed);
        if (trail > 0) push("plain", word.slice(word.length - trail));
      }
      i = j;
    } else {
      // selector context (comments/strings handled above)
      if (c === "@" ) {
        let j = i + 1;
        while (j < code.length && /[\w-]/.test(code[j])) j++;
        push("keyword", code.slice(i, j));
        i = j;
      } else if (isIdentStart(c) || c === "." || c === "#" || c === "*" || c === "[" || c === ":") {
        let j = i;
        while (j < code.length && !/[\s{};,]/.test(code[j])) j++;
        push("sel", code.slice(i, j));
        i = j;
      } else {
        push("plain", c);
        i++;
      }
    }
  }
  return out;
}

/** Token stream for a body in the given language. */
export function highlight(code: string, lang: HighlightLang): Token[] {
  switch (lang) {
    case "js":
      return tokenizeJs(code);
    case "html":
      return tokenizeHtml(code);
    case "css":
      return tokenizeCss(code);
  }
}
