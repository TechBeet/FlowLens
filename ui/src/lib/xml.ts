/**
 * Minimal XML parser for the detail panel's XML tree view (P-viewers).
 *
 * Hand-rolled (no dependency, node-testable): elements, attributes with
 * single/double quotes, nesting, self-closing tags, text with entity
 * decoding, CDATA, comments, `<?xml …?>` declarations and DOCTYPE.
 * Malformed input returns `null` — the view then says "not valid xml"
 * instead of rendering a half-tree.
 */

export interface XmlNode {
  name: string;
  attrs: Record<string, string>;
  children: XmlNode[];
  /** Trimmed text content (empty when the element only holds children). */
  text: string;
}

/** Whether a Content-Type carries XML (application/xml, text/xml, *+xml). */
export function isXmlMime(contentType: string | undefined | null): boolean {
  const m = (contentType ?? "").split(";")[0].trim().toLowerCase();
  return m === "application/xml" || m === "text/xml" || m.endsWith("+xml");
}

/** Content-less fallback: an XML prolog or root open tag at the start. */
export function looksLikeXml(body: string | undefined | null): boolean {
  if (!body) return false;
  const head = body.trimStart().slice(0, 64);
  return head.startsWith("<?xml") || head.startsWith("<!DOCTYPE");
}

const ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
};

function unescape(s: string): string {
  if (!s.includes("&")) return s;
  return s.replace(/&(?:#x([0-9a-fA-F]+)|#(\d+)|(amp|lt|gt|quot|apos));/g, (m, hex, dec, name) => {
    if (hex !== undefined) return String.fromCodePoint(parseInt(hex, 16));
    if (dec !== undefined) return String.fromCodePoint(parseInt(dec, 10));
    return ENTITIES[name] ?? m;
  });
}

const NAME_RE = /[A-Za-z_:][\w.:-]*/y; // sticky: no per-match slicing

export function parseXml(input: string): XmlNode | null {
  const s = input;
  const n = s.length;
  let i = 0;

  const at = (pattern: RegExp, from: number): RegExpExecArray | null => {
    pattern.lastIndex = from;
    return pattern.exec(s);
  };
  const skipWs = (from: number): number => {
    let j = from;
    while (j < n && (s[j] === " " || s[j] === "\t" || s[j] === "\n" || s[j] === "\r")) j++;
    return j;
  };
  const startsWith = (lit: string, from: number): boolean => s.startsWith(lit, from);

  /** Declarations, comments, PI and DOCTYPE before/after the root. */
  const skipMisc = (): void => {
    for (;;) {
      i = skipWs(i);
      if (startsWith("<?", i)) {
        const e = s.indexOf("?>", i);
        if (e < 0) return;
        i = e + 2;
      } else if (startsWith("<!--", i)) {
        const e = s.indexOf("-->", i);
        if (e < 0) return;
        i = e + 3;
      } else if (startsWith("<!DOCTYPE", i)) {
        const e = s.indexOf(">", i); // no internal-subset support (rare)
        if (e < 0) return;
        i = e + 1;
      } else {
        return;
      }
    }
  };

  const parseElement = (): XmlNode | null => {
    if (s[i] !== "<") return null;
    i++;
    const nameMatch = at(NAME_RE, i);
    if (!nameMatch) return null;
    const name = nameMatch[0];
    i += name.length;

    const attrs: Record<string, string> = {};
    for (;;) {
      i = skipWs(i);
      if (i >= n) return null;
      if (startsWith("/>", i)) {
        i += 2;
        return { name, attrs, children: [], text: "" };
      }
      if (s[i] === ">") {
        i++;
        break;
      }
      const attrMatch = at(NAME_RE, i);
      if (!attrMatch) return null;
      const attrName = attrMatch[0];
      i += attrName.length;
      i = skipWs(i);
      if (s[i] !== "=") {
        attrs[attrName] = ""; // valueless attribute (HTML-ish input)
        continue;
      }
      i = skipWs(i + 1);
      const quote = s[i];
      if (quote !== '"' && quote !== "'") return null;
      const end = s.indexOf(quote, i + 1);
      if (end < 0) return null;
      attrs[attrName] = unescape(s.slice(i + 1, end));
      i = end + 1;
    }

    const children: XmlNode[] = [];
    let text = "";
    for (;;) {
      if (i >= n) return null; // unclosed element
      if (startsWith("</", i)) {
        i += 2;
        const closeMatch = at(NAME_RE, i);
        if (!closeMatch || closeMatch[0] !== name) return null;
        i += closeMatch[0].length;
        i = skipWs(i);
        if (s[i] !== ">") return null;
        i++;
        break;
      }
      if (startsWith("<![CDATA[", i)) {
        const e = s.indexOf("]]>", i);
        if (e < 0) return null;
        text += s.slice(i + 9, e);
        i = e + 3;
        continue;
      }
      if (startsWith("<!--", i)) {
        const e = s.indexOf("-->", i);
        if (e < 0) return null;
        i = e + 3;
        continue;
      }
      if (s[i] === "<") {
        const child = parseElement();
        if (!child) return null;
        children.push(child);
        continue;
      }
      const next = s.indexOf("<", i);
      text += unescape(s.slice(i, next < 0 ? n : next));
      i = next < 0 ? n : next;
    }
    return { name, attrs, children, text: text.trim() };
  };

  skipMisc();
  const root = parseElement();
  if (!root) return null;
  skipMisc();
  i = skipWs(i);
  return i >= n ? root : null; // trailing junk = not well-formed
}
