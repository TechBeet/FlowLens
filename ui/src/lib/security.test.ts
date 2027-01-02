/**
 * Frontend security constraints (align-hdp-parity Task 9.5 / S1, S6, D1).
 *
 * Captured traffic is attacker-controlled, so raw-HTML sinks must never be
 * used for it: `{@html}` and the imperative DOM HTML sinks are banned across
 * `ui/src` except for SideRail's hard-coded static icon SVG (the same single
 * exception the ESLint override in `eslint.config.js` grants).
 */
import { describe, expect, it } from "vitest";
// @types/node is not installed (no new deps allowed); vitest runs this in Node.
// @ts-expect-error -- `node:fs` has no type declarations in this project.
import { readdirSync, readFileSync } from "node:fs";
// @ts-expect-error -- `node:path` has no type declarations in this project.
import { dirname, extname, join, relative, sep } from "node:path";
// @ts-expect-error -- `node:url` has no type declarations in this project.
import { fileURLToPath } from "node:url";

/** `ui/src` — this file lives in `ui/src/lib/`. */
const SRC_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
/** The only file allowed to use `{@html}` (static inline SVG paths). */
const ALLOWED_HTML_FILE = "lib/SideRail.svelte";
/** This test file names the forbidden sinks, so it is not scanned itself. */
const SELF_FILE = "lib/security.test.ts";
const SCANNED_EXTS = new Set([".svelte", ".ts", ".js", ".mjs", ".html"]);

const FORBIDDEN_SINKS: { name: string; re: RegExp }[] = [
  { name: "{@html}", re: /\{@html/ },
  { name: "innerHTML", re: /\binnerHTML\b/ },
  { name: "outerHTML", re: /\bouterHTML\b/ },
  { name: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { name: "document.write", re: /\bdocument\s*\.\s*write(ln)?\b/ },
];

function walk(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walk(full));
    } else if (entry.isFile() && SCANNED_EXTS.has(extname(entry.name))) {
      files.push(full);
    }
  }
  return files;
}

function relPath(file: string): string {
  return relative(SRC_ROOT, file).split(sep).join("/");
}

describe("frontend raw-HTML constraints", () => {
  it("keeps {@html} confined to SideRail's static icon markup", () => {
    const rail = readFileSync(join(SRC_ROOT, "lib", "SideRail.svelte"), "utf8");
    // The ESLint override for SideRail.svelte is only justified by this
    // constant-path rendering; if the site disappears the override should go.
    expect(rail).toContain("{@html item.svg}");
  });

  it("has no {/@html, innerHTML, outerHTML, insertAdjacentHTML or document.write outside SideRail.svelte", () => {
    const files = walk(SRC_ROOT);
    expect(files.length).toBeGreaterThan(0);

    const violations: string[] = [];
    for (const file of files) {
      const rel = relPath(file);
      if (rel === SELF_FILE || rel === ALLOWED_HTML_FILE) continue;
      const lines = readFileSync(file, "utf8").split(/\r?\n/);
      lines.forEach((line: string, idx: number) => {
        for (const sink of FORBIDDEN_SINKS) {
          if (sink.re.test(line)) {
            violations.push(`${rel}:${idx + 1}: ${sink.name}`);
          }
        }
      });
    }

    expect(violations).toEqual([]);
  });
});
