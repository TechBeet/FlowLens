import js from "@eslint/js";
import globals from "globals";
import ts from "typescript-eslint";
import svelte from "eslint-plugin-svelte";

export default ts.config(
  { ignores: ["dist/", "coverage/"] },
  js.configs.recommended,
  ...ts.configs.recommended,
  ...svelte.configs.recommended,
  {
    languageOptions: {
      globals: { ...globals.browser },
    },
  },
  {
    // Svelte files (and runes modules) parse <script lang="ts"> through the
    // TypeScript parser.
    files: ["**/*.svelte", "**/*.svelte.ts"],
    languageOptions: {
      parserOptions: {
        parser: ts.parser,
      },
    },
  },
  {
    // align-hdp-parity Task 9 (S1/S6/D1): untrusted captured traffic must never
    // be rendered through raw HTML. `{@html}` is banned in every Svelte file;
    // the single exception is SideRail's hard-coded static icon SVG (override
    // below).
    files: ["**/*.svelte"],
    rules: {
      "svelte/no-at-html-tags": "error",
    },
  },
  {
    // SideRail.svelte renders `{@html item.svg}` where `svg` is a hard-coded
    // constant in SECTIONS (inline `<path>` markup, never user/traffic data),
    // so the rule is disabled for this one file only.
    files: ["src/lib/SideRail.svelte"],
    rules: {
      "svelte/no-at-html-tags": "off",
    },
  },
  {
    // The Tauri preload globals; the app is not a plain web page.
    languageOptions: {
      globals: {
        __TAURI_INTERNALS__: "readonly",
      },
    },
  },
);
