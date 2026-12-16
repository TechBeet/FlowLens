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
    // The Tauri preload globals; the app is not a plain web page.
    languageOptions: {
      globals: {
        __TAURI_INTERNALS__: "readonly",
      },
    },
  },
);
