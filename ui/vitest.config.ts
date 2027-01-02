import { defineConfig } from "vitest/config";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { svelteTesting } from "@testing-library/svelte/vite";

// Vitest has to run through the Svelte plugin so `.svelte.ts` modules get
// the runes transform (ADR 0002). `svelteTesting()` resolves Svelte's browser
// runtime for component tests and auto-cleans the DOM after each test;
// component tests opt into jsdom with a per-file `@vitest-environment` pragma
// so the pure node tests keep running without a DOM.
export default defineConfig({
  plugins: [svelte(), svelteTesting()],
  test: {
    environment: "node",
    include: ["src/**/*.test.ts"],
  },
});
