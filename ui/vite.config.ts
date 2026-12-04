import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

export default defineConfig({
  plugins: [svelte()],

  server: {
    port: 5173,
    strictPort: true,
  },

  build: {
    outDir: '../target/debug/ui',
    emptyOutDir: true,
  },

  resolve: {
    alias: {
      '$lib': 'src/lib',
    },
  },
});