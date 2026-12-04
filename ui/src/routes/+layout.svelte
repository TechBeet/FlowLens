<script lang="ts">
  import '../app.css';
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/tauri';

  // State matching SPEC.md requirements
  let error: string | null = null;
  let isDarkMode: boolean = true; // Default to dark for modern look, will check backend/storage
  
  // Placeholder for backend interaction
  async function loadInitialState() {
    try {
      // Assume Tauri command 'get_ui_state' exists to fetch error/theme
      const state = await invoke< { error: string | null, theme: 'dark' | 'light' } >('get_ui_state');
      error = state.error;
      isDarkMode = state.theme === 'dark';
    } catch (e) {
      console.error("Failed to load UI state:", e);
      // Keep default error/theme if backend is unreachable
    }
  }

  onMount(loadInitialState);

  function toggleTheme() {
    isDarkMode = !isDarkMode;
    // Assume Tauri command 'set_theme' exists to persist change
    invoke('set_theme', { theme: isDarkMode ? 'dark' : 'light' });
  }
</script>

<div class:dark={isDarkMode} class="min-h-screen bg-surface-50 dark:bg-surface-900 text-gray-900 dark:text-gray-100 transition-colors duration-300">
  <!-- Global Header/Toolbar placeholder -->
  <header class="p-3 border-b dark:border-surface-700 flex justify-between items-center bg-surface-100 dark:bg-surface-800">
    <h1 class="text-xl font-bold text-primary-500">FlowLens</h1>
    <div class="flex items-center space-x-3">
      <button on:click={toggleTheme} class="p-2 rounded-full hover:bg-gray-200 dark:hover:bg-surface-700 transition">
        {isDarkMode ? '☀️' : '🌙'}
      </button>
      <span class="text-sm">Status: <span class="text-green-500">RUNNING</span></span>
    </div>
  </header>
  
  <!-- Error Banner (SPEC.md Q4) -->
  {#if error}
    <div style="color: var(--err); margin-top: 8px;" class="p-2 bg-red-100 border border-red-400 dark:bg-red-900/50 dark:border-red-600">
      {error}
    </div>
  {/if}

  <main class="p-4 max-w-7xl mx-auto">
    <slot />
  </main>
  
  <!-- Bottom Status Bar (SPEC.md Q4) -->
  {#if error}
    <footer class="p-2 text-xs border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-800">
      <span class="status-error text-red-500">{error}</span>
    </footer>
  {/if}
</div>