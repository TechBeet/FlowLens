<script lang="ts">
  import { onMount, onDestroy } from 'svelte';

  export type MenuItem = {
    label: string;
    icon?: string;
    action: () => void;
    disabled?: boolean;
    divider?: boolean;
    shortcut?: string;
  };

  let { items = [], x = 0, y = 0 } = $props();

  let menuEl: HTMLDivElement | null = null;

  function hide() {
    if (menuEl) {
      menuEl.style.opacity = '0';
      menuEl.style.transform = 'scale(0.95)';
      setTimeout(() => {
        // Notify parent via re-render (items empty)
      }, 120);
    }
  }

  function handleSelect(index: number) {
    if (items[index]?.action && !items[index].disabled) {
      items[index].action();
    }
    // Parent will set visible=false
  }

  let clickHandler: ((e: MouseEvent) => void) | null = null;

  onMount(() => {
    clickHandler = (e) => {
      if (menuEl && !menuEl.contains(e.target as Node)) {
        // dispatch close via parent reactivity
      }
    };
    document.addEventListener('mousedown', clickHandler);
  });

  onDestroy(() => {
    if (clickHandler) {
      document.removeEventListener('mousedown', clickHandler);
    }
  });
</script>

{#if items.length > 0}
  <div
    bind:this={menuEl}
    class="fixed z-50 min-w-[200px] bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-600 rounded-lg shadow-[0_10px_40px_rgba(0,0,0,0.25)] py-1 fade-in"
    style="left: {x}px; top: {y}px;"
    role="menu"
  >
    {#each items as item, i}
      {#if item.divider}
        <div class="my-1 border-t border-gray-100 dark:border-surface-700"></div>
      {:else}
        <button
          onclick={() => handleSelect(i)}
          disabled={item.disabled}
          class="w-full flex items-center gap-2 px-3 py-2 text-sm text-left disabled:opacity-40 disabled:cursor-not-allowed text-gray-800 dark:text-gray-200 transition-colors"
          role="menuitem"
        >
          {#if item.icon}
            <span class="w-5 text-center text-gray-400 dark:text-gray-500">{item.icon}</span>
          {/if}
          <span class="flex-1 truncate">{item.label}</span>
          {#if item.shortcut}
            <span class="text-xs text-gray-400 dark:text-gray-500 ml-2">{item.shortcut}</span>
          {/if}
        </button>
      {/if}
    {/each}
  </div>
{/if}