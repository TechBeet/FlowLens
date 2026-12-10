<script lang="ts">
  let { message = null, onRetry = null, retryLabel = "重试" } = $props();
</script>

{#if message}
  <div class="mb-4 p-3 bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800 rounded-lg text-red-700 dark:text-red-300 text-sm">
    {message}
    {#if onRetry}
      <button
        class="ml-2 px-3 py-1 bg-red-500 text-white rounded hover:bg-red-600"
        onclick={onRetry}
      >
        {retryLabel}
      </button>
    {/if}
  </div>
{/if}