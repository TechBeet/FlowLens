<script lang="ts">
  let { transaction = null } = $props();
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 p-6 bg-white dark:bg-surface-800">
  {#if transaction}
    <div class="flex justify-between items-center mb-4">
      <h3 class="text-lg font-semibold">Request Details</h3>
      <button class="text-sm text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200">← Back to List</button>
    </div>

    <div class="space-y-4 text-sm">
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">URL</label>
        <p class="font-mono text-gray-900 dark:text-gray-100 break-all">{transaction.url}</p>
      </div>
      <div class="grid grid-cols-2 gap-4">
        <div>
          <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Method</label>
          <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.method}</p>
        </div>
        <div>
          <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Size</label>
          <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.size}</p>
        </div>
      </div>
      <div>
        <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Duration</label>
        <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.time}</p>
      </div>
    </div>
  {:else}
    <p class="text-center text-gray-500 dark:text-gray-400 py-8">No transaction selected</p>
  {/if}
</div>