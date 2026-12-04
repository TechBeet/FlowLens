<script lang="ts">
  let { transactions = [], onSelect = () => {} } = $props();
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
  <table class="min-w-full divide-y dark:divide-surface-700">
    <thead class="bg-surface-100 dark:bg-surface-800">
      <tr>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">ID</th>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">URL</th>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Method</th>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Size</th>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Time</th>
        <th class="px-6 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">Actions</th>
      </tr>
    </thead>
    <tbody class="bg-white dark:bg-surface-900 divide-y dark:divide-surface-700">
      {#each transactions as tx}
        <tr onclick={() => onSelect(tx.id)} class="cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-800 transition-colors">
          <td class="px-6 py-4 whitespace-nowrap text-sm text-gray-900 dark:text-gray-100">{tx.id}</td>
          <td class="px-6 py-4 text-sm text-gray-900 dark:text-gray-100">{tx.url}</td>
          <td class="px-6 py-4 text-sm font-medium text-primary-600 dark:text-primary-400">{tx.method}</td>
          <td class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400">{tx.size}</td>
          <td class="px-6 py-4 text-sm text-gray-500 dark:text-gray-400">{tx.time}</td>
          <td class="px-6 py-4 text-right">
            <button class="text-sm text-primary-600 hover:text-primary-800 dark:text-primary-400 dark:hover:text-primary-300">View</button>
          </td>
        </tr>
      {:else}
        <tr>
          <td colspan="6" class="px-6 py-4 text-center text-sm text-gray-500 dark:text-gray-400">
            No transactions captured yet.
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>