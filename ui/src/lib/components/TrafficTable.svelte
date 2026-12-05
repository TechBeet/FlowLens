<script lang="ts">
  let { transactions = [], onSelect = () => {}, onReplay = () => {} } = $props();
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
  <table class="min-w-full divide-y dark:divide-surface-700">
    <thead class="bg-surface-100 dark:bg-surface-800">
      <tr>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">ID</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">URL</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">方法</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">状态</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">请求体</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">响应体</th>
        <th class="px-4 py-3 text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">耗时</th>
        <th class="px-4 py-3 text-right text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">操作</th>
      </tr>
    </thead>
    <tbody class="bg-white dark:bg-surface-900 divide-y dark:divide-surface-700">
      {#each transactions as tx}
        <tr onclick={() => onSelect(tx.id)} class="cursor-pointer hover:bg-gray-50 dark:hover:bg-surface-800 transition-colors">
          <td class="px-4 py-3 whitespace-nowrap text-sm text-gray-900 dark:text-gray-100">{tx.id}</td>
          <td class="px-4 py-3 text-sm text-gray-900 dark:text-gray-100 truncate max-w-xs">{tx.url ?? '-'}</td>
          <td class="px-4 py-3 text-sm font-medium text-primary-600 dark:text-primary-400">{tx.method ?? '-'}</td>
          <td class="px-4 py-3 text-sm font-medium" class:text-green-600={tx.status === 200} class:text-red-500={tx.status && tx.status >= 400}>
            {tx.status ?? '-'}
          </td>
          <td class="px-4 py-3 text-sm text-gray-500 dark:text-gray-400">{tx.requestBodySize ?? 0}</td>
          <td class="px-4 py-3 text-sm text-gray-500 dark:text-gray-400">{tx.responseBodySize ?? 0}</td>
          <td class="px-4 py-3 text-sm text-gray-500 dark:text-gray-400">{tx.durationMs ?? '-'}ms</td>
          <td class="px-4 py-3 text-right">
            <div class="flex justify-end gap-1">
              <button
                onclick={(e) => { e.stopPropagation(); onReplay(tx.id); }}
                class="text-sm text-primary-600 hover:text-primary-800 dark:text-primary-400 dark:hover:text-primary-300"
                title="重放"
              >
                重放
              </button>
            </div>
          </td>
        </tr>
      {:else}
        <tr>
          <td colspan="8" class="px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-400">
            暂无流量记录。点击"开始捕获"后流量将出现在此。
          </td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>