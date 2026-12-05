<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import ProtocolDetail from './ProtocolDetail.svelte';

  let { transaction = null, onReplay = () => {} } = $props();

  let sessionDetail = $state<any>(null);
  let loadingDetail = $state(false);
  let detailError = $state<string | null>(null);

  async function loadDetail(id: number) {
    loadingDetail = true;
    detailError = null;
    try {
      sessionDetail = await invoke('get_session_detail', { id }) as any;
    } catch (e) {
      detailError = `加载详情失败：${e}`;
      sessionDetail = null;
    } finally {
      loadingDetail = false;
    }
  }

  // Reload detail whenever the selected transaction changes.
  $effect(() => {
    if (transaction?.id != null) {
      loadDetail(transaction.id);
    } else {
      sessionDetail = null;
    }
  });

  function isSpecialProtocol(detail: any): boolean {
    return !!detail && ['websocket', 'grpc', 'sse'].includes(detail.protocol);
  }
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 p-6 bg-white dark:bg-surface-800">
  {#if transaction}
    <div class="flex justify-between items-center mb-4">
      <h3 class="text-lg font-semibold">请求详情</h3>
      <button class="text-sm text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200">← 返回列表</button>
    </div>

    {#if loadingDetail}
      <p class="text-center text-gray-500 dark:text-gray-400 py-4">加载详情中...</p>
    {:else if detailError}
      <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded mb-4">
        {detailError}
      </div>
    {/if}

    {#if isSpecialProtocol(sessionDetail)}
      <!-- WebSocket / gRPC / SSE specialized view -->
      <ProtocolDetail detail={sessionDetail} />
    {/if}

    <div class="space-y-4 text-sm" class:mt-4={isSpecialProtocol(sessionDetail)}>
      <div>
        <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">URL</span>
        <p class="font-mono text-gray-900 dark:text-gray-100 break-all">{transaction.url ?? '-'}</p>
      </div>
      <div class="grid grid-cols-2 gap-4">
        <div>
          <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">方法</span>
          <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.method ?? '-'}</p>
        </div>
        <div>
          <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">大小</span>
          <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.requestBodySize ?? transaction.size ?? '-'} bytes</p>
        </div>
      </div>
      <div>
        <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">状态</span>
        <p class="font-mono text-gray-900 dark:text-gray-100">
          {transaction.status !== undefined && transaction.status !== null ? transaction.status : '-'}
        </p>
      </div>
      <div>
        <span class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">耗时</span>
        <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.durationMs ?? transaction.time ?? '-'}ms</p>
      </div>

      <!-- Replay / Rewrite Actions -->
      <div class="pt-4 border-t dark:border-surface-700">
        <div class="flex gap-3">
          <button
            onclick={() => onReplay(transaction.id)}
            class="flex-1 px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700 text-sm font-medium"
          >
            重放请求
          </button>
          <button
            onclick={() => onReplay(transaction.id)}
            class="flex-1 px-4 py-2 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-50 dark:hover:bg-surface-700 text-sm font-medium"
          >
            重写
          </button>
        </div>
      </div>
    </div>
  {:else}
    <p class="text-center text-gray-500 dark:text-gray-400 py-8">选择一条流量记录查看详情</p>
  {/if}
</div>