<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import ProtocolDetail from './ProtocolDetail.svelte';

  let { transaction = null, onReplay = () => {} } = $props();

  let sessionDetail = $state<any>(null);
  let loadingDetail = $state(false);
  let detailError = $state<string | null>(null);
  let activeDetailTab = $state<'summary' | 'headers' | 'body' | 'timeline' | 'cookies' | 'params'>('summary');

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

  function formatSize(bytes: number | undefined): string {
    if (bytes === undefined || bytes === null) return '-';
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
</script>

<div class="h-full flex flex-col bg-white dark:bg-surface-800 border border-gray-200 dark:border-surface-700 rounded-lg overflow-hidden shadow-sm">
  {#if transaction}
    <!-- Detail header -->
    <div class="shrink-0 border-b border-gray-200 dark:border-surface-700 bg-gray-50 dark:bg-surface-900 px-4 py-3 flex items-center gap-4">
      <div class="flex items-center gap-3 flex-1 min-w-0">
        <span class="method-badge {transaction.method?.toLowerCase() === 'get' ? 'method-get' : transaction.method?.toLowerCase() === 'post' ? 'method-post' : transaction.method?.toLowerCase() === 'put' ? 'method-put' : transaction.method?.toLowerCase() === 'delete' ? 'method-delete' : transaction.method?.toLowerCase() === 'patch' ? 'method-patch' : ''}">
          {transaction.method ?? 'GET'}
        </span>
        <span class="flex-1 min-w-0 font-mono text-sm text-gray-900 dark:text-gray-100 truncate" title={transaction.url ?? ''}>
          {transaction.url ?? '-'}
        </span>
      </div>
      <div class="flex items-center gap-3 text-xs text-gray-500 dark:text-gray-400">
        <span class="flex items-center gap-1">
          <span class="w-2 h-2 rounded-full bg-green-500"></span>
          {transaction.status ?? '-'}
        </span>
        <span class="text-gray-400 dark:text-gray-600">|</span>
        <span>{formatSize(transaction.requestBodySize)}</span>
        <span class="text-gray-400 dark:text-gray-600">|</span>
        <span>{transaction.durationMs ?? '-'}ms</span>
      </div>
    </div>

    {#if loadingDetail}
      <div class="flex items-center justify-center py-8 text-gray-500 dark:text-gray-400 text-sm">
        加载详情中...
      </div>
    {:else if detailError}
      <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded mb-4">
        {detailError}
      </div>
    {/if}

    {#if isSpecialProtocol(sessionDetail)}
      <!-- WebSocket / gRPC / SSE specialized view -->
      <ProtocolDetail detail={sessionDetail} />
    {/if}

    <!-- Detail tabs -->
    {#if sessionDetail}
      <div class="shrink-0 flex items-center gap-1 px-4 py-2 border-b border-gray-200 dark:border-surface-700">
        {#each [
          { id: 'summary', label: '摘要', icon: '📋' },
          { id: 'headers', label: '请求/响应头', icon: '📄' },
          { id: 'body', label: '正文', icon: '📦' },
          { id: 'timeline', label: '时间线', icon: '⏱' },
          { id: 'cookies', label: 'Cookies', icon: '🍪' },
          { id: 'params', label: 'URL 参数', icon: '🔧' },
        ] as tab}
          <button
            onclick={() => (activeDetailTab = tab.id as 'summary' | 'headers' | 'body' | 'timeline' | 'cookies' | 'params')}
            class="detail-tab {activeDetailTab === tab.id ? 'active' : ''}"
          >
            <span>{tab.icon}</span>
            <span>{tab.label}</span>
          </button>
        {/each}
      </div>
    {/if}

    <!-- Detail content -->
    <div class="flex-1 overflow-y-auto p-4 text-sm">
      {#if activeDetailTab === 'summary' && sessionDetail}
        <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
          <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3">
            <span class="block text-xs text-gray-500 dark:text-gray-400 mb-1">连接</span>
            <p class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.connection ?? '-'}</p>
          </div>
          <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3">
            <span class="block text-xs text-gray-500 dark:text-gray-400 mb-1">协议</span>
            <p class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.protocol ?? 'HTTP/1.1'}</p>
          </div>
          <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3">
            <span class="block text-xs text-gray-500 dark:text-gray-400 mb-1">状态码</span>
            <p class="font-mono text-gray-900 dark:text-gray-100">{transaction.status ?? '-'}</p>
          </div>
          <div class="bg-gray-50 dark:bg-surface-700 rounded-lg p-3">
            <span class="block text-xs text-gray-500 dark:text-gray-400 mb-1">Content-Type</span>
            <p class="font-mono text-gray-900 dark:text-gray-100 truncate">{sessionDetail.content_type ?? '-'}</p>
          </div>
        </div>

        <div class="mt-4 bg-gray-50 dark:bg-surface-700 rounded-lg p-4">
          <h3 class="text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-2">连接详情</h3>
          <div class="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
            <div>
              <span class="block text-gray-500 dark:text-gray-400 mb-1">远程地址</span>
              <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.remote_addr ?? '-'}</span>
            </div>
            <div>
              <span class="block text-gray-500 dark:text-gray-400 mb-1">本地地址</span>
              <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.local_addr ?? '-'}</span>
            </div>
            <div>
              <span class="block text-gray-500 dark:text-gray-400 mb-1">TLS</span>
              <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.tls_version ?? '-'}</span>
            </div>
            <div>
              <span class="block text-gray-500 dark:text-gray-400 mb-1">总大小</span>
              <span class="font-mono text-gray-900 dark:text-gray-100">{formatSize(sessionDetail.total_size)}</span>
            </div>
          </div>
        </div>

        <!-- Replay / Rewrite Actions -->
        <div class="mt-4 pt-4 border-t dark:border-surface-700">
          <div class="flex gap-3">
            <button
              onclick={() => onReplay(transaction.id)}
              class="flex-1 px-4 py-2 bg-primary-600 hover:bg-primary-700 text-white rounded text-sm font-medium transition-colors"
            >
              🔁 重放请求
            </button>
            <button
              onclick={() => onReplay(transaction.id)}
              class="flex-1 px-4 py-2 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-50 dark:hover:bg-surface-700 text-sm font-medium"
            >
              ✏️ 重写
            </button>
          </div>
        </div>

      {:else if activeDetailTab === 'headers' && sessionDetail}
        <div class="space-y-4">
          <!-- Request Headers -->
          <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
            <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400 flex items-center justify-between">
              <span>请求头 (Request Headers)</span>
              <span class="text-gray-400 dark:text-gray-500">{sessionDetail.request?.headers?.length ?? 0} 个</span>
            </div>
            <div class="divide-y divide-gray-100 dark:divide-surface-700">
              {#if sessionDetail.request?.headers}
                {#each sessionDetail.request.headers as header}
                  <div class="flex flex-col md:flex-row py-2 px-4 hover:bg-gray-50 dark:hover:bg-surface-800 transition-colors">
                    <span class="font-mono text-blue-600 dark:text-blue-400 w-40 break-all text-xs">{header.name}</span>
                    <span class="font-mono text-gray-700 dark:text-gray-300 text-xs flex-1 ml-2">{header.value}</span>
                  </div>
                {/each}
              {:else}
                <p class="p-4 text-gray-500 dark:text-gray-400 text-sm">无请求头</p>
              {/if}
            </div>
          </div>

          <!-- Response Headers -->
          <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
            <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400 flex items-center justify-between">
              <span>响应头 (Response Headers)</span>
              <span class="text-gray-400 dark:text-gray-500">{sessionDetail.response?.headers?.length ?? 0} 个</span>
            </div>
            <div class="divide-y divide-gray-100 dark:divide-surface-700">
              {#if sessionDetail.response?.headers}
                {#each sessionDetail.response.headers as header}
                  <div class="flex flex-col md:flex-row py-2 px-4 hover:bg-gray-50 dark:hover:bg-surface-800 transition-colors">
                    <span class="font-mono text-green-600 dark:text-green-400 w-40 break-all text-xs">{header.name}</span>
                    <span class="font-mono text-gray-700 dark:text-gray-300 text-xs flex-1 ml-2">{header.value}</span>
                  </div>
                {/each}
              {:else}
                <p class="p-4 text-gray-500 dark:text-gray-400 text-sm">无响应头</p>
              {/if}
            </div>
          </div>
        </div>

      {:else if activeDetailTab === 'body' && sessionDetail}
        <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
          <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400 flex items-center justify-between">
            <span>正文内容 (Body)</span>
            <span class="text-gray-400 dark:text-gray-500">{formatSize(sessionDetail.body_size)}</span>
          </div>
          <div class="p-4 font-mono text-xs overflow-auto max-h-96 bg-gray-50 dark:bg-surface-900">
            {#if sessionDetail.body}
              <pre class="whitespace-pre-wrap break-words text-gray-900 dark:text-gray-100">{sessionDetail.body}</pre>
            {:else}
              <p class="text-gray-500 dark:text-gray-400">无正文内容</p>
            {/if}
          </div>
        </div>

      {:else if activeDetailTab === 'timeline' && sessionDetail}
        <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
          <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400">
            请求时间线 (Timeline)
          </div>
          <div class="p-4 space-y-3">
            {#if sessionDetail.timing}
              <div>
                <div class="flex justify-between text-xs mb-1">
                  <span class="text-gray-500 dark:text-gray-400">连接</span>
                  <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.timing.connecting ?? '-'}ms</span>
                </div>
                <div class="h-1.5 bg-gray-200 dark:bg-surface-600 rounded-full overflow-hidden">
                  <div class="h-full bg-blue-500" style="width: {(sessionDetail.timing.connecting ?? 0) / Math.max(sessionDetail.durationMs ?? 1, 1) * 100}%"></div>
                </div>
              </div>
              <div>
                <div class="flex justify-between text-xs mb-1">
                  <span class="text-gray-500 dark:text-gray-400">等待</span>
                  <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.timing.waiting ?? '-'}ms</span>
                </div>
                <div class="h-1.5 bg-gray-200 dark:bg-surface-600 rounded-full overflow-hidden">
                  <div class="h-full bg-yellow-500" style="width: {(sessionDetail.timing.waiting ?? 0) / Math.max(sessionDetail.durationMs ?? 1, 1) * 100}%"></div>
                </div>
              </div>
              <div>
                <div class="flex justify-between text-xs mb-1">
                  <span class="text-gray-500 dark:text-gray-400">发送</span>
                  <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.timing.sending ?? '-'}ms</span>
                </div>
                <div class="h-1.5 bg-gray-200 dark:bg-surface-600 rounded-full overflow-hidden">
                  <div class="h-full bg-green-500" style="width: {(sessionDetail.timing.sending ?? 0) / Math.max(sessionDetail.durationMs ?? 1, 1) * 100}%"></div>
                </div>
              </div>
              <div>
                <div class="flex justify-between text-xs mb-1">
                  <span class="text-gray-500 dark:text-gray-400">接收</span>
                  <span class="font-mono text-gray-900 dark:text-gray-100">{sessionDetail.timing.receiving ?? '-'}ms</span>
                </div>
                <div class="h-1.5 bg-gray-200 dark:bg-surface-600 rounded-full overflow-hidden">
                  <div class="h-full bg-purple-500" style="width: {(sessionDetail.timing.receiving ?? 0) / Math.max(sessionDetail.durationMs ?? 1, 1) * 100}%"></div>
                </div>
              </div>
              <div class="pt-3 border-t border-gray-200 dark:border-surface-700 mt-3">
                <div class="flex justify-between text-sm font-medium">
                  <span>总耗时</span>
                  <span class="font-mono text-primary-600 dark:text-primary-400">{sessionDetail.durationMs ?? '-'}ms</span>
                </div>
              </div>
            {:else}
              <p class="text-gray-500 dark:text-gray-400 text-sm py-8 text-center">无时间线数据</p>
            {/if}
          </div>
        </div>

      {:else if activeDetailTab === 'cookies' && sessionDetail}
        <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
          <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400">
            Cookies
          </div>
          <div class="p-4">
            {#if sessionDetail.cookies?.length}
              <div class="divide-y divide-gray-100 dark:divide-surface-700">
                {#each sessionDetail.cookies as cookie}
                  <div class="py-2 px-2 flex flex-col md:flex-row md:items-center">
                    <span class="font-mono text-blue-600 dark:text-blue-400 text-xs w-32 break-all">{cookie.name}</span>
                    <span class="font-mono text-gray-700 dark:text-gray-300 text-xs flex-1 ml-2 truncate">{cookie.value}</span>
                    <span class="text-gray-500 dark:text-gray-400 text-xs ml-2">Domain: {cookie.domain ?? '-'}</span>
                  </div>
                {/each}
              </div>
            {:else}
              <p class="text-gray-500 dark:text-gray-400 text-sm py-8 text-center">无 Cookies</p>
            {/if}
          </div>
        </div>

      {:else if activeDetailTab === 'params' && sessionDetail}
        <div class="rounded-lg border border-gray-200 dark:border-surface-700 overflow-hidden">
          <div class="bg-gray-50 dark:bg-surface-900 px-4 py-2 border-b border-gray-200 dark:border-surface-700 text-xs font-medium text-gray-500 dark:text-gray-400">
            URL 参数 (Query Parameters)
          </div>
          <div class="p-4">
            {#if sessionDetail.params?.length}
              <div class="divide-y divide-gray-100 dark:divide-surface-700">
                {#each sessionDetail.params as param}
                  <div class="py-2 px-2 flex flex-col md:flex-row md:items-center">
                    <span class="font-mono text-purple-600 dark:text-purple-400 text-xs w-32 break-all">{param.name}</span>
                    <span class="font-mono text-gray-700 dark:text-gray-300 text-xs flex-1 ml-2 truncate">{param.value}</span>
                  </div>
                {/each}
              </div>
            {:else}
              <p class="text-gray-500 dark:text-gray-400 text-sm py-8 text-center">无 URL 参数</p>
            {/if}
          </div>
        </div>

      {:else if !sessionDetail}
        <div class="flex items-center justify-center py-8 text-gray-500 dark:text-gray-400 text-sm">
          选择一条流量记录查看详情
        </div>
      {/if}
    </div>
  {:else}
    <div class="flex items-center justify-center h-full text-gray-500 dark:text-gray-400 text-sm">
      <div class="text-center">
        <div class="text-4xl mb-2 opacity-30">👁</div>
        <p>选择一条流量记录查看详情</p>
      </div>
    </div>
  {/if}
</div>
