<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';

  type DomainNode = {
    host: string;
    count: number;
    bytes_sent: number;
    bytes_received: number;
    total_bytes: number;
    children: PathNode[];
    expanded: boolean;
  };

  type PathNode = {
    path: string;
    count: number;
    bytes_sent: number;
    bytes_received: number;
    total_bytes: number;
  };

  let domains = $state<DomainNode[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let expandedHosts = $state<Set<string>>(new Set());

  async function loadGroups() {
    loading = true;
    error = null;
    try {
      const result = await invoke('group_transactions_by_domain') as any;
      const hosts = result.hosts || [];
      domains = hosts.map((h: any) => ({
        host: h.host,
        count: h.count ?? 0,
        bytes_sent: h.bytes_sent ?? 0,
        bytes_received: h.bytes_received ?? 0,
        total_bytes: h.total_bytes ?? 0,
        children: (h.children || []).map((c: any) => ({
          path: c.path,
          count: c.count ?? 0,
          bytes_sent: c.bytes_sent ?? 0,
          bytes_received: c.bytes_received ?? 0,
          total_bytes: c.total_bytes ?? 0,
        })),
        expanded: false,
      }));
    } catch (e) {
      error = `分组加载失败：${e}`;
    } finally {
      loading = false;
    }
  }

  function formatBytes(b: number): string {
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(1)} MB`;
    return `${(b / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }

  function toggleHost(host: string) {
    if (expandedHosts.has(host)) {
      expandedHosts.delete(host);
    } else {
      expandedHosts.add(host);
    }
  }

  function isHostExpanded(host: string): boolean {
    return expandedHosts.has(host);
  }

  // Auto-load on mount
  if (typeof window !== 'undefined') {
    loadGroups();
  }
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 h-full flex flex-col">
  <div class="p-4 border-b dark:border-surface-700 flex justify-between items-center">
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">域名 / 路径分组</h2>
    <button
      onclick={loadGroups}
      disabled={loading}
      class="text-xs px-2 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700 text-gray-700 dark:text-gray-300 disabled:opacity-50"
    >
      {loading ? '刷新中...' : '刷新'}
    </button>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded m-2">
      {error}
    </div>
  {/if}

  <div class="flex-1 overflow-auto p-4">
    {#if domains.length === 0 && !loading}
      <div class="text-center py-12 text-gray-500 dark:text-gray-400">
        <p>暂无分组数据</p>
        <p class="text-sm mt-1">开始捕获流量后，按主机和路径自动分组</p>
      </div>
    {:else}
      <div class="space-y-1">
        {#each domains as domain}
          <div class="border border-gray-100 dark:border-surface-600 rounded-lg overflow-hidden group">
            <!-- Host header -->
            <div
              class="flex items-center justify-between p-3 bg-gray-50 dark:bg-surface-700 cursor-pointer hover:bg-gray-100 dark:hover:bg-surface-600"
              onclick={() => toggleHost(domain.host)}
            >
              <div class="flex items-center gap-2">
                <span
                  class="w-4 h-4 rounded-full inline-block transition-transform"
                  class:rotate-90={isHostExpanded(domain.host)}
                  style="transform: {isHostExpanded(domain.host) ? 'rotate(90deg)' : 'rotate(0deg)'}"
                >
                  ▼
                </span>
                <span class="w-2 h-2 rounded-full inline-block bg-indigo-500 dark:bg-indigo-400"></span>
                <span class="font-medium text-gray-900 dark:text-gray-100 truncate max-w-[60%]">
                  {domain.host}
                </span>
              </div>
              <div class="flex items-center gap-3 text-xs text-gray-500 dark:text-gray-400">
                <span>{domain.count} 请求</span>
                <span>{formatBytes(domain.total_bytes)}</span>
              </div>
            </div>

            <!-- Children (paths) -->
            {#if isHostExpanded(domain.host)}
              <div class="divide-y divide-gray-100 dark:divide-surface-600">
                {#each domain.children as child}
                  <div class="p-3 hover:bg-gray-50 dark:hover:bg-surface-600/50">
                    <div class="flex justify-between items-center">
                      <div class="flex items-center gap-2">
                        <span class="w-2 h-2 rounded-full inline-block bg-gray-300 dark:bg-surface-500"></span>
                        <span class="font-mono text-xs text-gray-700 dark:text-gray-300 truncate max-w-[50%]">
                          {child.path}
                        </span>
                      </div>
                      <div class="flex items-center gap-3 text-xs text-gray-500 dark:text-gray-400">
                        <span>{child.count}</span>
                        <span>{formatBytes(child.total_bytes)}</span>
                      </div>
                    </div>
                  </div>
                {:else}
                  <div class="p-3 text-xs text-gray-400 dark:text-gray-500 text-center">无子路径</div>
                {/each}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <div class="p-3 border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-700 text-xs">
    {#if loading}<span class="text-blue-500">● 加载中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>

<style>
  /* Hide the default triangle character, we use CSS transform instead */
  span[style*="transform"] {
    display: inline-block;
  }
</style>
