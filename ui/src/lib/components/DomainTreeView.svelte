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
  let searchQuery = $state('');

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

  function isMatch(node: DomainNode | PathNode): boolean {
    if (!searchQuery.trim()) return true;
    const q = searchQuery.toLowerCase();
    const host = 'host' in node ? node.host : '';
    const path = 'path' in node ? node.path : '';
    return (host || path || '').toLowerCase().includes(q);
  }

  // Auto-load on mount
  if (typeof window !== 'undefined') {
    loadGroups();
  }

  // Filtered domains based on search
  let filteredDomains = $derived.by(() => {
    if (!searchQuery.trim()) return domains;
    return domains.filter(d => {
      if (isMatch(d)) return true;
      return d.children.some(c => isMatch(c));
    });
  });
</script>

<div class="h-full flex flex-col fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-indigo-500 dark:bg-indigo-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">域名 / 路径分组</h2>
    </div>
    <button
      onclick={loadGroups}
      disabled={loading}
      class="tb-btn text-xs"
    >
      {loading ? '⏳ 刷新中...' : '🔄 刷新'}
    </button>
  </div>

  <!-- Search -->
  <div class="panel-card-body px-3 pb-2">
    <div class="relative">
      <input
        bind:value={searchQuery}
        placeholder="搜索域名或路径..."
        class="w-full px-3 py-1.5 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
      />
      <span class="absolute left-2.5 top-1/2 -translate-y-1/2 text-gray-400">🔍</span>
    </div>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded mb-2 mx-2">
      {error}
    </div>
  {/if}

  <!-- Tree list -->
  <div class="flex-1 overflow-y-auto p-1">
    {#if filteredDomains.length === 0 && !loading}
      <div class="empty-state py-8">
        <div class="empty-state-icon">🌐</div>
        <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无分组数据</p>
        <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">开始捕获流量后，按主机和路径自动分组</p>
      </div>
    {:else}
      <div class="space-y-1">
        {#each filteredDomains as domain}
          <div class="border border-gray-100 dark:border-surface-600 rounded-xl overflow-hidden group fade-in">
            <!-- Host header -->
            <button
              onclick={() => toggleHost(domain.host)}
              class="flex items-center justify-between p-2.5 bg-gray-50 dark:bg-surface-700 hover:bg-gray-100 dark:hover:bg-surface-600 w-full"
              aria-expanded={isHostExpanded(domain.host)}
              aria-controls={`host-${domain.host}`}
              tabindex="0"
              onkeydown={(e) => { if (e.key === 'Enter' || e.key === ' ') toggleHost(domain.host); }}
            >
              <div class="flex items-center gap-2">
                <span
                  class="tree-chevron {isHostExpanded(domain.host) ? 'expanded' : ''}"
                  style="transform: rotate({isHostExpanded(domain.host) ? 90 : 0}deg)"
                >
                  ▼
                </span>
                <span class="w-2 h-2 rounded-full inline-block bg-indigo-500 dark:bg-indigo-400"></span>
                <span class="font-medium text-gray-900 dark:text-gray-100 truncate max-w-[55%]">
                  {domain.host}
                </span>
              </div>
              <div class="flex items-center gap-3 text-xs text-gray-500 dark:text-gray-400">
                <span class="font-medium text-gray-700 dark:text-gray-300">{domain.count} 请求</span>
                <span>{formatBytes(domain.total_bytes)}</span>
              </div>
            </button>

            <!-- Children (paths) -->
            {#if isHostExpanded(domain.host)}
              <div class="divide-y divide-gray-100 dark:divide-surface-600">
                {#each domain.children as child}
                  <div class="tree-node {isMatch(child) ? '' : 'opacity-40'}">
                    <div class="flex items-center gap-2 flex-1 min-w-0">
                      <span class="w-2 h-2 rounded-full inline-block bg-gray-300 dark:bg-surface-500"></span>
                      <span class="font-mono text-xs text-gray-700 dark:text-gray-300 truncate max-w-[55%]">
                        {child.path}
                      </span>
                    </div>
                    <div class="flex items-center gap-3 text-xs text-gray-500 dark:text-gray-400">
                      <span class="font-medium text-gray-600 dark:text-gray-400">{child.count}</span>
                      <span>{formatBytes(child.total_bytes)}</span>
                    </div>
                  </div>
                {:else}
                  <div class="p-2 text-xs text-gray-400 dark:text-gray-500 text-center">无子路径</div>
                {/each}
              </div>
            {/if}
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <!-- Footer -->
  <div class="p-2 border-t border-gray-100 dark:border-surface-700 bg-gray-50 dark:bg-surface-900 text-xs">
    {#if loading}<span class="text-blue-500 flex items-center gap-1">● 加载中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>
