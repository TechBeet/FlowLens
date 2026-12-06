<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';

  type DistItem = [string, number];
  type TimePoint = [string, number, number];

  let stats = $state<{
    total_sessions: number;
    total_bytes_sent: number;
    total_bytes_received: number;
    protocol_distribution: DistItem[];
    method_distribution: DistItem[];
    status_distribution: DistItem[];
    top_hosts: DistItem[];
    bytes_over_time: TimePoint[];
  } | null>(null);
  let error = $state<string | null>(null);
  let autoRefresh = $state(false);
  let interval: ReturnType<typeof setInterval> | null = null;

  async function loadStats() {
    try {
      stats = await invoke('get_traffic_stats') as any;
      error = null;
    } catch (e) {
      error = `统计加载失败：${e}`;
    }
  }

  function toggleAutoRefresh() {
    autoRefresh = !autoRefresh;
    if (autoRefresh) {
      interval = setInterval(loadStats, 5000);
    } else if (interval) {
      clearInterval(interval);
      interval = null;
    }
  }

  onMount(() => {
    loadStats();
    toggleAutoRefresh();
  });

  // ── Donut chart helper ────────────────────────────────────────────────
  const COLORS = ['#0fa8ff', '#22c55e', '#f59e0b', '#ef4444', '#3b82f6', '#8b5cf6', '#ec4899', '#14b8a6'];

  function donutSegments(data: DistItem[]) {
    const total = data.reduce((s, [, v]) => s + v, 0) || 1;
    let angle = 0;
    return data.map(([, value], i) => {
      const sweep = (value / total) * 360;
      const seg = { start: angle, end: angle + sweep, color: COLORS[i % COLORS.length] };
      angle += sweep;
      return seg;
    });
  }

  function arcPath(cx: number, cy: number, r: number, startDeg: number, endDeg: number) {
    const rad = (d: number) => (d - 90) * Math.PI / 180;
    const largeArc = endDeg - startDeg > 180 ? 1 : 0;
    const x1 = cx + r * Math.cos(rad(startDeg));
    const y1 = cy + r * Math.sin(rad(startDeg));
    const x2 = cx + r * Math.cos(rad(endDeg));
    const y2 = cy + r * Math.sin(rad(endDeg));
    return `M ${cx} ${cy} L ${x1} ${y1} A ${r} ${r} 0 ${largeArc} 1 ${x2} ${y2} Z`;
  }

  // ── Bar chart helper ──────────────────────────────────────────────────
  function barWidths(data: DistItem[]) {
    const max = Math.max(...data.map(([, v]) => v), 1);
    return data.map(([label, value]) => ({
      label,
      value,
      pct: (value / max) * 100,
    }));
  }

  function formatBytes(b: number): string {
    if (b < 1024) return `${b} B`;
    if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
    if (b < 1024 * 1024 * 1024) return `${(b / 1024 / 1024).toFixed(1)} MB`;
    return `${(b / 1024 / 1024 / 1024).toFixed(2)} GB`;
  }

  // Status color mapping for bars
  function statusColor(label: string): string {
    const n = parseInt(label);
    if (n >= 200 && n < 300) return '#22c55e';
    if (n >= 300 && n < 400) return '#f59e0b';
    if (n >= 400 && n < 500) return '#ef4444';
    if (n >= 500) return '#f97316';
    return '#0fa8ff';
  }

  // Method color mapping
  function methodColor(label: string): string {
    const m = label.toLowerCase();
    if (m === 'get') return '#22c55e';
    if (m === 'post') return '#f59e0b';
    if (m === 'put') return '#3b82f6';
    if (m === 'delete') return '#ef4444';
    if (m === 'patch') return '#a855f7';
    return '#6b7280';
  }
</script>

<div class="space-y-4 p-4 fade-in">
  {#if error}
    <div class="panel-card p-4">
      <div class="flex items-center gap-3 mb-2">
        <span class="w-2 h-2 rounded-full bg-red-500"></span>
        <span class="text-sm font-medium text-red-700 dark:text-red-400">统计错误</span>
      </div>
      <p class="text-sm text-red-600 dark:text-red-300">{error}</p>
    </div>
  {/if}

  {#if stats}
    <!-- Summary cards - rich color palette -->
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
      <div class="stat-card blue">
        <div class="flex items-start justify-between">
          <div>
            <p class="text-xs text-gray-500 dark:text-gray-400 font-medium uppercase tracking-wider">总会话数</p>
            <p class="text-2xl font-bold text-gray-900 dark:text-gray-100 mt-1">{stats.total_sessions}</p>
          </div>
          <div class="w-8 h-8 rounded-lg bg-blue-100 dark:bg-blue-900/20 flex items-center justify-center">
            <span class="text-blue-600 dark:text-blue-400 text-xs font-bold">📊</span>
          </div>
        </div>
      </div>
      <div class="stat-card green">
        <div class="flex items-start justify-between">
          <div>
            <p class="text-xs text-gray-500 dark:text-gray-400 font-medium uppercase tracking-wider">发送数据</p>
            <p class="text-2xl font-bold text-gray-900 dark:text-gray-100 mt-1">{formatBytes(stats.total_bytes_sent)}</p>
          </div>
          <div class="w-8 h-8 rounded-lg bg-emerald-100 dark:bg-emerald-900/20 flex items-center justify-center">
            <span class="text-emerald-600 dark:text-emerald-400 text-xs font-bold">📤</span>
          </div>
        </div>
      </div>
      <div class="stat-card purple">
        <div class="flex items-start justify-between">
          <div>
            <p class="text-xs text-gray-500 dark:text-gray-400 font-medium uppercase tracking-wider">接收数据</p>
            <p class="text-2xl font-bold text-gray-900 dark:text-gray-100 mt-1">{formatBytes(stats.total_bytes_received)}</p>
          </div>
          <div class="w-8 h-8 rounded-lg bg-purple-100 dark:bg-purple-900/20 flex items-center justify-center">
            <span class="text-purple-600 dark:text-purple-400 text-xs font-bold">📥</span>
          </div>
        </div>
      </div>
      <div class="stat-card amber">
        <div class="flex items-start justify-between">
          <div>
            <p class="text-xs text-gray-500 dark:text-gray-400 font-medium uppercase tracking-wider">总流量</p>
            <p class="text-2xl font-bold text-gray-900 dark:text-gray-100 mt-1">{formatBytes(stats.total_bytes_sent + stats.total_bytes_received)}</p>
          </div>
          <div class="w-8 h-8 rounded-lg bg-amber-100 dark:bg-amber-900/20 flex items-center justify-center">
            <span class="text-amber-600 dark:text-amber-400 text-xs font-bold">⚡</span>
          </div>
        </div>
      </div>
    </div>

    <!-- Protocol distribution (donut) -->
    {#if stats.protocol_distribution.length > 0}
      <div class="panel-card">
        <div class="panel-card-header">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-blue-500"></span>
            协议分布
          </h3>
        </div>
        <div class="panel-card-body">
          <div class="flex items-center gap-4 py-4">
            <svg viewBox="0 0 100 100" class="w-32 h-32 flex-shrink-0">
              {#each donutSegments(stats.protocol_distribution) as seg}
                <path d={arcPath(50, 50, 40, seg.start, seg.end)} fill={seg.color} />
              {/each}
              <circle cx="50" cy="50" r="25" class="fill-white dark:fill-surface-800" />
            </svg>
            <div class="flex flex-col gap-1.5 flex-1">
              {#each stats.protocol_distribution as [label, count]}
                <div class="flex items-center justify-between text-xs">
                  <span class="flex items-center gap-2">
                    <span class="w-2 h-2 rounded-full inline-block" style="background-color: {COLORS[loop.index % COLORS.length]}" />
                    <span class="text-gray-700 dark:text-gray-300 truncate max-w-[70%]">{label}</span>
                  </span>
                  <span class="font-mono text-sm text-gray-500 dark:text-gray-400">{count}</span>
                </div>
              {/each}
            </div>
          </div>
        </div>
      </div>
    {/if}

    <!-- Method distribution (horizontal bars) -->
    {#if stats.method_distribution.length > 0}
      <div class="panel-card">
        <div class="panel-card-header">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-amber-500"></span>
            HTTP 方法分布
          </h3>
        </div>
        <div class="panel-card-body">
          <div class="space-y-2.5">
            {#each barWidths(stats.method_distribution) as b}
              <div>
                <div class="flex justify-between text-xs mb-0.5">
                  <span class="font-medium text-gray-700 dark:text-gray-300 capitalize">{b.label}</span>
                  <span class="text-gray-500 font-mono">{b.value}</span>
                </div>
                <div class="progress-bar">
                  <div class="progress-bar-fill bg-gradient-to-r from-amber-400 to-amber-600" style="width: {b.pct}%" />
                </div>
              </div>
            {/each}
          </div>
        </div>
      </div>
    {/if}

    <!-- Status distribution (horizontal bars) -->
    {#if stats.status_distribution.length > 0}
      <div class="panel-card">
        <div class="panel-card-header">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-red-500"></span>
            HTTP 状态码分布
          </h3>
        </div>
        <div class="panel-card-body">
          <div class="space-y-2.5">
            {#each barWidths(stats.status_distribution) as b}
              <div>
                <div class="flex justify-between text-xs mb-0.5">
                  <span class="font-medium text-gray-700 dark:text-gray-300">{b.label}</span>
                  <span class="text-gray-500 font-mono">{b.value}</span>
                </div>
                <div class="progress-bar">
                  <div class="progress-bar-fill" style="width: {b.pct}%; background-color: {statusColor(b.label)};" />
                </div>
              </div>
            {/each}
          </div>
        </div>
      </div>
    {/if}

    <!-- Top hosts (horizontal bars) -->
    {#if stats.top_hosts.length > 0}
      <div class="panel-card">
        <div class="panel-card-header">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-purple-500"></span>
            Top 10 主机
          </h3>
        </div>
        <div class="panel-card-body">
          <div class="space-y-2.5">
            {#each barWidths(stats.top_hosts) as b}
              <div>
                <div class="flex justify-between text-xs mb-0.5">
                  <span class="font-medium text-gray-700 dark:text-gray-300 truncate max-w-[70%]">{b.label}</span>
                  <span class="text-gray-500 font-mono">{b.value}</span>
                </div>
                <div class="progress-bar">
                  <div class="progress-bar-fill bg-gradient-to-r from-purple-400 to-pink-500" style="width: {b.pct}%" />
                </div>
              </div>
            {/each}
          </div>
        </div>
      </div>
    {/if}

    <!-- Bytes over time (area chart) -->
    {#if stats.bytes_over_time.length > 0}
      {@const maxBytes = Math.max(...stats.bytes_over_time.map(([, s, r]) => s + r), 1)}
      <div class="panel-card">
        <div class="panel-card-header">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-indigo-500"></span>
            流量随时间变化（5 秒粒度）
          </h3>
        </div>
        <div class="panel-card-body p-0">
          <svg viewBox="0 0 400 140" class="w-full h-40">
            <!-- gridlines -->
            <line x1="0" y1="35" x2="400" y2="35" class="stroke-gray-100 dark:stroke-surface-600" stroke-width="1" />
            <line x1="0" y1="70" x2="400" y2="70" class="stroke-gray-100 dark:stroke-surface-600" stroke-width="1" />
            <line x1="0" y1="105" x2="400" y2="105" class="stroke-gray-100 dark:stroke-surface-600" stroke-width="1" />
            <!-- sent area (green) -->
            {#if stats.bytes_over_time.length > 1}
              <path
                d={(() => {
                  const n = stats.bytes_over_time.length;
                  const pts = stats.bytes_over_time.map(([, s], i) => `${(i / (n - 1)) * 400},${130 - (s / maxBytes) * 120}`);
                  return `M ${pts.join(' L ')} L 400,130 L 0,130 Z`;
                })()}
                class="fill-emerald-500/15"
              />
              <!-- received area (blue) -->
              <path
                d={(() => {
                  const n = stats.bytes_over_time.length;
                  const pts = stats.bytes_over_time.map(([, , r], i) => `${(i / (n - 1)) * 400},${130 - (r / maxBytes) * 120}`);
                  return `M ${pts.join(' L ')} L 400,130 L 0,130 Z`;
                })()}
                class="fill-blue-500/15"
              />
            {/if}
            <!-- sent line -->
            <polyline
              points={stats.bytes_over_time.map(([, s], i) => `${(i / Math.max(stats.bytes_over_time.length - 1, 1)) * 400},${130 - (s / maxBytes) * 120}`).join(' ')}
              class="fill-none stroke-emerald-500"
              stroke-width="2"
            />
            <!-- received line -->
            <polyline
              points={stats.bytes_over_time.map(([, , r], i) => `${(i / Math.max(stats.bytes_over_time.length - 1, 1)) * 400},${130 - (r / maxBytes) * 120}`).join(' ')}
              class="fill-none stroke-blue-500"
              stroke-width="2"
            />
          </svg>
          <div class="flex items-center gap-4 text-xs mt-3 px-4">
            <span class="flex items-center gap-1">
              <span class="w-3 h-1 bg-emerald-500 rounded inline-block" /> 发送
            </span>
            <span class="flex items-center gap-1">
              <span class="w-3 h-1 bg-blue-500 rounded inline-block" /> 接收
            </span>
            <span class="w-px h-3 bg-gray-300 dark:bg-surface-600 mx-2"></span>
            <span class="text-gray-500 dark:text-gray-400">峰值: {formatBytes(maxBytes)}</span>
          </div>
        </div>
      </div>
    {/if}

    {#if stats.total_sessions === 0}
      <div class="empty-state">
        <div class="empty-state-icon">📈</div>
        <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无统计数据</p>
        <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">开始捕获后将显示实时统计</p>
      </div>
    {/if}

  {:else}
    <div class="empty-state">
      <div class="empty-state-icon">📊</div>
      <p class="text-sm font-medium text-gray-600 dark:text-gray-300">正在加载统计数据...</p>
    </div>
  {/if}

  <div class="flex items-center justify-between px-4 py-2 text-xs">
    <span class="text-gray-500 dark:text-gray-400 flex items-center gap-1">
      <span class={autoRefresh ? 'pulse-dot text-green-500' : 'text-gray-400'} />
      {autoRefresh ? '自动刷新中 (5s)' : '手动刷新'}
    </span>
    <button onclick={toggleAutoRefresh} class="tb-btn text-xs">
      {autoRefresh ? '⏸ 停止' : '▶ 开启'}
    </button>
  </div>
</div>
