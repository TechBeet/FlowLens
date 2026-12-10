<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import { listen, type UnlistenFn } from '@tauri-apps/api/event';
  import TrafficTable from './lib/components/TrafficTable.svelte';
  import DetailPanel from './lib/components/DetailPanel.svelte';
  import SettingsView from './lib/components/SettingsView.svelte';
  import SniDomainSelector from './lib/components/SniDomainSelector.svelte';
  import ErrorBanner from './lib/components/ErrorBanner.svelte';
  import ReplayComposer from './lib/components/ReplayComposer.svelte';
  import FilterRules from './lib/components/FilterRules.svelte';
  import ExportImport from './lib/components/ExportImport.svelte';
  import SearchBar from './lib/components/SearchBar.svelte';
  import StatsPanel from './lib/components/StatsPanel.svelte';
  import DomainTreeView from './lib/components/DomainTreeView.svelte';
  import BookmarksPanel from './lib/components/BookmarksPanel.svelte';
  import ConverterPanel from './lib/components/ConverterPanel.svelte';
  import FiddlerImport from './lib/components/FiddlerImport.svelte';
  import NpcapSetup from './lib/components/NpcapSetup.svelte';
  import * as eventStore from './lib/stores/eventStore.svelte';

  type Tab = 'traffic' | 'settings' | 'replay' | 'filters' | 'export' | 'stats' | 'domains' | 'bookmarks' | 'converter' | 'fiddler' | 'npcap';

  let tab = $state<Tab>('traffic');
  let isDark = $state(true);
  let error = $state<string | null>(null);
  let devices = $state<any[]>([]);
  let selectedDevice = $state<string | null>(null);
  let capturing = $state(false);
  let capturingStarting = $state(false);
  let selectedTransactionId = $state<number | null>(null);
  let replaySessionId = $state<number | null>(null);
  let transactions = $derived(eventStore.getRows());
  let unlistenBatch: UnlistenFn | null = null;
  let retryError = $state<string | null>(null);

  // Quick filters
  let quickFilterQuery = $state('');
  let selectedApp = $state('All Apps');
  let selectedType = $state('All Types');

  async function loadDevices() {
    try {
      const result = await invoke('list_devices');
      devices = result as any[];
      error = null;
      if (devices.length > 0 && selectedDevice === null) {
        selectedDevice = devices[0];
      }
    } catch (e) {
      error = `加载设备列表失败：${e}`;
    }
  }

  async function loadTransactions() {
    try {
      const result = await invoke('list_transactions');
      eventStore.setRows(result as any[]);
      error = null;
    } catch (e) {
      error = `加载流量记录失败：${e}`;
    }
  }

async function exitApp() {
  try {
    await invoke('exit_app');
  } catch (e) {
    console.error('退出失败：', e);
  }
}

// ─── Capture control ───────────────────────────────────────────────────────

async function toggleCapture() {
    if (capturing || capturingStarting) return;
    try {
      error = null;
      retryError = null;
      if (capturing) {
        await invoke('stop_capture');
        capturing = false;
      } else {
        capturingStarting = true;
        await invoke('start_capture');
        capturing = true;
        capturingStarting = false;
        await loadDevices();
        await loadTransactions();
      }
    } catch (e) {
      capturingStarting = false;
      // Tauri rejects with the serialized CaptureStartError struct when the
      // backend returns one; otherwise it's a plain string.
      let reason = '';
      let msg = String(e);
      if (e && typeof e === 'object' && 'reason' in e) {
        reason = String((e as any).reason);
        msg = String((e as any).message ?? e);
      }
      switch (reason) {
        case 'AdminRequired':
          retryError = `捕获控制失败：${msg}`;
          break;
        case 'DriverMissing':
          retryError = `${msg}\n未找到 WinDivert 驱动（WinDivert64.sys）。请在「设置」页点击「安装驱动」，或手动将其放入 System32\\drivers。`;
          break;
        case 'CaMissing':
          error = `${msg}\n请先在「设置」页生成并信任 FlowLens CA 证书。`;
          break;
        case 'MitmBind':
          error = `${msg}\n本地 MITM 监听端口可能被占用，请重试或在设置中更换端口。`;
          break;
        default:
          error = `捕获控制失败：${msg}\n请以管理员身份运行，并在「设置」中确认 CA 与 WinDivert 驱动状态。`;
      }
    }
  }

  async function retryCapture() {
    retryError = null;
    await toggleCapture();
  }

  async function clearLogs() {
    try {
      // Clear on the backend (memory + store), then drop frontend rows.
      await invoke('clear_events');
      eventStore.clearRows();
      error = null;
    } catch (e) {
      error = `清除日志失败：${e}`;
    }
  }

  // ADR 0010 §8.2 query_sessions binding: filter by process/host/protocol with
  // pagination, mapping SessionSummary rows onto the TrafficRow shape.
  async function querySessions() {
    try {
      const host = selectedApp !== 'All Apps' ? selectedApp : undefined;
      const limit = 200;
      const result = await invoke('query_sessions', {
        pid: null,
        host: host ?? null,
        protocol: selectedType !== 'All Types' ? selectedType : null,
        limit,
        offset: 0,
      }) as any;
      const rows = (result.sessions ?? []).map((s: any) => ({
        id: s.id,
        method: s.method ?? '',
        url: s.url ?? '',
        host: s.host ?? '',
        status: s.status_code ?? null,
        requestBodySize: s.bytes_sent ?? 0,
        responseBodySize: s.bytes_received ?? 0,
        durationMs: s.ended_at != null && s.started_at != null
          ? Math.max(0, Math.floor((s.ended_at - s.started_at) / 1000))
          : 0,
        processName: s.process_name ?? '',
        protocol: s.protocol ?? '',
        dstAddr: s.dst_addr ?? '',
        srcAddr: s.src_addr ?? '',
        encoding: s.encoding ?? '-',
        speed: s.speed ?? null,
        user: s.user ?? '',
      }));
      eventStore.setRows(rows);
      error = null;
    } catch (e) {
      error = `查询会话失败：${e}`;
    }
  }

  async function toggleTheme() {
    isDark = !isDark;
    document.documentElement.classList.toggle('dark', isDark);
    try {
      await invoke('set_theme', { theme: isDark ? 'dark' : 'light' });
    } catch (e) {
      console.error('Failed to persist theme:', e);
    }
  }

  onMount(async () => {
    const state = await invoke<{ error: string | null; theme: 'dark' | 'light' }>('get_ui_state');
    isDark = state.theme === 'dark';
    document.documentElement.classList.toggle('dark', isDark);
    await loadDevices();
    await loadTransactions();

    unlistenBatch = await listen<any[]>('traffic-event-batch', (event) => {
      eventStore.pushBatch(event.payload as any[]);
    });
  });

  onDestroy(() => {
    if (unlistenBatch) unlistenBatch();
  });
</script>

<div class="h-screen flex flex-col bg-surface-50 dark:bg-surface-900 text-gray-900 dark:text-gray-100 overflow-hidden">
  <!-- Ribbon Toolbar -->
  <header class="shrink-0 border-b border-gray-200 dark:border-surface-700 bg-white dark:bg-surface-800 shadow-sm z-20">
    <!-- Top bar -->
    <div class="flex items-center justify-between px-4 py-2 border-b border-gray-100 dark:border-surface-700">
      <div class="flex items-center gap-3">
        <div class="flex items-center gap-2">
          <div class="w-8 h-8 rounded-lg bg-gradient-to-br from-primary-500 to-primary-700 flex items-center justify-center shadow-md">
            <span class="text-white font-bold text-sm">FL</span>
          </div>
          <h1 class="text-lg font-bold text-gray-900 dark:text-gray-100 tracking-tight">FlowLens</h1>
          <span class="text-xs text-gray-400 dark:text-gray-500">HTTP/HTTPS Debugger</span>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <button onclick={toggleTheme} class="tb-btn">
          {isDark ? '☀️' : '🌙'} 主题
        </button>
        <button onclick={exitApp} class="tb-btn danger">
          ✕ 退出
        </button>
      </div>
    </div>

    <!-- Ribbon tabs -->
    <nav class="flex items-center px-2 gap-1 py-1.5 overflow-x-auto">
      {#each [
        { id: 'traffic', label: '流量', icon: '📊' },
        { id: 'settings', label: '设置', icon: '⚙️' },
        { id: 'replay', label: '重放/重写', icon: '🔁' },
        { id: 'filters', label: '过滤器', icon: '🔍' },
        { id: 'export', label: '导入/导出', icon: '📥' },
        { id: 'stats', label: '统计', icon: '📈' },
        { id: 'domains', label: '域名分组', icon: '🌐' },
        { id: 'bookmarks', label: '书签', icon: '⭐' },
        { id: 'converter', label: '转换器', icon: '🔄' },
        { id: 'fiddler', label: 'Fiddler 导入', icon: '📥' },
        { id: 'npcap', label: 'Npcap 安装', icon: '🛡️' },
      ] as item}
        <button
          onclick={() => (tab = item.id as Tab)}
          class="tb-btn {tab === item.id ? 'active' : ''}"
        >
          <span>{item.icon}</span>
          <span>{item.label}</span>
        </button>
      {/each}
    </nav>

    <!-- Quick actions bar -->
    <div class="flex items-center justify-between px-4 py-2 bg-gray-50 dark:bg-surface-900 border-t border-gray-100 dark:border-surface-700">
      <div class="flex items-center gap-2">
        <button
          onclick={toggleCapture}
          disabled={capturingStarting}
          class="tb-btn {capturing ? 'danger' : 'active'}"
        >
          {capturing ? '⏹ 停止捕获' : capturingStarting ? '⏳ 启动中...' : '▶ 开始捕获'}
        </button>
        <button onclick={clearLogs} class="tb-btn danger">
          🗑 清除日志
        </button>
        <div class="w-px h-6 bg-gray-200 dark:bg-surface-700 mx-1"></div>
        <SniDomainSelector
          domains={[]}
          selectedDomain={selectedDevice}
          onDomainChange={(d: string) => (selectedDevice = d)}
        />
        <div class="w-px h-6 bg-gray-200 dark:bg-surface-700 mx-1"></div>
        <select
          bind:value={selectedApp}
          onchange={querySessions}
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        >
          <option value="All Apps">所有应用</option>
          <option value="Chrome">Chrome</option>
          <option value="Firefox">Firefox</option>
          <option value="Edge">Edge</option>
          <option value="System">系统</option>
        </select>
        <select
          bind:value={selectedType}
          onchange={querySessions}
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        >
          <option value="All Types">所有类型</option>
          <option value="JSON">JSON</option>
          <option value="XML">XML</option>
          <option value="Web">Web</option>
          <option value="Text">Text</option>
          <option value="Binary">Binary</option>
          <option value="WS">WebSocket</option>
          <option value="SSE">SSE</option>
          <option value="gRPC">gRPC</option>
        </select>
        <div class="relative flex-1 max-w-md">
          <input
            bind:value={quickFilterQuery}
            placeholder="过滤请求... (URL, Host, Header)"
            class="w-full px-4 py-1.5 pl-9 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
          />
          <span class="absolute left-3 top-1/2 -translate-y-1/2 text-gray-400">🔍</span>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <span class="text-xs text-gray-500 dark:text-gray-400">
          {capturing ? '● 捕获中' : '○ 已停止'}
        </span>
        <span class="text-xs text-gray-400">|</span>
        <span class="text-xs text-gray-500 dark:text-gray-400">
          共 {transactions.length} 条记录
        </span>
      </div>
    </div>
  </header>

  <!-- Error banner -->
  <ErrorBanner message={retryError} onRetry={retryCapture} retryLabel="以管理员身份重试" />
  <ErrorBanner message={error} />

  <!-- Main content area -->
  <main class="flex-1 flex overflow-hidden">
    {#if tab === 'traffic'}
      <!-- Traffic view: Grid + Details -->
      <div class="flex-1 flex flex-col overflow-hidden">
        <!-- Traffic table -->
        <div class="flex-1 overflow-hidden p-2">
          <TrafficTable
            transactions={transactions}
            onSelect={(id: number) => { selectedTransactionId = id; }}
            onReplay={(id: number) => { replaySessionId = id; tab = 'replay'; }}
          />
        </div>

        <!-- Details panel (bottom) -->
        <div class="h-72 shrink-0 border-t border-gray-200 dark:border-surface-700 bg-white dark:bg-surface-800 overflow-hidden">
          <DetailPanel
            transaction={transactions.find((t: any) => t.id === selectedTransactionId)}
            onReplay={(id: number) => { replaySessionId = id; tab = 'replay'; }}
          />
        </div>
      </div>

      <!-- Right sidebar (Domain tree / Bookmarks quick access) -->
      <aside class="w-64 shrink-0 border-l border-gray-200 dark:border-surface-700 bg-white dark:bg-surface-800 overflow-y-auto hidden lg:block">
        <div class="p-3 border-b border-gray-100 dark:border-surface-700">
          <h3 class="text-sm font-semibold text-gray-700 dark:text-gray-300">快速导航</h3>
        </div>
        <div class="p-2 space-y-1">
          <button onclick={() => (tab = 'domains')} class="w-full text-left px-3 py-2 text-sm rounded hover:bg-gray-100 dark:hover:bg-surface-700 transition-colors">
            🌐 域名分组
          </button>
          <button onclick={() => (tab = 'bookmarks')} class="w-full text-left px-3 py-2 text-sm rounded hover:bg-gray-100 dark:hover:bg-surface-700 transition-colors">
            ⭐ 书签
          </button>
          <button onclick={() => (tab = 'stats')} class="w-full text-left px-3 py-2 text-sm rounded hover:bg-gray-100 dark:hover:bg-surface-700 transition-colors">
            📈 统计图表
          </button>
          <button onclick={() => (tab = 'export')} class="w-full text-left px-3 py-2 text-sm rounded hover:bg-gray-100 dark:hover:bg-surface-700 transition-colors">
            🔍 高级搜索
          </button>
        </div>
      </aside>
    {:else if tab === 'replay'}
      <ReplayComposer transactionId={replaySessionId ?? 0} />
    {:else if tab === 'filters'}
      <FilterRules />
    {:else if tab === 'export'}
      <div class="flex-1 grid grid-cols-1 lg:grid-cols-2 gap-4 p-4 overflow-auto">
        <SearchBar onSelect={(id: number) => { selectedTransactionId = id; tab = 'traffic'; }} />
        <ExportImport />
      </div>
    {:else if tab === 'stats'}
      <StatsPanel />
    {:else if tab === 'domains'}
      <DomainTreeView />
    {:else if tab === 'bookmarks'}
      <BookmarksPanel />
    {:else if tab === 'converter'}
      <ConverterPanel sessionData={transactions.find((t: any) => t.id === selectedTransactionId)} />
    {:else if tab === 'fiddler'}
      <FiddlerImport />
    {:else if tab === 'npcap'}
      <NpcapSetup />
    {:else if tab === 'settings'}
      <SettingsView />
    {/if}
  </main>

  <!-- Bottom status bar -->
  <footer class="shrink-0 border-t border-gray-200 dark:border-surface-700 bg-white dark:bg-surface-800 px-4 py-1.5 text-xs flex items-center justify-between">
    <div class="flex items-center gap-4">
      <span class="text-gray-500 dark:text-gray-400">
        {#if error}<span class="text-red-500">⚠ {error}</span>
        {:else if capturing}<span class="text-green-500">● 捕获中</span>
        {:else}<span class="text-gray-500">○ 已停止</span>{/if}
      </span>
      <span class="text-gray-300 dark:text-surface-600">|</span>
      <span class="text-gray-500 dark:text-gray-400">FlowLens v0.1.0</span>
    </div>
    <div class="flex items-center gap-4 text-gray-400 dark:text-gray-500">
      <span>HTTP/1.1 · HTTP/2 · WebSocket · SSE · gRPC</span>
    </div>
  </footer>
</div>
