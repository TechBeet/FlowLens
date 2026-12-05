<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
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

  type Tab = 'traffic' | 'settings' | 'replay' | 'filters' | 'export' | 'stats';

  let tab = $state<Tab>('traffic');
  let isDark = $state(true);
  let error = $state<string | null>(null);
  let devices = $state<any[]>([]);
  let selectedDevice = $state<string | null>(null);
  let capturing = $state(false);
  let transactions = $state<any[]>([]);
  let selectedTransactionId = $state<number | null>(null);
  let replaySessionId = $state<number | null>(null);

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
      transactions = result as any[];
      error = null;
    } catch (e) {
      error = `加载流量记录失败：${e}`;
    }
  }

  async function toggleCapture() {
    try {
      error = null;
      if (capturing) {
        await invoke('stop_capture');
        capturing = false;
      } else {
        await invoke('start_capture');
        capturing = true;
        await loadDevices();
        await loadTransactions();
      }
    } catch (e) {
      error = `捕获控制失败：${e}`;
    }
  }

  async function toggleTheme() {
    isDark = !isDark;
    try {
      await invoke('set_theme', { theme: isDark ? 'dark' : 'light' });
    } catch (e) {
      console.error('Failed to persist theme:', e);
    }
  }

  async function handleReplay(id: number) {
    replaySessionId = id;
    tab = 'replay';
  }

  onMount(async () => {
    const state = await invoke<{ error: string | null; theme: 'dark' | 'light' }>('get_ui_state');
    isDark = state.theme === 'dark';
    await loadDevices();
    await loadTransactions();
  });
</script>

<div class:dark={isDark} class="min-h-screen bg-surface-50 dark:bg-surface-900 text-gray-900 dark:text-gray-100">
  <!-- Toolbar -->
  <header class="border-b dark:border-surface-700 bg-surface-100 dark:bg-surface-800">
    <div class="max-w-7xl mx-auto px-4 py-3 flex justify-between items-center">
      <div class="flex items-center gap-4">
        <h1 class="text-xl font-bold text-primary-500">FlowLens</h1>
        <nav class="flex gap-1">
          <button
            onclick={() => (tab = 'traffic')}
            class="px-3 py-1.5 rounded-md {tab === 'traffic'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            流量
          </button>
          <button
            onclick={() => (tab = 'replay')}
            class="px-3 py-1.5 rounded-md {tab === 'replay'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            重放/重写
          </button>
          <button
            onclick={() => (tab = 'filters')}
            class="px-3 py-1.5 rounded-md {tab === 'filters'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            过滤器
          </button>
          <button
            onclick={() => (tab = 'export')}
            class="px-3 py-1.5 rounded-md {tab === 'export'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            导入/导出
          </button>
          <button
            onclick={() => (tab = 'stats')}
            class="px-3 py-1.5 rounded-md {tab === 'stats'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            统计
          </button>
          <button
            onclick={() => (tab = 'settings')}
            class="px-3 py-1.5 rounded-md {tab === 'settings'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            设置
          </button>
        </nav>
      </div>
      <div class="flex items-center gap-3">
        <SniDomainSelector
          domains={[]}
          selectedDomain={selectedDevice}
          onDomainChange={(d) => (selectedDevice = d)}
        />
        <button
          onclick={toggleCapture}
          class="px-4 py-2 rounded-md {capturing
            ? 'bg-red-600 hover:bg-red-700'
            : 'bg-green-600 hover:bg-green-700'} text-white font-medium"
        >
          {capturing ? '停止捕获' : '开始捕获'}
        </button>
        <button onclick={toggleTheme} class="p-2 rounded-full hover:bg-surface-200 dark:hover:bg-surface-700">
          {isDark ? '☀️' : '🌙'}
        </button>
      </div>
    </div>
  </header>

  <!-- Error banner -->
  <ErrorBanner message={error} />

  <!-- Main content -->
  <main class="max-w-7xl mx-auto px-4 py-4">
    {#if tab === 'traffic'}
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div class="lg:col-span-2">
          <TrafficTable
            transactions={transactions}
            onSelect={(id) => { selectedTransactionId = id; }}
            onReplay={(id) => { replaySessionId = id; tab = 'replay'; }}
          />
        </div>
        <div>
          <DetailPanel
            transaction={transactions.find((t: any) => t.id === selectedTransactionId)}
            onReplay={(id: number) => { replaySessionId = id; tab = 'replay'; }}
          />
        </div>
      </div>
    {:else if tab === 'replay'}
      <ReplayComposer transactionId={replaySessionId ?? 0} />
    {:else if tab === 'filters'}
      <FilterRules />
    {:else if tab === 'export'}
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <SearchBar onSelect={(id: number) => { selectedTransactionId = id; tab = 'traffic'; }} />
        <ExportImport />
      </div>
    {:else if tab === 'stats'}
      <StatsPanel />
    {:else}
      <SettingsView />
    {/if}
  </main>

  <!-- Bottom status bar -->
  <footer class="border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-800 px-4 py-2 text-xs">
    <div class="max-w-7xl mx-auto flex justify-between items-center">
      <div>
        {#if error}<span class="status-error text-red-500">{error}</span>
        {:else if capturing}<span class="text-green-500">● 捕获中</span>
        {:else}<span class="text-gray-500">○ 已停止</span>{/if}
      </div>
      <div>FlowLens v0.1.0</div>
    </div>
  </footer>
</div>