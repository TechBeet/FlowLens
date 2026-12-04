<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import TrafficTable from './lib/components/TrafficTable.svelte';
  import DetailPanel from './lib/components/DetailPanel.svelte';
  import SettingsView from './lib/components/SettingsView.svelte';
  import SniDomainSelector from './lib/components/SniDomainSelector.svelte';
  import ErrorBanner from './lib/components/ErrorBanner.svelte';

  type Tab = 'traffic' | 'settings';

  let tab = $state<Tab>('traffic');
  let isDark = $state(true);
  let error = $state<string | null>(null);
  let devices = $state<any[]>([]);
  let selectedDevice = $state<string | null>(null);
  let capturing = $state(false);

  async function loadDevices() {
    try {
      // Load capture devices from backend
      const result = await invoke('list_devices');
      devices = result as any[];
      error = null;
      // Default select first device (per SPEC.md)
      if (devices.length > 0 && selectedDevice === null) {
        selectedDevice = devices[0];
      }
    } catch (e) {
      // SPEC.md Q4: error banner behaviour
      error = `加载设备列表失败：${e}`;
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

  onMount(async () => {
    const state = await invoke<{ error: string | null; theme: 'dark' | 'light' }>('get_ui_state');
    isDark = state.theme === 'dark';
    await loadDevices();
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
            on:click={() => (tab = 'traffic')}
            class="px-3 py-1.5 rounded-md {tab === 'traffic'
              ? 'bg-primary-600 text-white'
              : 'text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-700'}"
          >
            流量
          </button>
          <button
            on:click={() => (tab = 'settings')}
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
          on:click={toggleCapture}
          class="px-4 py-2 rounded-md {capturing
            ? 'bg-red-600 hover:bg-red-700'
            : 'bg-green-600 hover:bg-green-700'} text-white font-medium"
        >
          {capturing ? '停止捕获' : '开始捕获'}
        </button>
        <button on:click={toggleTheme} class="p-2 rounded-full hover:bg-surface-200 dark:hover:bg-surface-700">
          {isDark ? '☀️' : '🌙'}
        </button>
      </div>
    </div>
  </header>

  <!-- Error banner (below toolbar, per SPEC.md) -->
  <ErrorBanner message={error} />

  <!-- Main content -->
  <main class="max-w-7xl mx-auto px-4 py-4">
    {#if tab === 'traffic'}
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div class="lg:col-span-2">
          <TrafficTable transactions={[]} onSelect={() => {}} />
        </div>
        <div>
          <DetailPanel transaction={null} />
        </div>
      </div>
    {:else}
      <SettingsView />
    {/if}
  </main>

  <!-- Bottom status bar -->
  <footer class="border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-800 px-4 py-2 text-xs">
    <div class="max-w-7xl mx-auto flex justify-between items-center">
      <div>
        {#if error}<span class="status-error text-red-500">{error}</span>{:else if capturing}
          <span class="text-green-500">● 捕获中</span>
        {:else}
          <span class="text-gray-500">○ 已停止</span>
        {/if}
      </div>
      <div>FlowLens v0.1.0</div>
    </div>
  </footer>
</div>