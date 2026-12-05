<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import { openUrl } from '@tauri-apps/plugin-opener';

  let loading = $state(false);
  let npcapStatus = $state<{ installed: boolean; version: string; download_url: string } | null>(null);
  let error = $state<string | null>(null);

  async function checkNpcap() {
    loading = true;
    error = null;
    try {
      npcapStatus = await invoke('check_npcap') as any;
    } catch (e) {
      error = `Npcap 检测失败：${e}`;
    } finally {
      loading = false;
    }
  }

  function openDownloadPage() {
    if (npcapStatus?.download_url) {
      // Open in default browser via opener plugin
      openUrl(npcapStatus.download_url).catch(() => {
        window.open(npcapStatus!.download_url, '_blank');
      });
    }
  }

  // Auto-check on mount
  if (typeof window !== 'undefined') {
    checkNpcap();
  }
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 p-6">
  <div class="flex items-center gap-3 mb-4">
    <span class="text-2xl">📦</span>
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">Npcap 安装状态</h2>
    <button
      onclick={checkNpcap}
      disabled={loading}
      class="ml-auto text-xs px-2 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700 disabled:opacity-50"
    >
      {loading ? '检测中...' : '重新检测'}
    </button>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded mb-4">
      {error}
    </div>
  {/if}

  {#if npcapStatus}
    {#if npcapStatus.installed}
      <div class="p-4 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg">
        <div class="flex items-center gap-2 mb-2">
          <span class="text-green-600 dark:text-green-400">✅</span>
          <span class="font-medium text-green-800 dark:text-green-200">Npcap 已安装</span>
        </div>
        {#if npcapStatus.version}
          <p class="text-sm text-green-700 dark:text-green-300">版本：{npcapStatus.version}</p>
        {/if}
      </div>
    {:else}
      <div class="p-4 bg-yellow-50 dark:bg-yellow-900/20 border border-yellow-200 dark:border-yellow-800 rounded-lg">
        <div class="flex items-center gap-2 mb-2">
          <span class="text-yellow-600 dark:text-yellow-400">⚠️</span>
          <span class="font-medium text-yellow-800 dark:text-yellow-200">Npcap 未安装</span>
        </div>
        <p class="text-sm text-yellow-700 dark:text-yellow-300 mb-3">
          抓包功能需要 Npcap 驱动。请下载并安装 Npcap，安装后重启 FlowLens。
        </p>
        <button
          onclick={openDownloadPage}
          class="px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 text-sm font-medium"
        >
          下载 Npcap
        </button>
      </div>
    {/if}
  {:else}
    <div class="p-4 bg-gray-50 dark:bg-surface-700 rounded-lg">
      <p class="text-sm text-gray-600 dark:text-gray-400">正在检测 Npcap 安装状态...</p>
    </div>
  {/if}

  <div class="mt-4 p-3 bg-gray-50 dark:bg-surface-700 rounded-lg">
    <h3 class="text-xs font-medium text-gray-600 dark:text-gray-400 uppercase mb-1">关于 Npcap</h3>
    <p class="text-xs text-gray-500 dark:text-gray-400">
      Npcap 是 Windows 上的网络抓包库（基于 WinPcap）。FlowLens 需要 Npcap 来捕获 HTTP/HTTPS 流量。
      如果已安装但仍提示未安装，请尝试以管理员权限运行 FlowLens。
    </p>
  </div>
</div>