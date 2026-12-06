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

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-blue-500 dark:bg-blue-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">Npcap 安装状态</h2>
    </div>
    <button
      onclick={checkNpcap}
      disabled={loading}
      class="tb-btn text-xs"
    >
      {loading ? '⏳ 检测中...' : '🔄 重新检测'}
    </button>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
      {error}
    </div>
  {/if}

  <div class="panel-card-body p-4">
    {#if npcapStatus}
      {#if npcapStatus.installed}
        <div class="p-3 bg-green-50 dark:bg-green-900/20 border border-green-200 dark:border-green-800 rounded-lg mb-4">
          <div class="flex items-center gap-2">
            <span class="text-green-500">✅</span>
            <span class="font-medium text-green-800 dark:text-green-300">Npcap 已安装</span>
          </div>
          {#if npcapStatus.version}
            <p class="text-xs text-green-600 dark:text-green-400 mt-1">版本：{npcapStatus.version}</p>
          {/if}
        </div>
      {:else}
        <div class="p-3 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg mb-4">
          <div class="flex items-center gap-2">
            <span class="text-amber-500">⚠️</span>
            <span class="font-medium text-amber-800 dark:text-amber-300">Npcap 未安装</span>
          </div>
          <p class="text-xs text-amber-600 dark:text-amber-400 mt-1">
            抓包功能需要 Npcap 驱动。请下载并安装 Npcap，安装后重启 FlowLens。
          </p>
          <button
            onclick={openDownloadPage}
            class="mt-3 px-3 py-1.5 bg-primary-600 text-white rounded hover:bg-primary-700 text-xs font-medium"
          >
            下载 Npcap
          </button>
        </div>
      {/if}
    {:else}
      <div class="p-4 bg-gray-50 dark:bg-surface-700 rounded-lg flex items-center justify-center">
        <p class="text-xs text-gray-500 dark:text-gray-400">正在检测 Npcap 安装状态...</p>
      </div>
    {/if}

    <div class="mt-4 p-3 bg-gray-50 dark:bg-surface-700 rounded-lg border border-gray-100 dark:border-surface-600">
      <h3 class="text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase mb-2 tracking-wider">关于 Npcap</h3>
      <p class="text-xs text-gray-600 dark:text-gray-400 leading-relaxed">
        Npcap 是 Windows 上的网络抓包库（基于 WinPcap）。FlowLens 需要 Npcap 来捕获 HTTP/HTTPS 流量。<br />
        如果已安装但仍提示未安装，请尝试以管理员权限运行 FlowLens。
      </p>
    </div>
  </div>
</div>