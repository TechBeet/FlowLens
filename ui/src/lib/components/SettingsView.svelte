<script lang="ts">
  let { isDark = $bindable(true) } = $props();

  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import AutoRespondPanel from './AutoRespondPanel.svelte';
  import { check } from '@tauri-apps/plugin-updater';

  let caStatus = $state({ generated: false, installed: false, cn: '' });
  let domainPolicy = $state({ rules: [] as any[] });
  let newDomain = $state('');
  let newDecrypt = $state(true);
  let newWildcard = $state(false);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let updateAvailable = $state(false);
  let updateInfo = $state<any>(null);
  let updateLoading = $state(false);

  // ── WinDivert driver status (task 5.8) ───────────────────────────────────
  let driverStatus = $state({ installed: false, file_exists: false, service_exists: false, running: false });
  let driverActionLoading = $state(false);

  async function loadDriverStatus() {
    try {
      driverStatus = (await invoke('driver_status_cmd')) as any;
    } catch (e) {
      error = `加载驱动状态失败：${e}`;
    }
  }

  async function installDriver() {
    driverActionLoading = true;
    error = null;
    try {
      await invoke('install_driver');
      await loadDriverStatus();
    } catch (e) {
      error = `安装驱动失败：${e}（需要以管理员身份运行 FlowLens）`;
    } finally {
      driverActionLoading = false;
    }
  }

  async function uninstallDriver() {
    driverActionLoading = true;
    error = null;
    try {
      await invoke('uninstall_driver');
      await loadDriverStatus();
    } catch (e) {
      error = `卸载驱动失败：${e}`;
    } finally {
      driverActionLoading = false;
    }
  }

  async function loadCaStatus() {
    try {
      const result = await invoke('get_ca_status');
      caStatus = result as any;
    } catch (e) {
      error = `加载 CA 状态失败：${e}`;
    }
  }

  async function loadDomainPolicy() {
    try {
      const result = await invoke('get_domain_policy');
      domainPolicy = result as any;
    } catch (e) {
      error = `加载域策略失败：${e}`;
    }
  }

  async function handleGenerateCa() {
    loading = true;
    error = null;
    try {
      const cn = 'FlowLens Root CA';
      // 尚未生成 CA：先生成；已生成但未安装：直接安装。
      if (!caStatus.generated) {
        const result = await invoke('generate_ca', { cn });
        caStatus = { ...caStatus, generated: true, cn: (result as any).certificatePem };
      }
      // Tauri v2 参数映射：后端 certificate_pem → 前端 camelCase certificatePem。
      await invoke('install_ca', { certificatePem: caStatus.cn });
      await loadCaStatus();
    } catch (e) {
      error = `生成 CA 失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleToggleDomain(index: number) {
    try {
      await invoke('toggle_domain_decrypt', { index });
      await loadDomainPolicy();
    } catch (e) {
      error = `切换域规则失败：${e}`;
    }
  }

  async function handleAddDomain() {
    if (!newDomain.trim()) return;
    try {
      await invoke('add_domain_rule', { domain: newDomain, decrypt: newDecrypt, wildcard: newWildcard });
      newDomain = '';
      newDecrypt = true;
      newWildcard = false;
      await loadDomainPolicy();
    } catch (e) {
      error = `添加域规则失败：${e}`;
    }
  }

  async function handleRemoveDomain(index: number) {
    try {
      await invoke('remove_domain_rule', { index });
      await loadDomainPolicy();
    } catch (e) {
      error = `删除域规则失败：${e}`;
    }
  }

  // ── Auto-updater ────────────────────────────────────────────────────────
  async function checkForUpdates() {
    updateLoading = true;
    updateAvailable = false;
    updateInfo = null;
    try {
      const update = await check();
      if (update) {
        updateAvailable = true;
        updateInfo = update;
      }
    } catch (e) {
      error = `检查更新失败：${e}`;
    } finally {
      updateLoading = false;
    }
  }

  async function downloadAndInstall() {
    if (!updateInfo) return;
    updateLoading = true;
    try {
      await updateInfo.downloadAndInstall();
      // Application restarts automatically after install
    } catch (e) {
      error = `安装更新失败：${e}`;
      updateLoading = false;
    }
  }

  onMount(async () => {
    await loadCaStatus();
    await loadDomainPolicy();
    await loadDriverStatus();
    checkForUpdates();
  });
</script>

<div class="space-y-4 fade-in">
  <!-- Certificate Authority -->
  <div class="panel-card">
    <div class="panel-card-header flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-green-500 dark:bg-green-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">证书颁发机构 (CA)</h2>
    </div>
    <div class="panel-card-body p-4">
      <div class="flex items-center justify-between">
        <div>
          <p class="font-medium text-sm text-gray-900 dark:text-gray-100">状态</p>
          <p class="text-sm text-gray-500 dark:text-gray-400 mt-1">
            {caStatus.installed ? `已安装：${caStatus.cn}` : caStatus.generated ? '已生成，未安装' : '未生成'}
          </p>
        </div>
        <button
          onclick={handleGenerateCa}
          disabled={loading || caStatus.installed}
          class="tb-btn active text-xs"
        >
          {loading ? '⏳ 生成中...' : caStatus.installed ? '✓ 已安装' : '生成并安装 CA'}
        </button>
      </div>
    </div>
  </div>

  <!-- SNI Domain Decryption Policy -->
  <div class="panel-card">
    <div class="panel-card-header flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-blue-500 dark:bg-blue-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">SNI 域名解密策略</h2>
    </div>
    <div class="panel-card-body p-4 space-y-4">
      <div class="flex gap-2 items-center">
        <input
          bind:value={newDomain}
          placeholder="example.com 或 *.example.com"
          class="flex-1 px-3 py-1.5 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <label class="flex items-center gap-1.5 text-xs text-gray-700 dark:text-gray-300">
          <input type="checkbox" bind:checked={newDecrypt} class="rounded accent-primary-600" />
          解密
        </label>
        <label class="flex items-center gap-1.5 text-xs text-gray-700 dark:text-gray-300">
          <input type="checkbox" bind:checked={newWildcard} class="rounded accent-primary-600" />
          通配
        </label>
        <button
          onclick={handleAddDomain}
          class="tb-btn text-xs"
        >
          ＋ 添加
        </button>
      </div>

      <div class="overflow-x-auto">
        <table class="min-w-full divide-y divide-gray-100 dark:divide-surface-700">
          <thead>
            <tr class="text-left text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
              <th class="px-3 py-2">域名</th>
              <th class="px-3 py-2">解密</th>
              <th class="px-3 py-2">通配</th>
              <th class="px-3 py-2">操作</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-gray-100 dark:divide-surface-700">
            {#each domainPolicy.rules as rule, index}
              <tr class="hover:bg-gray-50 dark:hover:bg-surface-700">
                <td class="px-3 py-2 text-xs font-mono text-gray-900 dark:text-gray-100">{rule.domain}</td>
                <td class="px-3 py-2">
                  <input
                    type="checkbox"
                    checked={rule.decrypt}
                    onclick={() => handleToggleDomain(index)}
                    class="rounded accent-primary-600"
                  />
                </td>
                <td class="px-3 py-2 text-xs text-gray-500 dark:text-gray-400">
                  {rule.wildcard ? '是' : '否'}
                </td>
                <td class="px-3 py-2">
                  <button
                    onclick={() => handleRemoveDomain(index)}
                    class="tb-btn danger text-xs"
                  >
                    删除
                  </button>
                </td>
              </tr>
            {:else}
              <tr>
                <td colspan="4" class="px-3 py-4 text-center text-xs text-gray-500 dark:text-gray-400">
                  暂无域规则
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <!-- AutoRespondPanel -->
  <AutoRespondPanel />

  <!-- WinDivert driver -->
  <div class="panel-card">
    <div class="panel-card-header flex items-center gap-2">
      <span class="w-2 h-2 rounded-full {driverStatus.installed ? 'bg-green-500 dark:bg-green-400' : 'bg-yellow-500 dark:bg-yellow-400'}"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">WinDivert 驱动</h2>
    </div>
    <div class="panel-card-body p-4 space-y-3">
      <div class="flex items-center justify-between">
        <div>
          <p class="font-medium text-sm text-gray-900 dark:text-gray-100">状态</p>
          <p class="text-sm text-gray-500 dark:text-gray-400 mt-1">
            {driverStatus.installed
              ? driverStatus.running
                ? '已安装且驱动在运行'
                : '已安装，等待首次捕获时加载'
              : driverStatus.file_exists
                ? '驱动文件已就位，服务未注册'
                : '未安装'}
          </p>
        </div>
        <div class="flex gap-2">
          <button
            onclick={installDriver}
            disabled={driverActionLoading || driverStatus.installed}
            class="tb-btn text-xs"
          >
            {driverActionLoading ? '执行中...' : '安装驱动'}
          </button>
          <button
            onclick={uninstallDriver}
            disabled={driverActionLoading || !driverStatus.installed}
            class="tb-btn danger text-xs"
          >
            卸载驱动
          </button>
        </div>
      </div>
      <p class="text-xs text-gray-400 dark:text-gray-500">
        透明抓包（无需系统代理）依赖 WinDivert 内核驱动。安装/卸载需要管理员权限。
      </p>
    </div>
  </div>

  <!-- Auto-updater -->
  <div class="panel-card">
    <div class="panel-card-header flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-purple-500 dark:bg-purple-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">自动更新</h2>
    </div>
    <div class="panel-card-body p-4 space-y-3">
      <div class="flex items-center justify-between">
        <div>
          <p class="font-medium text-sm text-gray-900 dark:text-gray-100">FlowLens 版本</p>
          <p class="text-xs text-gray-500 dark:text-gray-400 mt-1">v0.1.0</p>
        </div>
        <button
          onclick={checkForUpdates}
          disabled={updateLoading}
          class="tb-btn text-xs"
        >
          {updateLoading ? '检查中...' : '检查更新'}
        </button>
      </div>

      {#if updateAvailable}
        <div class="p-3 bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 rounded-lg">
          <p class="text-sm text-blue-700 dark:text-blue-300 font-medium">发现新版本</p>
          <p class="text-xs text-blue-600 dark:text-blue-400 mt-1">
            版本 {updateInfo.version ?? '未知'}
          </p>
          <button
            onclick={downloadAndInstall}
            disabled={updateLoading}
            class="tb-btn active text-xs mt-2"
          >
            {updateLoading ? '更新中...' : '下载并安装'}
          </button>
        </div>
      {:else if !updateLoading}
        <p class="text-xs text-gray-500 dark:text-gray-400">当前已是最新版本</p>
      {/if}
    </div>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded">
      {error}
    </div>
  {/if}
</div>