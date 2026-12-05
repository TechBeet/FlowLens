<script lang="ts">
  let { isDark = $bindable(true) } = $props();

  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import AutoRespondPanel from './AutoRespondPanel.svelte';
  import { check } from '@tauri-apps/plugin-updater';

  let caStatus = $state({ installed: false, cn: '' });
  let domainPolicy = $state({ rules: [] as any[] });
  let newDomain = $state('');
  let newDecrypt = $state(true);
  let newWildcard = $state(false);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let updateAvailable = $state(false);
  let updateInfo = $state<any>(null);
  let updateLoading = $state(false);

  async function loadCaStatus() {
    try {
      const result = await invoke('get_ca_status');
      caStatus = result as any;
    } catch (e) {
      error = `Failed to load CA status: ${e}`;
    }
  }

  async function loadDomainPolicy() {
    try {
      const result = await invoke('get_domain_policy');
      domainPolicy = result as any;
    } catch (e) {
      error = `Failed to load domain policy: ${e}`;
    }
  }

  async function handleGenerateCa() {
    loading = true;
    error = null;
    try {
      const cn = 'FlowLens Root CA';
      const result = await invoke('generate_ca', { cn });
      await invoke('install_ca', { certificate_pem: (result as any).certificate_pem });
      await loadCaStatus();
    } catch (e) {
      error = `Failed to generate CA: ${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleInstallCa() {
    loading = true;
    error = null;
    try {
      const cn = 'FlowLens Root CA';
      const result = await invoke('generate_ca', { cn });
      await invoke('install_ca', { certificate_pem: (result as any).certificate_pem });
      await loadCaStatus();
    } catch (e) {
      error = `Failed to install CA: ${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleToggleDomain(index: number) {
    try {
      await invoke('toggle_domain_decrypt', { index });
      await loadDomainPolicy();
    } catch (e) {
      error = `Failed to toggle domain: ${e}`;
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
      error = `Failed to add domain: ${e}`;
    }
  }

  async function handleRemoveDomain(index: number) {
    try {
      await invoke('remove_domain_rule', { index });
      await loadDomainPolicy();
    } catch (e) {
      error = `Failed to remove domain: ${e}`;
    }
  }

  // ── Auto-updater (P2-8) ────────────────────────────────────────────────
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
      error = `Update check failed: ${e}`;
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
      error = `Update install failed: ${e}`;
      updateLoading = false;
    }
  }

  onMount(async () => {
    await loadCaStatus();
    await loadDomainPolicy();
    checkForUpdates();
  });
</script>

<div class="space-y-6">
  <div>
    <h2 class="text-xl font-semibold mb-4">Certificate Authority</h2>
    <div class="rounded-lg border border-gray-200 dark:border-surface-700 p-4 bg-white dark:bg-surface-800 space-y-4">
      <div class="flex items-center justify-between">
        <div>
          <p class="font-medium">Status</p>
          <p class="text-sm text-gray-500 dark:text-gray-400">
            {caStatus.installed ? `Installed: ${caStatus.cn}` : 'Not installed'}
          </p>
        </div>
        <button
          onclick={handleGenerateCa}
          disabled={loading || caStatus.installed}
          class="px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700 disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {loading ? 'Generating...' : caStatus.installed ? 'Already Installed' : 'Generate & Install CA'}
        </button>
      </div>
    </div>
  </div>

  <div>
    <h2 class="text-xl font-semibold mb-4">SNI Domain Decryption Policy</h2>
    <div class="rounded-lg border border-gray-200 dark:border-surface-700 p-4 bg-white dark:bg-surface-800 space-y-4">
      <div class="flex gap-2">
        <input
          bind:value={newDomain}
          placeholder="example.com or *.example.com"
          class="flex-1 px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
        />
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={newDecrypt} /> Decrypt
        </label>
        <label class="flex items-center gap-2 text-sm">
          <input type="checkbox" bind:checked={newWildcard} /> Wildcard
        </label>
        <button
          onclick={handleAddDomain}
          class="px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700"
        >
          Add
        </button>
      </div>

      <div class="overflow-x-auto">
        <table class="min-w-full divide-y dark:divide-surface-700">
          <thead>
            <tr class="text-left text-xs font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">
              <th class="px-4 py-2">Domain</th>
              <th class="px-4 py-2">Decrypt</th>
              <th class="px-4 py-2">Wildcard</th>
              <th class="px-4 py-2">Actions</th>
            </tr>
          </thead>
          <tbody class="divide-y dark:divide-surface-700">
            {#each domainPolicy.rules as rule, index}
              <tr>
                <td class="px-4 py-2 text-sm font-mono">{rule.domain}</td>
                <td class="px-4 py-2">
                  <input
                    type="checkbox"
                    checked={rule.decrypt}
                    onclick={() => handleToggleDomain(index)}
                    class="rounded border-gray-300 text-primary-600 focus:ring-primary-500"
                  />
                </td>
                <td class="px-4 py-2 text-sm text-gray-500 dark:text-gray-400">
                  {rule.wildcard ? 'Yes' : 'No'}
                </td>
                <td class="px-4 py-2">
                  <button
                    onclick={() => handleRemoveDomain(index)}
                    class="text-sm text-red-600 hover:text-red-800 dark:text-red-400 dark:hover:text-red-300"
                  >
                    Remove
                  </button>
                </td>
              </tr>
            {:else}
              <tr>
                <td colspan="4" class="px-4 py-4 text-center text-sm text-gray-500 dark:text-gray-400">
                  No domain rules configured.
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </div>
  </div>

  <AutoRespondPanel />

  <!-- Auto-updater (P2-8) -->
  <div>
    <h2 class="text-xl font-semibold mb-4">自动更新</h2>
    <div class="rounded-lg border border-gray-200 dark:border-surface-700 p-4 bg-white dark:bg-surface-800 space-y-3">
      <div class="flex items-center justify-between">
        <div>
          <p class="font-medium">FlowLens 版本</p>
          <p class="text-sm text-gray-500 dark:text-gray-400">v0.1.0</p>
        </div>
        <button
          onclick={checkForUpdates}
          disabled={updateLoading}
          class="px-3 py-1 text-xs bg-gray-100 dark:bg-surface-700 text-gray-700 dark:text-gray-300 rounded font-medium disabled:opacity-40 hover:bg-gray-200 dark:hover:bg-surface-600"
        >
          {updateLoading ? '检查中...' : '检查更新'}
        </button>
      </div>

      {#if updateAvailable}
        <div class="bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-500/30 rounded p-3">
          <p class="text-sm text-blue-700 dark:text-blue-300 font-medium">发现新版本</p>
          <p class="text-xs text-blue-600 dark:text-blue-400 mt-1">
            版本 {updateInfo.version ?? '未知'}
          </p>
          <button
            onclick={downloadAndInstall}
            disabled={updateLoading}
            class="px-3 py-1.5 mt-2 text-xs bg-blue-600 text-white rounded hover:bg-blue-700 disabled:opacity-50"
          >
            {updateLoading ? '更新中...' : '下载并安装'}
          </button>
        </div>
      {:else if !updateLoading}
        <p class="text-sm text-gray-500 dark:text-gray-400">当前已是最新版本</p>
      {/if}
    </div>
  </div>

  {#if error}
    <div class="rounded-lg bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 p-4 text-red-700 dark:text-red-300 text-sm">
      {error}
    </div>
  {/if}
</div>