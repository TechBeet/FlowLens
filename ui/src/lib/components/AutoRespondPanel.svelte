<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';

  type AutoRespondRule = {
    id: number;
    name: string;
    enabled: boolean;
    hostFilter: string;
    pathFilter: string;
    statusCode: number;
    statusText: string;
    body: string;
    contentType: string;
  };

  let rules = $state<AutoRespondRule[]>([]);
  let error = $state<string | null>(null);
  let loading = $state(false);
  let showForm = $state(false);

  // New rule form
  let newName = $state('');
  let newHostFilter = $state('');
  let newPathFilter = $state('');
  let newStatusCode = $state(200);
  let newBody = $state('');
  let newContentType = $state('text/plain');

  async function loadRules() {
    try {
      rules = await invoke('list_auto_respond_rules') as any;
      error = null;
    } catch (e) {
      error = `加载自动响应规则失败：${e}`;
    }
  }

  async function handleAdd() {
    if (!newName.trim()) return;
    loading = true;
    try {
      await invoke('add_auto_respond_rule', {
        rule: {
          name: newName,
          enabled: true,
          hostFilter: newHostFilter,
          pathFilter: newPathFilter,
          statusCode: newStatusCode,
          body: newBody,
          contentType: newContentType,
        },
      });
      newName = '';
      newHostFilter = '';
      newPathFilter = '';
      newStatusCode = 200;
      newBody = '';
      newContentType = 'text/plain';
      showForm = false;
      await loadRules();
    } catch (e) {
      error = `添加规则失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleToggle(id: number, enabled: boolean) {
    try {
      await invoke('toggle_auto_respond_rule', { id, enabled });
      await loadRules();
    } catch (e) {
      error = `切换规则失败：${e}`;
    }
  }

  async function handleRemove(id: number) {
    try {
      await invoke('remove_auto_respond_rule', { id });
      await loadRules();
    } catch (e) {
      error = `删除规则失败：${e}`;
    }
  }

  onMount(loadRules);
</script>

<div class="panel-card fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-purple-500 dark:bg-purple-400"></span>
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100">自动响应规则</h3>
    </div>
    <div class="flex items-center gap-2">
      <span class="text-xs text-gray-500 dark:text-gray-400">{rules.length} 条</span>
      <button onclick={() => showForm = !showForm} class="tb-btn text-xs">
        {showForm ? '✕ 关闭' : '＋ 添加'}
      </button>
    </div>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
      {error}
    </div>
  {/if}

  <!-- Add new rule form -->
  {#if showForm}
    <div class="panel-card-body px-4 pb-3 border-b border-gray-100 dark:border-surface-700">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-2 mb-2">
        <input
          bind:value={newName}
          placeholder="规则名称"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          bind:value={newHostFilter}
          placeholder="Host 过滤 (留空匹配全部)"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          bind:value={newPathFilter}
          placeholder="Path 过滤 (留空匹配全部)"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          bind:value={newStatusCode}
          type="number"
          placeholder="状态码"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          bind:value={newContentType}
          placeholder="Content-Type"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
        <input
          bind:value={newBody}
          placeholder="响应体"
          class="px-3 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
        />
      </div>
      <button
        onclick={handleAdd}
        disabled={loading || !newName.trim()}
        class="tb-btn active text-xs"
      >
        {loading ? '⏳ 添加中...' : '✓ 确认添加'}
      </button>
    </div>
  {/if}

  <!-- Rules list -->
  {#if rules.length === 0 && !showForm}
    <div class="empty-state py-8">
      <div class="empty-state-icon">🤖</div>
      <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无自动响应规则</p>
      <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">添加规则后，匹配的请求将直接返回预设响应</p>
    </div>
  {:else}
    <div class="divide-y divide-gray-100 dark:divide-surface-700">
      {#each rules as rule}
        <div class="traffic-row p-3">
          <div class="flex-1 min-w-0">
            <div class="flex items-center gap-2">
              <span class="w-2 h-2 rounded-full inline-block {rule.enabled ? 'bg-green-500' : 'bg-gray-300 dark:bg-surface-600'}"></span>
              <p class="font-medium text-sm text-gray-900 dark:text-gray-100 truncate">{rule.name}</p>
              {#if !rule.enabled}
                <span class="px-1.5 py-0.5 text-xs bg-gray-100 dark:bg-surface-600 text-gray-500 dark:text-gray-400 rounded">
                  已禁用
                </span>
              {/if}
            </div>
            <p class="text-xs text-gray-500 dark:text-gray-400 mt-1 font-mono truncate">
              {rule.hostFilter || '*'} {rule.pathFilter || '*'} → {rule.statusCode} {rule.statusText}
            </p>
            {#if rule.body}
              <p class="text-xs text-gray-400 dark:text-gray-500 mt-1 truncate max-w-md">{rule.body}</p>
            {/if}
          </div>
          <div class="flex items-center gap-2 ml-2">
            <button
              onclick={() => handleToggle(rule.id, !rule.enabled)}
              class="tb-btn text-xs {rule.enabled ? 'danger' : 'success'}"
            >
              {rule.enabled ? '禁用' : '启用'}
            </button>
            <button
              onclick={() => handleRemove(rule.id)}
              class="tb-btn text-xs danger"
            >
              删除
            </button>
          </div>
        </div>
      {/each}
    </div>
  {/if}
</div>