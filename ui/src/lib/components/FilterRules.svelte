<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import type { FilterRule } from '../generated/FilterRule';

  let rules = $state<FilterRule[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let editingId = $state<number | null>(null);

  // Form state
  let formName = $state('');
  let formTarget = $state<'Request' | 'Response'>('Request');
  let formEnabled = $state(true);
  let formMethod = $state('');
  let formHostContains = $state('');
  let formUrlContains = $state('');
  let formStatusCode = $state('');
  let formHeaderName = $state('');
  let formHeaderValueContains = $state('');
  let formBodyContains = $state('');
  let formActionType = $state<'Block' | 'Redirect' | 'Modify' | 'AutoRespond'>('Block');
  let formRedirectUrl = $state('');
  let formAutoStatus = $state('200');
  let formAutoBody = $state('');
  let formAutoContentType = $state('');

  async function loadRules() {
    loading = true;
    error = null;
    try {
      const result = await invoke('list_filter_rules');
      rules = result as FilterRule[];
    } catch (e) {
      error = `加载过滤规则失败：${e}`;
    } finally {
      loading = false;
    }
  }

  function resetForm() {
    editingId = null;
    formName = '';
    formTarget = 'Request';
    formEnabled = true;
    formMethod = '';
    formHostContains = '';
    formUrlContains = '';
    formStatusCode = '';
    formHeaderName = '';
    formHeaderValueContains = '';
    formBodyContains = '';
    formActionType = 'Block';
    formRedirectUrl = '';
    formAutoStatus = '200';
    formAutoBody = '';
    formAutoContentType = '';
  }

  function editRule(rule: FilterRule) {
    editingId = rule.id;
    formName = rule.name;
    formTarget = rule.target;
    formEnabled = rule.enabled;
    formMethod = rule.condition.method ?? '';
    formHostContains = rule.condition.hostContains ?? '';
    formUrlContains = rule.condition.urlContains ?? '';
    formStatusCode = rule.condition.statusCode?.toString() ?? '';
    formHeaderName = rule.condition.headerName ?? '';
    formHeaderValueContains = rule.condition.headerValueContains ?? '';
    formBodyContains = rule.condition.bodyContains ?? '';
    const a = rule.action as any;
    formActionType = a.type ?? 'Block';
    formRedirectUrl = a.url ?? '';
    formAutoStatus = (a.status ?? 200).toString();
    formAutoBody = a.body ?? '';
    formAutoContentType = a.contentType ?? '';
  }

  async function saveRule() {
    error = null;
    const action: any = { type: formActionType };
    if (formActionType === 'Redirect') action.url = formRedirectUrl;
    if (formActionType === 'AutoRespond') {
      action.status = parseInt(formAutoStatus) || 200;
      action.body = formAutoBody;
      if (formAutoContentType) action.contentType = formAutoContentType;
    }
    if (formActionType === 'Modify') action.rules = [];

    const payload = {
      name: formName,
      enabled: formEnabled,
      target: formTarget,
      condition: {
        method: formMethod || null,
        hostContains: formHostContains || null,
        urlContains: formUrlContains || null,
        statusCode: formStatusCode ? parseInt(formStatusCode) : null,
        headerName: formHeaderName || null,
        headerValueContains: formHeaderValueContains || null,
        bodyContains: formBodyContains || null,
      },
      action,
    };

    try {
      if (editingId !== null) {
        await invoke('update_filter_rule', { id: editingId, rule: payload });
      } else {
        await invoke('add_filter_rule', { rule: payload });
      }
      resetForm();
      await loadRules();
    } catch (e) {
      error = `保存规则失败：${e}`;
    }
  }

  async function toggleRule(rule: FilterRule) {
    try {
      await invoke('toggle_filter_rule', { id: rule.id, enabled: !rule.enabled });
      await loadRules();
    } catch (e) {
      error = `切换规则失败：${e}`;
    }
  }

  async function deleteRule(id: number) {
    try {
      await invoke('remove_filter_rule', { id });
      if (editingId === id) resetForm();
      await loadRules();
    } catch (e) {
      error = `删除规则失败：${e}`;
    }
  }

  loadRules();
</script>

<div class="panel-card h-full flex flex-col fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-indigo-500 dark:bg-indigo-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">过滤规则</h2>
    </div>
    <span class="text-xs text-gray-500 dark:text-gray-400">{rules.length} 条</span>
  </div>

  {#if error}
    <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
      {error}
    </div>
  {/if}

  <div class="flex-1 overflow-auto p-4 space-y-4">
    <!-- Rule list -->
    <div class="space-y-2">
      {#each rules as rule}
        <div class="traffic-row p-3">
          <div class="flex items-center gap-2">
            <span class="text-xs font-mono text-gray-400 dark:text-gray-500">#{rule.id}</span>
            <span class="font-medium text-sm text-gray-900 dark:text-gray-100 truncate">{rule.name}</span>
            <span class="px-1.5 py-0.5 rounded text-xs bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300">{rule.target}</span>
            <span class="px-1.5 py-0.5 rounded text-xs bg-gray-100 dark:bg-surface-600 text-gray-600 dark:text-gray-300">{(rule.action as any).type}</span>
          </div>
          <div class="flex items-center gap-1 ml-2">
            <button onclick={() => toggleRule(rule)} class="tb-btn text-xs {rule.enabled ? 'success' : 'danger'}">
              {rule.enabled ? '启用' : '禁用'}
            </button>
            <button onclick={() => editRule(rule)} class="tb-btn text-xs">
              编辑
            </button>
            <button onclick={() => deleteRule(rule.id)} class="tb-btn danger text-xs">
              删除
            </button>
          </div>
        </div>
      {/each}
      {#if rules.length === 0 && !loading}
        <div class="empty-state py-8">
          <div class="empty-state-icon">🛡️</div>
          <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无过滤规则</p>
          <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">请在下方添加规则</p>
        </div>
      {/if}
    </div>

    <!-- Rule editor -->
    <div class="border-t border-gray-100 dark:border-surface-700 pt-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-2">
        {editingId !== null ? '编辑规则' : '添加规则'}
      </h3>
      <div class="space-y-2">
        <div class="grid grid-cols-2 gap-2">
          <input bind:value={formName} placeholder="规则名称" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <select bind:value={formTarget} class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500">
            <option value="Request">请求</option>
            <option value="Response">响应</option>
          </select>
        </div>

        <div class="grid grid-cols-2 gap-2">
          <input bind:value={formMethod} placeholder="方法 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formHostContains} placeholder="主机包含 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formUrlContains} placeholder="URL 包含 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formStatusCode} placeholder="状态码 (可选)" type="number" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formHeaderName} placeholder="头名称 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formHeaderValueContains} placeholder="头值包含 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          <input bind:value={formBodyContains} placeholder="Body 包含 (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500 col-span-2" />
        </div>

        <div class="grid grid-cols-2 gap-2">
          <select bind:value={formActionType} class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500">
            <option value="Block">阻断 (Block)</option>
            <option value="Redirect">重定向 (Redirect)</option>
            <option value="Modify">修改 (Modify)</option>
            <option value="AutoRespond">自动响应 (AutoRespond)</option>
          </select>
          <label class="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" bind:checked={formEnabled} class="rounded accent-primary-600" />
            启用
          </label>
        </div>

        {#if formActionType === 'Redirect'}
          <input bind:value={formRedirectUrl} placeholder="重定向 URL" class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
        {:else if formActionType === 'AutoRespond'}
          <div class="grid grid-cols-2 gap-2">
            <input bind:value={formAutoStatus} placeholder="状态码" type="number" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
            <input bind:value={formAutoContentType} placeholder="Content-Type (可选)" class="px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
          </div>
          <textarea bind:value={formAutoBody} placeholder="响应 Body" rows="3" class="w-full px-2 py-1.5 text-sm border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"></textarea>
        {/if}

        <div class="flex gap-2">
          <button onclick={saveRule} class="tb-btn active text-xs">
            {editingId !== null ? '保存' : '添加'}
          </button>
          {#if editingId !== null}
            <button onclick={resetForm} class="tb-btn text-xs">取消</button>
          {/if}
        </div>
      </div>
    </div>
  </div>

  <div class="border-t border-gray-100 dark:border-surface-700 px-4 py-2 text-xs">
    {#if loading}<span class="text-blue-500">● 加载中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>