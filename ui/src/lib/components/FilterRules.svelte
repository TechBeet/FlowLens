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

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 h-full flex flex-col">
  <div class="p-4 border-b dark:border-surface-700">
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">过滤规则</h2>
  </div>

  {#if error}
    <div class="p-3 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm rounded m-2">
      {error}
    </div>
  {/if}

  <div class="flex-1 overflow-auto p-4 space-y-4">
    <!-- Rule list -->
    <div class="space-y-2">
      {#each rules as rule}
        <div class="flex items-center justify-between p-3 rounded border border-gray-100 dark:border-surface-600 hover:bg-gray-50 dark:hover:bg-surface-700">
          <div class="flex items-center gap-3">
            <span class="text-xs font-mono text-gray-400 dark:text-gray-500">#{rule.id}</span>
            <span class="font-medium text-sm text-gray-900 dark:text-gray-100">{rule.name}</span>
            <span class="px-2 py-0.5 rounded text-xs bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300">{rule.target}</span>
            <span class="px-2 py-0.5 rounded text-xs bg-gray-100 dark:bg-surface-600 text-gray-600 dark:text-gray-300">{(rule.action as any).type}</span>
          </div>
          <div class="flex items-center gap-2">
            <button onclick={() => toggleRule(rule)} class="text-xs px-2 py-1 rounded {rule.enabled ? 'bg-green-100 dark:bg-green-900/30 text-green-700 dark:text-green-300' : 'bg-gray-100 dark:bg-surface-600 text-gray-500'}">
              {rule.enabled ? '已启用' : '已禁用'}
            </button>
            <button onclick={() => editRule(rule)} class="text-xs px-2 py-1 rounded bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300">编辑</button>
            <button onclick={() => deleteRule(rule.id)} class="text-xs px-2 py-1 rounded bg-red-100 dark:bg-red-900/30 text-red-700 dark:text-red-300">删除</button>
          </div>
        </div>
      {/each}
      {#if rules.length === 0 && !loading}
        <div class="text-center py-8 text-gray-500 dark:text-gray-400">
          <p>暂无过滤规则</p>
          <p class="text-sm mt-1">请在下方添加规则</p>
        </div>
      {/if}
    </div>

    <!-- Rule editor -->
    <div class="border-t dark:border-surface-700 pt-4">
      <h3 class="font-medium text-gray-900 dark:text-gray-100 mb-2">{editingId !== null ? '编辑规则' : '添加规则'}</h3>
      <div class="space-y-2">
        <div class="grid grid-cols-2 gap-2">
          <input bind:value={formName} placeholder="规则名称" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <select bind:value={formTarget} class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm">
            <option value="Request">请求</option>
            <option value="Response">响应</option>
          </select>
        </div>

        <div class="grid grid-cols-2 gap-2">
          <input bind:value={formMethod} placeholder="方法 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formHostContains} placeholder="主机包含 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formUrlContains} placeholder="URL 包含 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formStatusCode} placeholder="状态码 (可选)" type="number" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formHeaderName} placeholder="头名称 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formHeaderValueContains} placeholder="头值包含 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          <input bind:value={formBodyContains} placeholder="Body 包含 (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm col-span-2" />
        </div>

        <div class="grid grid-cols-2 gap-2">
          <select bind:value={formActionType} class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm">
            <option value="Block">阻断 (Block)</option>
            <option value="Redirect">重定向 (Redirect)</option>
            <option value="Modify">修改 (Modify)</option>
            <option value="AutoRespond">自动响应 (AutoRespond)</option>
          </select>
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" bind:checked={formEnabled} class="rounded" />
            启用
          </label>
        </div>

        {#if formActionType === 'Redirect'}
          <input bind:value={formRedirectUrl} placeholder="重定向 URL" class="w-full px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
        {:else if formActionType === 'AutoRespond'}
          <div class="grid grid-cols-2 gap-2">
            <input bind:value={formAutoStatus} placeholder="状态码" type="number" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
            <input bind:value={formAutoContentType} placeholder="Content-Type (可选)" class="px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm" />
          </div>
          <textarea bind:value={formAutoBody} placeholder="响应 Body" rows="3" class="w-full px-2 py-1 border border-gray-300 dark:border-surface-600 rounded dark:bg-surface-700 text-sm"></textarea>
        {/if}

        <div class="flex gap-2">
          <button onclick={saveRule} class="px-3 py-1 bg-primary-600 hover:bg-primary-700 text-white rounded text-sm">
            {editingId !== null ? '保存' : '添加'}
          </button>
          {#if editingId !== null}
            <button onclick={resetForm} class="px-3 py-1 bg-gray-200 dark:bg-surface-700 hover:bg-gray-300 dark:hover:bg-surface-600 rounded text-sm">取消</button>
          {/if}
        </div>
      </div>
    </div>
  </div>

  <div class="p-3 border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-700 text-xs">
    {#if loading}<span class="text-blue-500">● 加载中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>