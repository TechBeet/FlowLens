<script lang="ts">
  import { onMount } from 'svelte';
  import type { FilterRule } from '../generated/FilterRule';

  let props = $props();
  let rule: FilterRule | null = (props as any).rule ?? null;
  let onSave: (rule: FilterRule) => void = ((props as any).onSave ?? (() => {})) as (rule: FilterRule) => void;
  let onCancel: () => void = ((props as any).onCancel ?? (() => {})) as () => void;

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

  onMount(() => {
    if (rule) {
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
  });

  function save() {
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

    onSave(payload as FilterRule);
  }

  function cancel() {
    onCancel();
  }
</script>

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 p-4">
  <h3 class="font-medium text-gray-900 dark:text-gray-100 mb-4">{rule ? '编辑规则' : '添加规则'}</h3>

  <div class="space-y-3">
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

    <div class="flex gap-2 mt-4">
      <button on:click={save} class="px-3 py-1 bg-primary-600 hover:bg-primary-700 text-white rounded text-sm">
        {rule ? '保存' : '添加'}
      </button>
      <button on:click={cancel} class="px-3 py-1 bg-gray-200 dark:bg-surface-700 hover:bg-gray-300 dark:hover:bg-surface-600 rounded text-sm">取消</button>
    </div>
  </div>
</div>