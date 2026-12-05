<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';
  import type { RewriteRule, RewriteTarget, RewriteOperation, RewriteAction, ReplayResult } from '$lib/generated';

  type View = 'list' | 'compose' | 'result';

  let { transactionId = 0 } = $props();

  let view: View = 'list';
  let sessions: any[] = [];
  let selectedSession: any = null;
  let replayResult: ReplayResult | null = null;
  let replayError: string | null = null;
  let loading = $state(false);

  // Rewrite rule editor state
  let ruleName = $state('');
  let ruleTarget: RewriteTarget = 'Request';
  let ruleHostFilter = $state('');
  let ruleEnabled = $state(true);

  // Operation editor state
  let opType: RewriteOperation = { SetHeader: { name: '', value: '' } };
  let opHeaderName = $state('');
  let opHeaderValue = $state('');
  let opRemoveName = $state('');
  let opReplaceNeedle = $state('');
  let opReplaceReplacement = $state('');
  let opMethod = $state('');
  let opUrl = $state('');
  let opStatusCode = $state(200);
  let opStatusText = $state('OK');

  let guardHeaderName = $state('');
  let guardHeaderValue = $state('');
  let actions: RewriteAction[] = $state([]);

  async function loadSessions() {
    try {
      const result = await invoke('list_transactions');
      sessions = result as any[];
    } catch (e) {
      replayError = `加载会话失败：${e}`;
    }
  }

  async function selectSession(id: number) {
    selectedSession = sessions.find((s: any) => s.id === id);
    view = 'compose';
  }

  async function handleReplay() {
    loading = true;
    replayError = null;
    replayResult = null;
    try {
      const result = await invoke('replay_transaction', {
        id: selectedSession.id,
        base_url: undefined,
        rules: actions.length > 0 ? actions.map(a => ({
          id: BigInt(Date.now()),
          name: ruleName,
          enabled: ruleEnabled,
          target: ruleTarget,
          host_filter: ruleHostFilter,
          actions,
        })) : [],
      });
      replayResult = result as ReplayResult;
      view = 'result';
    } catch (e) {
      replayError = `重放失败：${e}`;
    } finally {
      loading = false;
    }
  }

  async function handleRewrite() {
    loading = true;
    replayError = null;
    try {
      const result = await invoke('rewrite_transaction', {
        id: selectedSession.id,
        rules: actions.length > 0 ? actions.map(a => ({
          id: BigInt(Date.now()),
          name: ruleName,
          enabled: ruleEnabled,
          target: ruleTarget,
          host_filter: ruleHostFilter,
          actions,
        })) : [],
      });
      replayResult = result as unknown as ReplayResult;
      view = 'result';
    } catch (e) {
      replayError = `重写失败：${e}`;
    } finally {
      loading = false;
    }
  }

  function addAction() {
    const op: RewriteOperation = opType;
    const action: RewriteAction = {
      op,
      header_name: guardHeaderName,
      header_value: guardHeaderValue,
    };
    actions = [...actions, action];
    // Reset op editor
    opHeaderName = '';
    opHeaderValue = '';
    opRemoveName = '';
    opReplaceNeedle = '';
    opReplaceReplacement = '';
    opMethod = '';
    opUrl = '';
    opStatusCode = 200;
    opStatusText = 'OK';
    guardHeaderName = '';
    guardHeaderValue = '';
  }

  function removeAction(index: number) {
    actions = actions.filter((_, i) => i !== index);
  }

  function backToList() {
    view = 'list';
    replayResult = null;
    replayError = null;
  }

  function setOpType(type: RewriteOperation) {
    opType = type;
  }

  onMount(async () => {
    await loadSessions();
  });
</script>

<div class="rounded-lg border border-gray-200 dark:border-surface-700 bg-white dark:bg-surface-800 overflow-hidden flex flex-col h-full">
  <!-- Header -->
  <div class="p-4 border-b dark:border-surface-700 bg-surface-50 dark:bg-surface-700 flex justify-between items-center">
    <div>
      <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">会话重放与重写</h2>
      <p class="text-xs text-gray-500 dark:text-gray-400">HTTP Debugger Pro 兼容：捕获 → 修改 → 重发</p>
    </div>
    {#if view === 'list'}
      <button
        onclick={() => view = 'compose'}
        class="px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700 text-sm font-medium"
      >
        新建重放任务
      </button>
    {:else}
      <button onclick={backToList} class="px-4 py-2 text-gray-600 dark:text-gray-300 hover:bg-surface-200 dark:hover:bg-surface-600 rounded text-sm">
        ← 返回列表
      </button>
    {/if}
  </div>

  <!-- List View -->
  {#if view === 'list'}
    <div class="p-4 overflow-y-auto flex-1">
      {#if replayError}
        <div class="mb-4 p-3 rounded bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm">
          {replayError}
        </div>
      {/if}
      <div class="space-y-2">
        {#each sessions as session}
          <div
            class="flex items-center justify-between p-3 rounded border border-gray-100 dark:border-surface-600 hover:bg-gray-50 dark:hover:bg-surface-700 cursor-pointer group"
            onclick={() => selectSession(session.id)}
          >
            <div>
              <div class="font-medium text-gray-900 dark:text-gray-100">{session.method || 'GET'} {session.url || '-'}</div>
              <div class="text-xs text-gray-500 dark:text-gray-400">
                会话 #{session.id} · {session.status ?? '-'} · {session.durationMs ?? '-'}ms
              </div>
            </div>
            <button
              onclick={(e) => { e.stopPropagation(); selectSession(session.id); }}
              class="text-sm text-primary-600 dark:text-primary-400 hover:text-primary-800 dark:hover:text-primary-300"
            >
              重放
            </button>
          </div>
        {:else}
          <div class="text-center py-8 text-gray-500 dark:text-gray-400">
            暂无捕获的会话。开始捕获流量后会话将出现于此。
          </div>
        {/each}
      </div>
    </div>

  <!-- Compose View -->
  {:else if view === 'compose'}
    <div class="p-4 overflow-y-auto flex-1">
      {#if selectedSession}
        <div class="mb-4 p-3 rounded bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-300 text-sm">
          正在编辑会话 #{selectedSession.id}: {selectedSession.method} {selectedSession.url}
        </div>

        <!-- Rule Configuration -->
        <div class="space-y-4 mb-6">
          <div>
            <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">规则名称</label>
            <input
              bind:value={ruleName}
              placeholder="例如：修改 API 请求头"
              class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:ring-2 focus:ring-primary-500 focus:border-transparent"
            />
          </div>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">目标</label>
              <select
                bind:value={ruleTarget}
                class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
              >
                <option value="Request">请求 (Request)</option>
                <option value="Response">响应 (Response)</option>
              </select>
            </div>
            <div>
              <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">Host 过滤器</label>
              <input
                bind:value={ruleHostFilter}
                placeholder="可选：api.example.com"
                class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
              />
            </div>
          </div>
          <label class="flex items-center gap-2 text-sm">
            <input type="checkbox" bind:checked={ruleEnabled} />
            启用规则
          </label>
        </div>

        <!-- Action Editor -->
        <div class="mb-6">
          <h3 class="text-sm font-semibold text-gray-700 dark:text-gray-300 mb-3">添加重写动作</h3>
          <div class="space-y-3">
            <div>
              <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">操作类型</label>
              <select
                onchange={(e) => setOpType((e.target as HTMLSelectElement).value as RewriteOperation)}
                class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
              >
                <option value={JSON.stringify({ SetHeader: { name: '', value: '' } })}>设置请求/响应头 (SetHeader)</option>
                <option value={JSON.stringify({ RemoveHeader: { name: '' } })}>删除头部 (RemoveHeader)</option>
                <option value={JSON.stringify({ ReplaceBody: { needle: '', replacement: '' } })}>替换响应体 (ReplaceBody)</option>
                <option value={JSON.stringify({ SetMethod: { method: '' } })}>设置方法 (SetMethod)</option>
                <option value={JSON.stringify({ SetUrl: { url: '' } })}>设置 URL (SetUrl)</option>
                <option value={JSON.stringify({ SetStatus: { code: 200 } })}>设置状态码 (SetStatus)</option>
                <option value={JSON.stringify({ SetStatusText: { text: '' } })}>设置状态文本 (SetStatusText)</option>
              </select>
            </div>

            {#if 'SetHeader' in opType}
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">头部名称</label>
                  <input bind:value={opHeaderName} placeholder="X-Custom-Header" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
                </div>
                <div>
                  <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">头部值</label>
                  <input bind:value={opHeaderValue} placeholder="header-value" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
                </div>
              </div>
            {:else if 'RemoveHeader' in opType}
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">头部名称</label>
                <input bind:value={opRemoveName} placeholder="X-Custom-Header" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            {:else if 'ReplaceBody' in opType}
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">查找 (needle)</label>
                  <input bind:value={opReplaceNeedle} placeholder="原文本" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
                </div>
                <div>
                  <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">替换为 (replacement)</label>
                  <input bind:value={opReplaceReplacement} placeholder="新文本" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
                </div>
              </div>
            {:else if 'SetMethod' in opType}
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">HTTP 方法</label>
                <input bind:value={opMethod} placeholder="GET/POST/PUT/DELETE" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            {:else if 'SetUrl' in opType}
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">新 URL</label>
                <input bind:value={opUrl} placeholder="https://example.com/api" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            {:else if 'SetStatus' in opType}
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">状态码</label>
                <input type="number" bind:value={opStatusCode} placeholder="200" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            {:else if 'SetStatusText' in opType}
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">状态文本</label>
                <input bind:value={opStatusText} placeholder="OK" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            {/if}

            <!-- Guard -->
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">守卫头部名称 (可选)</label>
                <input bind:value={guardHeaderName} placeholder="仅当此头存在时触发" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
              <div>
                <label class="block text-xs font-medium text-gray-500 dark:text-gray-400 mb-1">守卫头部值</label>
                <input bind:value={guardHeaderValue} placeholder="预期值" class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100" />
              </div>
            </div>

            <button
              onclick={addAction}
              class="w-full px-4 py-2 bg-primary-600 text-white rounded hover:bg-primary-700 text-sm font-medium"
            >
              添加动作
            </button>
          </div>
        </div>

        <!-- Actions List -->
        {#if actions.length > 0}
          <div class="mb-6">
            <h3 class="text-sm font-semibold text-gray-700 dark:text-gray-300 mb-3">已配置动作</h3>
            <div class="space-y-2">
              {#each actions as action, index}
                <div class="flex items-center justify-between p-2 rounded border border-gray-100 dark:border-surface-600 bg-gray-50 dark:bg-surface-700">
                  <span class="text-xs font-mono text-gray-600 dark:text-gray-400 truncate">
                    {JSON.stringify(action.op)}
                  </span>
                  {#if action.header_name}
                    <span class="text-xs text-gray-500 dark:text-gray-400">guard: {action.header_name}:{action.header_value}</span>
                  {/if}
                  <button
                    onclick={() => removeAction(index)}
                    class="text-red-500 hover:text-red-700 dark:text-red-400 dark:hover:text-red-300"
                    title="删除"
                  >
                    ×
                  </button>
                </div>
              {/each}
            </div>
          </div>
        {/if}

        <!-- Execute Buttons -->
        <div class="flex gap-3">
          <button
            onclick={handleReplay}
            disabled={loading}
            class="flex-1 px-4 py-2.5 bg-green-600 text-white rounded hover:bg-green-700 disabled:opacity-50 disabled:cursor-not-allowed text-sm font-medium"
          >
            {loading ? '重放中...' : '执行重放 (Replay)'}
          </button>
          <button
            onclick={handleRewrite}
            disabled={loading}
            class="flex-1 px-4 py-2.5 bg-blue-600 text-white rounded hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed text-sm font-medium"
          >
            {loading ? '重写中...' : '预览重写 (Rewrite)'}
          </button>
        </div>

        {#if replayError}
          <div class="mt-4 p-3 rounded bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm">
            {replayError}
          </div>
        {/if}
      {:else}
        <div class="text-center py-20 text-gray-500 dark:text-gray-400">
          请选择一个会话
        </div>
      {/if}
    </div>

  <!-- Result View -->
  {:else if view === 'result'}
    <div class="p-4 overflow-y-auto flex-1">
      {#if replayResult}
        <div class="mb-4 flex items-center justify-between">
          <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">执行结果</h2>
          <button onclick={backToList} class="text-sm text-gray-500 hover:text-gray-700 dark:text-gray-400 dark:hover:text-gray-200">返回</button>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
          <!-- Original -->
          <div class="rounded-lg border border-gray-200 dark:border-surface-700 p-4 bg-surface-50 dark:bg-surface-800">
            <h3 class="text-sm font-semibold text-gray-700 dark:text-gray-300 mb-3">原始请求</h3>
            <div class="text-xs text-gray-500 dark:text-gray-400 mb-2">
              {replayResult.request_method} {replayResult.request_url}
            </div>
            <div class="font-mono text-sm text-gray-900 dark:text-gray-100">
              原始会话 #{replayResult.original_session_id}
            </div>
          </div>

          <!-- Result -->
          <div class="rounded-lg border border-gray-200 dark:border-surface-700 p-4 bg-white dark:bg-surface-800">
            <h3 class="text-sm font-semibold text-gray-700 dark:text-gray-300 mb-3">响应结果</h3>
            <div class="grid grid-cols-2 gap-4 text-xs mb-3">
              <div>
                <span class="text-gray-500">状态码</span>
                <div class="font-mono text-gray-900 dark:text-gray-100">{replayResult.response_status_code ?? '-'}</div>
              </div>
              <div>
                <span class="text-gray-500">耗时</span>
                <div class="font-mono text-gray-900 dark:text-gray-100">{replayResult.duration_ms ?? '-'}ms</div>
              </div>
              <div>
                <span class="text-gray-500">体积</span>
                <div class="font-mono text-gray-900 dark:text-gray-100">{replayResult.response_body_size} bytes</div>
              </div>
              <div>
                <span class="text-gray-500">已修改</span>
                <div class={`font-mono ${replayResult.is_modified ? 'text-green-600 dark:text-green-400' : 'text-gray-500'}`}>
                  {replayResult.is_modified ? '是' : '否'}
                </div>
              </div>
            </div>
            <div class="font-mono text-sm text-gray-900 dark:text-gray-100 break-all whitespace-pre-wrap">
              {replayResult.response_body ?? '(no body)'}
            </div>
          </div>
        </div>

        {#if replayResult.error}
          <div class="mt-4 p-3 rounded bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-sm">
            错误：{replayResult.error}
          </div>
        {/if}

        <button
          onclick={() => { view = 'compose'; }}
          class="mt-6 px-4 py-2 text-primary-600 dark:text-primary-400 hover:text-primary-800 dark:hover:text-primary-300 text-sm font-medium"
        >
          ← 修改并重新执行
        </button>
      {:else}
        <div class="text-center py-20 text-gray-500 dark:text-gray-400">没有结果</div>
      {/if}
    </div>
  {/if}

  <!-- Footer status -->
  <div class="p-3 border-t dark:border-surface-700 bg-surface-100 dark:bg-surface-700 text-xs">
    {#if loading}<span class="text-blue-500">● 执行中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>