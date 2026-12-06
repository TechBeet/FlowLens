<script lang="ts">
  import { invoke } from '@tauri-apps/api/core';
  import type { RewriteRule, RewriteTarget, RewriteOperation, RewriteAction, ReplayResult } from '$lib/generated';

  type View = 'list' | 'compose' | 'result';

  let { transactionId = 0 } = $props();

  let view: View = $state('list');
  let sessions: any[] = $state([]);
  let selectedSession: any = $state(null);
  let replayResult: ReplayResult | null = $state(null);
  let replayError: string | null = $state(null);
  let loading = $state(false);

  // Rewrite rule editor state
  let ruleName = $state('');
  let ruleTarget: RewriteTarget = $state('Request');
  let ruleHostFilter = $state('');
  let ruleEnabled = $state(true);

  // Operation editor state
  let opType: RewriteOperation = $state({ SetHeader: { name: '', value: '' } });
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
</script>

<div class="panel-card h-full flex flex-col fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-blue-500 dark:bg-blue-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">会话重放与重写</h2>
    </div>
    {#if view === 'list'}
      <button
        onclick={() => view = 'compose'}
        class="tb-btn text-xs"
      >
        新建重放任务
      </button>
    {:else}
      <button onclick={backToList} class="tb-btn text-xs">
        ← 返回列表
      </button>
    {/if}
  </div>

  <div class="flex-1 overflow-auto p-4 space-y-4">
    <!-- List View -->
    {#if view === 'list'}
      {#if replayError}
        <div class="p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded m-2">
          {replayError}
        </div>
      {/if}
      <div class="space-y-2">
        {#each sessions as session}
          <div
            onclick={() => selectSession(session.id)}
            class="traffic-row p-3 flex items-center gap-2 w-full cursor-pointer"
            role="button"
            tabindex="0"
            onkeydown={(e) => { if (e.key === 'Enter') selectSession(session.id); }}
          >
            <span class="w-10 shrink-0 text-gray-400 dark:text-gray-500 font-mono text-xs">{session.id}</span>
            <span class="w-16 shrink-0 text-gray-500 dark:text-gray-400 text-xs truncate">{session.process_info?.name ?? ''}</span>
            <span class="flex-1 min-w-0 truncate font-mono text-xs text-gray-900 dark:text-gray-100" title={session.url}>
              {session.method} {session.url ?? '-'}
            </span>
            <span class="w-12 shrink-0">
              <span class="method-badge method-get">{session.method}</span>
            </span>
            <span class="w-12 shrink-0">
              <span class="status-badge">{session.status ?? '-'}</span>
            </span>
            <span class="w-10 shrink-0 text-right text-gray-500 dark:text-gray-400 font-mono text-xs">
              {session.durationMs ?? '-'}ms
            </span>
            <button
              onclick={(e) => { e.stopPropagation(); selectSession(session.id); }}
              class="tb-btn text-xs"
            >
              重放
            </button>
          </div>
        {:else}
          <div class="empty-state py-8">
            <div class="empty-state-icon">🔁</div>
            <p class="text-sm font-medium text-gray-600 dark:text-gray-300">暂无捕获的会话</p>
            <p class="text-xs text-gray-400 dark:text-gray-500 mt-1">开始捕获流量后会话将出现于此</p>
          </div>
        {/each}
      </div>

    <!-- Compose View -->
    {:else if view === 'compose'}
      {#if selectedSession}
        <div class="p-2 bg-blue-50 dark:bg-blue-900/20 border border-blue-200 dark:border-blue-800 text-blue-700 dark:text-blue-300 text-xs rounded mb-2">
          正在编辑会话 #{selectedSession.id}: {selectedSession.method} {selectedSession.url}
        </div>

        <!-- Rule Configuration -->
        <div class="space-y-4 mb-6">
          <div>
            <label for="ruleName" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">规则名称</label>
            <input
              id="ruleName"
              bind:value={ruleName}
              placeholder="例如：修改 API 请求头"
              class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
            />
          </div>
          <div class="grid grid-cols-2 gap-4">
            <div>
              <label for="ruleTarget" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">目标</label>
              <select
                id="ruleTarget"
                bind:value={ruleTarget}
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
              >
                <option value="Request">请求 (Request)</option>
                <option value="Response">响应 (Response)</option>
              </select>
            </div>
            <div>
              <label for="ruleHostFilter" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">Host 过滤器</label>
              <input
                id="ruleHostFilter"
                bind:value={ruleHostFilter}
                placeholder="可选：api.example.com"
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
              />
            </div>
          </div>
          <label class="flex items-center gap-2 text-sm text-gray-700 dark:text-gray-300">
            <input type="checkbox" bind:checked={ruleEnabled} class="rounded accent-primary-600" />
            启用规则
          </label>
        </div>

        <!-- Action Editor -->
        <div class="mb-6">
          <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">添加重写动作</h3>
          <div class="space-y-3">
            <div>
              <label for="opType" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">操作类型</label>
              <select
                id="opType"
                onchange={(e) => setOpType((e.target as HTMLSelectElement).value as RewriteOperation)}
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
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
                  <label for="opHeaderName" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">头部名称</label>
                  <input id="opHeaderName" bind:value={opHeaderName} placeholder="X-Custom-Header" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
                </div>
                <div>
                  <label for="opHeaderValue" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">头部值</label>
                  <input id="opHeaderValue" bind:value={opHeaderValue} placeholder="header-value" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
                </div>
              </div>
            {:else if 'RemoveHeader' in opType}
              <div>
                <label for="opRemoveName" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">头部名称</label>
                <input id="opRemoveName" bind:value={opRemoveName} placeholder="X-Custom-Header" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            {:else if 'ReplaceBody' in opType}
              <div class="grid grid-cols-2 gap-3">
                <div>
                  <label for="opReplaceNeedle" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">查找 (needle)</label>
                  <input id="opReplaceNeedle" bind:value={opReplaceNeedle} placeholder="原文本" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
                </div>
                <div>
                  <label for="opReplaceReplacement" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">替换为 (replacement)</label>
                  <input id="opReplaceReplacement" bind:value={opReplaceReplacement} placeholder="新文本" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
                </div>
              </div>
            {:else if 'SetMethod' in opType}
              <div>
                <label for="opMethod" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">HTTP 方法</label>
                <input id="opMethod" bind:value={opMethod} placeholder="GET/POST/PUT/DELETE" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            {:else if 'SetUrl' in opType}
              <div>
                <label for="opUrl" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">新 URL</label>
                <input id="opUrl" bind:value={opUrl} placeholder="https://example.com/api" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            {:else if 'SetStatus' in opType}
              <div>
                <label for="opStatusCode" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">状态码</label>
                <input id="opStatusCode" type="number" bind:value={opStatusCode} placeholder="200" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            {:else if 'SetStatusText' in opType}
              <div>
                <label for="opStatusText" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">状态文本</label>
                <input id="opStatusText" bind:value={opStatusText} placeholder="OK" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            {/if}

            <!-- Guard -->
            <div class="grid grid-cols-2 gap-3">
              <div>
                <label for="guardHeaderName" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">守卫头部名称 (可选)</label>
                <input id="guardHeaderName" bind:value={guardHeaderName} placeholder="仅当此头存在时触发" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
              <div>
                <label for="guardHeaderValue" class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 mb-1 uppercase tracking-wider">守卫头部值</label>
                <input id="guardHeaderValue" bind:value={guardHeaderValue} placeholder="预期值" class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded-lg bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500" />
              </div>
            </div>

            <button
              onclick={addAction}
              class="w-full px-4 py-2.5 bg-primary-600 text-white rounded-lg hover:bg-primary-700 disabled:opacity-60 text-sm font-medium transition-colors"
            >
              添加动作
            </button>
          </div>
        </div>

        <!-- Actions List -->
        {#if actions.length > 0}
          <div class="mb-6">
            <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">已配置动作</h3>
            <div class="space-y-2">
              {#each actions as action, index}
                <div class="traffic-row p-2">
                  <span class="text-xs font-mono text-gray-600 dark:text-gray-400 truncate">
                    {JSON.stringify(action.op)}
                  </span>
                  {#if action.header_name}
                    <span class="text-xs text-gray-500 dark:text-gray-400">guard: {action.header_name}:{action.header_value}</span>
                  {/if}
                  <button
                    onclick={() => removeAction(index)}
                    class="tb-btn danger text-xs"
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
            class="flex-1 px-4 py-2.5 bg-green-600 text-white rounded-lg hover:bg-green-700 disabled:opacity-60 text-sm font-medium transition-colors"
          >
            {loading ? '重放中...' : '执行重放 (Replay)'}
          </button>
          <button
            onclick={handleRewrite}
            disabled={loading}
            class="flex-1 px-4 py-2.5 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-60 text-sm font-medium transition-colors"
          >
            {loading ? '重写中...' : '预览重写 (Rewrite)'}
          </button>
        </div>

        {#if replayError}
          <div class="mt-2 p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded">
            {replayError}
          </div>
        {/if}
      {:else}
        <div class="text-center py-12 text-gray-500 dark:text-gray-400">
          <p class="text-sm">请选择一个会话</p>
        </div>
      {/if}

    <!-- Result View -->
    {:else if view === 'result'}
      {#if replayResult}
        <div class="mb-4 flex items-center justify-between">
          <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">执行结果</h2>
          <button onclick={backToList} class="tb-btn text-xs">返回</button>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
          <!-- Original -->
          <div class="panel-card p-4">
            <h3 class="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase mb-3">原始请求</h3>
            <div class="text-xs text-gray-500 dark:text-gray-400 mb-2">
              {replayResult.request_method} {replayResult.request_url}
            </div>
            <div class="font-mono text-sm text-gray-900 dark:text-gray-100">
              原始会话 #{replayResult.original_session_id}
            </div>
          </div>

          <!-- Result -->
          <div class="panel-card p-4">
            <h3 class="text-xs font-semibold text-gray-500 dark:text-gray-400 uppercase mb-3">响应结果</h3>
            <div class="grid grid-cols-2 gap-3 text-xs mb-3">
              <div>
                <span class="block text-gray-500 text-[10px] uppercase">状态码</span>
                <div class="font-mono text-sm text-gray-900 dark:text-gray-100">{replayResult.response_status_code ?? '-'}</div>
              </div>
              <div>
                <span class="block text-gray-500 text-[10px] uppercase">耗时</span>
                <div class="font-mono text-sm text-gray-900 dark:text-gray-100">{replayResult.duration_ms ?? '-'}ms</div>
              </div>
              <div>
                <span class="block text-gray-500 text-[10px] uppercase">体积</span>
                <div class="font-mono text-sm text-gray-900 dark:text-gray-100">{replayResult.response_body_size ?? 0} bytes</div>
              </div>
              <div>
                <span class="block text-gray-500 text-[10px] uppercase">已修改</span>
                <div class={`font-mono text-sm ${replayResult.is_modified ? 'text-green-600 dark:text-green-400' : 'text-gray-500'}`}>
                  {replayResult.is_modified ? '是' : '否'}
                </div>
              </div>
            </div>
            <div class="font-mono text-sm text-gray-900 dark:text-gray-100 break-all whitespace-pre-wrap h-24 overflow-y-auto">
              {replayResult.response_body ?? '(no body)'}
            </div>
          </div>
        </div>

        {#if replayResult.error}
          <div class="mt-2 p-2 bg-red-50 dark:bg-red-900/20 border border-red-200 dark:border-red-800 text-red-700 dark:text-red-300 text-xs rounded">
            错误：{replayResult.error}
          </div>
        {/if}

        <button
          onclick={() => { view = 'compose'; }}
          class="mt-4 tb-btn text-xs"
        >
          ← 修改并重新执行
        </button>
      {:else}
        <div class="text-center py-12 text-gray-500 dark:text-gray-400">
          <p class="text-sm">没有结果</p>
        </div>
      {/if}
    {/if}
  </div>

  <!-- Footer status -->
  <div class="border-t border-gray-100 dark:border-surface-700 px-4 py-2 text-xs">
    {#if loading}<span class="text-blue-500">● 执行中...</span>{:else}<span class="text-gray-500 dark:text-gray-400">就绪</span>{/if}
  </div>
</div>>