<script lang="ts">
  let { detail = null } = $props();

  type SseEvent = {
    eventType: string | null;
    id: string | null;
    data: string;
    retryMs: number | null;
    timestamp: number;
  };

  // ── Lifecycle controls (P2-6) ──────────────────────────────────────────
  let paused = $state(false);
  let replayIndex = $state(-1);          // -1 = live; >=0 = replaying event N
  let breakpoints = $state<Set<number>>(new Set());
  let replayTimer: ReturnType<typeof setInterval> | null = null;

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getEvents(d: any): SseEvent[] {
    const raw = d?.sseEvents ?? [];
    return raw.map((e: any) => ({
      eventType: e.eventType ?? null,
      id: e.id ?? null,
      data: e.data ?? '',
      retryMs: e.retryMs ?? null,
      timestamp: e.timestamp ?? 0,
    }));
  }

  function getEventCount(events: SseEvent[]): number { return events.length; }
  function getUniqueTypes(events: SseEvent[]): number {
    return [...new Set(events.map(e => e.eventType).filter(Boolean))].length;
  }
  function getTotalChars(events: SseEvent[]): number {
    return events.reduce((acc, e) => acc + e.data.length, 0);
  }

  function togglePause() {
    paused = !paused;
    if (paused && replayTimer) {
      clearInterval(replayTimer);
      replayTimer = null;
    }
  }

  function toggleBreakpoint(index: number) {
    const next = new Set(breakpoints);
    if (next.has(index)) next.delete(index);
    else next.add(index);
    breakpoints = next;
  }

  function startReplay(fromIndex: number) {
    if (replayTimer) clearInterval(replayTimer);
    replayIndex = fromIndex;
    replayTimer = setInterval(() => {
      const events = getEvents(detail);
      if (replayIndex >= events.length - 1) {
        if (replayTimer) clearInterval(replayTimer);
        replayTimer = null;
        return;
      }
      let next = replayIndex + 1;
      const bps = [...breakpoints].filter(b => b > replayIndex).sort((a, b) => a - b);
      if (bps.length > 0) next = bps[0];
      replayIndex = next;
    }, 800);
  }

  function stopReplay() {
    if (replayTimer) { clearInterval(replayTimer); replayTimer = null; }
    replayIndex = -1;
  }

  function clearBreakpoints() {
    breakpoints = new Set();
  }

  function visibleEvents(events: SseEvent[]): SseEvent[] {
    if (replayIndex < 0) return events;
    return events.slice(0, replayIndex + 1);
  }
</script>

<div class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-3 gap-3">
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">总事件数</p>
      <p class="text-2xl font-bold text-gray-900 dark:text-gray-100">{getEventCount(getEvents(detail))}</p>
    </div>
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">事件类型</p>
      <p class="text-2xl font-bold text-blue-600 dark:text-blue-400">{getUniqueTypes(getEvents(detail))}</p>
    </div>
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">总数据大小</p>
      <p class="text-2xl font-bold text-purple-600 dark:text-purple-400">
        {getTotalChars(getEvents(detail))} chars
      </p>
    </div>
  </div>

  {#if getEventCount(getEvents(detail)) === 0}
    <div class="text-center py-8 text-gray-500 dark:text-gray-400">
      <p>暂无 SSE 事件数据</p>
    </div>
  {:else}
    <!-- Lifecycle controls (P2-6) -->
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <div class="flex flex-wrap items-center gap-2">
        <button
          onclick={togglePause}
          class="px-3 py-1 text-xs rounded font-medium transition-colors {paused
            ? 'bg-yellow-100 dark:bg-yellow-900/30 text-yellow-700 dark:text-yellow-300'
            : 'bg-gray-100 dark:bg-surface-700 text-gray-700 dark:text-gray-300'}"
        >
          {paused ? '▶ 已暂停' : '⏸ 暂停'}
        </button>
        {#if replayIndex < 0}
          <button
            onclick={() => startReplay(0)}
            class="px-3 py-1 text-xs bg-blue-50 dark:bg-blue-900/20 text-blue-600 dark:text-blue-400 rounded font-medium hover:bg-blue-100 dark:hover:bg-blue-900/40"
          >
            ⏮ 重放
          </button>
        {:else}
          <button
            onclick={stopReplay}
            class="px-3 py-1 text-xs bg-red-50 dark:bg-red-900/20 text-red-600 dark:text-red-400 rounded font-medium hover:bg-red-100 dark:hover:bg-red-900/40"
          >
            ⏹ 停止重放
          </button>
          <span class="text-xs text-gray-500 dark:text-gray-400">
            重放中: 事件 {replayIndex + 1} / {getEventCount(getEvents(detail))}
          </span>
        {/if}
        <button
          onclick={clearBreakpoints}
          disabled={breakpoints.size === 0}
          class="px-3 py-1 text-xs bg-gray-100 dark:bg-surface-700 text-gray-600 dark:text-gray-400 rounded font-medium disabled:opacity-40 hover:bg-gray-200 dark:hover:bg-surface-600"
        >
          清除断点 ({breakpoints.size})
        </button>
      </div>
    </div>

    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">SSE 事件列表</h3>
      <div class="max-h-96 overflow-y-auto">
        {#each getEvents(detail) as event, i}
          <div class="border-b dark:border-surface-700 py-2 last:border-b-0 flex items-start gap-2"
            class:opacity-40={replayIndex >= 0 && i > replayIndex}
            class:bg-yellow-50={replayIndex === i}
            style="background-color: {replayIndex === i ? 'rgba(234, 179, 8, 0.1)' : 'transparent'}"
          >
            <button
              onclick={() => toggleBreakpoint(i)}
              class="mt-0.5 w-4 h-4 rounded-full border-2 flex-shrink-0 transition-colors {breakpoints.has(i)
                ? 'bg-red-500 border-red-500'
                : 'border-gray-300 dark:border-surface-600 hover:border-red-400'}"
              title={breakpoints.has(i) ? '移除断点' : '设置断点'}
            ></button>

            <div class="flex-1 min-w-0">
              <div class="flex items-center justify-between">
                <span class="flex items-center gap-2">
                  {#if event.eventType}
                    <span class="px-1.5 py-0.5 text-xs bg-blue-100 dark:bg-blue-900/30 text-blue-700 dark:text-blue-300 rounded font-medium">
                      {event.eventType}
                    </span>
                  {/if}
                  {#if event.id}
                    <span class="font-mono text-xs text-gray-500 dark:text-gray-400">id: {event.id}</span>
                  {/if}
                </span>
                <span class="text-xs text-gray-500 dark:text-gray-400">
                  {formatTimestamp(event.timestamp)}
                </span>
              </div>
              <p class="font-mono text-xs text-gray-900 dark:text-gray-100 mt-1 break-all bg-gray-50 dark:bg-surface-900 p-2 rounded">
                {event.data}
              </p>
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>