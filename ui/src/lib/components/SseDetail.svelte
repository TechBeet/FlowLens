<script lang="ts">
  let { detail = null } = $props();

  type SseEvent = {
    eventType: string | null;
    id: string | null;
    data: string;
    retryMs: number | null;
    timestamp: number;
  };

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getEvents(d: any): any[] {
    return d?.sseEvents ?? [];
  }

  function getEventCount(events: any[]): number {
    return events.length;
  }

  function getUniqueTypes(events: any[]): number {
    return [...new Set(events.map(e => e.eventType).filter(Boolean))].length;
  }

  function getTotalChars(events: any[]): number {
    return events.reduce((acc, e) => acc + e.data.length, 0);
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
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">SSE 事件列表</h3>
      <div class="max-h-96 overflow-y-auto">
        {#each getEvents(detail) as event, i}
          <div class="border-b dark:border-surface-700 py-2 last:border-b-0">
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
        {/each}
      </div>
    </div>
  {/if}
</div>