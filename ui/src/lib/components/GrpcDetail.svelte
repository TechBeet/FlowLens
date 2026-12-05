<script lang="ts">
  let { detail = null } = $props();

  type GrpcCall = {
    service: string;
    method: string;
    requestFrameCount: number;
    responseFrameCount: number;
    status: number | null;
    isStreaming: boolean;
    timestamp: number;
  };

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getCalls(d: any): any[] {
    return d?.grpcCalls ?? [];
  }

  function getCallCount(calls: any[]): number {
    return calls.length;
  }

  function getStreamingCalls(calls: any[]): number {
    return calls.filter(c => c.isStreaming).length;
  }

  function getTotalReqFrames(calls: any[]): number {
    return calls.reduce((acc, c) => acc + c.requestFrameCount, 0);
  }

  function getTotalRespFrames(calls: any[]): number {
    return calls.reduce((acc, c) => acc + c.responseFrameCount, 0);
  }
</script>

<div class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">总调用数</p>
      <p class="text-2xl font-bold text-gray-900 dark:text-gray-100">{getCallCount(getCalls(detail))}</p>
    </div>
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">流式调用</p>
      <p class="text-2xl font-bold text-purple-600 dark:text-purple-400">{getStreamingCalls(getCalls(detail))}</p>
    </div>
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">请求帧</p>
      <p class="text-2xl font-bold text-green-600 dark:text-green-400">{getTotalReqFrames(getCalls(detail))}</p>
    </div>
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
      <p class="text-xs text-gray-500 dark:text-gray-400">响应帧</p>
      <p class="text-2xl font-bold text-blue-600 dark:text-blue-400">{getTotalRespFrames(getCalls(detail))}</p>
    </div>
  </div>

  {#if getCallCount(getCalls(detail)) === 0}
    <div class="text-center py-8 text-gray-500 dark:text-gray-400">
      <p>暂无 gRPC 调用数据</p>
    </div>
  {:else}
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">gRPC 调用列表</h3>
      <div class="max-h-96 overflow-y-auto">
        {#each getCalls(detail) as call, i}
          <div class="border-b dark:border-surface-700 py-2 last:border-b-0">
            <div class="flex items-center justify-between">
              <span class="flex items-center gap-2">
                <span class="font-mono text-xs text-gray-700 dark:text-gray-300">
                  {call.service}.{call.method}
                </span>
                {#if call.isStreaming}
                  <span class="px-1.5 py-0.5 text-xs bg-purple-100 dark:bg-purple-900/30 text-purple-700 dark:text-purple-300 rounded">
                    流式
                  </span>
                {/if}
              </span>
              <span class="text-xs text-gray-500 dark:text-gray-400">
                {formatTimestamp(call.timestamp)}
              </span>
            </div>
            <div class="flex items-center gap-4 mt-1 text-xs text-gray-500 dark:text-gray-400">
              <span>请求: {call.requestFrameCount} 帧</span>
              <span>响应: {call.responseFrameCount} 帧</span>
              {#if call.status !== null}
                <span class={call.status === 0 ? 'text-green-600 dark:text-green-400' : 'text-red-600 dark:text-red-400'}>
                  状态: {call.status}
                </span>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>