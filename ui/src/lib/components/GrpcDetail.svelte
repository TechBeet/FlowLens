<script lang="ts">
  let { detail = null } = $props();

  type GrpcMessage = {
    direction: 'Request' | 'Response';
    compressed: boolean;
    length: number;
    timestamp: number;
  };

  type GrpcCall = {
    service: string;
    method: string;
    path: string;
    requestFrameCount: number;
    responseFrameCount: number;
    status: number | null;
    isStreaming: boolean;
    timestamp: number;
    messages: GrpcMessage[];
    trailers: { name: string; value: string }[];
  };

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getCalls(d: any): GrpcCall[] {
    const raw = d?.grpcCalls ?? [];
    return raw.map((c: any) => ({
      service: c.service ?? '-',
      method: c.method ?? '-',
      path: c.path ?? `${c.service ?? '-'}.${c.method ?? '-'}`,
      requestFrameCount: c.requestFrameCount ?? c.request_frames?.length ?? 0,
      responseFrameCount: c.responseFrameCount ?? c.response_frames?.length ?? 0,
      status: c.status ?? null,
      isStreaming: c.isStreaming ?? false,
      timestamp: c.timestamp ?? 0,
      messages: c.messages ?? [],
      trailers: c.trailers ?? [],
    }));
  }

  function getCallCount(calls: GrpcCall[]): number {
    return calls.length;
  }

  function getStreamingCalls(calls: GrpcCall[]): number {
    return calls.filter((c) => c.isStreaming).length;
  }

  function getTotalReqFrames(calls: GrpcCall[]): number {
    return calls.reduce((acc, c) => acc + c.requestFrameCount, 0);
  }

  function getTotalRespFrames(calls: GrpcCall[]): number {
    return calls.reduce((acc, c) => acc + c.responseFrameCount, 0);
  }

  function statusColor(status: number | undefined): string {
    if (status === null || status === undefined) return 'text-gray-500 dark:text-gray-400';
    if (status === 0) return 'text-green-600 dark:text-green-400';
    return 'text-red-600 dark:text-red-400';
  }

  function directionLabel(d: GrpcMessage): string {
    return d.direction === 'Request' ? '请求' : '响应';
  }

  function directionBadge(d: GrpcMessage): string {
    if (d.direction === 'Request') {
      return 'bg-blue-50 dark:bg-blue-900/20 text-blue-600 dark:text-blue-400';
    }
    return 'bg-green-50 dark:bg-green-900/20 text-green-600 dark:text-green-400';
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
                <span class="font-mono text-xs text-gray-700 dark:text-gray-300">{call.path}</span>
                {#if call.isStreaming}
                  <span class="px-1.5 py-0.5 text-xs bg-purple-100 dark:bg-purple-900/30 text-purple-700 dark:text-purple-300 rounded">
                    流式
                  </span>
                {/if}
              </span>
              <span class="text-xs text-gray-500 dark:text-gray-400">{formatTimestamp(call.timestamp)}</span>
            </div>
            <div class="flex items-center gap-4 mt-1 text-xs text-gray-500 dark:text-gray-400">
              <span>请求: {call.requestFrameCount} 帧</span>
              <span>响应: {call.responseFrameCount} 帧</span>
              {#if call.status !== null}
                <span class={statusColor(call.status)}>
                  状态: {call.status}
                </span>
              {/if}
            </div>

            {#if call.messages.length > 0}
              <div class="mt-2 border border-surface-200 dark:border-surface-700/50 rounded bg-surface-50 dark:bg-surface-900/30 p-2">
                <div class="flex items-center gap-2 mb-1">
                  <span class="text-xs font-medium text-gray-600 dark:text-gray-400">帧明细</span>
                  <span class="text-[10px] text-gray-400 dark:text-gray-500">
                    {call.messages.length} 帧
                  </span>
                </div>
                <div class="overflow-x-auto">
                  <table class="w-full text-[10px] border-collapse">
                    <thead>
                      <tr class="text-gray-400 dark:text-gray-500">
                        <th class="text-left px-2 py-1">方向</th>
                        <th class="text-left px-2 py-1">压缩</th>
                        <th class="text-left px-2 py-1">长度</th>
                        <th class="text-left px-2 py-1">时间</th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each call.messages as m}
                        <tr class="border-b border-surface-100 dark:border-surface-800/50 last:border-b-0">
                          <td class="px-2 py-1">
                            <span class="px-1 py-0.5 rounded text-[10px] {directionBadge(m)}">{directionLabel(m)}</span>
                          </td>
                          <td class="px-2 py-1 text-center">{m.compressed ? '是' : '否'}</td>
                          <td class="px-2 py-1 text-right font-mono">{m.length}</td>
                          <td class="px-2 py-1 text-gray-500 dark:text-gray-400">{formatTimestamp(m.timestamp)}</td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              </div>
            {/if}

            {#if call.trailers.length > 0}
              <div class="mt-2 border border-surface-200 dark:border-surface-700/50 rounded bg-surface-50 dark:bg-surface-900/30 p-2">
                <div class="flex items-center gap-2 mb-1">
                  <span class="text-xs font-medium text-gray-600 dark:text-gray-400">Trailers</span>
                </div>
                <div class="flex flex-wrap gap-2">
                  {#each call.trailers as t}
                    <span class="px-1.5 py-0.5 bg-gray-100 dark:bg-surface-800 text-[10px] rounded text-gray-600 dark:text-gray-300">
                      {t.name}: {t.value}
                    </span>
                  {/each}
                </div>
              </div>
            {/if}
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>
