<script lang="ts">
  let { detail = null } = $props();

  type Frame = {
    opcode: string;
    payloadSize: number;
    isMasked: boolean;
    timestamp: number;
    payloadPreview: string;
  };

  const OPCODE_COLORS: Record<string, string> = {
    Text: 'bg-green-500',
    Binary: 'bg-blue-500',
    Close: 'bg-red-500',
    Ping: 'bg-purple-500',
    Pong: 'bg-indigo-500',
    Continuation: 'bg-amber-500',
  };

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getFrames(d: any): any[] {
    return d?.websocketFrames ?? [];
  }

  function getFrameCount(frames: any[]): number {
    return frames.length;
  }

  function getTextFrames(frames: any[]): number {
    return frames.filter(f => f.opcode === 'Text').length;
  }

  function getBinaryFrames(frames: any[]): number {
    return frames.filter(f => f.opcode === 'Binary').length;
  }

  function getCloseFrames(frames: any[]): number {
    return frames.filter(f => f.opcode === 'Close').length;
  }

  function getPingFrames(frames: any[]): number {
    return frames.filter(f => f.opcode === 'Ping').length;
  }

  function getPongFrames(frames: any[]): number {
    return frames.filter(f => f.opcode === 'Pong').length;
  }

  function getTotalSize(frames: any[]): number {
    return frames.reduce((sum, f) => sum + f.payloadSize, 0);
  }
</script>

<div class="space-y-4">
  {#if getFrames(detail).length === 0}
    <div class="text-center py-8 text-gray-500 dark:text-gray-400">
      <p>暂无 WebSocket 帧数据</p>
    </div>
  {:else}
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
      <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
        <p class="text-xs text-gray-500 dark:text-gray-400">总帧数</p>
        <p class="text-2xl font-bold text-gray-900 dark:text-gray-100">{getFrameCount(getFrames(detail))}</p>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
        <p class="text-xs text-gray-500 dark:text-gray-400">文本帧</p>
        <p class="text-2xl font-bold text-green-600 dark:text-green-400">{getTextFrames(getFrames(detail))}</p>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
        <p class="text-xs text-gray-500 dark:text-gray-400">二进制帧</p>
        <p class="text-2xl font-bold text-blue-600 dark:text-blue-400">{getBinaryFrames(getFrames(detail))}</p>
      </div>
      <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-3">
        <p class="text-xs text-gray-500 dark:text-gray-400">总大小</p>
        <p class="text-2xl font-bold text-purple-600 dark:text-purple-400">
          {getTotalSize(getFrames(detail))} bytes
        </p>
      </div>
    </div>

    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">帧列表</h3>
      <div class="max-h-96 overflow-y-auto">
        {#each getFrames(detail) as frame, i}
          <div class="border-b dark:border-surface-700 py-2 last:border-b-0">
            <div class="flex items-center justify-between">
              <span class="flex items-center gap-2">
                <span
                  class="w-2 h-2 rounded-full inline-block"
                  style="background-color: {OPCODE_COLORS[frame.opcode] || 'bg-gray-400'}"
                />
                <span class="font-mono text-xs text-gray-700 dark:text-gray-300">{frame.opcode}</span>
                <span class="text-xs text-gray-500 dark:text-gray-400">{i + 1}</span>
              </span>
              <span class="text-xs text-gray-500 dark:text-gray-400">
                {frame.payloadSize} bytes • {formatTimestamp(frame.timestamp)}
              </span>
            </div>
            {#if frame.opcode === 'Text' || frame.opcode === 'Binary'}
              <p class="font-mono text-xs text-gray-900 dark:text-gray-100 mt-1 break-all overflow-x-auto">
                {frame.payloadPreview}
              </p>
            {/if}
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>