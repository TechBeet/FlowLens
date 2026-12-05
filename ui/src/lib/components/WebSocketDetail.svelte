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

  // ── Lifecycle controls (P2-6) ──────────────────────────────────────────
  let paused = $state(false);
  let replayIndex = $state(-1);          // -1 = live; >=0 = replaying frame N
  let breakpoints = $state<Set<number>>(new Set());
  let replayTimer: ReturnType<typeof setInterval> | null = null;

  function formatTimestamp(ts: number): string {
    return new Date(ts / 1000).toLocaleTimeString();
  }

  function getFrames(d: any): Frame[] {
    const raw = d?.websocketFrames ?? [];
    return raw.map((f: any) => ({
      opcode: f.opcode ?? 'Continuation',
      payloadSize: f.payloadSize ?? f.payload_size ?? f.payload?.length ?? 0,
      isMasked: f.isMasked ?? f.is_masked ?? false,
      timestamp: f.timestamp ?? 0,
      payloadPreview: f.payloadPreview ?? (typeof f.payload === 'string' ? f.payload : ''),
    }));
  }

  function getFrameCount(frames: Frame[]): number { return frames.length; }
  function getTextFrames(frames: Frame[]): number { return frames.filter(f => f.opcode === 'Text').length; }
  function getBinaryFrames(frames: Frame[]): number { return frames.filter(f => f.opcode === 'Binary').length; }
  function getCloseFrames(frames: Frame[]): number { return frames.filter(f => f.opcode === 'Close').length; }
  function getPingFrames(frames: Frame[]): number { return frames.filter(f => f.opcode === 'Ping').length; }
  function getPongFrames(frames: Frame[]): number { return frames.filter(f => f.opcode === 'Pong').length; }
  function getTotalSize(frames: Frame[]): number { return frames.reduce((sum, f) => sum + f.payloadSize, 0); }

  // ── Lifecycle actions ──────────────────────────────────────────────────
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
      const frames = getFrames(detail);
      if (replayIndex >= frames.length - 1) {
        if (replayTimer) clearInterval(replayTimer);
        replayTimer = null;
        return;
      }
      // Advance to next frame
      let next = replayIndex + 1;
      // Skip to next breakpoint if any are set after current position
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

  function visibleFrames(frames: Frame[]): Frame[] {
    if (replayIndex < 0) return frames;
    return frames.slice(0, replayIndex + 1);
  }
</script>

<div class="space-y-4">
  {#if getFrames(detail).length === 0}
    <div class="text-center py-8 text-gray-500 dark:text-gray-400">
      <p>暂无 WebSocket 帧数据</p>
    </div>
  {:else}
    <!-- Summary cards -->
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
            重放中: 帧 {replayIndex + 1} / {getFrameCount(getFrames(detail))}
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

    <!-- Frame list -->
    <div class="bg-white dark:bg-surface-800 rounded-lg border border-gray-200 dark:border-surface-700 p-4">
      <h3 class="text-sm font-semibold text-gray-900 dark:text-gray-100 mb-3">帧列表</h3>
      <div class="max-h-96 overflow-y-auto">
        {#each getFrames(detail) as frame, i}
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
                  <span class="w-2 h-2 rounded-full inline-block" style="background-color: {OPCODE_COLORS[frame.opcode] || '#9ca3af'}"></span>
                  <span class="font-mono text-xs text-gray-700 dark:text-gray-300">{frame.opcode}</span>
                  <span class="text-xs text-gray-500 dark:text-gray-400">#{i + 1}</span>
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
          </div>
        {/each}
      </div>
    </div>
  {/if}
</div>