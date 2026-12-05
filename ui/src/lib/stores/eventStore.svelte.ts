/**
 * eventStore — 前端事件批处理与背压 store（ADR 0003 / P1-2）
 *
 * 后端按 ≤256 一批通过 Tauri event `traffic-event-batch` 推送 TrafficEvent 数组。
 * 本 store 负责：
 *   1. 接收批次并追加到内部 pending 缓冲；
 *   2. 用 requestAnimationFrame 合并刷入 rows（每帧最多一次重渲染，避免重渲染风暴）；
 *   3. 超过 MAX_ROWS 时裁剪头部，与 TrafficTable 虚拟化上限保持一致。
 *
 * 使用 Svelte 5 runes（$state）以便组件直接响应式读取。
 */

export type TrafficRow = {
  id: number;
  method?: string;
  url?: string;
  host?: string;
  status?: number;
  requestBodySize?: number;
  responseBodySize?: number;
  durationMs?: number;
  [key: string]: any;
};

const MAX_ROWS = 50_000;

// 内部可变状态（模块级单例）
let rows = $state<TrafficRow[]>([]);
let pending: TrafficRow[] = [];
let flushScheduled = false;

/** 当前已刷入的行（只读快照，供组件绑定）。 */
export function getRows(): TrafficRow[] {
  return rows;
}

/** 供 Svelte 组件通过 $derived 订阅的 getter。 */
export function subscribeRows(): () => TrafficRow[] {
  return () => rows;
}

/** 清空所有行与缓冲。 */
export function clearRows(): void {
  pending = [];
  rows = [];
}

/** 用一批行整体替换（用于初次加载 / 导入）。 */
export function setRows(next: TrafficRow[]): void {
  pending = [];
  rows = next.slice(0, MAX_ROWS);
}

/**
 * 追加一批行（来自后端 traffic-event-batch）。
 * 只写入 pending，真正的刷入在下一帧统一执行。
 */
export function pushBatch(batch: TrafficRow[]): void {
  if (!batch || batch.length === 0) return;
  // 将新行追加到 pending；pending 也做上限保护，避免背压不足时无限增长。
  pending.push(...batch);
  if (pending.length > MAX_ROWS) {
    pending.splice(0, pending.length - MAX_ROWS);
  }
  scheduleFlush();
}

/** 用 rAF 调度一次刷入；同一帧内多次 push 只触发一次。 */
function scheduleFlush(): void {
  if (flushScheduled) return;
  flushScheduled = true;
  requestAnimationFrame(flushPending);
}

/** 将 pending 合并进 rows（每帧一次），并裁剪到 MAX_ROWS。 */
function flushPending(): void {
  flushScheduled = false;
  if (pending.length === 0) return;

  // 合并：新行在前（最新流量置顶），保持与后端发送顺序一致的可预期行为。
  const merged = pending.concat(rows);
  pending = [];

  if (merged.length > MAX_ROWS) {
    rows = merged.slice(0, MAX_ROWS);
  } else {
    rows = merged;
  }
}

/** 当前 pending 缓冲长度（调试/测试用）。 */
export function pendingCount(): number {
  return pending.length;
}