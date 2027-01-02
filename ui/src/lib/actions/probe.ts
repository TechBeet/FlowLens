/**
 * Headless probe runs (fps / stress / replay / live) that drive the real
 * components end-to-end and report through the shell's `probe_report`.
 */
import { tick } from "svelte";
import {
  bridgeStatus,
  onEventsLagged,
  onTrafficBatch,
  probeReport,
  svcCall,
  type ProbeConfig,
} from "../bridge";
import { rowCells } from "../columns";
import type { HttpEvent } from "../eventStore.svelte";
import { runFpsProbe } from "../fpsProbe";
import { makeSyntheticEvents } from "../synthetic";
import { capture } from "../stores/capture.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";
import { refreshProxy, startCapture, syncCaptureState } from "./capture";

function ingestSynthetic(count: number): void {
  selection.selected = undefined;
  const batch = makeSyntheticEvents(count);
  // Ingest in chunks so the store's pending cap is exercised like live data.
  underChunks(batch, 1000, (chunk) => {
    for (const ev of chunk) store.ingest(ev);
    store.flush();
  });
}

function underChunks<T>(items: T[], size: number, fn: (chunk: T[]) => void): void {
  for (let i = 0; i < items.length; i += size) fn(items.slice(i, i + size));
}

export async function runFps(cfg: ProbeConfig): Promise<void> {
  capture.mode = "fps";
  feedback.notify("info", `fps: rendering ${cfg.rows} rows`);
  ingestSynthetic(cfg.rows);
  await tick();
  const table = ui.table;
  if (!table) throw new Error("table not mounted");
  const report = await runFpsProbe(
    { scrollTo: (y) => table.scrollTo(y), maxScroll: () => table.maxScroll() },
    { durationMs: cfg.durationMs, speedPxPerFrame: cfg.speedPxPerFrame },
  );
  const full = { mode: "fps", rows: cfg.rows, ...report };
  feedback.notify("info", `fps: P5=${report.fpsP5} P50=${report.fpsP50} (${report.frames} frames)`);
  await probeReport(full);
}

export async function runStress(cfg: ProbeConfig): Promise<void> {
  capture.mode = "stress";
  feedback.notify("info", "stress: waiting for bridge");
  const deadline = Date.now() + 10_000;
  while (!(await bridgeStatus()).subscribed) {
    if (Date.now() > deadline) throw new Error("bridge never subscribed");
    await new Promise((r) => setTimeout(r, 100));
  }

  let received = 0;
  let laggedSkipped = 0;
  const unlistenBatch = await onTrafficBatch((events) => {
    received += events.length;
  });
  const unlistenLag = await onEventsLagged((skipped) => {
    laggedSkipped += skipped;
  });

  // 10k deterministic packets replayed by the mock engine: the whole
  // svc -> pipe -> shell -> webview path is under test.
  const line =
    '{"direction":"outbound","hex":"4500003c000000004006b1bd0a0000010a00000201bb0050"}';
  const script = new Array(cfg.events).fill(line).join("\n");

  feedback.notify("info", `stress: sending ${cfg.events} events`);
  const startedAt = performance.now();
  await svcCall("capture_start", { mode: "all_ip", script });

  while (received < cfg.events && performance.now() - startedAt < 30_000) {
    await new Promise((r) => setTimeout(r, 50));
  }
  const elapsedMs = Math.round(performance.now() - startedAt);
  const serviceStats = await svcCall("get_stats");
  unlistenBatch();
  unlistenLag();

  const report = {
    mode: "stress",
    expected: cfg.events,
    received,
    laggedSkipped,
    dropped: cfg.events - received,
    elapsedMs,
    eventsPerSecond: Math.round((received / elapsedMs) * 1000),
    serviceStats,
    ts: new Date().toISOString(),
  };
  feedback.notify("info", `stress: received ${received}/${cfg.events} in ${elapsedMs}ms`);
  await probeReport(report);
}

/**
 * W5 replay probe (m2-smoke channel 2): run the mock HTTP conversation
 * through svc -> pipe -> shell -> webview and report what actually
 * landed in the table, so the script can assert rows end-to-end.
 */
export async function runReplay(cfg: ProbeConfig): Promise<void> {
  capture.mode = "replay";
  feedback.notify("info", "replay: waiting for bridge");
  const deadline = Date.now() + 10_000;
  while (!(await bridgeStatus()).subscribed) {
    if (Date.now() > deadline) throw new Error("bridge never subscribed");
    await new Promise((r) => setTimeout(r, 100));
  }

  store.reset();
  selection.clearBookmarks();
  selection.selected = undefined;
  const unlisten = await onTrafficBatch((events) => {
    for (const ev of events) store.ingest(ev);
  });

  feedback.notify("info", "replay: capturing");
  const params: Record<string, unknown> = { mode: "http_only" };
  // A non-empty script replays through the mock engine; without one the
  // capture runs against the real engine (m2-real leg).
  if (cfg.script) params.script = cfg.script;
  await svcCall("capture_start", params);

  const counts = () => {
    let http = 0;
    let conn = 0;
    let closed = 0;
    let detail = 0;
    for (const ev of store.events) {
      if (ev.type === "http") {
        http += 1;
        if (ev.detail) detail += 1;
      } else if (ev.type === "connection") conn += 1;
      else if (ev.type === "closed") closed += 1;
    }
    return { http, conn, closed, detail };
  };

  // Wait for the whole conversation: connection open, http transaction,
  // close. The mock engine finishes the script and stops the capture.
  const started = performance.now();
  let c = counts();
  while ((c.http < 1 || c.conn < 1 || c.closed < 1) && performance.now() - started < 15_000) {
    await new Promise((r) => setTimeout(r, 100));
    c = counts();
  }
  unlisten();

  const httpRows = store.events.filter((e): e is HttpEvent => e.type === "http");
  // Column model cells for the first http row: the smoke asserts the
  // HDP-style 14 columns actually render decoded values (P6.1/P6.6).
  const firstHttp = httpRows[0];
  const httpCells = firstHttp ? rowCells(firstHttp, selection.rowCtx) : null;
  const report = {
    mode: "replay",
    storeRows: store.events.length,
    connectionRows: c.conn,
    httpRows: c.http,
    closedRows: c.closed,
    detailRows: c.detail,
    httpHostOk: httpRows.some((h) => h.host === "smoke.test"),
    httpMethodOk: httpRows.some((h) => h.method === "GET" && h.path === "/smoke"),
    httpStatusOk: httpRows.some((h) => h.status === 200),
    httpHosts: httpRows.map((h) => h.host ?? ""),
    columnCount: ui.table?.columnCount() ?? 0,
    httpCells,
    httpDetailHeaders: firstHttp?.detail?.request_headers.length ?? 0,
    renderedRows: ui.table?.renderedCount() ?? 0,
    elapsedMs: Math.round(performance.now() - started),
    ts: new Date().toISOString(),
  };
  feedback.notify(
    "info",
    `replay: ${report.storeRows} rows, http=${report.httpRows}, rendered=${report.renderedRows}`,
  );
  await probeReport(report);
}

export async function runLive(): Promise<void> {
  capture.mode = "live";
  try {
    await onTrafficBatch((events) => {
      for (const ev of events) store.ingest(ev);
    });
    await onEventsLagged((skipped) => {
      capture.lagSkipped += skipped;
    });
    const info = (await svcCall("ping")) as Record<string, unknown>;
    capture.setState(info?.pong === true ? "connected" : "ping failed");
    await refreshProxy();
    // 打开即自动开始抓包（HDP 默认行为）；若服务端已在抓包，
    // startCapture 内部会把 "already running" 视作正常状态。
    if (info?.pong === true) await startCapture();
    // The engine can also start outside the UI (flowlens-cli, service
    // auto-start) or the UI may boot before the service is up; poll so
    // the toolbar button always mirrors the backend capture state.
    setInterval(() => void syncCaptureState(), 2000);
  } catch (e) {
    capture.setState(`service unavailable: ${String(e)}`);
    feedback.notify("error", `服务不可用: ${String(e)}`);
    setInterval(() => void syncCaptureState(), 2000);
  }
}
