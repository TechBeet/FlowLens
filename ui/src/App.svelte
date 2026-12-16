<script lang="ts">
  import { tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import TrafficTable from "./lib/TrafficTable.svelte";
  import { createEventStore } from "./lib/eventStore.svelte";
  import { makeSyntheticEvents } from "./lib/synthetic";
  import { runFpsProbe } from "./lib/fpsProbe";
  import {
    bridgeStatus,
    onTrafficBatch,
    onEventsLagged,
    probeConfig,
    probeReport,
    svcCall,
    type ProbeConfig,
  } from "./lib/bridge";

  const store = createEventStore();
  let table: TrafficTable | undefined = $state();
  let mode = $state<"live" | "fps" | "stress">("live");
  let status = $state("init");
  let busy = $state(false);

  // Every status transition is mirrored on the shell stdout: probe runs are
  // automated, so "it just stopped" must be observable from the outside.
  $effect(() => {
    void invoke("frontend_log", { message: `status: ${status}` }).catch(() => {});
  });

  function ingestSynthetic(count: number): void {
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

  async function runFps(cfg: ProbeConfig): Promise<void> {
    mode = "fps";
    status = `fps: rendering ${cfg.rows} rows`;
    ingestSynthetic(cfg.rows);
    await tick();
    if (!table) throw new Error("table not mounted");
    const report = await runFpsProbe(
      { scrollTo: (y) => table!.scrollTo(y), maxScroll: () => table!.maxScroll() },
      { durationMs: cfg.durationMs, speedPxPerFrame: cfg.speedPxPerFrame },
    );
    const full = { mode: "fps", rows: cfg.rows, ...report };
    status = `fps: P5=${report.fpsP5} P50=${report.fpsP50} (${report.frames} frames)`;
    await probeReport(full);
  }

  async function runStress(cfg: ProbeConfig): Promise<void> {
    mode = "stress";
    status = "stress: waiting for bridge";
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

    status = `stress: sending ${cfg.events} events`;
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
    status = `stress: received ${received}/${cfg.events} in ${elapsedMs}ms`;
    await probeReport(report);
  }

  async function runLive(): Promise<void> {
    mode = "live";
    try {
      await onTrafficBatch((events) => {
        for (const ev of events) store.ingest(ev);
      });
      const info = (await svcCall("ping")) as Record<string, unknown>;
      status = info?.pong === true ? "connected" : "ping failed";
    } catch (e) {
      status = `service unavailable: ${String(e)}`;
    }
  }

  async function startCapture(): Promise<void> {
    busy = true;
    try {
      store.reset();
      await svcCall("capture_start", { mode: "http_only" });
      status = "capturing";
    } catch (e) {
      status = `start failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  async function stopCapture(): Promise<void> {
    busy = true;
    try {
      await svcCall("capture_stop");
      status = "stopped";
    } catch (e) {
      status = `stop failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  $effect(() => {
    let cancelled = false;
    (async () => {
      try {
        const cfg = await probeConfig();
        if (cancelled) return;
        if (cfg.mode === "fps") await runFps(cfg);
        else if (cfg.mode === "stress") await runStress(cfg);
        else await runLive();
      } catch (e) {
        status = `probe failed: ${String(e)}`;
      }
    })();
    return () => {
      cancelled = true;
    };
  });
</script>

<main>
  <header>
    <h1>FlowLens <span class="badge">M2/W0 probe</span></h1>
    <div class="controls">
      <span class="status" class:live={status === "connected"}>{status}</span>
      <button onclick={startCapture} disabled={busy || mode !== "live"}>start</button>
      <button onclick={stopCapture} disabled={busy || mode !== "live"}>stop</button>
    </div>
    <div class="stats">
      <span>{store.events.length} rows</span>
      <span>{store.stats.packets} packets</span>
      <span>{store.stats.bytes} bytes</span>
      <span class:danger={store.stats.droppedEvents > 0}>{store.stats.droppedEvents} dropped</span>
    </div>
  </header>
  <section class="table-wrap">
    <TrafficTable bind:this={table} events={store.events} />
  </section>
</main>

<style>
  main {
    display: flex;
    flex-direction: column;
    height: 100vh;
    background: #0e1014;
    color: #c9d1d9;
    font-family: "Segoe UI", system-ui, sans-serif;
  }
  header {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 8px 12px;
    border-bottom: 1px solid #1d2027;
    background: #12151a;
    flex-wrap: wrap;
  }
  h1 {
    font-size: 15px;
    margin: 0;
    font-weight: 600;
  }
  .badge {
    font-size: 10px;
    color: #6f7b8a;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 1px 5px;
    vertical-align: 2px;
  }
  .controls {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .status {
    font-size: 12px;
    color: #d7ba7d;
    max-width: 520px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .status.live {
    color: #4ec9b0;
  }
  button {
    font-size: 12px;
    background: #1c2027;
    color: #c9d1d9;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 3px 10px;
    cursor: pointer;
  }
  button:hover:not(:disabled) {
    background: #232833;
  }
  button:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .stats {
    display: flex;
    gap: 14px;
    margin-left: auto;
    font-size: 12px;
    color: #8b95a5;
    font-family: Consolas, monospace;
  }
  .stats .danger {
    color: #f44747;
  }
  .table-wrap {
    flex: 1;
    min-height: 0;
  }
</style>
