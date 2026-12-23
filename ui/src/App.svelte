<script lang="ts">
  import { tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import TrafficTable from "./lib/TrafficTable.svelte";
  import DetailPanel from "./lib/DetailPanel.svelte";
  import { createEventStore, type HttpEvent, type TrafficEvent } from "./lib/eventStore.svelte";
  import { makeSyntheticEvents } from "./lib/synthetic";
  import { runFpsProbe } from "./lib/fpsProbe";
  import { ROW_KINDS, filterEvents, type RowFilter, type RowKind } from "./lib/filter";
  import {
    buildRowContext,
    deriveFacets,
    rowCells,
    sortEvents,
    type ColumnKey,
    type SortDir,
  } from "./lib/columns";
  import StructureTree from "./lib/StructureTree.svelte";
  import {
    bridgeStatus,
    harExport,
    harImport,
    onTrafficBatch,
    onEventsLagged,
    probeConfig,
    probeReport,
    svcCall,
    type ProbeConfig,
  } from "./lib/bridge";

  const store = createEventStore();
  let table: TrafficTable | undefined = $state();
  let mode = $state<"live" | "fps" | "stress" | "replay">("live");
  let status = $state("init");
  let busy = $state(false);

  // Filter bar + row selection (W4 three-column layout).
  let query = $state("");
  let kinds = $state<RowKind[] | null>(null);
  let selected = $state<TrafficEvent | undefined>();

  // Structured facets — HDP's application/domain/type/status/method
  // dropdowns (P6.3); empty string = no constraint.
  let app = $state("");
  let domain = $state("");
  let typeFilter = $state("");
  let statusFilter = $state("");
  let method = $state("");

  // Column-header sorting (P6.1); null = capture order (probe-stable).
  let sortKey = $state<ColumnKey | null>(null);
  let sortDir = $state<SortDir | null>(null);

  let rowFilter = $derived<RowFilter>({
    kinds,
    query,
    app,
    domain,
    type: typeFilter,
    status: statusFilter,
    method,
  });
  let filtered = $derived(filterEvents(store.events, rowFilter));
  // Precomputed lookups for the14-column table (P6.1) and the facets.
  let rowCtx = $derived(buildRowContext(store.events));
  let facets = $derived(deriveFacets(store.events));
  let sorted = $derived(sortEvents(filtered, sortKey, sortDir, rowCtx));

  // Every status transition is mirrored on the shell stdout: probe runs are
  // automated, so "it just stopped" must be observable from the outside.
  $effect(() => {
    void invoke("frontend_log", { message: `status: ${status}` }).catch(() => {});
  });

  function toggleKind(kind: RowKind): void {
    if (kinds === null) {
      kinds = [kind];
      return;
    }
    const next = kinds.includes(kind) ? kinds.filter((k) => k !== kind) : [...kinds, kind];
    // Selecting every kind collapses back to "all".
    kinds = next.length === 0 || next.length === ROW_KINDS.length ? null : next;
  }

  function selectAllKinds(): void {
    kinds = null;
  }

  /** Column-header click: asc -> desc -> back to capture order. */
  function toggleSort(key: ColumnKey): void {
    if (sortKey !== key) {
      sortKey = key;
      sortDir = "asc";
    } else if (sortDir === "asc") {
      sortDir = "desc";
    } else {
      sortKey = null;
      sortDir = null;
    }
  }

  function kindActive(kind: RowKind): boolean {
    return kinds !== null && kinds.includes(kind);
  }

  function ingestSynthetic(count: number): void {
    selected = undefined;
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

  /**
   * W5 replay probe (m2-smoke channel 2): run the mock HTTP conversation
   * through svc -> pipe -> shell -> webview and report what actually
   * landed in the table, so the script can assert rows end-to-end.
   */
  async function runReplay(cfg: ProbeConfig): Promise<void> {
    mode = "replay";
    status = "replay: waiting for bridge";
    const deadline = Date.now() + 10_000;
    while (!(await bridgeStatus()).subscribed) {
      if (Date.now() > deadline) throw new Error("bridge never subscribed");
      await new Promise((r) => setTimeout(r, 100));
    }

    store.reset();
    selected = undefined;
    const unlisten = await onTrafficBatch((events) => {
      for (const ev of events) store.ingest(ev);
    });

    status = "replay: capturing";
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
    // HDP-style14 columns actually render decoded values (P6.1/P6.6).
    const firstHttp = httpRows[0];
    const httpCells = firstHttp ? rowCells(firstHttp, rowCtx) : null;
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
      columnCount: table?.columnCount() ?? 0,
      httpCells,
      httpDetailHeaders: firstHttp?.detail?.request_headers.length ?? 0,
      renderedRows: table?.renderedCount() ?? 0,
      elapsedMs: Math.round(performance.now() - started),
      ts: new Date().toISOString(),
    };
    status = `replay: ${report.storeRows} rows, http=${report.httpRows}, rendered=${report.renderedRows}`;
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
      selected = undefined;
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

  // HAR round trip (M4): the UI owns the transactions, so export passes
  // them to the shell and import ingests the parsed rows back.
  let harPath = $state("");

  async function exportHar(): Promise<void> {
    busy = true;
    try {
      const httpRows = store.events.filter((e): e is HttpEvent => e.type === "http");
      const resolved = await harExport(httpRows, harPath);
      status = `har: exported ${httpRows.length} transactions -> ${resolved}`;
    } catch (e) {
      status = `har export failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  async function importHar(): Promise<void> {
    busy = true;
    try {
      const rows = await harImport(harPath);
      selected = undefined;
      for (const row of rows) store.ingest(row as TrafficEvent);
      store.flush();
      status = `har: imported ${rows.length} transactions`;
    } catch (e) {
      status = `har import failed: ${String(e)}`;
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
        else if (cfg.mode === "replay") await runReplay(cfg);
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

<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <h1>FlowLens <span class="badge">M2/W4</span></h1>
    </div>

    <section class="pane">
      <h2>capture</h2>
      <div class="controls">
        <button onclick={startCapture} disabled={busy || mode !== "live"}>start</button>
        <button onclick={stopCapture} disabled={busy || mode !== "live"}>stop</button>
      </div>
      <div class="kv">
        <span class="k">mode</span><span class="v">{mode}</span>
        <span class="k">service</span>
        <span
          class="v"
          class:ok={status === "connected"}
          class:bad={status.startsWith("service unavailable")}
        >
          {status === "connected"
            ? "connected"
            : status.startsWith("service unavailable")
              ? "offline"
              : "—"}
        </span>
      </div>
    </section>

    <section class="pane">
      <h2>stats</h2>
      <div class="kv">
        <span class="k">rows</span><span class="v">{store.events.length}</span>
        <span class="k">shown</span><span class="v">{filtered.length}</span>
        <span class="k">packets</span><span class="v">{store.stats.packets}</span>
        <span class="k">bytes</span><span class="v">{store.stats.bytes}</span>
        <span class="k">dropped</span>
        <span class="v" class:danger={store.stats.droppedEvents > 0}>
          {store.stats.droppedEvents}
        </span>
      </div>
    </section>

    <section class="pane">
      <h2>har</h2>
      <input class="search" placeholder="path (empty = %TEMP%\flowlens.har)" bind:value={harPath} />
      <div class="controls">
        <button onclick={exportHar} disabled={busy}>export</button>
        <button onclick={importHar} disabled={busy}>import</button>
      </div>
    </section>
  </aside>

  <div class="center">
    <div class="filterbar">
      <button class="chip" class:active={kinds === null} onclick={selectAllKinds}>all</button>
      {#each ROW_KINDS as kind (kind)}
        <button class="chip" class:active={kindActive(kind)} onclick={() => toggleKind(kind)}>
          {kind}
        </button>
      {/each}
      <select class="facet" bind:value={app} aria-label="filter by application">
        <option value="">应用</option>
        {#each facets.apps as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <select class="facet" bind:value={domain} aria-label="filter by domain">
        <option value="">域名</option>
        {#each facets.domains as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <select class="facet" bind:value={typeFilter} aria-label="filter by content type">
        <option value="">类型</option>
        {#each facets.types as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <select class="facet" bind:value={statusFilter} aria-label="filter by status">
        <option value="">状态</option>
        {#each facets.statuses as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <select class="facet" bind:value={method} aria-label="filter by method">
        <option value="">方法</option>
        {#each facets.methods as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <input
        class="search"
        placeholder="filter: host, path, status, session, hex…"
        bind:value={query}
      />
      <span class="counts">{filtered.length} / {store.events.length} rows</span>
    </div>

    <div class="table-wrap">
      <TrafficTable
        bind:this={table}
        events={sorted}
        context={rowCtx}
        sortKey={sortKey}
        sortDir={sortDir}
        onsort={toggleSort}
        {selected}
        onselect={(ev) => (selected = ev)}
      />
    </div>

    <footer class="statusbar">
      <span class="status" class:live={status === "connected"}>{status}</span>
      <span class="footer-right">{mode} · {filtered.length} shown</span>
    </footer>
  </div>

  <aside class="detail">
    <StructureTree
      events={store.events}
      active={domain}
      onpick={(d) => (domain = domain === d ? "" : d)}
    />
    <DetailPanel event={selected} />
  </aside>
</div>

<style>
  .shell {
    display: grid;
    grid-template-columns: 216px minmax(0, 1fr) 380px;
    height: 100vh;
    background: #0e1014;
    color: #c9d1d9;
    font-family: "Segoe UI", system-ui, sans-serif;
  }

  /* Right column: structure tree (P6.2) over the detail panel (P6.4). */
  .detail {
    border-left: 1px solid #1d2027;
    background: #12151a;
    display: flex;
    flex-direction: column;
    min-height: 0;
    overflow: hidden;
  }

  /* Filter-bar facet dropdowns (P6.3). */
  .facet {
    font-size: 12px;
    background: #14161a;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    color: #c9d1d9;
    padding: 3px 6px;
    max-width: 140px;
    cursor: pointer;
  }
  .facet:focus {
    border-color: #569cd6;
    outline: none;
  }

  /* ---------- sidebar: capture status + stats ---------- */
  .sidebar {
    border-right: 1px solid #1d2027;
    background: #12151a;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 16px;
    overflow-y: auto;
    min-width: 0;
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
  .pane h2 {
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    color: #6f7b8a;
    margin: 0 0 8px;
    font-weight: 600;
  }
  .controls {
    display: flex;
    gap: 8px;
    margin-bottom: 10px;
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
  .kv {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 10px;
    font-size: 12px;
  }
  .kv .k {
    color: #6f7b8a;
  }
  .kv .v {
    text-align: right;
    font-family: Consolas, monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .kv .v.ok {
    color: #4ec9b0;
  }
  .kv .v.bad {
    color: #f44747;
  }
  .kv .v.danger {
    color: #f44747;
  }

  /* ---------- center: filter bar + table + status bar ---------- */
  .center {
    display: grid;
    grid-template-rows: auto minmax(0, 1fr) auto;
    min-width: 0;
  }
  .filterbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 10px;
    border-bottom: 1px solid #1d2027;
    background: #12151a;
    flex-wrap: wrap;
  }
  .chip {
    font-size: 11px;
    padding: 2px 9px;
    border-radius: 10px;
    background: #1c2027;
    color: #8b95a5;
    border: 1px solid #2a2f38;
    cursor: pointer;
  }
  .chip.active {
    color: #0e1014;
    background: #569cd6;
    border-color: #569cd6;
    font-weight: 600;
  }
  .search {
    flex: 1;
    min-width: 160px;
    font-size: 12px;
    background: #14161a;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    color: #c9d1d9;
    padding: 4px 8px;
    outline: none;
  }
  .search:focus {
    border-color: #569cd6;
  }
  .counts {
    font-size: 11px;
    color: #6f7b8a;
    font-family: Consolas, monospace;
    white-space: nowrap;
  }
  .table-wrap {
    min-height: 0;
  }
  .statusbar {
    display: flex;
    justify-content: space-between;
    gap: 12px;
    padding: 4px 10px;
    border-top: 1px solid #1d2027;
    background: #12151a;
    font-size: 11px;
    color: #8b95a5;
    font-family: Consolas, monospace;
  }
  .status {
    max-width: 70%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: #d7ba7d;
  }
  .status.live {
    color: #4ec9b0;
  }
  .footer-right {
    color: #5b6472;
    white-space: nowrap;
  }

  /* ---------- detail panel ---------- */
  .detail {
    border-left: 1px solid #1d2027;
    background: #10131a;
    overflow: hidden;
    min-width: 0;
  }
</style>
