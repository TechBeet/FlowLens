<script lang="ts" module>
  /**
   * Aux pane identifiers switched in by the left SideRail.
   */
  export type PaneId =
    | "structure"
    | "summary"
    | "timeline"
    | "messages"
    | "composer"
    | "convert"
    | "filter"
    | "highlight";

  export interface StructureRow {
    host: string;
    count: number;
    size: number;
  }
</script>

<script lang="ts">
  /**
   * AuxPanes — a single file hosting all eight HDP auxiliary views.
   *
   * App.svelte renders `<AuxPanes pane={...} event={...} events={...} />` and
   * switches the active view internally. Every color resolves through the
   * theme.css custom properties so light/dark both render correctly.
   */
  import "./theme.css";
  import type { TrafficEvent, HttpEvent } from "./eventStore.svelte";

  interface Props {
    pane: PaneId;
    event?: TrafficEvent | undefined;
    events?: TrafficEvent[];
    /** Real rule list from the backend (rules_list). */
    rules?: { name: string; kind: string; hits: number }[];
    /** Composer send callback (real replay_start). */
    onsend?: (vals: { method: string; url: string; proto: string; body: string }) => void;
  }
  let { pane, event, events = [], rules = [], onsend }: Props = $props();

  /* --------------------------- helpers ---------------------------- */

  function isHttp(ev: TrafficEvent | undefined): ev is HttpEvent {
    return !!ev && ev.type === "http";
  }

  function hostOf(ev: TrafficEvent): string {
    if (ev.type === "http") {
      return ev.host ?? ev.detail?.hdp?.server_name ?? ev.path ?? "";
    }
    if (ev.type === "connection") return `${ev.server.ip}:${ev.server.port}`;
    if (ev.type === "sse") return ev.host ?? "";
    return "";
  }

  function sizeOf(ev: TrafficEvent): number {
    if (ev.type === "http") return ev.request_bytes + ev.response_bytes;
    if (ev.type === "packet") return ev.len;
    if (ev.type === "ws") return ev.len;
    return 0;
  }

  function kb(bytes: number): string {
    return (bytes / 1024).toFixed(1);
  }

  /* ----------------------- Structure state ------------------------ */

  let structureRows = $derived.by<StructureRow[]>(() => {
    const map = new Map<string, StructureRow>();
    for (const ev of events) {
      const host = hostOf(ev);
      if (!host) continue;
      const row = map.get(host) ?? { host, count: 0, size: 0 };
      row.count += 1;
      row.size += sizeOf(ev);
      map.set(host, row);
    }
    return [...map.values()].sort((a, b) => b.size - a.size);
  });

  let structureTotal = $derived.by(() => ({
    count: structureRows.reduce((s, r) => s + r.count, 0),
    size: structureRows.reduce((s, r) => s + r.size, 0),
  }));

  /* ----------------------- Summary state -------------------------- */

  let summary = $derived.by(() => {
    const http = isHttp(event) ? event : undefined;
    const hdp = http?.detail?.hdp;
    const pid = http?.meta.process?.pid ?? 0;
    const app = hdp?.application ?? http?.meta.process?.name ?? "";
    const ip = hdp?.server_addr ?? http?.tx?.ip_addr ?? "";
    const reqSize = http?.request_bytes ?? 0;
    const respSize = http?.response_bytes ?? 0;
    return {
      pid,
      app,
      ip,
      totalKb: kb(reqSize + respSize),
      method: http?.method ?? "",
      url: http ? `${http.host ?? ""}${http.path ?? ""}` : "",
      reqHeaderKb: kb(http?.detail?.request_headers?.length ? 0 : 0),
      reqBodyKb: kb(reqSize),
      status: http?.status ?? hdp?.status_code ?? "",
      respHeaderKb: kb(http?.detail?.response_headers?.length ? 0 : 0),
      respBodyKb: kb(respSize),
    };
  });

  /* ---------------------- Timeline state -------------------------- */

  let timelineRows = $derived.by(() =>
    events
      .filter((ev) => isHttp(ev))
      .map((ev) => {
        const h = ev as HttpEvent;
        return {
          url: `${h.host ?? ""}${h.path ?? ""}`,
          durMs: ((h.duration_micros ?? 0) / 1000).toFixed(1),
          size: sizeOf(h),
        };
      }),
  );

  let timelineTotal = $derived.by(() => ({
    n: timelineRows.length,
    secs: (timelineRows.reduce((s, r) => s + Number(r.durMs), 0) / 1000).toFixed(2),
    kb: kb(timelineRows.reduce((s, r) => s + r.size, 0)),
  }));

  /* ----------------------- Messages state ------------------------- */

  let mType = $state("");
  let mDir = $state("");
  let mQuery = $state("");
  let mPayloadTab = $state<"info" | "pretty" | "raw" | "hex">("info");

  $effect(() => {
    void event;
    mType = "";
    mDir = "";
    mQuery = "";
    mPayloadTab = "info";
  });

  let messageRows = $derived.by(() => {
    const q = mQuery.trim().toLowerCase();
    // Derive real frames from captured stream events (ws / sse / http bodies).
    const rows: { id: number; dir: string; off: string; type: string; bytes: number; preview: string }[] = [];
    let id = 0;
    for (const ev of events) {
      if (ev.type === "ws") {
        id += 1;
        rows.push({ id, dir: "发送", off: "0.000", type: "WebSocket", bytes: ev.len, preview: ev.preview ?? "" });
      } else if (ev.type === "sse") {
        id += 1;
        rows.push({ id, dir: "接收", off: "0.000", type: "SSE", bytes: ev.data.length, preview: ev.data.slice(0, 80) });
      } else if (ev.type === "http" && (ev.status === 101 || (ev.content_type ?? "").includes("event-stream"))) {
        id += 1;
        rows.push({ id, dir: "接收", off: "0.000", type: ev.status === 101 ? "Upgrade" : "事件流", bytes: ev.response_bytes, preview: `${ev.method} ${ev.path ?? ""}` });
      }
    }
    return rows.filter((r) => {
      if (mType && r.type !== mType) return false;
      if (mDir && r.dir !== mDir) return false;
      if (q && !r.preview.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  /* ----------------------- Composer state ------------------------- */

  let cProto = $state("自动");
  let cMethod = $state("GET");
  let cUrl = $state("http://");
  let cTab = $state<"headers" | "body">("headers");
  let cHeaders = $state("");
  let cBody = $state("");
  let cSending = $state(false);

  async function cSend(): Promise<void> {
    if (!onsend) return;
    cSending = true;
    try {
      await onsend({ method: cMethod, url: cUrl, proto: cProto, body: cBody });
    } finally {
      cSending = false;
    }
  }

  /* ------------------------ Convert state ------------------------- */

  let cvMode = $state("URL解码");
  let cvInput = $state("");
  let cvOutput = $derived.by(() => {
    try {
      return cvMode === "URL解码" ? decodeURIComponent(cvInput) : encodeURIComponent(cvInput);
    } catch {
      return "(无法转换)";
    }
  });

  /* ------------------------- Filter state ------------------------- */

  let fTab = $state<"过滤掉" | "仅捕获">("过滤掉");
  let fQuery = $state("");

  /* ------------------------ Highlight state ----------------------- */

  let hQuery = $state("");
  let hEnabled = $state(true);

  const PANE_LABEL: Record<PaneId, string> = {
    structure: "结构",
    summary: "摘要",
    timeline: "时间线",
    messages: "消息",
    composer: "请求发送器",
    convert: "转换",
    filter: "筛选",
    highlight: "高亮",
  };
</script>

<div class="aux" data-pane={pane}>
  <div class="aux-head">{PANE_LABEL[pane]}</div>

  {#if pane === "structure"}
    <table class="tbl">
      <thead>
        <tr><th>域名</th><th>数量</th><th>大小</th></tr>
      </thead>
      <tbody>
        {#each structureRows as row (row.host)}
          <tr>
            <td>{row.host}</td>
            <td>{row.count}</td>
            <td>{kb(row.size)} KB</td>
          </tr>
        {/each}
      </tbody>
      <tfoot>
        <tr class="total">
          <td>总计</td>
          <td>{structureTotal.count}</td>
          <td>{kb(structureTotal.size)} KB</td>
        </tr>
      </tfoot>
    </table>

  {:else if pane === "summary"}
    <table class="tbl kv">
      <tbody>
        <tr class="grp"><td colspan="2">主界面</td></tr>
        <tr><td>进程ID</td><td>{summary.pid}</td></tr>
        <tr><td>应用程序</td><td>{summary.app}</td></tr>
        <tr><td>IP地址</td><td>{summary.ip}</td></tr>
        <tr><td>总大小(KB)</td><td>{summary.totalKb}</td></tr>
        <tr class="grp"><td colspan="2">请求详情</td></tr>
        <tr><td>方法</td><td>{summary.method}</td></tr>
        <tr><td>URL</td><td>{summary.url}</td></tr>
        <tr><td>头部大小(KB)</td><td>{summary.reqHeaderKb}</td></tr>
        <tr><td>内容大小(KB)</td><td>{summary.reqBodyKb}</td></tr>
        <tr class="grp"><td colspan="2">响应详情</td></tr>
        <tr><td>状态</td><td>{summary.status}</td></tr>
        <tr><td>头部大小(KB)</td><td>{summary.respHeaderKb}</td></tr>
        <tr><td>内容大小(KB)</td><td>{summary.respBodyKb}</td></tr>
      </tbody>
    </table>

  {:else if pane === "timeline"}
    <table class="tbl">
      <thead>
        <tr><th>网址</th><th>时间线</th></tr>
      </thead>
      <tbody>
        {#each timelineRows as row, i (i)}
          <tr><td>{row.url}</td><td>{row.durMs} ms</td></tr>
        {/each}
      </tbody>
      <tfoot>
        <tr class="total"><td colspan="2">
          选中项目({timelineTotal.n}) / 总耗时({timelineTotal.secs} 秒) / 总大小({timelineTotal.kb} KB)
        </td></tr>
      </tfoot>
    </table>

  {:else if pane === "messages"}
    <div class="bar">
      <select bind:value={mType}>
        <option value="">所有类型</option>
        <option value="请求">请求</option>
        <option value="响应">响应</option>
      </select>
      <select bind:value={mDir}>
        <option value="">所有方向</option>
        <option value="发送">发送</option>
        <option value="接收">接收</option>
      </select>
      <input type="text" placeholder="搜索载荷......" bind:value={mQuery} />
    </div>
    {#if messageRows.length === 0}
      <p class="aux-empty">没有可显示的项目。</p>
      <p class="aux-empty hint">选择 WebSocket、SSE 或 gRPC 流</p>
    {:else}
      <table class="tbl">
        <thead>
          <tr><th>#</th><th>方向</th><th>偏移</th><th>类型</th><th>字节</th><th>预览</th></tr>
        </thead>
        <tbody>
          {#each messageRows as r (r.id)}
            <tr><td>{r.id}</td><td>{r.dir}</td><td>{r.off}</td><td>{r.type}</td><td>{r.bytes}</td><td>{r.preview}</td></tr>
          {/each}
        </tbody>
      </table>
    {/if}
    <div class="tabs">
      {#each [{k:"信息",v:"info"},{k:"美化",v:"pretty"},{k:"原始",v:"raw"},{k:"十六进制",v:"hex"}] as t (t.v)}
        <button type="button" class="tab" class:active={mPayloadTab === t.v} onclick={() => mPayloadTab = t.v as typeof mPayloadTab}>{t.k}</button>
      {/each}
    </div>

  {:else if pane === "composer"}
    <div class="bar">
      <select bind:value={cProto}>
        {#each ["自动", "HTTP/1.1", "HTTP/2"] as o}<option value={o}>{o}</option>{/each}
      </select>
      <select bind:value={cMethod}>
        {#each ["GET","POST","PUT","HEAD","DELETE","OPTIONS"] as o}<option value={o}>{o}</option>{/each}
      </select>
      <input type="text" class="grow" bind:value={cUrl} />
      <button type="button" class="btn primary" onclick={cSend} disabled={cSending}>{cSending ? "发送中…" : "▶ 发送"}</button>
    </div>
    <div class="tabs">
      <button type="button" class="tab" class:active={cTab === "headers"} onclick={() => cTab = "headers"}>头部</button>
      <button type="button" class="tab" class:active={cTab === "body"} onclick={() => cTab = "body"}>内容</button>
    </div>
    {#if cTab === "headers"}
      <textarea class="area" placeholder="请求头 (每行一个: 名称: 值)" bind:value={cHeaders}></textarea>
    {:else}
      <textarea class="area" placeholder="请求内容" bind:value={cBody}></textarea>
    {/if}

  {:else if pane === "convert"}
    <div class="bar">
      <select bind:value={cvMode}>
        <option value="URL解码">URL解码</option>
        <option value="URL编码">URL编码</option>
      </select>
    </div>
    <textarea class="area" placeholder="输入..." bind:value={cvInput}></textarea>
    <textarea class="area" readonly placeholder="输出...">{cvOutput}</textarea>

  {:else if pane === "filter"}
    <div class="tabs">
      <button type="button" class="tab" class:active={fTab === "过滤掉"} onclick={() => fTab = "过滤掉"}>过滤掉</button>
      <button type="button" class="tab" class:active={fTab === "仅捕获"} onclick={() => fTab = "仅捕获"}>仅捕获</button>
    </div>
    <div class="bar">
      <input type="text" class="grow" placeholder="筛选规则" bind:value={fQuery} />
      <button type="button" class="btn success">+ 新建</button>
    </div>
    <table class="tbl">
      <thead><tr><th>名称</th><th>命中次数</th></tr></thead>
      <tbody>
        {#if rules.length === 0}
          <tr><td colspan="2" class="aux-empty">(暂无规则)</td></tr>
        {:else}
          {#each rules.filter((r) => r.kind === "filter" || r.kind === "mock" || r.kind === "modify" || r.kind === "redirect") as r (r.name)}
            <tr><td>{r.name}</td><td>{r.hits}</td></tr>
          {/each}
        {/if}
      </tbody>
    </table>

  {:else if pane === "highlight"}
    <div class="bar">
      <input type="text" class="grow" placeholder="筛选规则" bind:value={hQuery} />
      <button type="button" class="btn success">+ 新建</button>
    </div>
    <table class="tbl">
      <thead><tr><th>启用</th><th>名称</th></tr></thead>
      <tbody>
        {#if rules.filter((r) => r.kind === "highlight").length === 0}
          <tr>
            <td><input type="checkbox" bind:checked={hEnabled} /></td>
            <td>默认高亮</td>
          </tr>
        {:else}
          {#each rules.filter((r) => r.kind === "highlight") as r (r.name)}
            <tr>
              <td><input type="checkbox" checked /></td>
              <td>{r.name}</td>
            </tr>
          {/each}
        {/if}
      </tbody>
    </table>
  {/if}
</div>

<style>
  .aux {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg);
    color: var(--text);
    border-top: 1px solid var(--border);
    font-size: 12px;
    overflow: hidden;
  }

  .aux-head {
    padding: 4px 8px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    color: var(--text-dim);
    font-weight: 600;
  }

  .tbl {
    width: 100%;
    border-collapse: collapse;
  }

  .tbl th,
  .tbl td {
    text-align: left;
    padding: 3px 8px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 320px;
  }

  .tbl thead th {
    background: var(--bg-toolbar);
    color: var(--text-dim);
    position: sticky;
    top: 0;
  }

  .tbl tbody tr:hover {
    background: var(--row-hover);
  }

  .tbl tfoot.total td {
    font-weight: 600;
    background: var(--bg-raised);
  }

  .tbl.kv td:first-child {
    color: var(--text-dim);
    width: 160px;
  }

  .tbl tr.grp td {
    font-weight: 600;
    background: var(--bg-toolbar);
  }

  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  .grow {
    flex: 1;
  }

  input[type="text"],
  select,
  textarea {
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 6px;
    font-size: 12px;
    font-family: inherit;
  }

  .area {
    width: auto;
    margin: 6px 8px;
    height: 120px;
    resize: vertical;
  }

  .tabs {
    display: flex;
    gap: 2px;
    padding: 4px 8px 0;
    border-bottom: 1px solid var(--border);
  }

  .tab {
    background: transparent;
    color: var(--text-dim);
    border: 1px solid transparent;
    border-bottom: none;
    border-radius: 3px 3px 0 0;
    padding: 4px 12px;
    cursor: pointer;
    font-size: 12px;
  }

  .tab.active {
    color: var(--text);
    background: var(--bg-raised);
    border-color: var(--border);
  }

  .btn {
    background: var(--bg-toolbar);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 12px;
    cursor: pointer;
    font-size: 12px;
  }

  .btn.primary {
    background: var(--accent);
    color: #fff;
    border-color: var(--accent);
  }

  .btn.success {
    background: var(--status-2xx);
    color: #fff;
    border-color: var(--status-2xx);
  }

  .aux-empty {
    color: var(--text-dim);
    padding: 12px 16px;
    margin: 0;
  }

  .aux-empty.hint {
    padding-top: 0;
    font-style: italic;
  }
</style>
