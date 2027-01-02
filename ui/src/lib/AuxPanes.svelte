<script lang="ts" module>
  /**
   * Aux pane identifiers switched in by the left SideRail.
   *
   * The canonical ids live in ./panes (`AuxPaneId`); "composer" / "convert"
   * remain accepted as legacy aliases so pre-existing call sites keep
   * compiling unchanged.
   */
  import type { AuxPaneId } from "./panes";

  export type PaneId = AuxPaneId | "composer" | "convert";

  export interface StructureRow {
    host: string;
    count: number;
    size: number;
  }

  export interface StructureChild {
    path: string;
    count: number;
    size: number;
  }

  export interface StructureGroup {
    host: string;
    count: number;
    size: number;
    children: StructureChild[];
  }

  /** One rule row as consumed by the filter / highlight panes. */
  export interface AuxRule {
    name: string;
    kind: string;
    hits: number;
    /**
     * Backend condition object (`rules_list`). When present the 命中次数
     * column is recomputed from the live events; otherwise `hits` is used.
     */
    condition?: Record<string, unknown>;
  }
</script>

<script lang="ts">
  /**
   * AuxPanes — a single file hosting all HDP auxiliary views plus the four
   * statistics panes (rendered by StatsPanes.svelte).
   *
   * App.svelte renders `<AuxPanes pane={...} event={...} events={...} />` and
   * switches the active view internally. Every color resolves through the
   * theme.css custom properties so light/dark both render correctly.
   */
  import "./theme.css";
  import type { TrafficEvent, HttpEvent } from "./eventStore.svelte";
  // `AuxPaneId` comes from the module script's import (same file scope).
  import { PANE_LABELS } from "./panes";
  import StatsPanes from "./StatsPanes.svelte";
  import {
    base64ToBytes,
    bodyBlocks,
    blockBytes,
    hexDump,
    opCodeName,
    prettyJson,
    previewOf,
    rawText,
    utf8ByteLength,
    utf8Bytes,
    wsBlocks,
  } from "./hdp";

  interface Props {
    pane: PaneId;
    event?: TrafficEvent | undefined;
    events?: TrafficEvent[];
    /** Real rule list from the backend (rules_list). */
    rules?: AuxRule[];
    /** Initial composer request-header text (one `名称: 值` per line). */
    headers?: string;
    /** Composer send callback (real replay_start). */
    onsend?: (vals: {
      method: string;
      url: string;
      proto: string;
      body: string;
      headers?: string;
    }) => void;
    /** 「+ 新建」on the filter / highlight toolbars (opens the rule dialog). */
    onnew?: (kind: "filter" | "highlight") => void;
    /** Highlight-pane checkbox toggle (App wires it to rules_update). */
    onToggle?: (id: string, enabled: boolean) => void;
    /** 「导出」on the filter / highlight toolbars (App saves a JSON file). */
    onexport?: (kind: "filter" | "highlight") => void;
    /** Bottom switch bar of the 转换 pane. */
    onswitchpane?: (pane: AuxPaneId) => void;
    /** Close button in the pane header (App clears the active pane). */
    onclose?: () => void;
  }
  let {
    pane,
    event,
    events = [],
    rules = [],
    headers = "",
    onsend,
    onnew,
    onToggle,
    onexport,
    onswitchpane,
    onclose,
  }: Props = $props();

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

  function fmtSize(bytes: number): string {
    return bytes < 1024 ? `${bytes} B` : `${kb(bytes)} KB`;
  }

  /** Wall-clock clock time of an absolute microsecond timestamp. */
  function fmtClock(micros: number): string {
    const d = new Date(micros / 1000);
    const p = (n: number): string => String(n).padStart(2, "0");
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${String(
      d.getMilliseconds(),
    ).padStart(3, "0")}`;
  }

  /** Pane header title; the messages pane is labelled 消息/事件 (HDP). */
  function paneLabel(p: PaneId): string {
    if (p === "messages") return "消息/事件";
    if (p === "composer") return PANE_LABELS.replay;
    if (p === "convert") return PANE_LABELS.transform;
    return PANE_LABELS[p];
  }

  /**
   * Byte length of a header list: every `名称: 值\r\n` line, summed as
   * UTF-8. Accepts `[name, value]` pairs as well as `{name, value}` objects.
   */
  function headerBytes(headers: unknown): number {
    if (!Array.isArray(headers)) return 0;
    const enc = new TextEncoder();
    let n = 0;
    for (const item of headers) {
      if (Array.isArray(item) && item.length >= 2) {
        n += enc.encode(`${String(item[0])}: ${String(item[1])}\r\n`).length;
      } else if (item && typeof item === "object") {
        const o = item as Record<string, unknown>;
        const name = o.name ?? o.key ?? o.header;
        if (name !== undefined && name !== null) {
          const value = o.value ?? o.val ?? "";
          n += enc.encode(`${String(name)}: ${String(value)}\r\n`).length;
        }
      }
    }
    return n;
  }

  /* ----------------------- Structure state ------------------------ */

  let structureGroups = $derived.by<StructureGroup[]>(() => {
    const hosts = new Map<string, StructureGroup>();
    const paths = new Map<string, Map<string, StructureChild>>();
    for (const ev of events) {
      const host = hostOf(ev);
      if (!host) continue;
      let group = hosts.get(host);
      if (!group) {
        group = { host, count: 0, size: 0, children: [] };
        hosts.set(host, group);
      }
      group.count += 1;
      group.size += sizeOf(ev);
      if (ev.type === "http") {
        const path = ev.path || "/";
        let byPath = paths.get(host);
        if (!byPath) {
          byPath = new Map<string, StructureChild>();
          paths.set(host, byPath);
        }
        let child = byPath.get(path);
        if (!child) {
          child = { path, count: 0, size: 0 };
          byPath.set(path, child);
        }
        child.count += 1;
        child.size += sizeOf(ev);
      }
    }
    const groups = [...hosts.values()];
    for (const group of groups) {
      const byPath = paths.get(group.host);
      group.children = byPath ? [...byPath.values()].sort((a, b) => b.size - a.size) : [];
    }
    return groups.sort((a, b) => b.size - a.size);
  });

  /** Domains the user folded away (absent = expanded, the default). */
  let collapsedHosts = $state<Record<string, boolean>>({});

  function toggleHost(host: string): void {
    collapsedHosts[host] = !collapsedHosts[host];
  }

  let structureTotal = $derived.by(() => ({
    count: structureGroups.reduce((s, r) => s + r.count, 0),
    size: structureGroups.reduce((s, r) => s + r.size, 0),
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
    const reqHeaders = headerBytes(http?.detail?.request_headers);
    const respHeaders = headerBytes(http?.detail?.response_headers);
    return {
      pid,
      app,
      ip,
      totalKb: kb(reqSize + respSize),
      method: http?.method ?? "",
      url: http ? `${http.host ?? ""}${http.path ?? ""}` : "",
      reqHeaderKb: kb(reqHeaders),
      reqBodyKb: kb(reqSize),
      status: http?.status ?? hdp?.status_code ?? "",
      respHeaderKb: kb(respHeaders),
      respBodyKb: kb(respSize),
    };
  });

  /* ---------------------- Timeline state -------------------------- */

  type TimelineKey = "time" | "size" | "dur";

  let tlTick = $state(0);
  let tlSort = $state<{ key: TimelineKey; dir: 1 | -1 }>({ key: "time", dir: 1 });

  function clickTlSort(key: TimelineKey): void {
    if (tlSort.key === key) {
      tlSort = { key, dir: tlSort.dir === 1 ? -1 : 1 };
    } else {
      tlSort = { key, dir: key === "time" ? 1 : -1 };
    }
  }

  function tlArrow(key: TimelineKey): string {
    if (tlSort.key !== key) return "";
    return tlSort.dir === 1 ? "▲" : "▼";
  }

  let timelineRows = $derived.by(() => {
    void tlTick; // 「刷新」forces a recompute of the current data.
    const rows = events
      .filter((ev) => isHttp(ev))
      .map((ev) => {
        const h = ev as HttpEvent;
        return {
          url: `${h.host ?? ""}${h.path ?? ""}`,
          ts: h.meta.timestamp_micros,
          durMs: (h.duration_micros ?? 0) / 1000,
          size: sizeOf(h),
        };
      });
    const { key, dir } = tlSort;
    rows.sort((a, b) => {
      if (key === "time") return dir * (a.ts - b.ts);
      if (key === "size") return dir * (a.size - b.size);
      return dir * (a.durMs - b.durMs);
    });
    return rows;
  });

  let timelineTotal = $derived.by(() => ({
    n: timelineRows.length,
    secs: (timelineRows.reduce((s, r) => s + r.durMs, 0) / 1000).toFixed(2),
    kb: kb(timelineRows.reduce((s, r) => s + r.size, 0)),
  }));

  /* ----------------------- Messages state ------------------------- */

  interface MessageRow {
    id: number;
    dir: string;
    off: string;
    ts: number;
    type: string;
    bytes: number;
    preview: string;
    payload: string;
    binary: boolean;
  }

  let mType = $state("");
  let mDir = $state("");
  let mQuery = $state("");
  let mSel = $state<number | null>(null);
  let mPayloadTab = $state<"info" | "pretty" | "raw" | "hex">("info");

  $effect(() => {
    void event;
    mType = "";
    mDir = "";
    mQuery = "";
    mSel = null;
    mPayloadTab = "info";
  });

  // Derive real frames from captured stream events (ws / sse / grpc / upgrade).
  let allMessageRows = $derived.by<MessageRow[]>(() => {
    const rows: MessageRow[] = [];
    const firstTs = events.length > 0 ? events[0].meta.timestamp_micros : 0;
    let id = 0;
    const push = (row: Omit<MessageRow, "id" | "off">): void => {
      id += 1;
      const off = Math.max(0, (row.ts - firstTs) / 1e6).toFixed(3);
      rows.push({ id, off, ...row });
    };

    for (const ev of events) {
      if (ev.type === "ws") {
        const payload = ev.preview ?? `[${ev.kind}]`;
        push({
          dir: "出站请求",
          ts: ev.meta.timestamp_micros,
          type: "WebSocket",
          bytes: ev.len,
          preview: previewOf(payload),
          payload,
          binary: false,
        });
      } else if (ev.type === "sse") {
        push({
          dir: "入站响应",
          ts: ev.meta.timestamp_micros,
          type: "SSE",
          bytes: utf8ByteLength(ev.data),
          preview: previewOf(ev.data),
          payload: ev.data,
          binary: false,
        });
      } else if (ev.type === "http") {
        const hdp = ev.detail?.hdp;
        const baseTs = ev.meta.timestamp_micros;
        if (hdp?.is_websocket) {
          for (const which of ["request", "response"] as const) {
            const dir = which === "request" ? "发送" : "接收";
            for (const block of wsBlocks(ev.detail, which)) {
              const binary = !!(block.payload_base64 || !block.is_text);
              const bytes = blockBytes(block);
              const op = opCodeName(block.op_code);
              push({
                dir,
                ts: block.timing_micros || baseTs,
                type: "WebSocket",
                bytes,
                preview: binary
                  ? `[${op}] (${bytes} 字节)`
                  : `[${op}] ${previewOf(block.content)}`,
                payload: block.content,
                binary,
              });
            }
          }
        } else if (hdp?.is_sse) {
          for (const sse of hdp.sse_events ?? []) {
            push({
              dir: "入站响应",
              ts: sse.timing_micros || baseTs,
              type: "SSE",
              bytes: utf8ByteLength(sse.data),
              preview: previewOf(sse.data),
              payload: sse.data,
              binary: false,
            });
          }
        } else if (hdp?.is_grpc) {
          for (const which of ["request", "response"] as const) {
            const dir = which === "request" ? "发送" : "接收";
            let n = 0;
            for (const block of bodyBlocks(ev.detail, which)) {
              n += 1;
              const binary = !!(block.payload_base64 || !block.is_text);
              const bytes = blockBytes(block);
              push({
                dir,
                ts: block.timing_micros || baseTs,
                type: "gRPC",
                bytes,
                preview: binary
                  ? `[消息 ${n}] (${bytes} 字节)`
                  : `[消息 ${n}] ${previewOf(block.content)}`,
                payload: block.content,
                binary,
              });
            }
          }
        } else if (ev.status === 101 || (ev.content_type ?? "").includes("event-stream")) {
          push({
            dir: "入站响应",
            ts: baseTs + (ev.duration_micros ?? 0),
            type: ev.status === 101 ? "Upgrade" : "事件流",
            bytes: ev.response_bytes,
            preview: `${ev.method} ${ev.path ?? ""}`,
            payload: rawText(ev, "response"),
            binary: false,
          });
        }
      }
    }
    return rows;
  });

  // Options are aggregated from the actual captured rows, so the dropdown
  // always matches the real `type` values present in the data.
  let messageTypeOptions = $derived([...new Set(allMessageRows.map((r) => r.type))]);

  let messageRows = $derived.by(() => {
    const q = mQuery.trim().toLowerCase();
    return allMessageRows.filter((r) => {
      if (mType && r.type !== mType) return false;
      if (mDir && r.dir !== mDir) return false;
      if (q && !r.preview.toLowerCase().includes(q)) return false;
      return true;
    });
  });

  let mSelected = $derived(messageRows.find((r) => r.id === mSel) ?? messageRows[0]);
  let mPretty = $derived(mSelected && !mSelected.binary ? prettyJson(mSelected.payload) : null);
  let mHex = $derived.by(() => {
    if (!mSelected) return "";
    const bytes = mSelected.binary
      ? base64ToBytes(mSelected.payload)
      : utf8Bytes(mSelected.payload);
    return hexDump(bytes);
  });

  /* ----------------------- Composer state ------------------------- */

  let cProto = $state("自动");
  let cMethod = $state("GET");
  let cUrl = $state("http://");
  let cTab = $state<"headers" | "body">("headers");
  // Seed the header editor from the optional `headers` prop (initial value).
  function initialHeaders(): string {
    return headers;
  }
  let cHeaders = $state(initialHeaders());
  let cBody = $state("");
  let cSending = $state(false);

  /** 清除: empty method / url / body / headers at once. */
  function cClear(): void {
    cMethod = "GET";
    cUrl = "http://";
    cHeaders = "";
    cBody = "";
  }

  async function cSend(): Promise<void> {
    if (!onsend) return;
    cSending = true;
    try {
      await onsend({
        method: cMethod,
        url: cUrl,
        proto: cProto,
        body: cBody,
        headers: cHeaders,
      });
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

  const SWITCH_TABS: { pane: AuxPaneId; label: string }[] = [
    { pane: "structure", label: "结构" },
    { pane: "messages", label: "WebSocket 消息" },
    { pane: "replay", label: "提交器" },
    { pane: "transform", label: "转换" },
  ];

  function switchActive(p: AuxPaneId): boolean {
    if (p === pane) return true;
    if (p === "transform" && pane === "convert") return true;
    if (p === "replay" && pane === "composer") return true;
    return false;
  }

  /* ------------------------- Filter state ------------------------- */

  let fTab = $state<"过滤掉" | "仅捕获">("过滤掉");
  let fQuery = $state("");
  let fTick = $state(0);
  /** 0 = backend order, -1 = hits desc, 1 = hits asc. */
  let fSortDir = $state<0 | 1 | -1>(0);

  function clickHitSort(): void {
    fSortDir = fSortDir >= 0 ? -1 : 1;
  }

  /**
   * Count live events matching one rule condition. Only the fields the
   * backend Condition schema supports are evaluated; a condition carrying
   * an unknown field cannot be matched precisely, so it counts as 0.
   */
  function matchCondition(cond: Record<string, unknown>, ev: HttpEvent): boolean {
    for (const [key, raw] of Object.entries(cond)) {
      if (raw === undefined || raw === null || raw === "") continue;
      switch (key) {
        case "host":
          if (String(raw) !== (ev.host ?? "")) return false;
          break;
        case "method":
          if (String(raw).toUpperCase() !== ev.method.toUpperCase()) return false;
          break;
        case "path_contains":
          if (!(ev.path ?? "").includes(String(raw))) return false;
          break;
        case "status":
          if (Number(raw) !== ev.status) return false;
          break;
        case "process":
          if (ev.meta.process?.name !== String(raw)) return false;
          break;
        case "port": {
          const suffix = `:${raw}`;
          const host = ev.host ?? "";
          const addr = ev.detail?.hdp?.server_addr ?? "";
          if (!host.endsWith(suffix) && !addr.endsWith(suffix)) return false;
          break;
        }
        default:
          // Unsupported field → cannot match precisely → count stays 0.
          return false;
      }
    }
    return true;
  }

  function conditionHits(cond: Record<string, unknown>): number {
    let n = 0;
    for (const ev of events) {
      if (isHttp(ev) && matchCondition(cond, ev)) n += 1;
    }
    return n;
  }

  let filterRows = $derived.by(() => {
    void fTick; // 「刷新」forces a recompute of the hit counts.
    const q = fQuery.trim().toLowerCase();
    const rows = rules
      .filter(
        (r) =>
          (r.kind === "filter" ||
            r.kind === "mock" ||
            r.kind === "modify" ||
            r.kind === "redirect") &&
          (!q || r.name.toLowerCase().includes(q)),
      )
      .map((r) => ({
        name: r.name,
        hits: r.condition ? conditionHits(r.condition) : r.hits,
      }));
    if (fSortDir === -1) rows.sort((a, b) => b.hits - a.hits);
    else if (fSortDir === 1) rows.sort((a, b) => a.hits - b.hits);
    return rows;
  });

  function hitArrow(): string {
    if (fSortDir === -1) return "▼";
    if (fSortDir === 1) return "▲";
    return "";
  }

  /* ------------------------ Highlight state ----------------------- */

  let hQuery = $state("");
  let hEnabled = $state(true);
  let hTick = $state(0);

  let highlightRows = $derived.by(() => {
    void hTick; // 「刷新」keeps the pane reactive with the filter pane.
    const q = hQuery.trim().toLowerCase();
    return rules.filter(
      (r) => r.kind === "highlight" && (!q || r.name.toLowerCase().includes(q)),
    );
  });
</script>

<div class="aux" data-pane={pane}>
  <div class="aux-head">
    <span class="aux-title">{paneLabel(pane)}</span>
    {#if onclose}
      <button type="button" class="aux-x" aria-label="关闭面板" title="关闭面板" onclick={onclose}>×</button>
    {/if}
  </div>

  {#if pane === "structure"}
    <div class="scroll">
      <table class="tbl">
        <thead>
          <tr><th>域名</th><th>数量</th><th>大小</th></tr>
        </thead>
        <tbody>
          {#each structureGroups as group (group.host)}
            <tr>
              <td>
                <button
                  type="button"
                  class="twist"
                  aria-label={collapsedHosts[group.host] ? "展开" : "折叠"}
                  aria-expanded={!collapsedHosts[group.host]}
                  onclick={() => toggleHost(group.host)}
                >
                  {collapsedHosts[group.host] ? "▶" : "▼"}
                </button>
                {group.host}
              </td>
              <td>{group.count}</td>
              <td>{kb(group.size)} KB</td>
            </tr>
            {#if !collapsedHosts[group.host]}
              {#each group.children as child (child.path)}
                <tr class="child">
                  <td class="indent">{child.path}</td>
                  <td>{child.count}</td>
                  <td>{kb(child.size)} KB</td>
                </tr>
              {/each}
            {/if}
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
    </div>

  {:else if pane === "summary"}
    <div class="scroll">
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
    </div>

  {:else if pane === "timeline"}
    <div class="bar">
      <button type="button" class="btn" onclick={() => (tlTick += 1)}>刷新</button>
    </div>
    <div class="scroll">
      <table class="tbl">
        <thead>
          <tr>
            <th>网址</th>
            <th>
              <button type="button" class="sortbtn" onclick={() => clickTlSort("time")}>
                时间 <span class="arrow">{tlArrow("time")}</span>
              </button>
            </th>
            <th>
              <button type="button" class="sortbtn" onclick={() => clickTlSort("size")}>
                大小 <span class="arrow">{tlArrow("size")}</span>
              </button>
            </th>
            <th>
              <button type="button" class="sortbtn" onclick={() => clickTlSort("dur")}>
                耗时 <span class="arrow">{tlArrow("dur")}</span>
              </button>
            </th>
          </tr>
        </thead>
        <tbody>
          {#each timelineRows as row, i (i)}
            <tr>
              <td>{row.url}</td>
              <td>{fmtClock(row.ts)}</td>
              <td>{fmtSize(row.size)}</td>
              <td>{row.durMs.toFixed(1)} ms</td>
            </tr>
          {/each}
        </tbody>
        <tfoot>
          <tr class="total"><td colspan="4">
            选中项目({timelineTotal.n}) / 总耗时({timelineTotal.secs} 秒) / 总大小({timelineTotal.kb} KB)
          </td></tr>
        </tfoot>
      </table>
    </div>

  {:else if pane === "messages"}
    <div class="mnote">已捕获类型：{messageTypeOptions.length > 0 ? messageTypeOptions.join("、") : "无"}</div>
    <div class="bar">
      <select bind:value={mType}>
        <option value="">所有类型</option>
        {#each messageTypeOptions as t (t)}
          <option value={t}>{t}</option>
        {/each}
      </select>
      <select bind:value={mDir}>
        <option value="">所有方向</option>
        <option value="出站请求">出站请求</option>
        <option value="入站响应">入站响应</option>
      </select>
      <input type="text" placeholder="搜索载荷......" bind:value={mQuery} />
    </div>
    {#if messageRows.length === 0}
      <p class="aux-empty">没有可显示的项目。</p>
      <p class="aux-empty hint">选择 WebSocket、SSE 或 gRPC 流</p>
    {:else}
      <div class="scroll">
        <table class="tbl">
          <thead>
            <tr><th>#</th><th>方向</th><th>偏移</th><th>类型</th><th>字节</th><th>预览</th></tr>
          </thead>
          <tbody>
            {#each messageRows as r (r.id)}
              <tr
                class:sel={mSelected?.id === r.id}
                role="button"
                tabindex="0"
                onclick={() => (mSel = r.id)}
                onkeydown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    mSel = r.id;
                  }
                }}
              >
                <td>{r.id}</td><td>{r.dir}</td><td>{r.off}</td><td>{r.type}</td><td>{r.bytes}</td><td>{r.preview}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <div class="tabs">
      {#each [{k:"信息",v:"info"},{k:"美化",v:"pretty"},{k:"原始",v:"raw"},{k:"十六进制",v:"hex"}] as t (t.v)}
        <button type="button" class="tab" class:active={mPayloadTab === t.v} onclick={() => mPayloadTab = t.v as typeof mPayloadTab}>{t.k}</button>
      {/each}
    </div>
    <div class="payload">
      {#if !mSelected}
        <p class="aux-empty">没有可显示的项目。</p>
      {:else if mPayloadTab === "info"}
        <table class="tbl kv">
          <tbody>
            <tr><td>时间</td><td>{fmtClock(mSelected.ts)}</td></tr>
            <tr><td>方向</td><td>{mSelected.dir}</td></tr>
            <tr><td>类型</td><td>{mSelected.type}</td></tr>
            <tr><td>大小</td><td>{fmtSize(mSelected.bytes)}</td></tr>
          </tbody>
        </table>
      {:else if mPayloadTab === "pretty"}
        {#if mSelected.binary}
          <p class="aux-empty">二进制数据（{mSelected.bytes} 字节），无法美化</p>
        {:else if mPretty !== null}
          <pre class="pre pre-json">{mPretty}</pre>
        {:else}
          <pre class="pre">{mSelected.payload}</pre>
        {/if}
      {:else if mPayloadTab === "raw"}
        {#if mSelected.binary}
          <p class="aux-empty">Base64 编码的二进制载荷</p>
        {/if}
        <pre class="pre">{mSelected.payload || "（空）"}</pre>
      {:else}
        {#if mSelected.binary}
          <p class="aux-empty">Base64 解码后的原始字节</p>
        {/if}
        <pre class="pre hex">{mHex || "（空）"}</pre>
      {/if}
    </div>

  {:else if pane === "replay" || pane === "composer"}
    <div class="bar">
      <select bind:value={cProto}>
        {#each ["自动", "HTTP/1.1", "HTTP/2"] as o}<option value={o}>{o}</option>{/each}
      </select>
      <select bind:value={cMethod}>
        {#each ["GET","POST","PUT","HEAD","DELETE","OPTIONS"] as o}<option value={o}>{o}</option>{/each}
      </select>
      <button type="button" class="btn" onclick={cClear}>清除</button>
      <input type="text" class="grow" bind:value={cUrl} />
      <button type="button" class="btn primary" onclick={cSend} disabled={cSending}>{cSending ? "发送中…" : "▶ 发送"}</button>
    </div>
    <textarea class="area heads" placeholder="请求头（每行 名称: 值）" bind:value={cHeaders}></textarea>
    <div class="tabs">
      <button type="button" class="tab" class:active={cTab === "headers"} onclick={() => cTab = "headers"}>头部</button>
      <button type="button" class="tab" class:active={cTab === "body"} onclick={() => cTab = "body"}>内容</button>
    </div>
    {#if cTab === "headers"}
      <textarea class="area" placeholder="请求头 (每行一个: 名称: 值)" bind:value={cHeaders}></textarea>
    {:else}
      <textarea class="area" placeholder="请求内容" bind:value={cBody}></textarea>
    {/if}

  {:else if pane === "transform" || pane === "convert"}
    <div class="bar">
      <select bind:value={cvMode}>
        <option value="URL解码">URL解码</option>
        <option value="URL编码">URL编码</option>
      </select>
    </div>
    <textarea class="area" placeholder="输入..." bind:value={cvInput}></textarea>
    <textarea class="area" readonly placeholder="输出...">{cvOutput}</textarea>
    <div class="switchbar" role="tablist">
      {#each SWITCH_TABS as t (t.pane)}
        <button
          type="button"
          class="stab"
          class:active={switchActive(t.pane)}
          role="tab"
          aria-selected={switchActive(t.pane)}
          onclick={() => onswitchpane?.(t.pane)}
        >
          {t.label}
        </button>
      {/each}
    </div>

  {:else if pane === "filter"}
    <div class="tabs">
      <button type="button" class="tab" class:active={fTab === "过滤掉"} onclick={() => fTab = "过滤掉"}>过滤掉</button>
      <button type="button" class="tab" class:active={fTab === "仅捕获"} onclick={() => fTab = "仅捕获"}>仅捕获</button>
    </div>
    <div class="bar">
      <input type="text" class="grow" placeholder="筛选规则" bind:value={fQuery} />
      <button type="button" class="btn" onclick={() => (fTick += 1)}>刷新</button>
      <button type="button" class="btn" onclick={() => onexport?.("filter")}>导出</button>
      <button type="button" class="btn primary" onclick={() => onnew?.("filter")}>+ 新建</button>
    </div>
    <div class="scroll">
      <table class="tbl">
        <thead>
          <tr>
            <th>名称</th>
            <th>
              <button type="button" class="sortbtn" onclick={clickHitSort}>
                命中次数 <span class="arrow">{hitArrow()}</span>
              </button>
            </th>
          </tr>
        </thead>
        <tbody>
          {#if filterRows.length === 0}
            <tr><td colspan="2" class="aux-empty">(暂无规则)</td></tr>
          {:else}
            {#each filterRows as r (r.name)}
              <tr><td>{r.name}</td><td>{r.hits}</td></tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>

  {:else if pane === "highlight"}
    <div class="bar">
      <input type="text" class="grow" placeholder="筛选规则" bind:value={hQuery} />
      <button type="button" class="btn" onclick={() => (hTick += 1)}>刷新</button>
      <button type="button" class="btn" onclick={() => onexport?.("highlight")}>导出</button>
      <button type="button" class="btn primary" onclick={() => onnew?.("highlight")}>+ 新建</button>
    </div>
    <div class="scroll">
      <table class="tbl">
        <thead><tr><th>启用</th><th>名称</th></tr></thead>
        <tbody>
          {#if highlightRows.length === 0}
            <tr>
              <td><input type="checkbox" bind:checked={hEnabled} /></td>
              <td>默认高亮</td>
            </tr>
          {:else}
            {#each highlightRows as r (r.name)}
              <tr>
                <td>
                  <input
                    type="checkbox"
                    checked
                    onchange={(e) => onToggle?.(r.name, (e.currentTarget as HTMLInputElement).checked)}
                  />
                </td>
                <td>{r.name}</td>
              </tr>
            {/each}
          {/if}
        </tbody>
      </table>
    </div>

  {:else if pane === "stats-domain" || pane === "stats-content" || pane === "stats-duration" || pane === "stats-size"}
    <StatsPanes pane={pane} {events} />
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
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex: none;
    padding: 4px 6px 4px 10px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    color: var(--text);
    font-size: 12px;
    font-weight: 600;
  }

  .aux-title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .aux-x {
    flex: none;
    width: 22px;
    height: 22px;
    padding: 0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    color: var(--text-dim);
    font: inherit;
    font-size: 14px;
    line-height: 1;
    cursor: pointer;
  }

  .aux-x:hover {
    background: var(--row-hover);
    border-color: var(--border);
    color: var(--text);
  }

  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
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

  .tbl tbody tr.sel {
    background: var(--row-selected);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .tbl tfoot tr.total td {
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

  .tbl tr.child td.indent {
    padding-left: 24px;
    color: var(--text-dim);
  }

  .twist {
    background: none;
    border: none;
    color: var(--text-dim);
    cursor: pointer;
    font-size: 10px;
    padding: 0 4px 0 0;
  }

  .twist:hover {
    color: var(--text);
  }

  .sortbtn {
    background: none;
    border: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    padding: 0;
  }

  .sortbtn .arrow {
    color: var(--accent);
    font-size: 10px;
  }

  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  .mnote {
    padding: 4px 8px;
    color: var(--text-dim);
    font-size: 11px;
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

  .area.heads {
    height: 64px;
    flex: none;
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

  .payload {
    flex: none;
    max-height: 40%;
    overflow: auto;
    padding: 4px 6px;
    background: var(--bg-raised);
    border-top: 1px solid var(--border);
  }

  pre.pre {
    margin: 0;
    padding: 5px 6px;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    color: var(--text);
  }

  pre.pre-json {
    color: var(--accent);
  }

  pre.pre.hex {
    white-space: pre;
    overflow-x: auto;
    word-break: normal;
  }

  .switchbar {
    display: flex;
    gap: 2px;
    margin-top: auto;
    padding: 4px 8px;
    background: var(--bg-raised);
    border-top: 1px solid var(--border);
  }

  .stab {
    font: inherit;
    font-size: 11px;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 3px 8px;
    cursor: pointer;
  }

  .stab:hover {
    color: var(--text);
  }

  .stab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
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
