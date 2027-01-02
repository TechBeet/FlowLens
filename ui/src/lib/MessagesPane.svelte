<script lang="ts">
  /**
   * 消息/事件 — single shared implementation used by the right-hand dock
   * (SidePanel) and the bottom auxiliary pane (AuxPanes).
   *
   * Messages are grouped by their source transaction/stream (collapsible) and
   * filtered by 类型 / 方向 / 搜索; the payload viewer keeps the
   * 信息 / 美化 / 原始 / 十六进制 tabs. 事件 shows the hdp.timings timeline.
   * Clicking a message row jumps to the row that produced it.
   */
  import type { TrafficEvent } from "./eventStore.svelte";
  import {
    base64ToBytes,
    buildMessages,
    buildStreamMessages,
    buildTimeline,
    hexDump,
    prettyJson,
    utf8Bytes,
    type MessageItem,
  } from "./hdp";

  interface Props {
    event?: TrafficEvent;
    events?: TrafficEvent[];
    /** Capture start (offsets are relative to it, like the 偏移 column). */
    firstTs?: number;
    /** Row jump callback (select + scroll the main table). */
    onselect?: (ev: TrafficEvent) => void;
  }
  let { event, events = [], firstTs = 0, onselect }: Props = $props();

  interface SourcedItem extends MessageItem {
    source?: TrafficEvent;
    group: string;
  }
  interface Group {
    key: string;
    label: string;
    source?: TrafficEvent;
    items: SourcedItem[];
  }

  let tab = $state<"messages" | "events">("messages");
  let typeFilter = $state("");
  let dirFilter = $state("");
  let query = $state("");
  let selectedId = $state<string | null>(null);
  let payloadTab = $state<"info" | "pretty" | "raw" | "hex">("info");
  let collapsed = $state<Record<string, boolean>>({});

  const PAYLOAD_TABS = [
    { key: "info", label: "信息" },
    { key: "pretty", label: "美化" },
    { key: "raw", label: "原始" },
    { key: "hex", label: "十六进制" },
  ] as const;

  function describeEvent(ev: TrafficEvent): string {
    switch (ev.type) {
      case "http": {
        const host = ev.host ?? ev.detail?.hdp?.server_name ?? "";
        return `${ev.method} ${host}${ev.path ?? ""}`.trim();
      }
      case "ws":
        return `WebSocket ${ev.kind} · ${ev.len} 字节`;
      case "sse":
        return `SSE ${ev.event ?? "message"}${ev.host ? ` · ${ev.host}` : ""}`;
      case "tls":
        return `TLS ${ev.handshake}${ev.sni ? ` · ${ev.sni}` : ""}`;
      case "connection":
        return `${ev.client.ip}:${ev.client.port} → ${ev.server.ip}:${ev.server.port}`;
      case "closed":
        return `连接关闭 (${ev.reason})`;
      default:
        return ev.type;
    }
  }

  function groupKeyOf(ev: TrafficEvent | undefined): string {
    if (!ev) return "current";
    const idx = events.indexOf(ev);
    return `ev-${idx >= 0 ? idx : "sel"}-${ev.meta.timestamp_micros}`;
  }

  let groups = $derived.by<Group[]>(() => {
    const out: Group[] = [];
    const addItems = (
      source: TrafficEvent | undefined,
      items: readonly MessageItem[],
      prefix: string,
    ): void => {
      if (items.length === 0) return;
      const key = groupKeyOf(source);
      let group = out.find((g) => g.key === key);
      if (!group) {
        group = {
          key,
          label: source ? describeEvent(source) : "当前事件",
          source,
          items: [],
        };
        out.push(group);
      }
      for (const item of items) {
        group.items.push({
          ...item,
          id: `${key}-${prefix}-${item.id}`,
          source,
          group: key,
        });
      }
    };

    // Selected event: request/response plus its stream frames.
    addItems(event, buildMessages(event, firstTs), "sel");
    // Every other captured stream event (absorbed from the bottom pane).
    for (const entry of buildStreamMessages(events, firstTs, event)) {
      addItems(entry.source, [entry.message], "stream");
    }
    return out;
  });

  let types = $derived([...new Set(groups.flatMap((g) => g.items.map((m) => m.type)))]);
  let filteredGroups = $derived.by<Group[]>(() => {
    const q = query.trim().toLowerCase();
    const out: Group[] = [];
    for (const group of groups) {
      const items = group.items.filter((m) => {
        if (typeFilter !== "" && m.type !== typeFilter) return false;
        if (dirFilter !== "" && m.direction !== dirFilter) return false;
        if (
          q !== "" &&
          !`${m.payload}\n${m.preview}\n${m.type}\n${group.label}`.toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      });
      if (items.length > 0) out.push({ ...group, items });
    }
    return out;
  });
  let messages = $derived(filteredGroups.flatMap((g) => g.items));
  let selected = $derived(messages.find((m) => m.id === selectedId) ?? messages[0]);
  let timeline = $derived(buildTimeline(event, firstTs));

  let prettyPayload = $derived.by(() => {
    if (!selected || selected.binary) return null;
    return prettyJson(selected.payload);
  });
  let hexText = $derived.by(() => {
    if (!selected) return "";
    const bytes = selected.binary ? base64ToBytes(selected.payload) : utf8Bytes(selected.payload);
    return hexDump(bytes);
  });

  // Reset the filters / selection whenever the selected row changes.
  $effect(() => {
    void event;
    typeFilter = "";
    dirFilter = "";
    query = "";
    selectedId = null;
    payloadTab = "info";
    collapsed = {};
  });

  function selectMessage(m: SourcedItem): void {
    selectedId = m.id;
    payloadTab = "info";
    if (m.source && onselect) onselect(m.source);
  }

  function toggleGroup(key: string): void {
    collapsed[key] = !collapsed[key];
  }

  function typeClass(type: string): string {
    if (type === "WebSocket") return "t-ws";
    if (type === "SSE") return "t-sse";
    if (type === "gRPC") return "t-grpc";
    if (type.startsWith("HTTP/")) return "t-http";
    return "";
  }
</script>

<div class="mp">
  <div class="stabs" role="tablist">
    <button
      class="stab"
      class:active={tab === "messages"}
      role="tab"
      aria-selected={tab === "messages"}
      onclick={() => (tab = "messages")}>消息</button
    >
    <button
      class="stab"
      class:active={tab === "events"}
      role="tab"
      aria-selected={tab === "events"}
      onclick={() => (tab = "events")}>事件</button
    >
  </div>

  {#if tab === "messages"}
    <div class="mnote">
      已捕获类型：{types.length > 0 ? types.join("、") : "无"}
    </div>
    <div class="filters">
      <select class="sf" bind:value={typeFilter} aria-label="按消息类型筛选">
        <option value="">所有类型</option>
        {#each types as t (t)}
          <option value={t}>{t}</option>
        {/each}
      </select>
      <select class="sf" bind:value={dirFilter} aria-label="按消息方向筛选">
        <option value="">所有方向</option>
        <option value="outbound">出站请求</option>
        <option value="inbound">入站响应</option>
      </select>
      <input class="sq" placeholder="搜索载荷" bind:value={query} aria-label="搜索载荷" />
    </div>
    <div class="mtable">
      <div class="mhead mrow">
        <span class="c-idx">#</span>
        <span>方向</span>
        <span>偏移</span>
        <span>类型</span>
        <span class="c-num">字节</span>
        <span>预览</span>
      </div>
      <div class="mrows">
        {#if filteredGroups.length === 0}
          <div class="empty">没有可显示的项目。<br /><span class="hint">选择 WebSocket、SSE 或 gRPC 流</span></div>
        {:else}
          {#each filteredGroups as group (group.key)}
            <div
              class="mgroup"
              role="button"
              tabindex="0"
              aria-expanded={!collapsed[group.key]}
              title={group.label}
              onclick={() => toggleGroup(group.key)}
              onkeydown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  toggleGroup(group.key);
                }
              }}
            >
              <span class="twisty" aria-hidden="true">{collapsed[group.key] ? "▶" : "▼"}</span>
              <span class="glabel">{group.label}</span>
              <span class="gcount">{group.items.length}</span>
            </div>
            {#if !collapsed[group.key]}
              {#each group.items as m, i (m.id)}
                <div
                  class="mrow mdata"
                  class:sel={selected?.id === m.id}
                  role="button"
                  tabindex="0"
                  title={`${m.directionLabel} · ${m.type} · ${m.bytes} 字节（点击跳转到对应行）`}
                  onclick={() => selectMessage(m)}
                  onkeydown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      selectMessage(m);
                    }
                  }}
                >
                  <span class="c-idx">{i + 1}</span>
                  <span class="c-dir {m.direction}">{m.directionLabel}</span>
                  <span class="c-num">{m.offset}</span>
                  <span class="c-type {typeClass(m.type)}">{m.type}</span>
                  <span class="c-num">{m.bytes}</span>
                  <span class="c-prev" title={m.preview}>{m.preview}</span>
                </div>
              {/each}
            {/if}
          {/each}
        {/if}
      </div>
    </div>
    <div class="ptabs" role="tablist">
      {#each PAYLOAD_TABS as t (t.key)}
        <button
          class="ptab"
          class:active={payloadTab === t.key}
          role="tab"
          aria-selected={payloadTab === t.key}
          onclick={() => (payloadTab = t.key)}>{t.label}</button
        >
      {/each}
    </div>
    <div class="pbody">
      {#if !selected}
        <div class="empty">没有可显示的项目。</div>
      {:else if payloadTab === "info"}
        <table class="meta">
          <tbody>
            {#each selected.meta as [k, v] (k)}
              <tr><th>{k}</th><td>{v}</td></tr>
            {/each}
          </tbody>
        </table>
      {:else if payloadTab === "pretty"}
        {#if selected.binary}
          <p class="none">二进制数据（{selected.bytes} 字节），无法美化</p>
        {:else if prettyPayload !== null}
          <pre class="p pre-json">{prettyPayload}</pre>
        {:else}
          <pre class="p">{selected.payload}</pre>
        {/if}
      {:else if payloadTab === "raw"}
        {#if selected.binary}
          <p class="none">Base64 编码的二进制载荷</p>
        {/if}
        <pre class="p">{selected.payload || "（空）"}</pre>
      {:else}
        {#if selected.binary}
          <p class="none">Base64 解码后的原始字节</p>
        {/if}
        <pre class="p hex">{hexText || "（空）"}</pre>
      {/if}
    </div>
  {:else}
    <div class="mtable">
      <div class="mhead trow">
        <span class="c-idx">#</span>
        <span>偏移</span>
        <span>类型</span>
        <span>描述</span>
      </div>
      <div class="mrows">
        {#if timeline.length === 0}
          <div class="empty">没有可显示的项目。</div>
        {:else}
          {#each timeline as item (item.index)}
            <div class="trow tdata" class:err={item.kind === "错误"}>
              <span class="c-idx">{item.index}</span>
              <span class="c-num">{item.offset}</span>
              <span class="c-kind">{item.kind}</span>
              <span class="c-desc" title={item.description}>{item.description}</span>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  {/if}
</div>

<style>
  .mp {
    flex: 1;
    min-height: 0;
    min-width: 0;
    display: flex;
    flex-direction: column;
    background: var(--bg);
    color: var(--text);
    font-size: 12px;
  }
  .stabs {
    flex: none;
    display: flex;
    align-items: center;
    gap: 2px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
    padding: 0 4px;
  }
  .stab {
    font: inherit;
    font-size: 12px;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 4px 10px;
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
  .mnote {
    flex: none;
    padding: 3px 8px;
    color: var(--text-dim);
    font-size: 11px;
    border-bottom: 1px solid var(--border);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .empty {
    color: var(--text-dim);
    font-size: 12px;
    padding: 16px;
    text-align: center;
    line-height: 1.6;
  }
  .empty .hint {
    font-size: 11px;
    font-style: italic;
  }
  .filters {
    flex: none;
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    padding: 4px 6px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
  }
  .sf {
    font: inherit;
    font-size: 11px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 1px 3px;
    max-width: 96px;
    cursor: pointer;
  }
  .sq {
    flex: 1;
    min-width: 70px;
    font: inherit;
    font-size: 11px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 1px 5px;
    outline: none;
  }
  .sf:focus,
  .sq:focus {
    border-color: var(--accent);
  }
  .mtable {
    flex: 1 1 50%;
    min-height: 0;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .mrow {
    display: grid;
    grid-template-columns: 20px 48px 36px 46px 34px minmax(0, 1fr);
    align-items: center;
    gap: 4px;
    padding: 0 6px;
    white-space: nowrap;
    font-size: 11px;
  }
  .trow {
    display: grid;
    grid-template-columns: 20px 38px 72px minmax(0, 1fr);
    align-items: center;
    gap: 4px;
    padding: 0 6px;
    white-space: nowrap;
    font-size: 11px;
  }
  .mhead {
    flex: none;
    height: 22px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    color: var(--text-dim);
  }
  .mrows {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }
  .mgroup {
    display: flex;
    align-items: center;
    gap: 4px;
    height: 22px;
    padding: 0 6px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    color: var(--text);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    position: sticky;
    top: 0;
    z-index: 1;
  }
  .mgroup:hover {
    background: var(--row-hover);
  }
  .twisty {
    flex: none;
    color: var(--text-dim);
    font-size: 9px;
  }
  .glabel {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .gcount {
    flex: none;
    color: var(--text-dim);
    font-weight: 400;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .mdata,
  .tdata {
    height: 21px;
    border-bottom: 1px solid var(--border);
    cursor: pointer;
  }
  .mdata:hover,
  .tdata:hover {
    background: var(--row-hover);
  }
  .mdata.sel {
    background: var(--row-selected);
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .tdata.err {
    background: rgba(248, 81, 73, 0.12);
  }
  .c-idx {
    color: var(--text-dim);
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .c-num {
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
    color: var(--text);
  }
  .c-dir {
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .c-dir.outbound {
    color: var(--accent);
  }
  .c-dir.inbound {
    color: var(--status-2xx);
  }
  .c-type {
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text-dim);
  }
  .c-type.t-ws {
    color: var(--status-3xx);
  }
  .c-type.t-sse {
    color: var(--status-3xx);
  }
  .c-type.t-grpc {
    color: var(--type-grpc);
  }
  .c-type.t-http {
    color: var(--accent);
  }
  .c-prev,
  .c-desc {
    overflow: hidden;
    text-overflow: ellipsis;
    color: var(--text);
  }
  .c-kind {
    color: var(--accent);
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .tdata.err .c-kind,
  .tdata.err .c-desc {
    color: var(--status-5xx);
  }
  .ptabs {
    flex: none;
    display: flex;
    align-items: center;
    gap: 2px;
    background: var(--bg-raised);
    border-top: 1px solid var(--border);
    border-bottom: 1px solid var(--border);
    padding: 0 4px;
  }
  .ptab {
    font: inherit;
    font-size: 11px;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 3px 8px;
    cursor: pointer;
  }
  .ptab:hover {
    color: var(--text);
  }
  .ptab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }
  .pbody {
    flex: 1 1 50%;
    min-height: 0;
    overflow: auto;
    padding: 5px 6px;
  }
  .meta {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
    table-layout: fixed;
  }
  .meta th {
    width: 36%;
    text-align: left;
    font-weight: 400;
    color: var(--text-dim);
    vertical-align: top;
    padding: 2px 6px 2px 0;
    border-bottom: 1px solid var(--border);
    overflow-wrap: anywhere;
  }
  .meta td {
    color: var(--text);
    padding: 2px 0;
    border-bottom: 1px solid var(--border);
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  pre.p {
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
  pre.p.pre-json {
    color: var(--accent);
  }
  pre.p.hex {
    white-space: pre;
    overflow-x: auto;
    word-break: normal;
    color: var(--text);
  }
  .none {
    color: var(--text-dim);
    margin: 0 0 4px;
    font-style: italic;
    font-size: 11px;
  }
</style>
