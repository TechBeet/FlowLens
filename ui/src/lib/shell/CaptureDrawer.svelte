<script lang="ts">
  import { ROW_KINDS, type RowKind } from "../filter";
  import {
    installCa,
    refreshProxy,
    registerCaButton,
    setCaptureScope,
  } from "../actions/capture";
  import { exportHar, importHar } from "../actions/export";
  import { capture } from "../stores/capture.svelte";
  import { selection, store } from "../stores/selection.svelte";
  import { ui } from "../stores/ui.svelte";

  const KIND_LABEL: Record<RowKind, string> = {
    packet: "数据包",
    connection: "连接",
    http: "HTTP",
    closed: "关闭",
    tls: "TLS",
    ws: "WebSocket",
    sse: "SSE",
  };

  let caButton = $state<HTMLButtonElement>();
  $effect(() => {
    registerCaButton(caButton);
    return () => registerCaButton(undefined);
  });
</script>

<aside class="drawer">
  <div class="drawer-head">
    <span>捕获状态</span>
    <button
      class="drawer-x"
      aria-label="关闭捕获状态面板"
      title="关闭"
      onclick={() => (ui.panelOpen = false)}
    >×</button>
  </div>
  <section class="pane" id="ca-section">
    <h2>捕获</h2>
    <div class="kv">
      <span class="k">状态</span>
      <span
        class="v"
        class:ok={capture.captureOk}
        class:bad={capture.state.startsWith("service unavailable")}
      >
        {capture.state}
      </span>
      <span class="k">模式</span><span class="v">{capture.mode}</span>
      <span class="k">引擎</span><span class="v">{capture.proxyInfo?.engine ?? "—"}</span>
      <span class="k">代理地址</span><span class="v">{capture.proxyInfo?.listen ?? "—"}</span>
      <span class="k">CA 状态</span>
      <span
        class="v"
        class:ok={capture.proxyInfo?.ca_status?.startsWith("installed")}
        class:bad={capture.proxyInfo?.ca_status === "not_installed"}
      >
        {capture.proxyInfo?.ca_status ?? "—"}
      </span>
    </div>
    <div class="controls proxy-controls">
      <button bind:this={caButton} onclick={() => void installCa()}>安装 CA 证书</button>
      <button onclick={() => void refreshProxy()}>刷新代理状态</button>
    </div>
    {#if capture.proxyNote}
      <p class="proxy-note">{capture.proxyNote}</p>
    {/if}
  </section>
  <section class="pane">
    <h2>捕获范围</h2>
    <label class="scope-toggle" title="捕获所有 TCP 端口的明文与 TLS 流量；关闭后仅捕获 80/443，可能漏掉本地开发服务等非标准端口。">
      <input
        type="checkbox"
        checked={capture.whitelist.capture_all_ports ?? true}
        onchange={(e) =>
          void setCaptureScope("capture_all_ports", (e.currentTarget as HTMLInputElement).checked)}
      />全端口捕获
    </label>
    <label class="scope-toggle" title="捕获 127.0.0.1 / ::1 本机回环流量（本地开发服务、本地代理）；关闭可避免抓到本机噪声，但会漏掉回环请求。">
      <input
        type="checkbox"
        checked={capture.whitelist.capture_loopback ?? true}
        onchange={(e) =>
          void setCaptureScope("capture_loopback", (e.currentTarget as HTMLInputElement).checked)}
      />回环捕获 (127.0.0.1)
    </label>
    <label class="scope-toggle" title="丢弃非代理进程的 UDP 443 (QUIC)，迫使浏览器回退 TCP 443 以便解密；关闭后不再触碰 QUIC，但 HTTP/3 站点可能漏抓。">
      <input
        type="checkbox"
        checked={capture.whitelist.block_quic ?? true}
        onchange={(e) =>
          void setCaptureScope("block_quic", (e.currentTarget as HTMLInputElement).checked)}
      />阻断 QUIC (UDP 443)
    </label>
  </section>
  <section class="pane">
    <h2>统计</h2>
    <div class="kv">
      <span class="k">行数</span><span class="v">{store.events.length}</span>
      <span class="k">显示</span><span class="v">{selection.filtered.length}</span>
      <span class="k">数据包</span><span class="v">{store.stats.packets}</span>
      <span class="k">字节</span><span class="v">{store.stats.bytes}</span>
      <span class="k">丢弃</span>
      <span class="v" class:danger={store.stats.droppedEvents > 0}>
        {store.stats.droppedEvents}
      </span>
      {#if capture.lagSkipped > 0}
        <span class="k">Lag 跳过</span>
        <span class="v danger">{capture.lagSkipped}</span>
      {/if}
    </div>
  </section>
  <section class="pane">
    <h2>高级筛选</h2>
    <div class="kv">
      <span class="k">状态</span>
      <select class="facet" bind:value={selection.statusFilter} aria-label="按状态筛选">
        <option value="">所有状态</option>
        {#each selection.facets.statuses as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <span class="k">方法</span>
      <select class="facet" bind:value={selection.method} aria-label="按方法筛选">
        <option value="">所有方法</option>
        {#each selection.facets.methods as name (name)}
          <option value={name}>{name}</option>
        {/each}
      </select>
      <span class="k">类别</span>
      <select class="facet" bind:value={selection.kind} aria-label="按行类别筛选">
        <option value="">所有类别</option>
        {#each ROW_KINDS as k (k)}
          <option value={k}>{KIND_LABEL[k]}</option>
        {/each}
      </select>
    </div>
    <label class="raw-toggle" title="显示数据包、连接、关闭、TLS 等底层行">
      <input
        type="checkbox"
        checked={ui.showRaw}
        onchange={(e) => ui.setShowRaw((e.currentTarget as HTMLInputElement).checked)}
      />底层包
    </label>
  </section>
  <section class="pane">
    <h2>HAR</h2>
    <input class="path" placeholder="路径（留空 = %TEMP%\flowlens.har）" bind:value={ui.harPath} />
    <div class="controls">
      <button onclick={() => void exportHar()} disabled={ui.busy}>导出</button>
      <button onclick={() => void importHar()} disabled={ui.busy}>导入</button>
    </div>
  </section>
</aside>

<style>
  .drawer {
    flex: none;
    width: 220px;
    background: var(--bg-input);
    border-right: 1px solid var(--border);
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    overflow-y: auto;
    min-width: 0;
  }
  .drawer-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex: none;
    margin: -8px -10px 0;
    padding: 4px 6px 4px 10px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    font-size: 12px;
    font-weight: 600;
    color: var(--text);
  }
  .drawer-x {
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
  .drawer-x:hover {
    background: var(--row-hover);
    border-color: var(--border);
    color: var(--text);
  }
  .pane h2 {
    font-size: 12px;
    color: var(--accent);
    margin: 0 0 6px;
    font-weight: 600;
  }
  .kv {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 10px;
    font-size: 12px;
  }
  .kv .k {
    color: var(--text-dim);
  }
  .kv .v {
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .kv .v.ok {
    color: var(--status-2xx);
  }
  .kv .v.bad,
  .kv .v.danger {
    color: var(--status-5xx);
  }
  .path {
    width: 100%;
    box-sizing: border-box;
    font: inherit;
    font-size: 11px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 3px 6px;
    margin-bottom: 6px;
    outline: none;
  }
  .path:focus {
    border-color: var(--accent);
  }
  .controls {
    display: flex;
    gap: 6px;
  }
  .controls button {
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 2px 10px;
    cursor: pointer;
  }
  .controls button:hover:not(:disabled) {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .controls button:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .facet {
    font: inherit;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 2px 4px;
    max-width: 132px;
    cursor: pointer;
  }
  .facet:focus {
    border-color: var(--accent);
    outline: none;
  }
  .raw-toggle {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 12px;
    color: var(--text-dim);
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
  }
  .raw-toggle input {
    margin: 0;
    cursor: pointer;
  }
  .scope-toggle {
    display: flex;
    align-items: center;
    gap: 4px;
    font-size: 12px;
    color: var(--text-dim);
    margin: 3px 0;
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
  }
  .scope-toggle input {
    margin: 0;
    cursor: pointer;
  }
  .proxy-controls {
    margin-top: 6px;
    flex-wrap: wrap;
  }
  .proxy-note {
    margin: 8px 0 0;
    padding: 6px 8px;
    background: var(--row-hover);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--status-3xx);
    font-size: 11px;
    line-height: 1.5;
  }
</style>
