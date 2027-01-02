<script lang="ts">
  /** Single-pane detail for non-HTTP events (ws / sse / packet / connection / tls / closed). */
  import { endpoint, micros, type NonHttpEvent } from "./format";

  interface Props {
    event: NonHttpEvent;
  }
  let { event }: Props = $props();
</script>

{#if event.type === "ws"}
  <section class="single">
    <h3>WebSocket 消息</h3>
    <dl>
      <dt>类型</dt>
      <dd>{event.kind}</dd>
      <dt>长度</dt>
      <dd>{event.len} B</dd>
      {#if event.close_code !== undefined}
        <dt>关闭码</dt>
        <dd>{event.close_code}</dd>
      {/if}
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
    <h3>负载</h3>
    {#if event.preview}
      <pre class="body">{event.preview}</pre>
    {:else}
      <p class="none">无预览</p>
    {/if}
  </section>
{:else if event.type === "sse"}
  <section class="single">
    <h3>Server-Sent Event</h3>
    <dl>
      <dt>偏移</dt>
      <dd>{event.offset}</dd>
      <dt>事件</dt>
      <dd>{event.event ?? "message"}</dd>
      <dt>ID</dt>
      <dd>{event.id ?? "—"}</dd>
      <dt>主机</dt>
      <dd>{event.host ?? "—"}</dd>
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
    <h3>数据</h3>
    <pre class="body">{event.data}</pre>
  </section>
{:else if event.type === "packet"}
  <section class="single">
    <h3>数据包</h3>
    <dl>
      <dt>长度</dt>
      <dd>{event.len} B</dd>
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
    <h3>预览（十六进制）</h3>
    <pre class="hex">{event.preview_hex}</pre>
  </section>
{:else if event.type === "connection"}
  <section class="single">
    <h3>连接</h3>
    <dl>
      <dt>客户端</dt>
      <dd class="mono">{endpoint(event.client)}</dd>
      <dt>服务器</dt>
      <dd class="mono">{endpoint(event.server)}</dd>
      <dt>来源</dt>
      <dd>{event.mid_stream ? "中途捕获（推断）" : "已观察握手"}</dd>
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
  </section>
{:else if event.type === "tls"}
  <section class="single">
    <h3>TLS 握手</h3>
    <dl>
      <dt>消息</dt>
      <dd>{event.handshake}</dd>
      <dt>SNI</dt>
      <dd>{event.sni ?? "—"}</dd>
      <dt>版本</dt>
      <dd>{event.version ?? "—"}</dd>
      <dt>密码套件</dt>
      <dd class="mono">{event.cipher ?? "—"}</dd>
      <dt>ALPN</dt>
      <dd>{event.alpn ?? "—"}</dd>
      <dt>已解密</dt>
      <dd>{event.decrypted ? "是" : "否（仅窥探）"}</dd>
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
  </section>
{:else}
  <section class="single">
    <h3>连接关闭</h3>
    <dl>
      <dt>原因</dt>
      <dd>{event.reason}</dd>
      <dt>数据包</dt>
      <dd>{event.packets}</dd>
      <dt>上行字节</dt>
      <dd>{event.bytes_up} B</dd>
      <dt>下行字节</dt>
      <dd>{event.bytes_down} B</dd>
      <dt>时长</dt>
      <dd>{micros(event.duration_micros)}</dd>
      <dt>引擎</dt>
      <dd>{event.engine}</dd>
    </dl>
  </section>
{/if}

<style>
  /* ---- single-pane detail (non-HTTP events) ---- */
  .single {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 10px 12px;
  }
  h3 {
    font-size: 12px;
    color: var(--badge-active);
    margin: 10px 0 5px;
    font-weight: 600;
  }
  dl {
    display: grid;
    grid-template-columns: 96px 1fr;
    gap: 3px 8px;
    margin: 0;
  }
  dt {
    color: var(--text-dim);
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  pre {
    margin: 0;
    padding: 6px 8px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 220px;
    overflow-y: auto;
    color: var(--code-text);
  }
  pre.hex {
    color: var(--tok-num);
    word-break: normal;
    overflow-x: auto;
    white-space: pre;
  }
  .none {
    color: var(--text-dim);
    margin: 0;
    font-style: italic;
  }
</style>
