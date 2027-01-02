<script lang="ts">
  /**
   * 内容 tab body view: HDP content blocks (WS/gRPC), SSE events, or the
   * inline-body fallback with view cycling (文本/十六进制/JSON 树/XML 树/
   * 代码/图片) and blob paging.
   */
  import { hexToText, type BlobPage } from "../bridge";
  import type { HttpEvent } from "../eventStore.svelte";
  import {
    blockBytes,
    contentTypeOf as hdpContentType,
    normalizeNewlines,
    opCodeName,
    prettyJson,
    utf8ByteLength,
  } from "../hdp";
  import { highlight, langFor } from "../highlight";
  import { isImageMime, mimeOf } from "../preview";
  import { parseXml } from "../xml";
  import JsonTree from "../JsonTree.svelte";
  import XmlTree from "../XmlTree.svelte";
  import {
    BODY_VIEW_LABEL,
    asJson,
    chunkHex,
    imageSrcFor,
    nextBodyView,
    sideBlocks,
    textToHex,
    type BodyViewMode,
  } from "./body";
  import { sideContentType } from "./headers";
  import { relativeTiming } from "./format";

  interface Props {
    event: HttpEvent;
    which: "request" | "response";
    bodyView?: BodyViewMode;
    page?: BlobPage;
    loading?: boolean;
    onloadmore?: () => void;
  }
  let {
    event,
    which,
    bodyView = $bindable("text"),
    page,
    loading = false,
    onloadmore,
  }: Props = $props();

  let detail = $derived(event.detail);
  let hdp = $derived(detail?.hdp);
  let blocks = $derived(sideBlocks(event, which));
  let contentType = $derived(sideContentType(event, which));
  let blockContentType = $derived(hdpContentType(event, which));
  let body = $derived(which === "request" ? detail?.request_body : detail?.response_body);
  let blobRef = $derived(
    which === "request" ? detail?.request_body_ref : detail?.response_body_ref,
  );
  let truncated = $derived(
    which === "request" ? detail?.request_truncated : detail?.response_truncated,
  );
  let parsed = $derived(asJson(body));
  let inlineXml = $derived(body ? parseXml(body) : undefined);
  let blobXml = $derived(page ? parseXml(hexToText(page.data_hex)) : undefined);
  let imageSrc = $derived(imageSrcFor(event, which, page));
</script>

{#snippet numberedText(text: string, cls = "")}
  {@const lines = normalizeNewlines(text).split("\n")}
  <div class="lnwrap {cls}">
    {#each lines as line, i (i)}
      <div class="lnrow">
        <span class="lnum">{i + 1}</span>
        <span class="ltext">{line}</span>
      </div>
    {/each}
  </div>
{/snippet}

{#if which === "response" && hdp?.is_sse && hdp.sse_events.length > 0}
  {#if hdp}
    <div class="meta-strip">
      <span class="cb-tag sse">SSE</span>
      <span>事件 {hdp.sse_events.length} / {hdp.sse_total_events || hdp.sse_events.length}</span>
      <span>捕获 {hdp.sse_captured_bytes} B</span>
      {#if hdp.sse_completion_reason}<span>{hdp.sse_completion_reason}</span>{/if}
      {#if hdp.sse_ended_cleanly}<span class="cb-tag">正常结束</span>{/if}
      {#if hdp.sse_was_truncated}<span class="cb-tag warn">已截断</span>{/if}
      {#if hdp.sse_last_event_id}<span>last id {hdp.sse_last_event_id}</span>{/if}
    </div>
    {#each hdp.sse_events as e, i (i)}
      {@const pretty = prettyJson(e.data)}
      <div class="cblock">
        <div class="cblock-head">
          <span class="cb-idx">#{i + 1}</span>
          <span class="cb-tag sse">{e.event ?? "message"}</span>
          {#if e.id}<span class="cb-tag">id {e.id}</span>{/if}
          {#if e.retry !== undefined}<span class="cb-tag">retry {e.retry}</span>{/if}
          <span class="cb-size">{utf8ByteLength(e.data)} B</span>
          <span class="cb-time"
            >+{relativeTiming(event.meta.timestamp_micros, e.timing_micros)} s</span
          >
        </div>
        {#if pretty !== null}
          <pre class="body json">{pretty}</pre>
        {:else}
          <pre class="body">{e.data}</pre>
        {/if}
      </div>
    {/each}
  {/if}
{:else if blocks.length > 0}
  {#if hdp?.is_websocket}
    <div class="meta-strip">
      <span class="cb-tag ws">WebSocket</span>
      <span>线缆字节 {which === "request"
          ? hdp.request_web_socket_bytes_on_wire
          : hdp.response_web_socket_bytes_on_wire} B</span>
      <span>帧 {blocks.filter((b) => b.is_websocket).length}</span>
    </div>
  {/if}
  {#if hdp?.is_grpc}
    <div class="meta-strip">
      <span class="cb-tag grpc">gRPC</span>
      <span>消息 {blocks.length}</span>
    </div>
  {/if}
  {#each blocks as block, i (i)}
    <div class="cblock">
      <div class="cblock-head">
        <span class="cb-idx">#{block.packet_id}</span>
        {#if block.is_websocket}
          <span class="cb-tag ws">{opCodeName(block.op_code)}</span>
        {/if}
        {#if hdp?.is_grpc}
          <span class="cb-tag grpc">消息 {i + 1}</span>
        {/if}
        {#if block.is_text && !block.payload_base64}
          <span class="cb-tag">文本</span>
        {:else}
          <span class="cb-tag bin">二进制</span>
        {/if}
        {#if block.compress}
          <span class="cb-tag">压缩</span>
        {/if}
        {#if !block.payload_decoded}
          <span class="cb-tag warn">未解码</span>
        {/if}
        <span class="cb-size">{blockBytes(block)} B</span>
        {#if block.timing_micros}
          <span class="cb-time"
            >+{relativeTiming(event.meta.timestamp_micros, block.timing_micros)} s</span
          >
        {/if}
      </div>
      {#if block.is_text && !block.payload_base64}
        {@const pretty = prettyJson(block.content)}
        {#if pretty !== null}
          <pre class="body json">{pretty}</pre>
        {:else}
          <pre class="body">{block.content}</pre>
        {/if}
      {:else}
        {#if isImageMime(blockContentType) && block.payload_base64}
          <img
            class="preview"
            src="data:{mimeOf(blockContentType)};base64,{block.content}"
            alt="内容预览"
          />
        {/if}
        <p class="bin-note">二进制数据 · {blockBytes(block)} 字节（Base64）</p>
        <pre class="hex wrap">{block.content}</pre>
      {/if}
    </div>
  {/each}
{:else}
  <div class="bodybar">
    {#if body || blobRef || parsed !== undefined}
      <button class="toggle" onclick={() => (bodyView = nextBodyView(event, which, bodyView))}>
        视图：{BODY_VIEW_LABEL[bodyView]}
      </button>
    {/if}
    {#if truncated}
      <span class="trunc" title="正文未能完整保留（预览回退）">已截断</span>
    {/if}
  </div>
  {#if bodyView === "image"}
    {#if imageSrc}
      <img class="preview" src={imageSrc} alt="{which} body preview" />
    {:else if isImageMime(contentType)}
      <p class="none">图片字节尚未加载（blob 分页）</p>
    {:else}
      <p class="none">不是图片</p>
    {/if}
  {:else if body}
    {#if bodyView === "xml"}
      {#if inlineXml}
        <div class="tree"><XmlTree node={inlineXml} /></div>
      {:else}
        <p class="none">不是合法 XML</p>
      {/if}
    {:else if bodyView === "code"}
      {@const lang = langFor(contentType)}
      {#if lang}
        <pre class="code">{#each highlight(body, lang) as t, i (i)}<span
              class="tk-{t.type}">{t.text}</span
            >{/each}</pre>
      {:else}
        <p class="none">该内容类型没有高亮器</p>
      {/if}
    {:else if bodyView === "tree" && parsed !== undefined}
      <div class="tree"><JsonTree value={parsed} /></div>
    {:else if bodyView === "hex"}
      {@render numberedText(chunkHex(textToHex(body)), "hex")}
    {:else}
      {@render numberedText(body)}
    {/if}
  {:else if blobRef}
    {#if page}
      {#if bodyView === "xml"}
        {#if blobXml}
          <div class="tree"><XmlTree node={blobXml} /></div>
        {:else}
          <p class="none">不是合法 XML</p>
        {/if}
      {:else if bodyView === "code"}
        {@const lang = langFor(contentType)}
        {#if lang}
          <pre class="code">{#each highlight(hexToText(page.data_hex), lang) as t, i (i)}<span
                class="tk-{t.type}">{t.text}</span
              >{/each}</pre>
        {:else}
          <p class="none">该内容类型没有高亮器</p>
        {/if}
      {:else if bodyView === "tree" && asJson(hexToText(page.data_hex)) !== undefined}
        <div class="tree"><JsonTree value={asJson(hexToText(page.data_hex))} /></div>
      {:else if bodyView === "hex"}
        {@render numberedText(chunkHex(page.data_hex), "hex")}
      {:else}
        {@render numberedText(hexToText(page.data_hex))}
      {/if}
      {#if page.page_offset + page.page_len < blobRef.len}
        <button class="more" disabled={loading} onclick={() => onloadmore?.()}>
          加载更多（{page.page_offset + page.page_len}/{blobRef.len} B）
        </button>
      {/if}
    {:else}
      <p class="none">正在加载 blob…</p>
    {/if}
  {:else}
    <p class="none">（空）</p>
  {/if}
{/if}

<style>
  /* ---- 行号视图 (文本 / Hex): gutter + text rows ---- */
  .lnwrap {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    max-height: 220px;
    overflow-y: auto;
    overflow-x: hidden;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    color: var(--code-text);
  }
  .lnrow {
    display: flex;
    align-items: flex-start;
  }
  .lnum {
    flex: none;
    width: 34px;
    padding-right: 6px;
    text-align: right;
    color: var(--text-dim);
    background: var(--bg-toolbar);
    border-right: 1px solid var(--border);
    user-select: none;
  }
  .ltext {
    flex: 1;
    min-width: 0;
    padding: 0 8px;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .lnwrap.hex {
    overflow-x: auto;
    white-space: nowrap;
  }
  .lnwrap.hex .ltext {
    white-space: pre;
    word-break: normal;
  }
  .lnwrap.hex .lnum {
    position: sticky;
    left: 0;
  }
  /* ---- HDP content blocks (SSE / WS / gRPC / bodies) ---- */
  .meta-strip {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 3px 6px;
    margin-bottom: 5px;
    background: var(--bg-toolbar);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-size: 11px;
    color: var(--text-dim);
  }
  .cblock {
    border: 1px solid var(--border);
    border-radius: 2px;
    margin-bottom: 6px;
    background: var(--code-bg);
  }
  .cblock-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    padding: 2px 6px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    font-size: 11px;
    color: var(--text-dim);
  }
  .cb-idx {
    color: var(--text-dim);
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  /* cb-tag = chunk kind (WS/SSE/gRPC/BINARY/WARN): ink from the theme token,
   * fill/border derived from currentColor so both palettes share one rule. */
  .cb-tag {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 4px;
    font-size: 10px;
    color: var(--badge-slate);
    background: color-mix(in srgb, currentColor 12%, transparent);
  }
  .cb-tag.ws {
    color: var(--badge-orange);
  }
  .cb-tag.sse {
    color: var(--badge-tan);
  }
  .cb-tag.grpc {
    color: var(--badge-blue);
  }
  .cb-tag.bin {
    color: var(--badge-purple);
  }
  .cb-tag.warn {
    color: var(--badge-gold);
  }
  .cb-size,
  .cb-time {
    margin-left: auto;
    color: var(--text-dim);
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .cb-time {
    margin-left: 0;
  }
  .cblock pre {
    border: none;
    border-radius: 0;
    background: transparent;
    max-height: 240px;
  }
  .bin-note {
    margin: 4px 6px 0;
    color: var(--badge-purple);
    font-size: 11px;
  }
  .none {
    color: var(--text-dim);
    margin: 0;
    font-style: italic;
  }
  .bodybar {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-bottom: 4px;
  }
  .trunc {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    font-size: 10px;
    color: var(--badge-orange);
    background: color-mix(in srgb, currentColor 12%, transparent);
  }
  .more {
    font: inherit;
    font-size: 11px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 2px 8px;
    cursor: pointer;
    margin-top: 6px;
  }
  .more:hover:not(:disabled) {
    background: var(--row-selected);
  }
  .more:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .toggle {
    font: inherit;
    font-size: 11px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 1px 8px;
    cursor: pointer;
  }
  .toggle:hover {
    background: var(--row-selected);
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
  pre.hex.wrap {
    white-space: pre-wrap;
    word-break: break-all;
  }
  pre.json {
    color: var(--tok-key);
  }
  img.preview {
    display: block;
    max-width: 100%;
    max-height: 320px;
    border: 1px solid var(--border);
    border-radius: 2px;
    background: var(--bg-raised);
    padding: 4px;
    margin: 4px 6px;
  }
  pre.code {
    margin: 0;
    padding: 6px 8px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow: auto;
    color: var(--code-text);
  }
  .tk-tag {
    color: var(--tok-tag);
  }
  .tk-attr {
    color: var(--tok-attr);
  }
  .tk-string {
    color: var(--tok-str);
  }
  .tk-comment {
    color: var(--tok-comment);
    font-style: italic;
  }
  .tk-keyword {
    color: var(--badge-purple);
  }
  .tk-number {
    color: var(--tok-num);
  }
  .tk-sel {
    color: var(--badge-gold);
  }
  .tk-prop {
    color: var(--tok-key);
  }
  .tk-value {
    color: var(--tok-str);
  }
  .tree {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 6px 8px;
    max-height: 260px;
    overflow: auto;
  }
</style>
