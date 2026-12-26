<script lang="ts">
  import { blobRead, hexToText, svcCall, type BlobPage } from "./bridge";
  import { hexToBase64, isImageMime, mimeOf } from "./preview";
  import { isXmlMime, looksLikeXml, parseXml } from "./xml";
  import { highlight, langFor } from "./highlight";
  import XmlTree from "./XmlTree.svelte";
  import type { TrafficEvent } from "./eventStore.svelte";
  import JsonTree from "./JsonTree.svelte";
  import { fmtDuration, versionOf } from "./columns";
  import {
    blockBytes,
    contentTypeOf as hdpContentType,
    normalizeNewlines,
    opCodeName,
    prettyJson,
    rawHeaderText,
    rawText,
    requestFormPairs,
    requestQueryPairs,
    utf8ByteLength,
  } from "./hdp";

  interface Props {
    event?: TrafficEvent;
    /** Scheme for the request pseudo-header (derived from the TLS view). */
    scheme?: "http" | "https";
  }
  let { event }: Props = $props();

  function formatTime(micros: number): string {
    const d = new Date(micros / 1000);
    const hh = String(d.getHours()).padStart(2, "0");
    const mm = String(d.getMinutes()).padStart(2, "0");
    const ss = String(d.getSeconds()).padStart(2, "0");
    const ms = String(d.getMilliseconds()).padStart(3, "0");
    return `${hh}:${mm}:${ss}.${ms}`;
  }

  function endpoint(ep: { ip: string; port: number }): string {
    return `${ep.ip}:${ep.port}`;
  }

  function micros(value: number | undefined): string {
    return value === undefined ? "—" : `${value} µs`;
  }

  let detail = $derived(event?.type === "http" ? event.detail : undefined);
  let hdp = $derived(detail?.hdp);

  // Body view mode for the inline-body fallback: plain text, hex, JSON
  // tree, XML tree, code highlighting, or image preview.
  type BodyView = "text" | "hex" | "tree" | "xml" | "code" | "image";
  let bodyView = $state<BodyView>("text");

  function headerValue(pairs: [string, string][] | undefined, name: string): string | undefined {
    return pairs?.find(([k]) => k.toLowerCase() === name)?.[1];
  }

  /** Content-Type of one side (response prefers the parsed event field). */
  function contentTypeOf(which: "request" | "response"): string | undefined {
    if (!detail) return undefined;
    if (which === "response") {
      const parsed = event?.type === "http" ? event.content_type : undefined;
      return parsed ?? headerValue(detail.response_headers, "content-type");
    }
    return headerValue(detail.request_headers, "content-type");
  }

  /** Whether this side offers an XML tree view (type or prolog sniff). */
  function xmlAvailable(which: "request" | "response"): boolean {
    const ct = contentTypeOf(which);
    if (isXmlMime(ct)) return true;
    if (ct) return false;
    const body = which === "request" ? detail?.request_body : detail?.response_body;
    return looksLikeXml(body);
  }

  /** Views the cycle offers for one side (xml/code/image by content-type). */
  function nextBodyView(which: "request" | "response"): BodyView {
    const views: BodyView[] = ["text", "hex", "tree"];
    if (xmlAvailable(which)) views.push("xml");
    if (langFor(contentTypeOf(which))) views.push("code");
    if (isImageMime(contentTypeOf(which))) views.push("image");
    // indexOf -1 (a type-specific view selected, other side lacks it)
    // wraps back to text.
    return views[(views.indexOf(bodyView) + 1) % views.length];
  }

  /**
   * Data URL for the image view: blob bytes when the body offloaded,
   * inline text for SVG (the only image type whose inline form survives
   * UTF-8 intact); binary previews without their blob say so instead.
   */
  function imageSrc(which: "request" | "response"): string | undefined {
    const ct = contentTypeOf(which);
    if (!ct || !isImageMime(ct)) return undefined;
    const page = blobPages[which];
    if (page?.data_hex) return `data:${mimeOf(ct)};base64,${hexToBase64(page.data_hex)}`;
    const body = which === "request" ? detail?.request_body : detail?.response_body;
    if (body && mimeOf(ct) === "image/svg+xml") {
      return `data:image/svg+xml;base64,${hexToBase64(textToHex(body))}`;
    }
    return undefined;
  }

  function textToHex(text: string): string {
    const bytes = new TextEncoder().encode(text);
    let out = "";
    for (const b of bytes) out += b.toString(16).padStart(2, "0");
    return out;
  }

  /** Parse a body as JSON for the tree view; `undefined` when it isn't JSON. */
  function asJson(text: string | undefined): unknown {
    if (!text) return undefined;
    try {
      return JSON.parse(text);
    } catch {
      return undefined;
    }
  }

  let requestJson = $derived(asJson(detail?.request_body));
  let responseJson = $derived(asJson(detail?.response_body));

  // Offloaded bodies (M4 BlobRef): first page on selection, "load more"
  // pages the rest through the control plane (plan §9.2).
  let blobPages = $state<{ request?: BlobPage; response?: BlobPage }>({});
  let blobLoading = $state({ request: false, response: false });

  // XML tree view (P-viewers): parsed once per body, memoised so the
  // panel does not re-parse a 64KB document on every render.
  let requestXml = $derived(detail?.request_body ? parseXml(detail.request_body) : undefined);
  let responseXml = $derived(detail?.response_body ? parseXml(detail.response_body) : undefined);
  let requestBlobXml = $derived(
    blobPages.request ? parseXml(hexToText(blobPages.request.data_hex)) : undefined,
  );
  let responseBlobXml = $derived(
    blobPages.response ? parseXml(hexToText(blobPages.response.data_hex)) : undefined,
  );

  async function loadBlob(which: "request" | "response", append: boolean): Promise<void> {
    const current = event;
    if (current?.type !== "http") return;
    const ref =
      which === "request" ? current.detail?.request_body_ref : current.detail?.response_body_ref;
    if (!ref) return;
    const loaded = append
      ? (blobPages[which]?.page_offset ?? 0) + (blobPages[which]?.page_len ?? 0)
      : 0;
    if (loaded >= ref.len) return;
    blobLoading[which] = true;
    try {
      const page = await blobRead(ref, loaded, 64 * 1024);
      blobPages[which] =
        append && blobPages[which]
          ? { ...page, data_hex: blobPages[which]!.data_hex + page.data_hex }
          : page;
    } catch {
      // The panel keeps whatever it has; the next selection retries.
    } finally {
      blobLoading[which] = false;
    }
  }

  $effect(() => {
    const current = event;
    blobPages = {};
    bodyView = "text";
    replayNote = null;
    reqTab = "headers";
    respTab = "headers";
    reqHeaderQuery = "";
    respHeaderQuery = "";
    if (current?.type === "http" && current.detail) {
      if (current.detail.request_body_ref) void loadBlob("request", false);
      if (current.detail.response_body_ref) void loadBlob("response", false);
    }
  });

  // M6 plan §10 重放: one transaction id (`{connection}-{timestamp}`,
  // the same shape `TransactionDetail::id()` builds) resends the row.
  let replayBusy = $state(false);
  let replayNote = $state<string | null>(null);

  function transactionId(ev: TrafficEvent): string | null {
    if (ev.type !== "http" || !ev.tx) return null;
    return `${ev.tx.connection_id}-${ev.meta.timestamp_micros}`;
  }

  async function replay(): Promise<void> {
    const current = event;
    const id = current ? transactionId(current) : null;
    if (!id) {
      replayNote = "no transaction id on this row (pre-M5 payload)";
      return;
    }
    replayBusy = true;
    replayNote = null;
    try {
      const res = (await svcCall("replay_start", { ids: [id], delay_ms: 0 })) as {
        accepted?: number;
      };
      replayNote =
        (res?.accepted ?? 0) > 0
          ? `replay accepted (${res.accepted}); watch the table for the new row`
          : "replay was not accepted (unknown transaction id)";
    } catch (error) {
      replayNote = `replay failed: ${String(error)}`;
    } finally {
      replayBusy = false;
    }
  }

  // ---- HDP-style request|response panes with exact tabs ---------------
  // Request: 头部 / 内容 / 原始 / 表单数据 / URL 参数
  // Response: 头部 / 内容 / 原始 / JSON
  type ReqTab = "headers" | "content" | "raw" | "json" | "form" | "query";
  type RespTab = "headers" | "content" | "raw" | "json";
  let reqTab = $state<ReqTab>("headers");
  let respTab = $state<RespTab>("headers");
  let reqHeaderQuery = $state("");
  let respHeaderQuery = $state("");

  const REQ_TABS: { key: ReqTab; label: string }[] = [
    { key: "headers", label: "头部" },
    { key: "content", label: "内容" },
    { key: "raw", label: "原始" },
    { key: "json", label: "JSON" },
    { key: "form", label: "表单数据" },
    { key: "query", label: "URL 参数" },
  ];
  const RESP_TABS: { key: RespTab; label: string }[] = [
    { key: "headers", label: "头部" },
    { key: "content", label: "内容" },
    { key: "raw", label: "原始" },
    { key: "json", label: "JSON" },
  ];

  const BODY_VIEW_LABEL: Record<BodyView, string> = {
    text: "文本",
    hex: "十六进制",
    tree: "JSON 树",
    xml: "XML 树",
    code: "代码",
    image: "图片",
  };

  /** Filter raw header lines by a case-insensitive substring (筛选头部). */
  function filterHeaderLines(text: string, query: string): string {
    const needle = query.trim().toLowerCase();
    if (needle === "") return text;
    return text
      .split("\n")
      .filter((line) => line.toLowerCase().includes(needle))
      .join("\n");
  }

  /** Wire protocol label for the pane badge. */
  function protocolLabel(p: string | undefined): string {
    switch (p) {
      case "http2":
        return "HTTP/2";
      case "grpc":
        return "gRPC";
      default:
        return "HTTP/1.1";
    }
  }

  function sideBlocks(which: "request" | "response") {
    return (which === "request" ? hdp?.request_content : hdp?.response_content) ?? [];
  }

  function blobBodyText(which: "request" | "response"): string | undefined {
    const page = blobPages[which];
    return page?.data_hex ? hexToText(page.data_hex) : undefined;
  }

  /** Raw tab text: head + blank line + raw/decoded body. */
  function rawTabText(which: "request" | "response"): string {
    return rawText(event, which, blobBodyText(which));
  }

  /** Decoded response body for the JSON tab (hdp blocks → inline → blob). */
  function responseJsonBody(): string {
    if (!event || event.type !== "http") return "";
    const blocks = sideBlocks("response").filter((b) => !b.is_websocket && b.is_text && !b.payload_base64);
    if (blocks.length > 0) return blocks.map((b) => b.content).join("\n");
    if (detail?.response_body) return detail.response_body;
    return blobBodyText("response") ?? "";
  }

  function requestJsonBody(): string {
    if (!event || event.type !== "http") return "";
    const blocks = sideBlocks("request").filter((b) => !b.is_websocket && b.is_text && !b.payload_base64);
    if (blocks.length > 0) return blocks.map((b) => b.content).join("\n");
    if (detail?.request_body) return detail.request_body;
    return blobBodyText("request") ?? "";
  }

  function looksJsonType(ct: string | undefined): boolean {
    return (ct ?? "").toLowerCase().includes("json");
  }

  function isJsonLike(body: string): boolean {
    const head = body.trimStart();
    return head.startsWith("{") || head.startsWith("[");
  }

  /** SSE summary row helper. */
  function sseTiming(e: { timing_micros: number }): string {
    if (!event || !e.timing_micros) return "—";
    return fmtDuration(Math.max(0, e.timing_micros - event.meta.timestamp_micros));
  }

  function blockTiming(block: { timing_micros: number }): string {
    if (!event || !block.timing_micros) return "—";
    return fmtDuration(Math.max(0, block.timing_micros - event.meta.timestamp_micros));
  }
</script>
{#if event}
  <div class="dp">
    <div class="head">
      <span class="kind {event.type}">{event.type}</span>
      <span class="time">{formatTime(event.meta.timestamp_micros)}</span>
      <span class="sid">会话 {event.meta.session_id ?? "?"}</span>
      <span class="dir"
        >{event.type === "http"
          ? "出站"
          : event.meta.direction === "inbound"
            ? "入站"
            : "出站"}</span
      >
      {#if event.meta.process}
        <span class="proc" title={event.meta.process.exe_path ?? event.meta.process.name}>
          {event.meta.process.name || "pid " + event.meta.process.pid}
          <span class="pid">#{event.meta.process.pid}</span>
        </span>
      {/if}
      {#if event.type === "http" && event.replayed_from}
        <span class="tag" title="由 {event.replayed_from} 重放产生">重放自 {event.replayed_from}</span>
      {/if}
      {#if event.type === "http" && event.mocked}
        <span class="tag mock" title="由自动响应规则在本地应答">模拟响应</span>
      {/if}
      {#if event.type === "http" && hdp?.is_error}
        <span class="tag err" title={hdp.error ?? "请求错误"}>错误{hdp.error ? `：${hdp.error}` : ""}</span>
      {/if}
    </div>

    {#if event.type === "http"}
      {#snippet blocksView(which: "request" | "response")}
        {@const blocks = sideBlocks(which)}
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
                <span class="cb-time">+{blockTiming(block)} s</span>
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
              {@const ct = hdpContentType(event, which)}
              {#if isImageMime(ct) && block.payload_base64}
                <img class="preview" src="data:{mimeOf(ct)};base64,{block.content}" alt="内容预览" />
              {/if}
              <p class="bin-note">二进制数据 · {blockBytes(block)} 字节（Base64）</p>
              <pre class="hex wrap">{block.content}</pre>
            {/if}
          </div>
        {/each}
      {/snippet}

      {#snippet sseView()}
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
                <span class="cb-time">+{sseTiming(e)} s</span>
              </div>
              {#if pretty !== null}
                <pre class="body json">{pretty}</pre>
              {:else}
                <pre class="body">{e.data}</pre>
              {/if}
            </div>
          {/each}
        {/if}
      {/snippet}

      {#snippet fallbackBody(which: "request" | "response")}
        {@const body = which === "request" ? detail?.request_body : detail?.response_body}
        {@const ref = which === "request" ? detail?.request_body_ref : detail?.response_body_ref}
        {@const truncated =
          which === "request" ? detail?.request_truncated : detail?.response_truncated}
        {@const page = blobPages[which]}
        {@const parsed = which === "request" ? requestJson : responseJson}
        <div class="bodybar">
          {#if body || ref || parsed !== undefined}
            <button class="toggle" onclick={() => (bodyView = nextBodyView(which))}>
              视图：{BODY_VIEW_LABEL[bodyView]}
            </button>
          {/if}
          {#if truncated}
            <span class="trunc" title="正文未能完整保留（预览回退）">已截断</span>
          {/if}
        </div>
        {#if bodyView === "image"}
          {@const src = imageSrc(which)}
          {#if src}
            <img class="preview" src={src} alt="{which} body preview" />
          {:else if isImageMime(contentTypeOf(which))}
            <p class="none">图片字节尚未加载（blob 分页）</p>
          {:else}
            <p class="none">不是图片</p>
          {/if}
        {:else if body}
          {#if bodyView === "xml"}
            {@const xml = which === "request" ? requestXml : responseXml}
            {#if xml}
              <div class="tree"><XmlTree node={xml} /></div>
            {:else}
              <p class="none">不是合法 XML</p>
            {/if}
          {:else if bodyView === "code"}
            {@const lang = langFor(contentTypeOf(which))}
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
            <pre class="hex">{textToHex(body)}</pre>
          {:else}
            <pre class="body">{body}</pre>
          {/if}
        {:else if ref}
          {#if page}
            {#if bodyView === "xml"}
              {@const xml = which === "request" ? requestBlobXml : responseBlobXml}
              {#if xml}
                <div class="tree"><XmlTree node={xml} /></div>
              {:else}
                <p class="none">不是合法 XML</p>
              {/if}
            {:else if bodyView === "code"}
              {@const lang = langFor(contentTypeOf(which))}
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
              <pre class="hex">{page.data_hex}</pre>
            {:else}
              <pre class="body">{hexToText(page.data_hex)}</pre>
            {/if}
            {#if page.page_offset + page.page_len < ref.len}
              <button class="more" disabled={blobLoading[which]} onclick={() => loadBlob(which, true)}>
                加载更多（{page.page_offset + page.page_len}/{ref.len} B）
              </button>
            {/if}
          {:else}
            <p class="none">正在加载 blob…</p>
          {/if}
        {:else}
          <p class="none">（空）</p>
        {/if}
      {/snippet}

      {#snippet contentView(which: "request" | "response")}
        {#if which === "response" && hdp?.is_sse && hdp.sse_events.length > 0}
          {@render sseView()}
        {:else if sideBlocks(which).length > 0}
          {@render blocksView(which)}
        {:else}
          {@render fallbackBody(which)}
        {/if}
      {/snippet}

      <div class="panes">
        <section class="pane">
          <div class="pane-head">
            <span class="pane-title">请求详情</span>
            <span class="proto {event.protocol ?? 'http1'}">{protocolLabel(event.protocol)}</span>
            {#if event.stream_id !== undefined}
              <span class="proto">流 {event.stream_id}</span>
            {/if}
            <button class="replay" disabled={replayBusy} onclick={() => void replay()}>
              {replayBusy ? "重放中…" : "重放"}
            </button>
          </div>
          <div class="ptabs" role="tablist">
            {#each REQ_TABS as t (t.key)}
              <button
                class="ptab"
                class:active={reqTab === t.key}
                role="tab"
                aria-selected={reqTab === t.key}
                onclick={() => (reqTab = t.key)}>{t.label}</button
              >
            {/each}
            {#if replayNote}
              <span class="replay-note">{replayNote}</span>
            {/if}
          </div>
          {#if reqTab === "headers"}
            <div class="filter-row">
              <input class="hfilter" placeholder="筛选头部" bind:value={reqHeaderQuery} />
            </div>
            {#if hdp?.request_metadata_raw}
              <div class="subhead">HTTP/2 元数据</div>
              <pre class="raw head-raw">{filterHeaderLines(
                  normalizeNewlines(hdp.request_metadata_raw).trimEnd(),
                  reqHeaderQuery,
                )}</pre>
            {/if}
            {#if rawHeaderText(event, "request").trim() === ""}
              <p class="none">未捕获详情</p>
            {:else}
              <pre class="raw head-raw">{filterHeaderLines(
                  rawHeaderText(event, "request"),
                  reqHeaderQuery,
                )}</pre>
            {/if}
          {:else if reqTab === "content"}
            {@render contentView("request")}
          {:else if reqTab === "raw"}
            <pre class="raw">{rawTabText("request")}</pre>
          {:else if reqTab === "json"}
            {@const reqBody = requestJsonBody()}
            {#if !reqBody.trim()}
              <p class="none">非 JSON 内容</p>
            {:else}
              {@const prettyReq = prettyJson(reqBody)}
              {#if prettyReq !== null}
                <pre class="body json">{prettyReq}</pre>
              {:else if looksJsonType(hdpContentType(event, "request")) || isJsonLike(reqBody)}
                <pre class="body">{reqBody}</pre>
              {:else}
                <p class="none">非 JSON 内容</p>
              {/if}
            {/if}
          {:else if reqTab === "form"}
            {@const formPairs = requestFormPairs(event)}
            {#if formPairs.length === 0}
              <p class="none">无表单数据</p>
            {:else}
              <table class="kvtable">
                <thead><tr><th>字段</th><th>值</th></tr></thead>
                <tbody>
                  {#each formPairs as [k, v], i (i)}
                    <tr><td class="hk">{k}</td><td class="mono">{v}</td></tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          {:else}
            {@const queryPairs = requestQueryPairs(event)}
            {#if queryPairs.length === 0}
              <p class="none">无 URL 参数</p>
            {:else}
              <table class="kvtable">
                <thead><tr><th>参数</th><th>值</th></tr></thead>
                <tbody>
                  {#each queryPairs as [k, v], i (i)}
                    <tr><td class="hk">{k}</td><td class="mono">{v}</td></tr>
                  {/each}
                </tbody>
              </table>
            {/if}
          {/if}
        </section>

        <section class="pane">
          <div class="pane-head">
            <span class="pane-title">响应详情</span>
            <span class="proto {event.protocol ?? 'http1'}">{versionOf(event)}</span>
            {#if hdp?.server_addr}
              <span class="proto">{hdp.server_addr}</span>
            {/if}
          </div>
          <div class="ptabs" role="tablist">
            {#each RESP_TABS as t (t.key)}
              <button
                class="ptab"
                class:active={respTab === t.key}
                role="tab"
                aria-selected={respTab === t.key}
                onclick={() => (respTab = t.key)}>{t.label}</button
              >
            {/each}
          </div>
          {#if respTab === "headers"}
            <div class="filter-row">
              <input class="hfilter" placeholder="筛选头部" bind:value={respHeaderQuery} />
            </div>
            {#if hdp?.response_metadata_raw}
              <div class="subhead">HTTP/2 元数据</div>
              <pre class="raw head-raw">{filterHeaderLines(
                  normalizeNewlines(hdp.response_metadata_raw).trimEnd(),
                  respHeaderQuery,
                )}</pre>
            {/if}
            {#if rawHeaderText(event, "response").trim() === ""}
              <p class="none">未捕获详情</p>
            {:else}
              <pre class="raw head-raw">{filterHeaderLines(
                  rawHeaderText(event, "response"),
                  respHeaderQuery,
                )}</pre>
            {/if}
          {:else if respTab === "content"}
            {@render contentView("response")}
          {:else if respTab === "raw"}
            <pre class="raw">{rawTabText("response")}</pre>
          {:else}
            {@const body = responseJsonBody()}
            {#if !body.trim()}
              <p class="none">非 JSON 内容</p>
            {:else}
              {@const pretty = prettyJson(body)}
              {#if pretty !== null}
                <pre class="body json">{pretty}</pre>
              {:else if looksJsonType(hdpContentType(event, "response")) || isJsonLike(body)}
                <pre class="body">{body}</pre>
              {:else}
                <p class="none">非 JSON 内容</p>
              {/if}
            {/if}
          {/if}
        </section>
      </div>
    {:else if event.type === "ws"}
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
  </div>
{:else}
  <div class="empty">选择一行以查看请求与响应详情</div>
{/if}

<style>
  .dp {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    background: #1e1e1e;
    color: #d4d4d4;
    font-size: 12px;
  }
  .empty {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #8a8a8a;
    font-size: 12px;
    padding: 16px;
    text-align: center;
  }
  .head {
    flex: none;
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 4px 10px;
    border-bottom: 1px solid #333333;
    background: #252526;
    font-size: 11px;
    color: #a0a0a0;
    flex-wrap: wrap;
  }
  .kind {
    border: 1px solid #3c5a7a;
    border-radius: 2px;
    padding: 0 5px;
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.4px;
    background: #1d2c3d;
    color: #6cb6ff;
  }
  .kind.http {
    color: #3fb950;
    border-color: #2d5a3a;
    background: #1b2b20;
  }
  .kind.connection {
    color: #6cb6ff;
    border-color: #3c5a7a;
  }
  .kind.closed {
    color: #d7ba7d;
    border-color: #5a4a2d;
    background: #2b261b;
  }
  .kind.tls {
    color: #c586c0;
    border-color: #5a3c5a;
    background: #2b1f2b;
  }
  .kind.ws {
    color: #ff9e64;
    border-color: #6b4a2d;
    background: #2b211b;
  }
  .kind.sse {
    color: #e2c08d;
    border-color: #5a4f2d;
    background: #2b281b;
  }
  .proc {
    color: #c586c0;
    border: 1px solid #5a3c5a;
    border-radius: 2px;
    padding: 0 5px;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .proc .pid {
    color: #a07aa8;
  }
  .tag {
    border: 1px solid #3c5a7a;
    border-radius: 2px;
    padding: 0 5px;
    color: #6cb6ff;
    background: #1d2c3d;
  }
  .tag.mock {
    color: #ff9e64;
    border-color: #6b4a2d;
    background: #2b211b;
  }
  .tag.err {
    color: #f85149;
    border-color: #6b2d2d;
    background: #2b1b1b;
  }
  /* ---- request | response panes ---- */
  .panes {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: 1fr 1fr;
  }
  .pane {
    min-width: 0;
    min-height: 0;
    overflow: auto;
    padding: 4px 10px 10px;
    border-right: 1px solid #333333;
    background: #1e1e1e;
  }
  .pane:last-child {
    border-right: none;
  }
  .pane-head {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 2px 0;
  }
  .pane-title {
    color: #4da3ff;
    font-weight: 600;
    font-size: 13px;
  }
  .proto {
    border: 1px solid #3c4a5a;
    border-radius: 2px;
    padding: 0 5px;
    font-size: 10px;
    color: #9aa7b4;
    background: #242c36;
  }
  .proto.http2 {
    color: #3fb950;
    border-color: #2d5a3a;
    background: #1b2b20;
  }
  .proto.grpc {
    color: #6cb6ff;
    border-color: #3c5a7a;
    background: #1d2c3d;
  }
  .replay {
    margin-left: auto;
    font: inherit;
    font-size: 11px;
    background: #1e6fd9;
    color: #ffffff;
    border: 1px solid #1e6fd9;
    border-radius: 2px;
    padding: 1px 10px;
    cursor: pointer;
  }
  .replay:hover:not(:disabled) {
    background: #175bb5;
  }
  .replay:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .replay-note {
    font-size: 11px;
    color: #d7ba7d;
    margin-left: 6px;
  }
  .ptabs {
    display: flex;
    align-items: center;
    gap: 2px;
    border-bottom: 1px solid #333333;
    margin-bottom: 5px;
    flex-wrap: wrap;
  }
  .ptab {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: #a0a0a0;
    padding: 3px 10px;
    font: inherit;
    cursor: pointer;
  }
  .ptab:hover {
    color: #ffffff;
  }
  .ptab.active {
    color: #4da3ff;
    border-bottom-color: #4da3ff;
    font-weight: 600;
  }
  .filter-row {
    display: flex;
    justify-content: flex-end;
    margin-bottom: 4px;
  }
  .hfilter {
    width: 170px;
    font: inherit;
    font-size: 11px;
    padding: 2px 6px;
    border: 1px solid #3c3c3c;
    border-radius: 2px;
    background: #2d2d2d;
    color: #d4d4d4;
    outline: none;
  }
  .hfilter:focus {
    border-color: #4da3ff;
  }
  .subhead {
    color: #9aa7b4;
    font-size: 11px;
    margin: 4px 0 2px;
  }
  table.kvtable {
    width: 100%;
    border-collapse: collapse;
    font-size: 11px;
    table-layout: fixed;
  }
  .kvtable th {
    text-align: left;
    color: #9aa7b4;
    font-weight: 400;
    vertical-align: top;
    width: 42%;
    padding: 2px 6px 2px 0;
    overflow-wrap: anywhere;
    border-bottom: 1px solid #2f2f2f;
  }
  .kvtable td {
    color: #d4d4d4;
    padding: 2px 0;
    overflow-wrap: anywhere;
    word-break: break-word;
    border-bottom: 1px solid #2f2f2f;
  }
  .kvtable .hk {
    color: #9cdcfe;
  }
  .mono {
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  /* ---- HDP content blocks (SSE / WS / gRPC / bodies) ---- */
  .meta-strip {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 3px 6px;
    margin-bottom: 5px;
    background: #252526;
    border: 1px solid #333333;
    border-radius: 2px;
    font-size: 11px;
    color: #a0a0a0;
  }
  .cblock {
    border: 1px solid #2f2f2f;
    border-radius: 2px;
    margin-bottom: 6px;
    background: #1a1a1a;
  }
  .cblock-head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 5px;
    padding: 2px 6px;
    background: #252526;
    border-bottom: 1px solid #2f2f2f;
    font-size: 11px;
    color: #a0a0a0;
  }
  .cb-idx {
    color: #7a7a7a;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .cb-tag {
    border: 1px solid #3c4a5a;
    border-radius: 2px;
    padding: 0 4px;
    font-size: 10px;
    color: #9aa7b4;
    background: #242c36;
  }
  .cb-tag.ws {
    color: #ff9e64;
    border-color: #6b4a2d;
    background: #2b211b;
  }
  .cb-tag.sse {
    color: #e2c08d;
    border-color: #5a4f2d;
    background: #2b281b;
  }
  .cb-tag.grpc {
    color: #6cb6ff;
    border-color: #3c5a7a;
    background: #1d2c3d;
  }
  .cb-tag.bin {
    color: #c586c0;
    border-color: #5a3c5a;
    background: #2b1f2b;
  }
  .cb-tag.warn {
    color: #d7ba7d;
    border-color: #5a4a2d;
    background: #2b261b;
  }
  .cb-size,
  .cb-time {
    margin-left: auto;
    color: #8a8a8a;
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
    color: #c586c0;
    font-size: 11px;
  }
  /* ---- single-pane detail (non-HTTP events) ---- */
  .single {
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: 10px 12px;
  }
  h3 {
    font-size: 12px;
    color: #4da3ff;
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
    color: #9a9a9a;
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  pre {
    margin: 0;
    padding: 6px 8px;
    background: #161616;
    border: 1px solid #2f2f2f;
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 220px;
    overflow-y: auto;
    color: #d4d4d4;
  }
  pre.hex {
    color: #b5cea8;
    word-break: normal;
    overflow-x: auto;
    white-space: pre;
  }
  pre.hex.wrap {
    white-space: pre-wrap;
    word-break: break-all;
  }
  pre.json {
    color: #9cdcfe;
  }
  pre.raw {
    max-height: 260px;
  }
  pre.head-raw {
    max-height: 300px;
  }
  img.preview {
    display: block;
    max-width: 100%;
    max-height: 320px;
    border: 1px solid #2f2f2f;
    border-radius: 2px;
    background: #ffffff;
    padding: 4px;
    margin: 4px 6px;
  }
  pre.code {
    margin: 0;
    padding: 6px 8px;
    background: #161616;
    border: 1px solid #2f2f2f;
    border-radius: 2px;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow: auto;
    color: #d4d4d4;
  }
  .tk-tag {
    color: #569cd6;
  }
  .tk-attr {
    color: #9cdcfe;
  }
  .tk-string {
    color: #ce9178;
  }
  .tk-comment {
    color: #6a9955;
    font-style: italic;
  }
  .tk-keyword {
    color: #c586c0;
  }
  .tk-number {
    color: #b5cea8;
  }
  .tk-sel {
    color: #d7ba7d;
  }
  .tk-prop {
    color: #9cdcfe;
  }
  .tk-value {
    color: #ce9178;
  }
  .tree {
    background: #161616;
    border: 1px solid #2f2f2f;
    border-radius: 2px;
    padding: 6px 8px;
    max-height: 260px;
    overflow: auto;
  }
  .none {
    color: #8a8a8a;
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
    border: 1px solid #6b4a2d;
    border-radius: 2px;
    padding: 0 5px;
    font-size: 10px;
    color: #ff9e64;
    background: #2b211b;
  }
  .more {
    font: inherit;
    font-size: 11px;
    background: #2d2d2d;
    color: #d4d4d4;
    border: 1px solid #3c3c3c;
    border-radius: 2px;
    padding: 2px 8px;
    cursor: pointer;
    margin-top: 6px;
  }
  .more:hover:not(:disabled) {
    background: #3a3a3a;
  }
  .more:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .toggle {
    font: inherit;
    font-size: 11px;
    background: #2d2d2d;
    color: #d4d4d4;
    border: 1px solid #3c3c3c;
    border-radius: 2px;
    padding: 1px 8px;
    cursor: pointer;
  }
  .toggle:hover {
    background: #3a3a3a;
  }
</style>
