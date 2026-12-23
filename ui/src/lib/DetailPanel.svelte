<script lang="ts">
  import { blobRead, hexToText, svcCall, type BlobPage } from "./bridge";
  import { hexToBase64, isImageMime, mimeOf } from "./preview";
  import { isXmlMime, looksLikeXml, parseXml } from "./xml";
  import { highlight, langFor } from "./highlight";
  import XmlTree from "./XmlTree.svelte";
  import type { TrafficEvent, TxScalars } from "./eventStore.svelte";
  import JsonTree from "./JsonTree.svelte";

  interface Props {
    event?: TrafficEvent;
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
  let tx = $derived(event?.type === "http" ? event.tx : undefined);

  // Body view mode: plain text, hex, JSON tree, XML tree, code
  // highlighting, or image preview (the typed entries join the cycle
  // only when the side's content-type says so).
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
    if (current?.type === "http" && current.detail) {
      if (current.detail.request_body_ref) void loadBlob("request", false);
      if (current.detail.response_body_ref) void loadBlob("response", false);
    }
  });

  // The six QPC-style timings of the23-field model (plan §6.3): labels
  // are ours (the original's were its UI's business).
  const TIMING_LABELS = ["blocked", "dns", "connect", "send", "wait", "receive"] as const;
  let timings = $derived(
    tx?.timings
      ?.split(":")
      .map((v, i) => ({ label: TIMING_LABELS[i] ?? `slot${i}`, ms: Number(v) || 0 })) ?? [],
  );
  let timingMax = $derived(Math.max(1, ...timings.map((t) => t.ms)));

  /** The23 aligned fields, in the plan's order, as label/value pairs. */
  function modelRows(t: TxScalars): [string, string][] {
    return [
      ["status line", t.status_line],
      ["user", t.user ?? "—"],
      ["ip addr", t.ip_addr || "—"],
      ["64-bit", t.is_64bit ? "yes" : "no"],
      ["client view", t.is_client ? "yes" : "no"],
      ["timings", t.timings],
      ["req raw size", String(t.request_raw_size)],
      ["req unzip size", String(t.request_unzip_size)],
      ["resp raw size", String(t.response_raw_size)],
      ["resp unzip size", String(t.response_unzip_size)],
      ["protocol version", String(t.protocol_version)],
      ["connection id", String(t.connection_id)],
      ["stream id", String(t.stream_id)],
      ["alpn", t.negotiated_alpn ?? "—"],
      ["grpc", t.is_grpc ? "yes" : "no"],
      ["grpc service", t.grpc_service ?? "—"],
      ["grpc method", t.grpc_method ?? "—"],
      ["grpc status", t.grpc_status ?? "—"],
      ["grpc message", t.grpc_message ?? "—"],
      ["grpc encoding", t.grpc_encoding ?? "—"],
      ["grpc accept-encoding", t.grpc_accept_encoding ?? "—"],
      ["req messages", String(t.request_message_count)],
      ["resp messages", String(t.response_message_count)],
    ];
  }

  let model = $derived(tx ? modelRows(tx) : []);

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

  // ---- HDP-style request|response panes with tabs (P6.4) -------------
  // 头部(headers) / 内容(content) / 原始(raw) / URL参数(query) per side.
  type ReqTab = "headers" | "content" | "raw" | "params";
  type RespTab = "headers" | "content" | "raw";
  let reqTab = $state<ReqTab>("headers");
  let respTab = $state<RespTab>("headers");

  const TAB_LABEL: Record<string, string> = {
    headers: "头部",
    content: "内容",
    raw: "原始",
    params: "URL参数",
  };

  /** Percent-decode one query component without throwing on bad input. */
  function safeDecode(value: string): string {
    try {
      return decodeURIComponent(value.replace(/\+/g, " "));
    } catch {
      return value;
    }
  }

  /** Query parameters of the request path (the URL参数 tab). */
  function queryParams(path: string): [string, string][] {
    const qi = path.indexOf("?");
    if (qi < 0) return [];
    const qs = path.slice(qi + 1).split("#")[0];
    if (qs === "") return [];
    return qs
      .split("&")
      .filter((p) => p !== "")
      .map((pair) => {
        const eq = pair.indexOf("=");
        return eq < 0
          ? [safeDecode(pair), ""]
          : [safeDecode(pair.slice(0, eq)), safeDecode(pair.slice(eq + 1))];
      });
  }

  /**
   * Reconstructed raw head for the 原始 tab: the status/request line
   * followed by the header pairs as they went over the wire (h2 shows
   * its pseudo-headers, since it has no text framing).
   */
  function rawHead(which: "request" | "response"): string {
    const current = event;
    if (current?.type !== "http" || !current.detail) return "";
    const proto = current.protocol === "http2" ? "HTTP/2" : "HTTP/1.1";
    if (which === "request") {
      const start =
        current.protocol === "http2"
          ? `:method: ${current.method}\r\n:path: ${current.path}\r\n:authority: ${current.host ?? ""}`
          : `${current.method} ${current.path} ${proto}`;
      const heads = current.detail.request_headers.map(([k, v]) => `${k}: ${v}`);
      return [start, ...heads].join("\r\n");
    }
    const start = `HTTP/1.1 ${current.status ?? "-"}${current.status === 200 ? " OK" : ""}`;
    const heads = current.detail.response_headers.map(([k, v]) => `${k}: ${v}`);
    return [start, ...heads].join("\r\n");
  }
</script>

{#if event}
  <div class="panel">
    <div class="head">
      <span class="kind {event.type}">{event.type}</span>
      <span class="time">{formatTime(event.meta.timestamp_micros)}</span>
      <span class="sid">session {event.meta.session_id ?? "?"}</span>
      <span class="dir">{event.meta.direction}</span>
      {#if event.meta.process}
        <span class="proc" title={event.meta.process.exe_path ?? event.meta.process.name}>
          {event.meta.process.name || "pid " + event.meta.process.pid}
          <span class="pid">#{event.meta.process.pid}</span>
        </span>
      {/if}
    </div>

    {#if event.type === "http"}
      <section>
        <h3>
          transaction
          <span class="proto {event.protocol ?? 'http1'}">{event.protocol ?? "http1"}</span>
          {#if event.stream_id !== undefined}
            <span class="proto">stream {event.stream_id}</span>
          {/if}
        </h3>
        <dl>
          <dt>method</dt>
          <dd>{event.method}</dd>
          <dt>host</dt>
          <dd>{event.host ?? "—"}</dd>
          <dt>path</dt>
          <dd class="mono">{event.path}</dd>
          <dt>status</dt>
          <dd>{event.status ?? "—"}</dd>
          <dt>content-type</dt>
          <dd>{event.content_type ?? "—"}</dd>
          <dt>request</dt>
          <dd>{event.request_bytes} B</dd>
          <dt>response</dt>
          <dd>{event.response_bytes} B</dd>
          <dt>duration</dt>
          <dd>{micros(event.duration_micros)}</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
      </section>

      {#if tx}
        <section>
          <h3>model (23 fields)</h3>
          <table>
            <tbody>
              {#each model as pair (`${pair[0]}`)}
                <tr><th>{pair[0]}</th><td class="mono">{pair[1]}</td></tr>
              {/each}
            </tbody>
          </table>
        </section>

        <section>
          <h3>timings (ms)</h3>
          <div class="timings">
            {#each timings as t (t.label)}
              <div class="timing">
                <span class="tlabel">{t.label}</span>
                <span class="tbar"><i style="width: {(t.ms / timingMax) * 100}%"></i></span>
                <span class="tval">{t.ms}</span>
              </div>
            {/each}
          </div>
        </section>
      {/if}

      {#if detail}
        {#snippet bodySection(which: "request" | "response")}
          {@const body = which === "request" ? detail?.request_body : detail?.response_body}
          {@const ref = which === "request" ? detail?.request_body_ref : detail?.response_body_ref}
          {@const truncated =
            which === "request" ? detail?.request_truncated : detail?.response_truncated}
          {@const page = blobPages[which]}
          {@const parsed = which === "request" ? requestJson : responseJson}
          <section>
            <h3>
              {which} body
              {#if body || ref || parsed !== undefined}
                <button class="toggle" onclick={() => (bodyView = nextBodyView(which))}>
                  {bodyView}
                </button>
              {/if}
              {#if truncated}
                <span class="trunc" title="body did not survive intact (preview fallback)">
                  truncated
                </span>
              {/if}
            </h3>
            {#if bodyView === "image"}
              {@const src = imageSrc(which)}
              {#if src}
                <img class="preview" src={src} alt="{which} body preview" />
              {:else if isImageMime(contentTypeOf(which))}
                <p class="none">image bytes not loaded yet (blob paging)</p>
              {:else}
                <p class="none">not an image</p>
              {/if}
            {:else if body}
              {#if bodyView === "xml"}
                {@const xml = which === "request" ? requestXml : responseXml}
                {#if xml}
                  <div class="tree"><XmlTree node={xml} /></div>
                {:else}
                  <p class="none">not valid xml</p>
                {/if}
              {:else if bodyView === "code"}
                {@const lang = langFor(contentTypeOf(which))}
                {#if lang}
                  <pre class="code">{#each highlight(body, lang) as t, i (i)}<span
                        class="tk-{t.type}">{t.text}</span
                      >{/each}</pre>
                {:else}
                  <p class="none">no highlighter for this content type</p>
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
                    <p class="none">not valid xml</p>
                  {/if}
                {:else if bodyView === "code"}
                  {@const lang = langFor(contentTypeOf(which))}
                  {#if lang}
                    <pre class="code">{#each highlight(hexToText(page.data_hex), lang) as t, i (i)}<span
                          class="tk-{t.type}">{t.text}</span
                        >{/each}</pre>
                  {:else}
                    <p class="none">no highlighter for this content type</p>
                  {/if}
                {:else if bodyView === "tree" && asJson(hexToText(page.data_hex)) !== undefined}
                  <div class="tree"><JsonTree value={asJson(hexToText(page.data_hex))} /></div>
                {:else if bodyView === "hex"}
                  <pre class="hex">{page.data_hex}</pre>
                {:else}
                  <pre class="body">{hexToText(page.data_hex)}</pre>
                {/if}
                {#if page.page_offset + page.page_len < ref.len}
                  <button
                    class="more"
                    disabled={blobLoading[which]}
                    onclick={() => loadBlob(which, true)}
                  >
                    load more ({page.page_offset + page.page_len}/{ref.len} B)
                  </button>
                {/if}
              {:else}
                <p class="none">loading blob…</p>
              {/if}
            {:else}
              <p class="none">empty</p>
            {/if}
          </section>
        {/snippet}

        <div class="panes">
          <div class="pane">
            <div class="ptabs" role="tablist">
              {#each ["headers", "content", "raw", "params"] as t (t)}
                <button
                  class="ptab"
                  class:active={reqTab === t}
                  role="tab"
                  aria-selected={reqTab === t}
                  onclick={() => (reqTab = t as ReqTab)}>{TAB_LABEL[t]}</button
                >
              {/each}
            </div>
            {#if reqTab === "headers"}
              {#if detail.request_headers.length === 0}
                <p class="none">none observed</p>
              {:else}
                <table>
                  <tbody>
                    {#each detail.request_headers as pair, i (`${i}-${pair[0]}`)}
                      <tr><th>{pair[0]}</th><td>{pair[1]}</td></tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            {:else if reqTab === "content"}
              {@render bodySection("request")}
            {:else if reqTab === "raw"}
              <pre class="raw">{rawHead("request")}</pre>
            {:else}
              {#if queryParams(event?.type === "http" ? event.path : "").length === 0}
                <p class="none">no query parameters</p>
              {:else}
                <table>
                  <tbody>
                    {#each queryParams(event?.type === "http" ? event.path : "") as pair, i (`${i}-${pair[0]}`)}
                      <tr><th>{pair[0]}</th><td class="mono">{pair[1]}</td></tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            {/if}
          </div>
          <div class="pane">
            <div class="ptabs" role="tablist">
              {#each ["headers", "content", "raw"] as t (t)}
                <button
                  class="ptab"
                  class:active={respTab === t}
                  role="tab"
                  aria-selected={respTab === t}
                  onclick={() => (respTab = t as RespTab)}>{TAB_LABEL[t]}</button
                >
              {/each}
            </div>
            {#if respTab === "headers"}
              {#if detail.response_headers.length === 0}
                <p class="none">none observed</p>
              {:else}
                <table>
                  <tbody>
                    {#each detail.response_headers as pair, i (`${i}-${pair[0]}`)}
                      <tr><th>{pair[0]}</th><td>{pair[1]}</td></tr>
                    {/each}
                  </tbody>
                </table>
              {/if}
            {:else if respTab === "content"}
              {@render bodySection("response")}
            {:else}
              <pre class="raw">{rawHead("response")}</pre>
            {/if}
          </div>
        </div>
      {:else}
        <p class="none">no detail captured for this event</p>
      {/if}

      <section>
        <h3>
          replay
          {#if event.replayed_from}
            <span class="proto" title="this row was produced by replaying that transaction">
              from {event.replayed_from}
            </span>
          {/if}
          {#if event.mocked}
            <span class="trunc" title="an AutoResponder rule answered locally">mock</span>
          {/if}
          <button class="toggle" disabled={replayBusy} onclick={() => void replay()}>
            {replayBusy ? "sending…" : "replay now"}
          </button>
        </h3>
        {#if replayNote}
          <p class="none">{replayNote}</p>
        {:else}
          <p class="none">
            resends this request as-is (rule edits applied); the new transaction lands in the table
          </p>
        {/if}
        {#if event.replayed_from}
          <p class="none">replayed from {event.replayed_from}</p>
        {/if}
      </section>
    {:else if event.type === "ws"}
      <section>
        <h3>websocket message</h3>
        <dl>
          <dt>kind</dt>
          <dd>{event.kind}</dd>
          <dt>length</dt>
          <dd>{event.len} B</dd>
          {#if event.close_code !== undefined}
            <dt>close code</dt>
            <dd>{event.close_code}</dd>
          {/if}
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
        <h3>payload</h3>
        {#if event.preview}
          <pre class="body">{event.preview}</pre>
        {:else}
          <p class="none">no preview</p>
        {/if}
      </section>
    {:else if event.type === "sse"}
      <section>
        <h3>server-sent event</h3>
        <dl>
          <dt>offset</dt>
          <dd>{event.offset}</dd>
          <dt>event</dt>
          <dd>{event.event ?? "message"}</dd>
          <dt>id</dt>
          <dd>{event.id ?? "—"}</dd>
          <dt>host</dt>
          <dd>{event.host ?? "—"}</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
        <h3>data</h3>
        <pre class="body">{event.data}</pre>
      </section>
    {:else if event.type === "packet"}
      <section>
        <h3>packet</h3>
        <dl>
          <dt>length</dt>
          <dd>{event.len} B</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
        <h3>preview (hex)</h3>
        <pre class="hex">{event.preview_hex}</pre>
      </section>
    {:else if event.type === "connection"}
      <section>
        <h3>connection</h3>
        <dl>
          <dt>client</dt>
          <dd class="mono">{endpoint(event.client)}</dd>
          <dt>server</dt>
          <dd class="mono">{endpoint(event.server)}</dd>
          <dt>origin</dt>
          <dd>{event.mid_stream ? "mid-stream (inferred)" : "handshake observed"}</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
      </section>
    {:else if event.type === "tls"}
      <section>
        <h3>tls handshake</h3>
        <dl>
          <dt>message</dt>
          <dd>{event.handshake}</dd>
          <dt>sni</dt>
          <dd>{event.sni ?? "—"}</dd>
          <dt>version</dt>
          <dd>{event.version ?? "—"}</dd>
          <dt>cipher</dt>
          <dd class="mono">{event.cipher ?? "—"}</dd>
          <dt>alpn</dt>
          <dd>{event.alpn ?? "—"}</dd>
          <dt>decrypted</dt>
          <dd>{event.decrypted ? "yes" : "no (peek only)"}</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
      </section>
    {:else}
      <section>
        <h3>closed</h3>
        <dl>
          <dt>reason</dt>
          <dd>{event.reason}</dd>
          <dt>packets</dt>
          <dd>{event.packets}</dd>
          <dt>bytes up</dt>
          <dd>{event.bytes_up} B</dd>
          <dt>bytes down</dt>
          <dd>{event.bytes_down} B</dd>
          <dt>duration</dt>
          <dd>{micros(event.duration_micros)}</dd>
          <dt>engine</dt>
          <dd>{event.engine}</dd>
        </dl>
      </section>
    {/if}
  </div>
{:else}
  <div class="empty">select a row to inspect it</div>
{/if}

<style>
  .panel {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 10px 12px;
    font-size: 12px;
    color: #c9d1d9;
  }
  .empty {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    color: #5b6472;
    font-size: 12px;
    padding: 16px;
    text-align: center;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 10px;
    padding-bottom: 8px;
    border-bottom: 1px solid #1d2027;
    font-family: Consolas, monospace;
    font-size: 11px;
    color: #8b95a5;
    flex-wrap: wrap;
  }
  .kind {
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 1px 6px;
    text-transform: uppercase;
    font-size: 10px;
    letter-spacing: 0.5px;
  }
  .kind.http {
    color: #4ec9b0;
    border-color: #2c5a4e;
  }
  .kind.packet {
    color: #9aa4b2;
  }
  .kind.connection {
    color: #569cd6;
    border-color: #2b4a66;
  }
  .kind.closed {
    color: #d7ba7d;
    border-color: #5c4d33;
  }
  .kind.tls {
    color: #c586c0;
    border-color: #4a3566;
  }
  .kind.ws {
    color: #ce9178;
    border-color: #6a4634;
  }
  .kind.sse {
    color: #dcdc7a;
    border-color: #6a6a34;
  }
  .proc {
    color: #c586c0;
    border: 1px solid #4a3566;
    border-radius: 3px;
    padding: 1px 6px;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .proc .pid {
    color: #8b6fae;
  }
  section {
    margin-top: 12px;
  }
  h3 {
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.8px;
    color: #6f7b8a;
    margin: 0 0 6px;
    font-weight: 600;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .proto {
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 0 5px;
    font-size: 9px;
    color: #8b95a5;
    text-transform: lowercase;
    letter-spacing: 0.5px;
  }
  .proto.http2 {
    color: #4ec9b0;
    border-color: #2c5a4e;
  }
  .proto.grpc {
    color: #569cd6;
    border-color: #2b4a66;
  }
  .trunc {
    border: 1px solid #6a4634;
    border-radius: 3px;
    padding: 0 5px;
    font-size: 9px;
    color: #ce9178;
    text-transform: lowercase;
  }
  dl {
    display: grid;
    grid-template-columns: 92px 1fr;
    gap: 3px 8px;
    margin: 0;
  }
  dt {
    color: #6f7b8a;
  }
  dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
  .mono {
    font-family: "Cascadia Mono", Consolas, monospace;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    table-layout: fixed;
  }
  th {
    text-align: left;
    color: #d7ba7d;
    font-weight: 400;
    vertical-align: top;
    width: 40%;
    padding: 2px 6px 2px 0;
    overflow-wrap: anywhere;
  }
  td {
    color: #c9d1d9;
    padding: 2px 0;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  tr + tr th,
  tr + tr td {
    border-top: 1px solid #171a1f;
  }
  pre {
    margin: 0;
    padding: 6px 8px;
    background: #14161a;
    border: 1px solid #1d2027;
    border-radius: 3px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 220px;
    overflow-y: auto;
    color: #b5cea8;
  }
  pre.hex {
    color: #9aa4b2;
    word-break: normal;
    overflow-x: auto;
    white-space: pre;
  }
  /* Image preview (P-viewers): letterboxed inside the pane. */
  img.preview {
    display: block;
    max-width: 100%;
    max-height: 320px;
    border: 1px solid #1d2027;
    border-radius: 3px;
    background: #14161a;
    padding: 4px;
  }
  /* Syntax-highlighted code view (P-viewers). */
  pre.code {
    margin: 0;
    padding: 6px 8px;
    background: #14161a;
    border: 1px solid #1d2027;
    border-radius: 3px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow: auto;
    color: #c9d1d9;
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
    background: #14161a;
    border: 1px solid #1d2027;
    border-radius: 3px;
    padding: 6px 8px;
    max-height: 260px;
    overflow: auto;
  }
  .timings {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
  }
  .timing {
    display: grid;
    grid-template-columns: 64px 1fr 48px;
    align-items: center;
    gap: 8px;
  }
  .tlabel {
    color: #6f7b8a;
  }
  .tbar {
    background: #171a1f;
    border-radius: 2px;
    height: 8px;
    overflow: hidden;
  }
  .tbar i {
    display: block;
    height: 100%;
    background: #569cd6;
    min-width: 1px;
  }
  .tval {
    color: #d7ba7d;
    text-align: right;
  }
  .none {
    color: #5b6472;
    margin: 0;
    font-style: italic;
  }
  .more {
    font-size: 11px;
    background: #1c2027;
    color: #c9d1d9;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 2px 8px;
    cursor: pointer;
    margin-top: 6px;
  }
  .more:hover:not(:disabled) {
    background: #232833;
  }
  .more:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .toggle {
    font-size: 9px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    background: #1c2027;
    color: #8b95a5;
    border: 1px solid #2a2f38;
    border-radius: 3px;
    padding: 0 5px;
    margin-left: 6px;
    cursor: pointer;
    vertical-align: 1px;
  }
  .toggle:hover {
    color: #c9d1d9;
    background: #232833;
  }
  /* ---- HDP-style request|response panes (P6.4) ---- */
  .panes {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
    margin-top: 12px;
    align-items: start;
  }
  .pane {
    min-width: 0;
    border: 1px solid #1d2027;
    border-radius: 3px;
    background: #12151a;
    padding: 6px 8px;
  }
  .ptabs {
    display: flex;
    gap: 4px;
    margin-bottom: 6px;
    border-bottom: 1px solid #1d2027;
    padding-bottom: 5px;
  }
  .ptab {
    font-size: 11px;
    background: none;
    border: 1px solid transparent;
    color: #6f7b8a;
    padding: 1px 7px;
    border-radius: 3px;
    cursor: pointer;
  }
  .ptab:hover {
    color: #c9d1d9;
  }
  .ptab.active {
    color: #e6edf3;
    background: #1f2a3a;
    border-color: #2b4a66;
  }
  pre.raw {
    margin: 0;
    padding: 6px 8px;
    background: #14161a;
    border: 1px solid #1d2027;
    border-radius: 3px;
    font-family: "Cascadia Mono", Consolas, monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    color: #b5cea8;
    max-height: 260px;
    overflow: auto;
  }
</style>
