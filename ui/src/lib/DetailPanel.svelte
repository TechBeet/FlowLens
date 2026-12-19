<script lang="ts">
  import { blobRead, hexToText, type BlobPage } from "./bridge";
  import type { TrafficEvent } from "./eventStore.svelte";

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

  // Text or hex view for bodies (binary-safe display; hex of the bytes we
  // actually hold — exact for blob pages, the lossy text's bytes inline).
  let bodyHex = $state(false);

  function textToHex(text: string): string {
    const bytes = new TextEncoder().encode(text);
    let out = "";
    for (const b of bytes) out += b.toString(16).padStart(2, "0");
    return out;
  }

  // Offloaded bodies (M4 BlobRef): first page on selection, "load more"
  // pages the rest through the control plane (plan §9.2).
  let blobPages = $state<{ request?: BlobPage; response?: BlobPage }>({});
  let blobLoading = $state({ request: false, response: false });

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
    if (current?.type === "http" && current.detail) {
      if (current.detail.request_body_ref) void loadBlob("request", false);
      if (current.detail.response_body_ref) void loadBlob("response", false);
    }
  });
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
        <h3>transaction</h3>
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

      {#if detail}
        <section>
          <h3>request headers ({detail.request_headers.length})</h3>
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
        </section>

        <section>
          <h3>response headers ({detail.response_headers.length})</h3>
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
        </section>

        <section>
          <h3>
            request body
            {#if detail.request_body || detail.request_body_ref}
              <button class="toggle" onclick={() => (bodyHex = !bodyHex)}>
                {bodyHex ? "text" : "hex"}
              </button>
            {/if}
          </h3>
          {#if detail.request_body}
            <pre class="body">{bodyHex ? textToHex(detail.request_body) : detail.request_body}</pre>
          {:else if detail.request_body_ref}
            {#if blobPages.request}
              <pre class="body">
                {bodyHex ? blobPages.request.data_hex : hexToText(blobPages.request.data_hex)}</pre>
              {#if blobPages.request.page_offset + blobPages.request.page_len < detail.request_body_ref.len}
                <button
                  class="more"
                  disabled={blobLoading.request}
                  onclick={() => loadBlob("request", true)}
                >
                  load more ({blobPages.request.page_offset + blobPages.request.page_len}/{detail
                    .request_body_ref.len} B)
                </button>
              {/if}
            {:else}
              <p class="none">loading blob…</p>
            {/if}
          {:else}
            <p class="none">empty</p>
          {/if}
        </section>

        <section>
          <h3>
            response body
            {#if detail.response_body || detail.response_body_ref}
              <button class="toggle" onclick={() => (bodyHex = !bodyHex)}>
                {bodyHex ? "text" : "hex"}
              </button>
            {/if}
          </h3>
          {#if detail.response_body}
            <pre class="body">{bodyHex
                ? textToHex(detail.response_body)
                : detail.response_body}</pre>
          {:else if detail.response_body_ref}
            {#if blobPages.response}
              <pre class="body">
                {bodyHex
                  ? blobPages.response.data_hex
                  : hexToText(blobPages.response.data_hex)}</pre>
              {#if blobPages.response.page_offset + blobPages.response.page_len < detail.response_body_ref.len}
                <button
                  class="more"
                  disabled={blobLoading.response}
                  onclick={() => loadBlob("response", true)}
                >
                  load more ({blobPages.response.page_offset + blobPages.response.page_len}/{detail
                    .response_body_ref.len} B)
                </button>
              {/if}
            {:else}
              <p class="none">loading blob…</p>
            {/if}
          {:else}
            <p class="none">empty</p>
          {/if}
        </section>
      {:else}
        <p class="none">no detail captured for this event</p>
      {/if}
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
    height: 100%;
    overflow-y: auto;
    padding: 10px 12px;
    font-size: 12px;
    color: #c9d1d9;
  }
  .empty {
    height: 100%;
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
</style>
