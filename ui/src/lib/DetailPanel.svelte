<script lang="ts">
  /**
   * Detail panel shell (HDP 请求详情 | 响应详情): owns the frozen/pinned row,
   * maximize overlay, blob paging, replay and shared view state; renders the
   * 出站/入站 direction switch and assembles RequestPane/ResponsePane
   * (pure helpers live in `./detail/*.ts`, shared views in `./detail/*.svelte`).
   */
  import { blobRead, svcCall, type BlobPage } from "./bridge";
  import type { TrafficEvent } from "./eventStore.svelte";
  import {
    hasResponseOf,
    replayNoteForError,
    replayNoteForResult,
    transactionId,
  } from "./detail/format";
  import type { BodyViewMode } from "./detail/body";
  import type { ReqTab, RespTab } from "./detail/tabs";
  import DetailHead from "./detail/DetailHead.svelte";
  import RequestPane from "./detail/RequestPane.svelte";
  import ResponsePane from "./detail/ResponsePane.svelte";
  import SingleEventView from "./detail/SingleEventView.svelte";

  interface Props {
    event?: TrafficEvent;
    /** Scheme for the request pseudo-header (derived from the TLS view). */
    scheme?: "http" | "https";
    /** Request/response side shown in the panel (HDP Outgoing/Incoming). */
    focusSide?: "request" | "response";
  }
  let { event: rowEvent, focusSide = $bindable("request") }: Props = $props();

  // 📌 图钉固定: while pinned the panel keeps the frozen row, so switching
  // table selection cannot change the displayed content.
  let pinned = $state(false);
  let pinnedEvent = $state<TrafficEvent | undefined>(undefined);
  let event = $derived(pinned && pinnedEvent ? pinnedEvent : rowEvent);

  function togglePin(): void {
    if (pinned) {
      pinned = false;
      pinnedEvent = undefined;
    } else if (rowEvent) {
      pinnedEvent = rowEvent;
      pinned = true;
    }
  }

  // ⛶ 最大化: expand over the workspace (main area) as a fixed overlay.
  let maximized = $state(false);
  let maxRect = $state<string | undefined>(undefined);
  let rootEl = $state<HTMLDivElement | undefined>(undefined);

  function toggleMaximize(): void {
    if (maximized) {
      maximized = false;
      return;
    }
    const ws = rootEl?.closest(".workspace");
    if (ws) {
      const r = ws.getBoundingClientRect();
      maxRect = `left:${r.left}px;top:${r.top}px;right:${window.innerWidth - r.right}px;bottom:${window.innerHeight - r.bottom}px`;
    } else {
      maxRect = "left:0;top:0;right:0;bottom:0";
    }
    maximized = true;
  }

  /** Any captured response content → the 响应 side tab stays clickable. */
  let hasResponse = $derived(hasResponseOf(event));

  // Shared pane state (reset on every row change below).
  type BodyView = BodyViewMode;
  let bodyView = $state<BodyView>("text");
  /** JSON tab rendering: tree (JsonTree, default) or plain text pre. */
  let jsonMode = $state<"tree" | "text">("tree");
  let reqTab = $state<ReqTab>("headers");
  let respTab = $state<RespTab>("headers");
  let reqHeaderQuery = $state("");
  let respHeaderQuery = $state("");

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
    bodyView = "text";
    jsonMode = "tree";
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

  // Fall back to the request side when the focused side has no content
  // (e.g. a row captured before the response arrived).
  $effect(() => {
    if (focusSide === "response" && !hasResponse) focusSide = "request";
  });

  // M6 plan §10 重放: resends the row and reports the outcome in the pane head.
  let replayBusy = $state(false);
  let replayNote = $state<string | null>(null);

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
      replayNote = replayNoteForResult(res);
    } catch (error) {
      replayNote = replayNoteForError(error);
    } finally {
      replayBusy = false;
    }
  }
</script>

{#if event}
  <div class="dp" class:maximized bind:this={rootEl} style={maximized ? maxRect : undefined}>
    <DetailHead
      {event}
      {pinned}
      {maximized}
      ontogglepin={togglePin}
      ontogglemaximize={toggleMaximize}
    />

    {#if event.type === "http"}
      <div class="side-tabs" role="tablist">
        <button
          class="side-tab"
          class:active={focusSide === "request"}
          role="tab"
          aria-selected={focusSide === "request"}
          onclick={() => (focusSide = "request")}>出站请求</button
        >
        <button
          class="side-tab"
          class:active={focusSide === "response"}
          role="tab"
          aria-selected={focusSide === "response"}
          disabled={!hasResponse}
          title={hasResponse ? "查看响应" : "当前事件没有响应内容"}
          onclick={() => (focusSide = "response")}>入站请求</button
        >
      </div>

      <div class="panes">
        <!-- HDP side-by-side: request (outbound) left, response (inbound) right. -->
        <RequestPane
          {event}
          bind:reqTab
          bind:headerQuery={reqHeaderQuery}
          {replayBusy}
          {replayNote}
          onreplay={replay}
          bind:bodyView
          bind:jsonMode
          page={blobPages.request}
          pageLoading={blobLoading.request}
          onloadmore={() => loadBlob("request", true)}
        />
        <ResponsePane
          {event}
          bind:respTab
          bind:headerQuery={respHeaderQuery}
          bind:bodyView
          bind:jsonMode
          page={blobPages.response}
          pageLoading={blobLoading.response}
          onloadmore={() => loadBlob("response", true)}
        />
      </div>
    {:else}
      <SingleEventView {event} />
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
    background: var(--bg);
    color: var(--text);
    font-size: 12px;
  }
  .empty {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text-dim);
    font-size: 12px;
    padding: 16px;
    text-align: center;
  }
  /* ⛶ maximize: fill the workspace (main area) as a fixed overlay */
  .dp.maximized {
    position: fixed;
    z-index: 70;
    box-shadow: 0 0 0 1px var(--border);
  }
  /* ---- request | response panes ---- */
  .panes {
    flex: 1;
    min-height: 0;
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
  }
  /* 方向切换标签: 请求 / 响应 (HDP Outgoing / Incoming) */
  .side-tabs {
    flex: none;
    display: flex;
    align-items: center;
    gap: 2px;
    padding: 2px 10px;
    border-bottom: 1px solid var(--border);
    background: var(--bg-toolbar);
  }
  .side-tab {
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 2px 14px;
    font: inherit;
    cursor: pointer;
  }
  .side-tab:hover:not(:disabled) {
    color: var(--text);
  }
  .side-tab.active {
    color: var(--badge-active);
    border-bottom-color: var(--badge-active);
    font-weight: 600;
  }
  .side-tab:disabled {
    color: var(--text-dim);
    cursor: default;
    opacity: 0.6;
  }
</style>
