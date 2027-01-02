<script lang="ts">
  /** 请求详情 pane: 头部 / 内容 / 原始 / JSON / 表单数据 / URL 参数. */
  import type { BlobPage } from "../bridge";
  import type { HttpEvent } from "../eventStore.svelte";
  import { rawHeaderText, requestFormPairs, requestQueryPairs } from "../hdp";
  import { filterHeaderRows, headerRows } from "./headers";
  import { protocolLabel } from "./format";
  import { rawTabText, type BodyViewMode } from "./body";
  import { REQ_TABS, type ReqTab } from "./tabs";
  import Tabs from "./Tabs.svelte";
  import HeaderTable from "./HeaderTable.svelte";
  import BodyView from "./BodyView.svelte";
  import JsonView from "./JsonView.svelte";
  import RawView from "./RawView.svelte";
  import KeyValueTable from "./KeyValueTable.svelte";

  interface Props {
    event: HttpEvent;
    reqTab?: ReqTab;
    headerQuery?: string;
    replayBusy?: boolean;
    replayNote?: string | null;
    onreplay?: () => void | Promise<void>;
    bodyView?: BodyViewMode;
    jsonMode?: "tree" | "text";
    page?: BlobPage;
    pageLoading?: boolean;
    onloadmore?: () => void | Promise<void>;
  }
  let {
    event,
    reqTab = $bindable("headers"),
    headerQuery = $bindable(""),
    replayBusy = false,
    replayNote = null,
    onreplay,
    bodyView = $bindable("text"),
    jsonMode = $bindable("tree"),
    page,
    pageLoading = false,
    onloadmore,
  }: Props = $props();

  let hdp = $derived(event.detail?.hdp);
</script>

<section class="pane">
  <div class="pane-head">
    <span class="pane-title">请求详情</span>
    <span class="proto {event.protocol ?? 'http1'}">{protocolLabel(event.protocol)}</span>
    {#if event.stream_id !== undefined}
      <span class="proto">流 {event.stream_id}</span>
    {/if}
    <button class="replay" disabled={replayBusy} onclick={() => void onreplay?.()}>
      {replayBusy ? "重放中…" : "重放"}
    </button>
  </div>
  <Tabs tabs={REQ_TABS} active={reqTab} onselect={(key) => (reqTab = key as ReqTab)}>
    {#if replayNote}
      <span class="replay-note">{replayNote}</span>
    {/if}
  </Tabs>
  {#if reqTab === "headers"}
    <div class="filter-row">
      <input class="hfilter" placeholder="筛选头部" bind:value={headerQuery} />
    </div>
    {#if hdp?.request_metadata_raw}
      <div class="subhead">[请求] HTTP/2 元数据</div>
      <HeaderTable
        which="request"
        rows={filterHeaderRows(headerRows(hdp.request_metadata_raw), headerQuery)}
      />
    {/if}
    {#if rawHeaderText(event, "request").trim() === ""}
      <p class="none">未捕获详情</p>
    {:else}
      {@const reqHeadRows = filterHeaderRows(headerRows(rawHeaderText(event, "request")), headerQuery)}
      {#if reqHeadRows.length === 0}
        <p class="none">无匹配头部</p>
      {:else}
        <HeaderTable which="request" rows={reqHeadRows} />
      {/if}
    {/if}
  {:else if reqTab === "content"}
    <BodyView
      {event}
      which="request"
      bind:bodyView
      {page}
      loading={pageLoading}
      {onloadmore}
    />
  {:else if reqTab === "raw"}
    <RawView text={rawTabText(event, "request", page)} />
  {:else if reqTab === "json"}
    <JsonView {event} which="request" {page} bind:jsonMode />
  {:else if reqTab === "form"}
    {@const formPairs = requestFormPairs(event)}
    {#if formPairs.length === 0}
      <p class="none">无表单数据</p>
    {:else}
      <KeyValueTable first="字段" pairs={formPairs} />
    {/if}
  {:else}
    {@const queryPairs = requestQueryPairs(event)}
    {#if queryPairs.length === 0}
      <p class="none">无 URL 参数</p>
    {:else}
      <KeyValueTable first="参数" pairs={queryPairs} />
    {/if}
  {/if}
</section>

<style>
  .pane {
    min-width: 0;
    min-height: 0;
    overflow: auto;
    padding: 4px 10px 10px;
    border-right: 1px solid var(--border);
    background: var(--bg);
  }
  .pane-head {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 2px 0;
  }
  .pane-title {
    color: var(--badge-active);
    font-weight: 600;
    font-size: 13px;
  }
  .proto {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    font-size: 10px;
    color: var(--badge-slate);
    background: color-mix(in srgb, currentColor 12%, transparent);
  }
  .proto.http2 {
    color: var(--badge-green);
  }
  .proto.grpc {
    color: var(--badge-blue);
  }
  .replay {
    margin-left: auto;
    font: inherit;
    font-size: 11px;
    background: var(--btn-primary-bg);
    color: #ffffff;
    border: 1px solid var(--btn-primary-bg);
    border-radius: 2px;
    padding: 1px 10px;
    cursor: pointer;
  }
  .replay:hover:not(:disabled) {
    background: var(--btn-primary-bg-hover);
  }
  .replay:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .replay-note {
    font-size: 11px;
    color: var(--badge-gold);
    margin-left: 6px;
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
    border: 1px solid var(--border);
    border-radius: 2px;
    background: var(--bg-input);
    color: var(--text);
    outline: none;
  }
  .hfilter:focus {
    border-color: var(--badge-active);
  }
  .subhead {
    color: var(--text-dim);
    font-size: 11px;
    margin: 4px 0 2px;
  }
  .none {
    color: var(--text-dim);
    margin: 0;
    font-style: italic;
  }
</style>
