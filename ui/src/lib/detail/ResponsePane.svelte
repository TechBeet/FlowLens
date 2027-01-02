<script lang="ts">
  /** 响应详情 pane: 头部 / 内容 / 原始 / JSON. */
  import type { BlobPage } from "../bridge";
  import type { HttpEvent } from "../eventStore.svelte";
  import { versionOf } from "../columns";
  import { rawHeaderText } from "../hdp";
  import { filterHeaderRows, headerRows } from "./headers";
  import { respStatusOf } from "./format";
  import { rawTabText, type BodyViewMode } from "./body";
  import { RESP_TABS, type RespTab } from "./tabs";
  import Tabs from "./Tabs.svelte";
  import HeaderTable from "./HeaderTable.svelte";
  import BodyView from "./BodyView.svelte";
  import JsonView from "./JsonView.svelte";
  import RawView from "./RawView.svelte";

  interface Props {
    event: HttpEvent;
    respTab?: RespTab;
    headerQuery?: string;
    bodyView?: BodyViewMode;
    jsonMode?: "tree" | "text";
    page?: BlobPage;
    pageLoading?: boolean;
    onloadmore?: () => void | Promise<void>;
  }
  let {
    event,
    respTab = $bindable("headers"),
    headerQuery = $bindable(""),
    bodyView = $bindable("text"),
    jsonMode = $bindable("tree"),
    page,
    pageLoading = false,
    onloadmore,
  }: Props = $props();

  let hdp = $derived(event.detail?.hdp);
  let respStatus = $derived(respStatusOf(event));
</script>

<section class="pane">
  <div class="pane-head">
    <span class="pane-title">响应详情</span>
    {#if respStatus !== undefined}
      <span class="status">{respStatus}</span>
    {/if}
    <span class="proto {event.protocol ?? 'http1'}">{versionOf(event)}</span>
    {#if hdp?.server_addr}
      <span class="proto">{hdp.server_addr}</span>
    {/if}
  </div>
  <Tabs tabs={RESP_TABS} active={respTab} onselect={(key) => (respTab = key as RespTab)} />
  {#if respTab === "headers"}
    <div class="filter-row">
      <input class="hfilter" placeholder="筛选头部" bind:value={headerQuery} />
    </div>
    {#if hdp?.response_metadata_raw}
      <div class="subhead">[响应] HTTP/2 元数据</div>
      <HeaderTable
        which="response"
        rows={filterHeaderRows(headerRows(hdp.response_metadata_raw), headerQuery)}
      />
    {/if}
    {#if rawHeaderText(event, "response").trim() === ""}
      <p class="none">未捕获详情</p>
    {:else}
      {@const respHeadRows = filterHeaderRows(
        headerRows(rawHeaderText(event, "response")),
        headerQuery,
      )}
      {#if respHeadRows.length === 0}
        <p class="none">无匹配头部</p>
      {:else}
        <HeaderTable which="response" rows={respHeadRows} />
      {/if}
    {/if}
  {:else if respTab === "content"}
    <BodyView
      {event}
      which="response"
      bind:bodyView
      {page}
      loading={pageLoading}
      {onloadmore}
    />
  {:else if respTab === "raw"}
    <RawView text={rawTabText(event, "response", page)} />
  {:else}
    <JsonView {event} which="response" {page} bind:jsonMode />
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
  .status {
    border: 1px solid color-mix(in srgb, currentColor 45%, transparent);
    border-radius: 2px;
    padding: 0 5px;
    font-size: 10px;
    color: var(--badge-slate);
    background: color-mix(in srgb, currentColor 12%, transparent);
    font-family: Consolas, "Cascadia Mono", monospace;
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
