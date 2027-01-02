<script lang="ts">
  /**
   * 摘要 pane — selected-transaction overview: process, request/response
   * sizes (incl. raw/unzip) and the six HDP timing phases.
   */
  import type { TrafficEvent } from "../eventStore.svelte";
  import { kb } from "../columns";
  import { headerBytes } from "../hdp";
  import { isHttpEvent, summarySizes, summaryTimings } from "../panesModel";

  interface Props {
    event?: TrafficEvent;
  }
  let { event }: Props = $props();

  let summary = $derived.by(() => {
    const http = isHttpEvent(event) ? event : undefined;
    const hdp = http?.detail?.hdp;
    const pid = http?.meta.process?.pid ?? 0;
    const app = hdp?.application ?? http?.meta.process?.name ?? "";
    const ip = hdp?.server_addr ?? http?.tx?.ip_addr ?? "";
    const reqSize = http?.request_bytes ?? 0;
    const respSize = http?.response_bytes ?? 0;
    const reqHeaders = headerBytes(http?.detail?.request_headers);
    const respHeaders = headerBytes(http?.detail?.response_headers);
    return {
      pid,
      app,
      ip,
      totalKb: kb(reqSize + respSize),
      method: http?.method ?? "",
      url: http ? `${http.host ?? ""}${http.path ?? ""}` : "",
      reqHeaderKb: kb(reqHeaders),
      reqBodyKb: kb(reqSize),
      status: http?.status ?? hdp?.status_code ?? "",
      respHeaderKb: kb(respHeaders),
      respBodyKb: kb(respSize),
      timings: summaryTimings(http),
      sizes: summarySizes(http),
    };
  });
</script>

<div class="scroll">
  <table class="tbl kv">
    <tbody>
      <tr class="grp"><td colspan="2">主界面</td></tr>
      <tr><td>进程ID</td><td>{summary.pid}</td></tr>
      <tr><td>应用程序</td><td>{summary.app}</td></tr>
      <tr><td>IP地址</td><td>{summary.ip}</td></tr>
      <tr><td>总大小(KB)</td><td>{summary.totalKb}</td></tr>
      <tr class="grp"><td colspan="2">请求详情</td></tr>
      <tr><td>方法</td><td>{summary.method}</td></tr>
      <tr><td>URL</td><td>{summary.url}</td></tr>
      <tr><td>头部大小(KB)</td><td>{summary.reqHeaderKb}</td></tr>
      <tr><td>内容大小(KB)</td><td>{summary.reqBodyKb}</td></tr>
      <tr><td>原始大小</td><td>{summary.sizes.requestRaw}</td></tr>
      <tr><td>解压大小</td><td>{summary.sizes.requestUnzip}</td></tr>
      <tr class="grp"><td colspan="2">响应详情</td></tr>
      <tr><td>状态</td><td>{summary.status}</td></tr>
      <tr><td>头部大小(KB)</td><td>{summary.respHeaderKb}</td></tr>
      <tr><td>内容大小(KB)</td><td>{summary.respBodyKb}</td></tr>
      <tr><td>原始大小</td><td>{summary.sizes.responseRaw}</td></tr>
      <tr><td>解压大小</td><td>{summary.sizes.responseUnzip}</td></tr>
      <tr class="grp"><td colspan="2">耗时阶段</td></tr>
      <tr><td>连接</td><td>{summary.timings.connect}</td></tr>
      <tr><td>发送</td><td>{summary.timings.send}</td></tr>
      <tr><td>等待</td><td>{summary.timings.wait}</td></tr>
      <tr><td>接收</td><td>{summary.timings.receive}</td></tr>
      <tr><td>总耗时</td><td>{summary.timings.total}</td></tr>
    </tbody>
  </table>
</div>

<style>
  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

  .tbl {
    width: 100%;
    border-collapse: collapse;
  }

  .tbl td {
    text-align: left;
    padding: 3px 8px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 320px;
  }

  .tbl tbody tr:hover {
    background: var(--row-hover);
  }

  .tbl.kv td:first-child {
    color: var(--text-dim);
    width: 160px;
  }

  .tbl tr.grp td {
    font-weight: 600;
    background: var(--bg-toolbar);
  }
</style>
