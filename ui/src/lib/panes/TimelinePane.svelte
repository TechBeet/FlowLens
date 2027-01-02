<script lang="ts">
  /**
   * 时间线 pane — every HTTP transaction with a waterfall bar built from
   * the HDP timing phases; sortable by time / size / duration.
   */
  import type { TrafficEvent } from "../eventStore.svelte";
  import { kb, sizeOf } from "../columns";
  import {
    fmtByteSize,
    fmtMs,
    isHttpEvent,
    waterfallSegments,
    waterfallSpan,
    type TimelineRowInput,
  } from "../panesModel";

  interface Props {
    events?: TrafficEvent[];
  }
  let { events = [] }: Props = $props();

  type TimelineKey = "time" | "size" | "dur";

  let tlTick = $state(0);
  let tlSort = $state<{ key: TimelineKey; dir: 1 | -1 }>({ key: "time", dir: 1 });

  function clickTlSort(key: TimelineKey): void {
    if (tlSort.key === key) {
      tlSort = { key, dir: tlSort.dir === 1 ? -1 : 1 };
    } else {
      tlSort = { key, dir: key === "time" ? 1 : -1 };
    }
  }

  function tlArrow(key: TimelineKey): string {
    if (tlSort.key !== key) return "";
    return tlSort.dir === 1 ? "▲" : "▼";
  }

  /** Wall-clock clock time of an absolute microsecond timestamp. */
  function fmtClock(micros: number): string {
    const d = new Date(micros / 1000);
    const p = (n: number): string => String(n).padStart(2, "0");
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${String(
      d.getMilliseconds(),
    ).padStart(3, "0")}`;
  }

  let timelineBase = $derived.by(() => {
    void tlTick; // 「刷新」forces a recompute of the current data.
    const rows = events
      .filter((ev) => isHttpEvent(ev))
      .map((ev) => {
        const durMicros = ev.duration_micros ?? 0;
        const input: TimelineRowInput = {
          ts: ev.meta.timestamp_micros,
          durMicros,
          timings: ev.detail?.hdp?.timings,
        };
        return {
          url: `${ev.host ?? ""}${ev.path ?? ""}`,
          ts: ev.meta.timestamp_micros,
          durMicros,
          size: sizeOf(ev),
          input,
        };
      });
    const { key, dir } = tlSort;
    rows.sort((a, b) => {
      if (key === "time") return dir * (a.ts - b.ts);
      if (key === "size") return dir * (a.size - b.size);
      return dir * (a.durMicros - b.durMicros);
    });
    return rows;
  });

  /** Full capture span the waterfall bars are positioned against. */
  let timelineSpanRange = $derived(waterfallSpan(timelineBase.map((r) => r.input)));

  /** Timeline rows plus their phase segments (connect/send/wait/receive). */
  let timelineRows = $derived(
    timelineBase.map((row) => ({
      ...row,
      segments: waterfallSegments(row.input, timelineSpanRange),
    })),
  );

  let timelineTotal = $derived.by(() => ({
    n: timelineRows.length,
    secs: (timelineRows.reduce((s, r) => s + r.durMicros, 0) / 1_000_000).toFixed(2),
    kb: kb(timelineRows.reduce((s, r) => s + r.size, 0)),
  }));
</script>

<div class="bar">
  <button type="button" class="btn" onclick={() => (tlTick += 1)}>刷新</button>
</div>
<div class="scroll">
  <table class="tbl">
    <thead>
      <tr>
        <th>网址</th>
        <th>
          <button type="button" class="sortbtn" onclick={() => clickTlSort("time")}>
            时间 <span class="arrow">{tlArrow("time")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => clickTlSort("size")}>
            大小 <span class="arrow">{tlArrow("size")}</span>
          </button>
        </th>
        <th>
          <button type="button" class="sortbtn" onclick={() => clickTlSort("dur")}>
            耗时 <span class="arrow">{tlArrow("dur")}</span>
          </button>
        </th>
        <th>耗时条</th>
      </tr>
    </thead>
    <tbody>
      {#each timelineRows as row, i (i)}
        <tr>
          <td>{row.url}</td>
          <td>{fmtClock(row.ts)}</td>
          <td>{fmtByteSize(row.size)}</td>
          <td>{fmtMs(row.durMicros)}</td>
          <td class="wf-cell">
            <div
              class="wf"
              title={row.segments
                .map((s) => `${s.phase} ${s.width.toFixed(1)}%`)
                .join(" · ") || "无耗时数据"}
            >
              {#each row.segments as seg, si (`${seg.phase}-${si}`)}
                <span
                  class="wf-seg wf-{seg.phase}"
                  style="left: {seg.left.toFixed(3)}%; width: {seg.width.toFixed(3)}%"
                ></span>
              {/each}
            </div>
          </td>
        </tr>
      {/each}
    </tbody>
    <tfoot>
      <tr class="total"><td colspan="5">
        选中项目({timelineTotal.n}) / 总耗时({timelineTotal.secs} 秒) / 总大小({timelineTotal.kb} KB)
      </td></tr>
    </tfoot>
  </table>
</div>

<style>
  .bar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 6px 8px;
    border-bottom: 1px solid var(--border);
  }

  .btn {
    background: var(--bg-toolbar);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 3px;
    padding: 4px 12px;
    cursor: pointer;
    font-size: 12px;
  }

  .scroll {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

  .tbl {
    width: 100%;
    border-collapse: collapse;
  }

  .tbl th,
  .tbl td {
    text-align: left;
    padding: 3px 8px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 320px;
  }

  .tbl thead th {
    background: var(--bg-toolbar);
    color: var(--text-dim);
    position: sticky;
    top: 0;
  }

  .tbl tbody tr:hover {
    background: var(--row-hover);
  }

  .tbl tfoot tr.total td {
    font-weight: 600;
    background: var(--bg-raised);
  }

  .wf-cell {
    min-width: 140px;
  }

  .wf {
    position: relative;
    height: 10px;
    background: var(--bg-input);
    border: 1px solid var(--border);
    border-radius: 2px;
    overflow: hidden;
  }

  .wf-seg {
    position: absolute;
    top: 0;
    bottom: 0;
    min-width: 1px;
  }

  .wf-connect {
    background: var(--accent);
  }

  .wf-send {
    background: var(--status-3xx);
  }

  .wf-wait {
    background: var(--status-4xx);
  }

  .wf-receive {
    background: var(--status-2xx);
  }

  .wf-other {
    background: var(--text-dim);
  }

  .sortbtn {
    background: none;
    border: none;
    color: inherit;
    font: inherit;
    cursor: pointer;
    padding: 0;
  }

  .sortbtn .arrow {
    color: var(--accent);
    font-size: 10px;
  }
</style>
