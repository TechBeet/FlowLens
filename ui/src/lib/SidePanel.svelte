<script lang="ts">
  /**
   * HDP right-hand dock (消息 / 事件). The view itself lives in the shared
   * `MessagesPane`, which the bottom auxiliary pane also renders.
   */
  import type { TrafficEvent } from "./eventStore.svelte";
  import MessagesPane from "./MessagesPane.svelte";

  interface Props {
    event?: TrafficEvent;
    events?: TrafficEvent[];
    /** Capture start (offsets are relative to it, like the 偏移 column). */
    firstTs?: number;
    onselect?: (ev: TrafficEvent) => void;
  }
  let { event, events = [], firstTs = 0, onselect }: Props = $props();
</script>

<div class="side">
  <MessagesPane {event} {events} {firstTs} {onselect} />
</div>

<style>
  .side {
    border-left: 1px solid var(--border);
    background: var(--bg);
    color: var(--text);
    display: flex;
    flex-direction: column;
    min-height: 0;
    min-width: 0;
    height: 100%;
    font-size: 12px;
  }
</style>
