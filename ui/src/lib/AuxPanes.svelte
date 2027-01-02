<script lang="ts" module>
  /**
   * Aux pane identifiers switched in by the left SideRail.
   *
   * The canonical ids live in ./panes (`AuxPaneId`); "composer" / "convert"
   * remain accepted as legacy aliases so pre-existing call sites keep
   * compiling unchanged.
   */
  import type { AuxPaneId } from "./panes";

  export type PaneId = AuxPaneId | "composer" | "convert";
  export type { AuxRule, StructureChild, StructureGroup, StructureRow } from "./panes/types";
</script>

<script lang="ts">
  /**
   * AuxPanes — thin dispatcher for the HDP auxiliary views. Each pane lives
   * in its own component under ./panes (registered in ./panes/registry) and
   * receives only the props it consumes; App keeps rendering
   * `<AuxPanes pane={...} event={...} events={...} />` unchanged.
   */
  import "./theme.css";
  import { resolvePane, resolvePaneProps, type PaneProps } from "./panes/registry";
  import { paneLabel } from "./panes/types";

  /** Every public prop comes from PaneProps (registry) + the header close. */
  interface Props extends PaneProps {
    onclose?: () => void;
  }
  let {
    pane,
    event,
    events = [],
    rules = [],
    headers = "",
    onsend,
    onnotify,
    onnew,
    onToggle,
    onedit,
    ondelete,
    filterKindPreset = "all",
    onfilterkindchange,
    onexport,
    onswitchpane,
    onclose,
    firstTs = 0,
    currentDomain = "",
    onselect,
    onfilterdomain,
    onfiltertype,
  }: Props = $props();

  let ctx = $derived<PaneProps>({
    pane,
    event,
    events,
    rules,
    headers,
    onsend,
    onnotify,
    onnew,
    onToggle,
    onedit,
    ondelete,
    filterKindPreset,
    onfilterkindchange,
    onexport,
    onswitchpane,
    firstTs,
    currentDomain,
    onselect,
    onfilterdomain,
    onfiltertype,
  });
  let entry = $derived(resolvePane(pane));
  let paneProps = $derived(resolvePaneProps(pane, ctx));
</script>

<div class="aux" data-pane={pane}>
  <div class="aux-head">
    <span class="aux-title">{paneLabel(pane)}</span>
    {#if onclose}
      <button type="button" class="aux-x" aria-label="关闭面板" title="关闭面板" onclick={onclose}>×</button>
    {/if}
  </div>
  {#if entry}
    {@const PaneComponent = entry.component}
    <PaneComponent {...paneProps} />
  {/if}
</div>

<style>
  .aux {
    display: flex;
    flex-direction: column;
    height: 100%;
    background: var(--bg);
    color: var(--text);
    border-top: 1px solid var(--border);
    font-size: 12px;
    overflow: hidden;
  }

  .aux-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex: none;
    padding: 4px 6px 4px 10px;
    background: var(--bg-toolbar);
    border-bottom: 1px solid var(--border);
    color: var(--text);
    font-size: 12px;
    font-weight: 600;
  }

  .aux-title {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .aux-x {
    flex: none;
    width: 22px;
    height: 22px;
    padding: 0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 4px;
    color: var(--text-dim);
    font: inherit;
    font-size: 14px;
    line-height: 1;
    cursor: pointer;
  }

  .aux-x:hover {
    background: var(--row-hover);
    border-color: var(--border);
    color: var(--text);
  }
</style>
