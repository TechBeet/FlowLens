<script lang="ts">
  /**
   * 结构 pane — host/path breakdown of the captured events. Host and path
   * rows filter the main table by domain (toggle = 取消); hosts roll up
   * counts and bytes, paths are sorted by size.
   */
  import type { TrafficEvent } from "../eventStore.svelte";
  import { kb } from "../columns";
  import { filterableHosts, structureGroups } from "../panesModel";

  interface Props {
    events?: TrafficEvent[];
    /** Active domain facet (structure highlighting). */
    currentDomain?: string;
    /** Filter the main table by domain (toggle = 取消). */
    onfilterdomain?: (host: string, toggle?: boolean) => void;
  }
  let { events = [], currentDomain = "", onfilterdomain }: Props = $props();

  let groups = $derived(structureGroups(events));

  /** Hosts that the 所有域名 facet can actually match (http/tls/sse rows). */
  let hostFilters = $derived(filterableHosts(events));

  /** Domains the user folded away (absent = expanded, the default). */
  let collapsedHosts = $state<Record<string, boolean>>({});

  function toggleHost(host: string): void {
    collapsedHosts[host] = !collapsedHosts[host];
  }

  let structureTotal = $derived.by(() => ({
    count: groups.reduce((s, r) => s + r.count, 0),
    size: groups.reduce((s, r) => s + r.size, 0),
  }));
</script>

<div class="scroll">
  <table class="tbl">
    <thead>
      <tr><th>域名</th><th>数量</th><th>大小</th></tr>
    </thead>
    <tbody>
      {#each groups as group (group.host)}
        {@const canFilter = hostFilters.includes(group.host)}
        <tr class:sel-domain={currentDomain !== "" && currentDomain === group.host}>
          <td>
            <button
              type="button"
              class="twist"
              aria-label={collapsedHosts[group.host] ? "展开" : "折叠"}
              aria-expanded={!collapsedHosts[group.host]}
              onclick={() => toggleHost(group.host)}
            >
              {collapsedHosts[group.host] ? "▶" : "▼"}
            </button>
            {#if canFilter}
              <button
                type="button"
                class="hostlink"
                title={`按域名 ${group.host} 筛选（再次点击取消）`}
                onclick={() => onfilterdomain?.(group.host, true)}
              >{group.host}</button>
            {:else}
              {group.host}
            {/if}
          </td>
          <td>{group.count}</td>
          <td>{kb(group.size)} KB</td>
        </tr>
        {#if !collapsedHosts[group.host]}
          {#each group.children as child (child.path)}
            <tr class="child" class:sel-domain={currentDomain !== "" && currentDomain === group.host}>
              <td class="indent">
                {#if canFilter}
                  <button
                    type="button"
                    class="pathlink"
                    title={`按域名 ${group.host} 筛选`}
                    onclick={() => onfilterdomain?.(group.host, false)}
                  >{child.path}</button>
                {:else}
                  {child.path}
                {/if}
              </td>
              <td>{child.count}</td>
              <td>{kb(child.size)} KB</td>
            </tr>
          {/each}
        {/if}
      {/each}
    </tbody>
    <tfoot>
      <tr class="total">
        <td>总计</td>
        <td>{structureTotal.count}</td>
        <td>{kb(structureTotal.size)} KB</td>
      </tr>
    </tfoot>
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

  .tbl tr.child td.indent {
    padding-left: 24px;
    color: var(--text-dim);
  }

  .twist {
    background: none;
    border: none;
    color: var(--text-dim);
    cursor: pointer;
    font-size: 10px;
    padding: 0 4px 0 0;
  }

  .twist:hover {
    color: var(--text);
  }

  .hostlink,
  .pathlink {
    background: none;
    border: none;
    padding: 0;
    margin: 0;
    font: inherit;
    color: inherit;
    cursor: pointer;
    text-align: left;
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .hostlink:hover,
  .pathlink:hover {
    color: var(--accent);
    text-decoration: underline;
  }

  .pathlink {
    color: var(--text-dim);
  }

  .pathlink:hover {
    color: var(--accent);
  }

  .tbl tbody tr.sel-domain {
    background: var(--row-selected);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .tbl tbody tr.sel-domain .hostlink,
  .tbl tbody tr.sel-domain .pathlink {
    color: var(--accent);
    font-weight: 600;
  }
</style>
