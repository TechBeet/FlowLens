<script lang="ts">
  import { selection } from "../stores/selection.svelte";
</script>

<!-- HDP filter bar (row 2): three facet dropdowns + search right. -->
<div class="filterbar">
  <select class="facet" bind:value={selection.app} aria-label="按应用筛选">
    <option value="">所有应用</option>
    {#each selection.facets.apps as name (name)}
      <option value={name}>{name}</option>
    {/each}
  </select>
  <select class="facet" bind:value={selection.domain} aria-label="按域名筛选">
    <option value="">所有域名</option>
    {#each selection.facets.domains as name (name)}
      <option value={name}>{name}</option>
    {/each}
    {#if selection.extraDomainFacet}
      <option value={selection.extraDomainFacet}>{selection.extraDomainFacet}</option>
    {/if}
  </select>
  <select class="facet" bind:value={selection.typeFilter} aria-label="按类型筛选">
    <option value="">所有类型</option>
    <optgroup label="数据">
      <option value="json">JSON</option>
      <option value="xml">XML</option>
      <option value="form">表单数据</option>
    </optgroup>
    <optgroup label="常规">
      <option value="html">网页</option>
      <option value="text">文本</option>
      <option value="binary">二进制</option>
      <option value="none">无类型</option>
    </optgroup>
    <optgroup label="资源">
      <option value="image">图片</option>
      <option value="css">CSS</option>
      <option value="js">JavaScript</option>
    </optgroup>
    {#each selection.facets.types as name (name)}
      <option value={name}>{name}</option>
    {/each}
    {#if selection.extraTypeFacet}
      <option value={selection.extraTypeFacet}>{selection.extraTypeFacet}</option>
    {/if}
  </select>
  <span class="grow"></span>
  <input class="search" placeholder="筛选请求" bind:value={selection.query} aria-label="筛选请求" />
</div>

<style>
  .facet {
    font: inherit;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 2px 4px;
    max-width: 132px;
    cursor: pointer;
  }
  .facet:focus {
    border-color: var(--accent);
    outline: none;
  }
  .grow {
    flex: 1;
  }
  .search {
    width: 210px;
    font: inherit;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 3px 8px;
    outline: none;
  }
  .search:focus {
    border-color: var(--accent);
  }
  .filterbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--bg-raised, var(--bg-raised));
    border-bottom: 1px solid var(--border, var(--border));
    flex: 0 0 auto;
    flex-wrap: wrap;
  }
</style>
