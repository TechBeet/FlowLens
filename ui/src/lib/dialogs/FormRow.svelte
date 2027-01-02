<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    /** Row label. Pass `""` to keep the label gutter, omit for none. */
    label?: string;
    /** `stack` puts the label above the controls. */
    layout?: "inline" | "stack";
    /** `group` renders a plain div wrapper instead of a `<label>`. */
    as?: "label" | "group";
    children?: Snippet;
  }
  let { label, layout = "inline", as = "label", children }: Props = $props();
</script>

<svelte:element
  this={as === "group" ? "div" : "label"}
  class="rdlg-row"
  class:col={layout === "stack"}
>
  {#if label !== undefined}
    <span class="rdlg-lbl">{label}</span>
  {/if}
  {@render children?.()}
</svelte:element>
