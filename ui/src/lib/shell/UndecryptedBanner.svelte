<script lang="ts">
  import { openCaHelp } from "../actions/capture";
  import { store } from "../stores/selection.svelte";
  import { ui } from "../stores/ui.svelte";
  import { findUndecryptedHttps } from "../undecrypted";

  /** Undecrypted HTTPS banner evidence (hidden TLS rows still count). */
  let undecrypted = $derived(findUndecryptedHttps(store.events));
  $effect(() => {
    if (!undecrypted) ui.bannerDismissKey = "";
  });
</script>

{#if undecrypted && ui.bannerDismissKey !== `${undecrypted.process}|${undecrypted.host}`}
  <div class="alert-banner" role="alert">
    <svg class="alert-icon" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
    </svg>
    <span class="alert-text">
      HTTPS from <strong>{undecrypted.process}</strong> to <strong>{undecrypted.host}</strong> was not decrypted.
    </span>
    <button type="button" class="alert-btn" onclick={() => void openCaHelp()}>如何修复</button>
    <button
      type="button"
      class="alert-x"
      aria-label="关闭横幅"
      title="关闭"
      onclick={() => (ui.bannerDismissKey = `${undecrypted.process}|${undecrypted.host}`)}
    >×</button>
  </div>
{/if}

<style>
  /* ---------- HTTPS not decrypted banner (filterbar 下、workspace 上) ---------- */
  .alert-banner {
    flex: none;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 5px 10px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--status-4xx);
    border-left: 3px solid var(--status-4xx);
    color: var(--text);
    font-size: 12px;
    line-height: 1.4;
    min-width: 0;
  }
  .alert-icon {
    flex: none;
    width: 14px;
    height: 14px;
    fill: none;
    stroke: var(--status-4xx);
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .alert-text {
    flex: 1 1 auto;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  .alert-text strong {
    font-weight: 600;
  }
  .alert-btn {
    flex: none;
    font: inherit;
    font-size: 12px;
    padding: 2px 10px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--status-4xx);
    border-radius: 2px;
    cursor: pointer;
    white-space: nowrap;
  }
  .alert-btn:hover {
    border-color: var(--accent);
  }
  .alert-x {
    flex: none;
    width: 22px;
    height: 22px;
    padding: 0;
    background: transparent;
    border: 1px solid transparent;
    border-radius: 3px;
    color: var(--text-dim);
    font: inherit;
    font-size: 15px;
    line-height: 1;
    cursor: pointer;
  }
  .alert-x:hover {
    background: var(--row-hover);
    border-color: var(--border);
    color: var(--text);
  }
</style>
