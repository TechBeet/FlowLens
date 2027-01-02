<script lang="ts" module>
  /** One right-aligned footer button rendered by `DialogShell`. */
  export interface DialogAction {
    label: string;
    onclick: () => void;
    primary?: boolean;
    disabled?: boolean;
  }
</script>

<script lang="ts">
  import type { Snippet } from "svelte";
  import "./dialogs.css";

  interface Props {
    title: string;
    /** Inline validation / save error shown above the footer. */
    error?: string;
    /** Hint line shown under the error (dialog-specific consequence text). */
    note?: string;
    /** Render pin + maximize controls in the title bar. */
    pinnable?: boolean;
    /** Latched-open state; bound by pinned dialogs to keep them open on save. */
    pinned?: boolean;
    /** Footer buttons (right-aligned, in order). */
    actions?: DialogAction[];
    children?: Snippet;
  }
  let {
    title,
    error = "",
    note = "",
    pinnable = false,
    pinned = $bindable(false),
    actions = [],
    children,
  }: Props = $props();

  let enlarged = $state(false);
</script>

<div class="rdlg-overlay" role="dialog" aria-modal="true">
  <div class="rdlg-dialog" class:pinned class:max={enlarged}>
    {#if pinnable}
      <div class="rdlg-titlebar">
        <h3 class="rdlg-title">{title}</h3>
        <span class="rdlg-grow"></span>
        <button
          type="button"
          class="rdlg-chrome"
          class:on={pinned}
          title={pinned ? "取消固定（保存后关闭）" : "固定（保存后保持打开）"}
          aria-label={pinned ? "取消固定" : "固定"}
          aria-pressed={pinned}
          onclick={() => (pinned = !pinned)}
        >
          <svg viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 17v5" />
            <path
              d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"
            />
          </svg>
        </button>
        <button
          type="button"
          class="rdlg-chrome"
          class:on={enlarged}
          title={enlarged ? "还原大小" : "最大化"}
          aria-label={enlarged ? "还原大小" : "最大化"}
          aria-pressed={enlarged}
          onclick={() => (enlarged = !enlarged)}
        >
          {#if enlarged}
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M4 14h6v6" />
              <path d="M20 10h-6V4" />
              <path d="M14 10l7-7" />
              <path d="M3 21l7-7" />
            </svg>
          {:else}
            <svg viewBox="0 0 24 24" aria-hidden="true">
              <path d="M15 3h6v6" />
              <path d="M9 21H3v-6" />
              <path d="M21 3l-7 7" />
              <path d="M3 21l7-7" />
            </svg>
          {/if}
        </button>
      </div>
    {:else}
      <h3 class="rdlg-title">{title}</h3>
    {/if}

    {@render children?.()}

    {#if error}
      <p class="rdlg-warn err" role="alert">{error}</p>
    {/if}
    {#if note}
      <p class="rdlg-warn">{note}</p>
    {/if}

    {#if actions.length > 0}
      <div class="rdlg-footer">
        {#each actions as action (action.label)}
          <button
            type="button"
            class="rdlg-btn"
            class:primary={action.primary}
            onclick={() => action.onclick()}
            disabled={action.disabled}
          >
            {action.label}
          </button>
        {/each}
      </div>
    {/if}
  </div>
</div>
