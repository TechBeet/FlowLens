<script lang="ts">
  import { toggleCapture } from "../actions/capture";
  import {
    createProfile,
    deleteProfile,
    renameProfile,
    selectProfile,
  } from "../actions/rules";
  import { clearAll } from "../actions/selection";
  import { capture } from "../stores/capture.svelte";
  import { rules } from "../stores/rules.svelte";
  import { ui } from "../stores/ui.svelte";
</script>

<!-- HDP top toolbar: capture controls, dropdown filters, search. -->
<header class="toolbar">
  <span class="app-logo" aria-hidden="true">
    <svg viewBox="0 0 16 16" width="15" height="15">
      <rect x="1" y="1" width="14" height="14" rx="3" fill="#0078d4" />
      <path d="M5 4.4h6v1.7H6.7v1.5H10v1.7H6.7V12H5z" fill="#fff" />
    </svg>
  </span>
  <button
    class="toolbtn primary"
    class:running={capture.running}
    onclick={toggleCapture}
    disabled={ui.busy || capture.mode !== "live"}
    title={capture.running ? "停止捕获" : "开始捕获"}
  >
    <span class="glyph" aria-hidden="true">
      <svg viewBox="0 0 24 24">
        {#if capture.running}
          <rect x="5" y="5" width="14" height="14" rx="2" />
        {:else}
          <circle cx="12" cy="12" r="6" />
        {/if}
      </svg>
    </span>{capture.running ? "停止捕获" : "开始捕获"}
  </button>
  <button class="toolbtn" onclick={clearAll} title="清空当前列表 (Ctrl+L)">
    <span class="glyph" aria-hidden="true">
      <svg viewBox="0 0 24 24">
        <path d="M3 6h18" />
        <path d="M8 6V4a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v2" />
        <path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6" />
        <path d="M10 11v6" />
        <path d="M14 11v6" />
      </svg>
    </span>清空
  </button>
  <span class="grow"></span>
  <div class="rule-profile">
    <button
      type="button"
      class="toolbtn profile-btn"
      aria-haspopup="menu"
      aria-expanded={ui.profileMenuOpen}
      title="规则配置：{rules.ruleProfile}"
      onclick={() => (ui.profileMenuOpen = !ui.profileMenuOpen)}
    >
      <span class="profile-label">规则：{rules.ruleProfile}</span>
      <span class="caret" aria-hidden="true">▾</span>
    </button>
    {#if ui.profileMenuOpen}
      <button
        type="button"
        class="profile-backdrop"
        aria-label="关闭规则配置菜单"
        tabindex="-1"
        onclick={() => (ui.profileMenuOpen = false)}
      ></button>
      <div class="profile-menu" role="menu" aria-label="规则配置">
        {#each rules.ruleProfiles as name (name)}
          <button
            type="button"
            class="sm-item"
            role="menuitemradio"
            aria-checked={name === rules.ruleProfile}
            onclick={() => void selectProfile(name)}
          >
            <span>{name}</span>
            {#if name === rules.ruleProfile}<span aria-hidden="true">✓</span>{/if}
          </button>
        {/each}
        <div class="profile-sep" aria-hidden="true"></div>
        <button type="button" class="sm-item" role="menuitem" onclick={createProfile}>
          新建配置…
        </button>
        <button type="button" class="sm-item" role="menuitem" onclick={renameProfile}>
          重命名当前…
        </button>
        <button
          type="button"
          class="sm-item"
          role="menuitem"
          disabled={rules.ruleProfiles.length <= 1}
          title={rules.ruleProfiles.length <= 1 ? "至少保留一个规则配置" : "删除当前配置"}
          onclick={deleteProfile}
        >
          删除当前
        </button>
      </div>
    {/if}
  </div>
  <span class="app-title">FlowLens</span>
</header>

<style>
  /* ---------- top toolbar ---------- */
  .toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }
  .toolbtn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 2px 9px;
    cursor: pointer;
    white-space: nowrap;
  }
  .toolbtn:hover:not(:disabled) {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .toolbtn:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .toolbtn .glyph {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 12px;
    height: 12px;
    flex: none;
    color: var(--text-dim);
  }
  .toolbtn .glyph svg {
    width: 12px;
    height: 12px;
    display: block;
    fill: none;
    stroke: currentColor;
    stroke-width: 2;
    stroke-linecap: round;
    stroke-linejoin: round;
  }
  .toolbtn.primary .glyph {
    color: var(--status-2xx);
  }
  .toolbtn.running .glyph {
    color: var(--status-5xx);
  }
  .grow {
    flex: 1;
  }
  /* ---------- HDP two-row chrome: title right of row 1 ---------- */
  .app-title {
    font-weight: 600;
    font-size: 13px;
    color: var(--text, var(--text));
    white-space: nowrap;
  }
  .app-logo {
    display: inline-flex;
    align-items: center;
    flex: 0 0 auto;
  }
  /* ---------- rule profile selector (工具栏右侧 规则：<当前配置>) ---------- */
  .rule-profile {
    position: relative;
    display: inline-flex;
    min-width: 0;
    max-width: 190px;
    flex: 0 1 auto;
  }
  .profile-btn {
    min-width: 0;
    max-width: 100%;
  }
  .profile-label {
    display: inline-block;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .profile-btn .caret {
    flex: none;
    font-size: 10px;
    color: var(--text-dim);
  }
  .profile-backdrop {
    position: fixed;
    inset: 0;
    z-index: 40;
    padding: 0;
    background: transparent;
    border: 0;
    cursor: default;
  }
  .profile-menu {
    position: absolute;
    top: calc(100% + 3px);
    right: 0;
    z-index: 50;
    min-width: 164px;
    max-width: 240px;
    max-height: 60vh;
    overflow-y: auto;
    padding: 4px 0;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    box-shadow: 2px 4px 12px rgba(0, 0, 0, 0.35);
  }
  .profile-menu .sm-item {
    padding: 5px 10px;
    white-space: nowrap;
  }
  .profile-menu .sm-item:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .profile-menu .sm-item:disabled:hover {
    background: none;
  }
  .profile-sep {
    height: 1px;
    margin: 4px 0;
    background: var(--border);
  }
  .sm-item {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    width: 100%;
    box-sizing: border-box;
    padding: 5px 10px;
    background: none;
    border: none;
    border-radius: 0;
    font: inherit;
    font-size: 12px;
    color: var(--text);
    text-align: left;
    cursor: pointer;
  }
  .sm-item:hover {
    background: var(--row-hover);
  }
</style>
