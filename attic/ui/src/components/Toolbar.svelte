<script lang="ts">
  import type { EventStore } from "../lib/stores/eventStore.svelte";
  import * as api from "../lib/api";

  interface Props {
    running?: boolean;
    isLoading?: boolean;
    theme?: "dark" | "light";
    devices?: string[];
    selectedDevice?: string;
    store?: EventStore;
    onstart?: () => void;
    onstop?: () => void;
    onclear?: () => void;
    ontoggletheme?: () => void;
    ondevicestart?: (device: string) => void;
  }

  let {
    running = false,
    isLoading = false,
    theme = "dark",
    devices = [],
    selectedDevice = $bindable(""),
    store,
    onstart,
    onstop,
    onclear,
    ontoggletheme,
    ondevicestart,
  }: Props = $props();

  // Overflow menu state for the secondary (CA) actions.
  let moreOpen = $state(false);

  function handleCapture() {
    if (running) {
      onstop?.();
    } else {
      onstart?.();
    }
  }

  function addLog(msg: string) {
    console.log("[CA]", msg);
  }

  async function generateAndInstallCA() {
    try {
      const pem = await api.generateCA("FlowLens CA");
      await api.installCA("FlowLens CA");
      addLog(`已安装 CA: ${pem}`);
    } catch (e) {
      addLog(`CA 安装失败：${e}`);
    }
    moreOpen = false;
  }

  async function uninstallCA() {
    try {
      await api.uninstallCA("FlowLens CA");
      addLog("已卸载根 CA");
    } catch (e) {
      addLog(`CA 卸载失败：${e}`);
    }
    moreOpen = false;
  }

  async function checkCA() {
    try {
      const status = await api.checkCAStatus("FlowLens CA");
      addLog(`CA 状态: installed=${status.installed}, cn=${status.cn}`);
    } catch (e) {
      addLog(`CA 检查失败：${e}`);
    }
    moreOpen = false;
  }

  // Close the overflow menu when clicking outside it.
  function onDocClick(e: MouseEvent) {
    if (!(e.target as HTMLElement).closest(".toolbar-more")) moreOpen = false;
  }
</script>

<div class="toolbar" role="toolbar" aria-label="捕获工具栏">
  <!-- Group 1: capture target -->
  <div class="toolbar-group">
    <label class="toolbar-label" for="toolbar-device">设备</label>
    <select id="toolbar-device" bind:value={selectedDevice} class="device-select">
      {#each devices as dev}
        <option value={dev}>{dev}</option>
      {/each}
    </select>
  </div>

  <span class="toolbar-divider" aria-hidden="true"></span>

  <!-- Group 2: capture actions -->
  <div class="toolbar-group">
    <button
      class="btn primary"
      class:danger={running}
      disabled={isLoading}
      onclick={handleCapture}
    >
      {running ? "■ 停止捕获" : "● 开始捕获"}
    </button>
    <button class="btn" disabled={isLoading} onclick={() => onclear?.()}>
      清除
    </button>
    <button class="btn icon-btn" onclick={() => ontoggletheme?.()} title="切换主题" aria-label="切换主题">
      {theme === "dark" ? "☀" : "☾"}
    </button>
  </div>

  <!-- Group 3: overflow menu (CA / advanced tools) -->
  <div class="toolbar-more">
    <button
      class="btn more-btn"
      class:active={moreOpen}
      onclick={() => (moreOpen = !moreOpen)}
      aria-haspopup="menu"
      aria-expanded={moreOpen}
      title="更多工具"
    >
      更多 ▾
    </button>
    {#if moreOpen}
      <div class="more-menu" role="menu">
        <button class="menu-item" role="menuitem" onclick={generateAndInstallCA}>生成并安装根 CA</button>
        <button class="menu-item" role="menuitem" onclick={uninstallCA}>卸载根 CA</button>
        <button class="menu-item" role="menuitem" onclick={checkCA}>检查 CA 状态</button>
      </div>
    {/if}
  </div>
</div>

<style>
  .toolbar {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-3);
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    font-size: var(--font-sm);
    flex-shrink: 0;
  }

  .toolbar-group {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .toolbar-label {
    font-size: var(--font-xs);
    color: var(--fg-dim);
    white-space: nowrap;
  }

  .toolbar-divider {
    width: 1px;
    height: 18px;
    background: var(--border-subtle);
    flex-shrink: 0;
  }

  .device-select {
    padding: var(--space-1) var(--space-2);
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--fg);
    font-size: var(--font-sm);
  }

  .btn {
    padding: var(--space-1) var(--space-3);
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    color: var(--fg);
    font-size: var(--font-sm);
    cursor: pointer;
    transition: background var(--transition-fast), border-color var(--transition-fast);
  }

  .btn:hover:not(:disabled) {
    background: var(--hover);
    border-color: var(--accent);
  }

  .btn.primary {
    background: var(--accent);
    color: var(--accent-fg);
    border-color: var(--accent);
  }

  .btn.primary:hover:not(:disabled) {
    filter: brightness(1.12);
  }

  .btn.primary.danger {
    background: var(--err);
    border-color: var(--err);
    color: #fff;
  }

  .btn:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }

  .icon-btn {
    width: 32px;
    height: 32px;
    padding: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 16px;
  }

  /* Overflow menu */
  .toolbar-more {
    margin-left: auto;
    position: relative;
  }

  .more-btn.active {
    background: var(--hover);
    border-color: var(--accent);
  }

  .more-menu {
    position: absolute;
    top: calc(100% + var(--space-1));
    right: 0;
    min-width: 180px;
    padding: var(--space-1);
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    box-shadow: var(--shadow-md);
    z-index: 50;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .menu-item {
    text-align: left;
    padding: var(--space-2) var(--space-3);
    background: transparent;
    border: none;
    border-radius: var(--radius-sm);
    color: var(--fg);
    font-size: var(--font-sm);
    cursor: pointer;
  }

  .menu-item:hover {
    background: var(--hover);
  }
</style>
