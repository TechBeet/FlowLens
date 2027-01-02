<script lang="ts">
  /**
   * FlowLens shell assembly.
   *
   * State lives in `lib/stores/*.svelte.ts`, behaviour in `lib/actions/*.ts`
   * and the visual regions in `lib/shell/*.svelte`; this file only wires the
   * singleton stores together, keeps the app-level reactive side effects and
   * mounts the shell layout.
   */
  import { untrack } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import SideRail from "./lib/SideRail.svelte";
  import StatusBar from "./lib/StatusBar.svelte";
  import { summarize } from "./lib/columns";
  import { probeConfig } from "./lib/bridge";
  import "./lib/theme.css";
  import Toolbar from "./lib/shell/Toolbar.svelte";
  import FilterBar from "./lib/shell/FilterBar.svelte";
  import UndecryptedBanner from "./lib/shell/UndecryptedBanner.svelte";
  import CaptureDrawer from "./lib/shell/CaptureDrawer.svelte";
  import MenuDrawer from "./lib/shell/MenuDrawer.svelte";
  import Workspace from "./lib/shell/Workspace.svelte";
  import Overlays from "./lib/shell/Overlays.svelte";
  import { capture } from "./lib/stores/capture.svelte";
  import { feedback } from "./lib/stores/feedback.svelte";
  import { selection, store } from "./lib/stores/selection.svelte";
  import { ui } from "./lib/stores/ui.svelte";
  import { onKeydown } from "./lib/actions/keyboard";
  import { onRailPick } from "./lib/actions/ui";
  import { refreshMcpStatus } from "./lib/actions/capture";
  import { refreshProfiles, refreshRules, restoreGlobalCapture } from "./lib/actions/rules";
  import { runFps, runLive, runReplay, runStress } from "./lib/actions/probe";

  // Auto-select the first HTTP row when nothing is selected so the
  // bottom detail panel is visible without a click (HDP shows the
  // request/response panes for the focused row by default). Raw rows
  // (TLS/packets) are hidden by default and must not lock the selection.
  $effect(() => {
    const evs = store.events;
    if (!selection.selected) {
      const http = evs.find((e) => e.type === "http");
      if (http) selection.selected = http;
    }
  });

  // Mirror the active theme onto <html> so body-level surfaces (background,
  // scrollbars) resolve the same palette as the shell — no dark strips.
  $effect(() => {
    document.documentElement.dataset.theme = ui.theme;
  });

  // Load rules once on mount; the MCP line follows the real endpoint state.
  $effect(() => {
    void refreshRules();
    void refreshProfiles();
    void refreshMcpStatus();
  });

  // Lost events = UI buffer drops/trim + service event-pump lag skips.
  let dropped = $derived(store.stats.droppedEvents + capture.lagSkipped);

  // Status bar summary, refreshed on a 1s throttle (10k-row store safe).
  $effect(() => {
    const update = (): void => {
      selection.summary = untrack(() => summarize(store.events));
    };
    update();
    const id = setInterval(update, 1000);
    return () => clearInterval(id);
  });

  // Every status transition is mirrored on the shell stdout: probe runs are
  // automated, so "it just stopped" must be observable from the outside.
  $effect(() => {
    void invoke("frontend_log", { message: `status: ${feedback.status}` }).catch(() => {});
  });

  // 自动滚动: follow the tail while rows arrive (probe runs keep it off
  // because they drive the scroll position themselves).
  $effect(() => {
    if (!ui.autoScroll || capture.mode !== "live") return;
    const count = selection.sorted.length;
    void count;
    if (ui.table) ui.table.scrollTo(ui.table.maxScroll());
  });

  // Probe startup: pick the mode from the shell's probe_config.
  $effect(() => {
    let cancelled = false;
    (async () => {
      try {
        const cfg = await probeConfig();
        if (cancelled) return;
        if (cfg.mode === "fps") await runFps(cfg);
        else if (cfg.mode === "stress") await runStress(cfg);
        else if (cfg.mode === "replay") await runReplay(cfg);
        else await runLive();
      } catch (e) {
        feedback.notify("error", `probe failed: ${String(e)}`);
      }
    })();
    return () => {
      cancelled = true;
    };
  });
</script>

<svelte:window onkeydown={onKeydown} />

<div
  class="shell"
  data-theme={ui.theme}
  class:layout-right={ui.layout === "right"}
  class:rail-collapsed={!ui.railExpanded}
>
  <!-- HDP top toolbar: capture controls, dropdown filters, search. -->
  <Toolbar />

  <!-- HDP filter bar (row 2): three facet dropdowns + search right. -->
  <FilterBar />

  <!-- HTTPS 未解密通栏横幅 -->
  <UndecryptedBanner />

  <div class="body">
    <!-- HDP left vertical icon rail (13 buttons with tooltips). -->
    <SideRail
      active={ui.activePane ?? ui.settingsMenu ?? ""}
      onpick={onRailPick}
      expanded={ui.railExpanded}
      ontoggle={() => ui.toggleRail()}
    />

    {#if ui.panelOpen}
      <CaptureDrawer />
    {/if}

    {#if ui.settingsMenu}
      <MenuDrawer />
    {/if}

    <Workspace />
  </div>

  <StatusBar
    mode={capture.captureModeText}
    feedback={feedback.feedback}
    mcpEnabled={capture.mcpEnabled}
    summary={selection.summary}
    {dropped}
    onrestore={capture.onlyCaptureActive ? () => void restoreGlobalCapture() : undefined}
  />

  <!-- Rule dialogs / context menu / generic modals / 编辑并发送 / tree view -->
  <Overlays />
</div>

<style>
  .shell {
    --rail-w: 168px;
    display: flex;
    flex-direction: column;
    height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
  }
  .shell.rail-collapsed {
    --rail-w: 44px;
  }
  /* ---------- body: rail + drawer + workspace ---------- */
  .body {
    display: flex;
    flex: 1 1 auto;
    min-height: 0;
    min-width: 0;
  }
</style>
