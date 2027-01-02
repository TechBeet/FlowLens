/**
 * Shell UI state: theme, layout, panes, menus, popovers and preferences.
 *
 * Single-slot auxiliary panels: only one may be visible at a time — a bottom
 * pane (activePane), the right 消息/事件 overlay, the left 捕获状态 drawer or
 * one of the docked rail menus.
 */
import type TrafficTable from "../TrafficTable.svelte";
import type { AuxPaneId } from "../panes";
import {
  PREF_KEYS,
  getStorage,
  loadFlag,
  loadLastStats,
  loadLayout,
  loadTheme,
  saveFlag,
  writePref,
} from "../prefs";

export type RailMenu = "settings" | "tray" | "system";
export type PaneId = AuxPaneId | "composer" | "convert";

const storage = getStorage();

class UiStore {
  theme = $state<"light" | "dark">(loadTheme(storage));
  layout = $state<"bottom" | "right">(loadLayout(storage));
  autoScroll = $state(loadFlag(storage, PREF_KEYS.autoScroll, true));
  // Low-level rows (raw packets, connections, closes, TLS handshakes) are
  // hidden by default so the table shows decrypted request/URL rows.
  showRaw = $state(loadFlag(storage, PREF_KEYS.showRaw, false));
  // Left rail: labeled (expanded) by default; collapsed mode is persisted.
  railExpanded = $state(loadFlag(storage, PREF_KEYS.railExpanded, true));
  activePane = $state<PaneId | null>(null);
  // 右侧"消息/事件"浮层：默认隐藏，点击左侧 rail 的"消息"按钮切换。
  messagesPaneOpen = $state(false);
  panelOpen = $state(false);
  settingsMenu = $state<RailMenu | null>(null);
  profileMenuOpen = $state(false);
  lastStats = $state<string>(loadLastStats(storage));
  /** Detail-panel focus side, driven by Ctrl+1 / Ctrl+2. */
  detailFocus = $state<"request" | "response">("request");
  bannerDismissKey = $state("");
  busy = $state(false);
  harPath = $state("");
  /** Live TrafficTable component ref (probe + scroll hooks). */
  table: TrafficTable | undefined = $state();

  setTheme(next: "light" | "dark"): void {
    this.theme = next;
    writePref(storage, PREF_KEYS.theme, next);
  }

  setLayout(next: "bottom" | "right"): void {
    this.layout = next;
    writePref(storage, PREF_KEYS.layout, next);
  }

  setAutoScroll(next: boolean): void {
    this.autoScroll = next;
    saveFlag(storage, PREF_KEYS.autoScroll, next);
  }

  setShowRaw(next: boolean): void {
    this.showRaw = next;
    saveFlag(storage, PREF_KEYS.showRaw, next);
  }

  toggleRail(): void {
    this.railExpanded = !this.railExpanded;
    saveFlag(storage, PREF_KEYS.railExpanded, this.railExpanded);
  }

  toggleMenu(id: RailMenu): void {
    const open = this.settingsMenu !== id;
    this.settingsMenu = open ? id : null;
    if (open) {
      this.activePane = null;
      this.messagesPaneOpen = false;
      this.panelOpen = false;
    }
  }

  openPane(id: PaneId): void {
    this.activePane = id;
    this.messagesPaneOpen = false;
    this.panelOpen = false;
    this.settingsMenu = null;
    if (id.startsWith("stats-")) {
      this.lastStats = id;
      writePref(storage, PREF_KEYS.lastStats, id);
    }
  }

  togglePane(id: PaneId): void {
    if (this.activePane === id) this.activePane = null;
    else this.openPane(id);
  }

  toggleMessagesPane(): void {
    const open = !this.messagesPaneOpen;
    this.messagesPaneOpen = open;
    if (open) {
      this.activePane = null;
      this.panelOpen = false;
      this.settingsMenu = null;
    }
  }

  toggleCapturePanel(): void {
    const open = !this.panelOpen;
    this.panelOpen = open;
    if (open) {
      this.activePane = null;
      this.messagesPaneOpen = false;
      this.settingsMenu = null;
    }
  }
}

export const ui = new UiStore();
