/**
 * Shell UI actions: rail dispatch, reset-interface, clipboard, about/quit
 * and external links.
 */
import { invoke } from "@tauri-apps/api/core";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection } from "../stores/selection.svelte";
import { ui, type PaneId } from "../stores/ui.svelte";

/** 重置界面：close panes/focus/filters without touching saved settings. */
export function resetUi(): void {
  ui.activePane = null;
  ui.messagesPaneOpen = false;
  ui.panelOpen = false;
  ui.settingsMenu = null;
  ui.profileMenuOpen = false;
  dialogs.ruleDialog = null;
  dialogs.editingRule = null;
  dialogs.menu = null;
  dialogs.closeDialog();
  dialogs.treeView = null;
  ui.detailFocus = "request";
  selection.selected = undefined;
  selection.query = "";
  selection.kind = "";
  selection.app = "";
  selection.domain = "";
  selection.typeFilter = "";
  selection.statusFilter = "";
  selection.method = "";
  selection.sortKey = null;
  selection.sortDir = null;
  ui.table?.scrollTo(0);
  feedback.notify("info", "界面已重置");
}

/** SideRail dispatch (HDP left toolbar). "settings"/"system"/"tray"/"gauge" open menus/dialogs. */
export function onRailPick(id: string): void {
  switch (id) {
    case "composer":
    case "convert":
    case "structure":
    case "summary":
    case "timeline":
    case "filter":
    case "highlight":
    case "stats-domain":
    case "stats-content":
    case "stats-duration":
    case "stats-size":
      ui.togglePane(id as PaneId);
      break;
    case "messages":
      ui.toggleMessagesPane();
      break;
    case "settings":
      ui.toggleMenu("settings");
      break;
    case "back":
      ui.activePane = null;
      ui.messagesPaneOpen = false;
      ui.panelOpen = false;
      ui.settingsMenu = null;
      break;
    case "system":
      ui.toggleMenu("system");
      break;
    case "tray":
      ui.toggleMenu("tray");
      break;
    case "gauge":
      // Statistics dashboard: reopen the last stats view (rail expands
      // its four sub-items locally before dispatching stats-*).
      ui.togglePane((ui.lastStats || "stats-domain") as PaneId);
      break;
    case "autoresp":
      // Auto-responder rule builder (HDP 新建自定义规则 for auto responses).
      dialogs.openRuleDialog("autoresp");
      break;
    default:
      ui.activePane = null;
  }
}

export async function copyText(text: string, label: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  feedback.notify("ok", `已复制${label}`);
}

export function showAbout(): void {
  dialogs.openDialog(
    {
      title: "关于",
      note: "FlowLens — 本地 HTTP 调试与流量捕获工具\n对标 HTTP Debugger Pro 的界面与功能规格。",
      fields: [],
      submitLabel: "关闭",
    },
    () => {},
  );
}

/** Open an external link through the shell command (whitelisted there). */
export async function openExternal(url: string): Promise<void> {
  try {
    await invoke("open_external", { url });
  } catch (e) {
    feedback.notify("error", `打开链接失败: ${String(e)}`);
  }
}

/** 退出应用。关窗被后端拦截为最小化（抓取不中断），退出只能走这里。 */
export function quitApp(): void {
  void invoke("quit_app").catch(() => {
    /* 退出失败则窗口保持原样 */
  });
}
