/**
 * Global HDP keyboard handling: Escape closes overlays, ArrowUp/ArrowDown
 * move the table selection, and `resolveShortcut` dispatches HDP actions.
 */
import { isEditableTarget, nextNavIndex, resolveShortcut } from "../shortcuts";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";
import { exportTable } from "./export";
import {
  clearAll,
  gotoNextBookmark,
  removeSelectedRow,
  undoLastRemove,
} from "./selection";
import { resetUi } from "./ui";

export function onKeydown(event: KeyboardEvent): void {
  if (event.key === "Escape") {
    if (dialogs.menu) dialogs.menu = null;
    if (ui.profileMenuOpen) ui.profileMenuOpen = false;
    if (dialogs.dialog) dialogs.closeDialog();
    if (dialogs.treeView) dialogs.treeView = null;
    if (dialogs.editSend) dialogs.editSend = null;
    return;
  }
  if (dialogs.dialog || dialogs.treeView || dialogs.menu || dialogs.editSend) return;
  // Task 8.3: ArrowUp/ArrowDown move the table selection (no wrap) and
  // scroll it into view. Skipped while typing, in dialogs/right-click
  // menus, or while a rail menu/popover is open.
  if (event.key === "ArrowUp" || event.key === "ArrowDown") {
    if (dialogs.ruleDialog || ui.settingsMenu || ui.profileMenuOpen) return;
    if (isEditableTarget(event.target)) return;
    if (event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return;
    const sorted = selection.sorted;
    const current = selection.selected ? sorted.indexOf(selection.selected) : -1;
    const next = nextNavIndex(current, sorted.length, event.key === "ArrowDown" ? 1 : -1);
    if (next < 0) return;
    event.preventDefault();
    const row = sorted[next];
    if (!row) return;
    selection.selected = row;
    ui.table?.scrollToEvent(row);
    return;
  }
  const action = resolveShortcut(event);
  if (!action) return;
  if (action === "delete-selected" && !selection.selected) return;
  event.preventDefault();
  switch (action) {
    case "toggle-summary":
      ui.togglePane("summary");
      break;
    case "toggle-timeline":
      ui.togglePane("timeline");
      break;
    case "toggle-structure":
      ui.togglePane("structure");
      break;
    case "toggle-transform":
      ui.togglePane("transform");
      break;
    case "stats-domain":
    case "stats-content":
    case "stats-duration":
    case "stats-size":
      ui.togglePane(action);
      break;
    case "bookmark-next":
      gotoNextBookmark();
      break;
    case "bookmark-toggle":
      if (selection.selected) selection.toggleBookmark(selection.selected);
      else feedback.notify("info", "请先选中一行");
      break;
    case "reset-ui":
      resetUi();
      break;
    case "undo-delete":
      undoLastRemove();
      break;
    case "clear":
      clearAll();
      feedback.notify("ok", "已清空列表");
      break;
    case "export-excel":
      void exportTable("excel");
      break;
    case "delete-selected":
      if (selection.selected) removeSelectedRow(selection.selected);
      break;
    case "focus-request":
      ui.detailFocus = "request";
      break;
    case "focus-response":
      ui.detailFocus = "response";
      break;
  }
}
