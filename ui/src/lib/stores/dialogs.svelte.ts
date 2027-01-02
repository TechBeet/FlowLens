/**
 * Modal/dialog/menu state: generic prompt dialog, rule dialogs, context
 * menu, HTTP/2 tree viewer and the full request editor.
 */
import type { ColumnKey } from "../columns";
import type { HttpEvent, TrafficEvent } from "../eventStore.svelte";
import type { BackendRule } from "../ruleForm";
import type { DialogKind } from "../RuleDialogs.svelte";
import { ui } from "./ui.svelte";

export interface DialogConfig {
  title: string;
  note?: string;
  fields: { key: string; label: string; value: string }[];
  submitLabel: string;
}

export interface ContextMenuState {
  x: number;
  y: number;
  ev: TrafficEvent;
  col: ColumnKey | null;
}

export interface TreeViewState {
  title: string;
  lines: string[];
}

class DialogsStore {
  /** HDP right-click menu. */
  menu = $state<ContextMenuState | null>(null);
  dialog = $state<DialogConfig | null>(null);
  dialogSubmit: ((vals: Record<string, string>) => void | Promise<void>) | null = null;
  treeView = $state<TreeViewState | null>(null);
  /** 「编辑并发送」full request editor target row. */
  editSend = $state<{ ev: HttpEvent; scheme: "http" | "https" } | null>(null);
  ruleDialog = $state<DialogKind | null>(null);
  /** Rule being edited in the open dialog (null = create a new one). */
  editingRule = $state<BackendRule | null>(null);

  openDialog(
    cfg: DialogConfig,
    submit: (vals: Record<string, string>) => void | Promise<void>,
  ): void {
    this.dialog = cfg;
    this.dialogSubmit = submit;
  }

  closeDialog(): void {
    this.dialog = null;
    this.dialogSubmit = null;
  }

  async submitDialog(): Promise<void> {
    const current = this.dialog;
    const submit = this.dialogSubmit;
    if (!current || !submit) return;
    const vals: Record<string, string> = {};
    for (const f of current.fields) vals[f.key] = f.value;
    this.dialog = null;
    this.dialogSubmit = null;
    await submit(vals);
  }

  /** Open a rule dialog (optionally prefilled for editing an existing rule). */
  openRuleDialog(kind: DialogKind, rule: BackendRule | null = null): void {
    this.editingRule = rule;
    this.ruleDialog = kind;
    ui.settingsMenu = null;
  }

  closeRuleDialog(): void {
    this.ruleDialog = null;
    this.editingRule = null;
  }
}

export const dialogs = new DialogsStore();
