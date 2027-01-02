/**
 * Shared pane identifiers and data shapes for the split auxiliary panes.
 */
import { PANE_LABELS, type AuxPaneId } from "../panes";

/**
 * Aux pane identifiers accepted by AuxPanes; "composer" / "convert" remain
 * accepted as legacy aliases for "replay" / "transform".
 */
export type PaneId = AuxPaneId | "composer" | "convert";

/** Pane header title; the messages pane is labelled 消息/事件 (HDP). */
export function paneLabel(p: PaneId): string {
  if (p === "messages") return "消息/事件";
  if (p === "composer") return PANE_LABELS.replay;
  if (p === "convert") return PANE_LABELS.transform;
  return PANE_LABELS[p];
}

export interface StructureRow {
  host: string;
  count: number;
  size: number;
}

export interface StructureChild {
  path: string;
  count: number;
  size: number;
}

export interface StructureGroup {
  host: string;
  count: number;
  size: number;
  children: StructureChild[];
}

/** One rule row as consumed by the filter / highlight panes. */
export interface AuxRule {
  id?: number;
  name: string;
  /** Backend action type (`filter`/`only_capture`/`highlight`/...). */
  kind: string;
  enabled?: boolean;
  /** Backend hit counter (`rules_list`). */
  hits: number;
  /** Backend condition object (`rules_list`). */
  condition?: Record<string, unknown>;
  /** Raw backend action object (`rules_list`). */
  action?: Record<string, unknown>;
}
