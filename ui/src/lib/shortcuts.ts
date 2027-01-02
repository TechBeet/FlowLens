/**
 * HDP keyboard shortcut resolver (pure so it can be unit-tested in node).
 *
 * Mapping (global, ignored while an input/textarea/select/contentEditable
 * is focused):
 *   F4 摘要 / F5 时间线 / F6 结构 / Shift+2 转换
 *   Shift+5/4/7/3 统计（域名/内容类型/耗时/大小）
 *   F2 下一个书签 / Ctrl+F2 切换当前行书签
 *   Ctrl+Y 重置界面 / Ctrl+Z 撤销上次删除
 *   Ctrl+L 清空 / Ctrl+E 导出 Excel / Del 删除选中
 *   Ctrl+1 / Ctrl+2 详情聚焦请求/响应
 */

export type ShortcutAction =
  | "toggle-summary"
  | "toggle-timeline"
  | "toggle-structure"
  | "toggle-transform"
  | "stats-domain"
  | "stats-content"
  | "stats-duration"
  | "stats-size"
  | "bookmark-next"
  | "bookmark-toggle"
  | "reset-ui"
  | "undo-delete"
  | "clear"
  | "export-excel"
  | "delete-selected"
  | "focus-request"
  | "focus-response";

export interface ShortcutTargetLike {
  tagName?: string;
  isContentEditable?: boolean;
  getAttribute?: (name: string) => string | null;
}

export interface KeyboardEventLike {
  key: string;
  code?: string;
  ctrlKey?: boolean;
  metaKey?: boolean;
  shiftKey?: boolean;
  altKey?: boolean;
  target?: unknown;
}

/** True when the event target is a text input where shortcuts must not fire. */
export function isEditableTarget(target: unknown): boolean {
  if (!target || typeof target !== "object") return false;
  const el = target as ShortcutTargetLike;
  const tag = (el.tagName ?? "").toUpperCase();
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (el.isContentEditable === true) return true;
  if (typeof el.getAttribute === "function") {
    const ce = el.getAttribute("contenteditable");
    if (ce !== null && ce.toLowerCase() !== "false") return true;
  }
  return false;
}

/** Shifted US-layout digit symbols (when only `key` is available). */
const SHIFTED_DIGITS: Record<string, string> = {
  "!": "1",
  "@": "2",
  "#": "3",
  $: "4",
  "%": "5",
  "^": "6",
  "&": "7",
  "*": "8",
  "(": "9",
  ")": "0",
};

/** Physical/logical digit ("0".."9") for Digit/Numpad/Shift+digit events. */
function digitOf(event: KeyboardEventLike): string | null {
  const code = event.code ?? "";
  const match = /^(?:Digit|Numpad)(\d)$/.exec(code);
  if (match) return match[1];
  if (/^\d$/.test(event.key)) return event.key;
  if (event.shiftKey && SHIFTED_DIGITS[event.key]) return SHIFTED_DIGITS[event.key];
  return null;
}

/**
 * Next row index for ArrowUp (-1) / ArrowDown (+1) table navigation.
 * Without a current selection ArrowDown picks the first row and ArrowUp the
 * last; reaching either end clamps (no wrap). Empty lists return -1.
 */
export function nextNavIndex(current: number, length: number, delta: -1 | 1): number {
  if (length <= 0) return -1;
  if (current < 0 || current >= length) return delta > 0 ? 0 : length - 1;
  return Math.max(0, Math.min(length - 1, current + delta));
}

/** Resolve a keyboard event to one HDP action (null = not a shortcut). */
export function resolveShortcut(event: KeyboardEventLike): ShortcutAction | null {
  if (isEditableTarget(event.target)) return null;

  const key = event.key;
  const mod = event.ctrlKey === true || event.metaKey === true;
  const shift = event.shiftKey === true;
  const alt = event.altKey === true;

  if (key === "F2") {
    if (alt) return null;
    if (mod && !shift) return "bookmark-toggle";
    if (!mod && !shift) return "bookmark-next";
    return null;
  }
  if (key === "F4" && !mod && !alt && !shift) return "toggle-summary";
  if (key === "F5" && !mod && !alt && !shift) return "toggle-timeline";
  if (key === "F6" && !mod && !alt && !shift) return "toggle-structure";

  const digit = digitOf(event);
  if (shift && !mod && !alt && digit !== null) {
    switch (digit) {
      case "2":
        return "toggle-transform";
      case "5":
        return "stats-domain";
      case "4":
        return "stats-content";
      case "7":
        return "stats-duration";
      case "3":
        return "stats-size";
      default:
        break;
    }
  }

  if (mod && !alt) {
    if (!shift && digit !== null) {
      if (digit === "1") return "focus-request";
      if (digit === "2") return "focus-response";
    }
    if (!shift) {
      switch (key.toLowerCase()) {
        case "y":
          return "reset-ui";
        case "z":
          return "undo-delete";
        case "l":
          return "clear";
        case "e":
          return "export-excel";
        default:
          break;
      }
    }
    return null;
  }

  if (!shift && !alt && key === "Delete") return "delete-selected";
  return null;
}
