/**
 * Keyboard interaction tests (align-hdp-parity Task 2.4 / 11.1): the global
 * `onKeydown` handler dispatches HDP shortcuts into the stores, ignores
 * editable targets and open dialogs, navigates/toggles bookmarks with
 * F2/Ctrl+F2 and keeps Ctrl+Y (reset UI) separate from Ctrl+Z (undo delete).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { eventKey } from "../bookmarks";
import type { HttpEvent } from "../eventStore.svelte";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";
import { onKeydown } from "./keyboard";

interface FakeKey {
  key: string;
  code?: string;
  ctrlKey: boolean;
  metaKey: boolean;
  shiftKey: boolean;
  altKey: boolean;
  target: unknown;
  preventDefault: ReturnType<typeof vi.fn>;
}

function press(over: Partial<FakeKey> & { key: string }): FakeKey {
  return {
    ctrlKey: false,
    metaKey: false,
    shiftKey: false,
    altKey: false,
    target: null,
    preventDefault: vi.fn(),
    ...over,
  };
}

function fire(over: Partial<FakeKey> & { key: string }): FakeKey {
  const event = press(over);
  onKeydown(event as unknown as KeyboardEvent);
  return event;
}

function httpEv(ts: number): HttpEvent {
  return {
    type: "http",
    meta: {
      schema_version: 1,
      session_id: 1,
      timestamp_micros: ts,
      direction: "outbound",
      process: { pid: 42, name: "app.exe", arch: "x64", match_quality: "exact" },
    },
    host: "api.example.com",
    method: "GET",
    path: `/item/${ts}`,
    status: 200,
    content_type: "application/json",
    request_bytes: 100,
    response_bytes: 200,
    duration_micros: 1000,
    engine: "mock",
  };
}

let notes: { kind: string; text: string }[] = [];

function resetState(): void {
  store.reset();
  selection.selected = undefined;
  selection.bookmarkKeys = [];
  selection.query = "";
  selection.kind = "";
  selection.app = "";
  selection.domain = "";
  selection.typeFilter = "";
  selection.statusFilter = "";
  selection.method = "";
  selection.sortKey = null;
  selection.sortDir = null;
  selection.undoStack = [];
  ui.theme = "light";
  ui.layout = "bottom";
  ui.autoScroll = true;
  ui.showRaw = false;
  ui.activePane = null;
  ui.messagesPaneOpen = false;
  ui.panelOpen = false;
  ui.settingsMenu = null;
  ui.profileMenuOpen = false;
  ui.detailFocus = "request";
  ui.table = undefined;
  dialogs.menu = null;
  dialogs.dialog = null;
  dialogs.treeView = null;
  dialogs.editSend = null;
  dialogs.ruleDialog = null;
  dialogs.editingRule = null;
  dialogs.closeDialog();
  feedback.feedback = null;
  feedback.status = "init";
  notes = [];
  vi.spyOn(feedback, "notify").mockImplementation((kind, text) => {
    notes.push({ kind, text });
    feedback.feedback = { kind, text };
  });
}

beforeEach(resetState);

afterEach(() => {
  vi.restoreAllMocks();
});

describe("onKeydown HDP shortcuts", () => {
  it("opens/toggles the summary, timeline, structure, transform and statistics panes", () => {
    const f4 = fire({ key: "F4", code: "F4" });
    expect(ui.activePane).toBe("summary");
    expect(f4.preventDefault).toHaveBeenCalled();
    fire({ key: "F4", code: "F4" });
    expect(ui.activePane).toBeNull();

    fire({ key: "F5", code: "F5" });
    expect(ui.activePane).toBe("timeline");
    fire({ key: "F6", code: "F6" });
    expect(ui.activePane).toBe("structure");
    fire({ key: "@", code: "Digit2", shiftKey: true });
    expect(ui.activePane).toBe("transform");

    fire({ key: "%", code: "Digit5", shiftKey: true });
    expect(ui.activePane).toBe("stats-domain");
    fire({ key: "$", code: "Digit4", shiftKey: true });
    expect(ui.activePane).toBe("stats-content");
    fire({ key: "&", code: "Digit7", shiftKey: true });
    expect(ui.activePane).toBe("stats-duration");
    fire({ key: "#", code: "Digit3", shiftKey: true });
    expect(ui.activePane).toBe("stats-size");
    // Single-slot: the previous pane was replaced, nothing else opened.
    expect(ui.messagesPaneOpen).toBe(false);
    expect(ui.panelOpen).toBe(false);
    expect(ui.settingsMenu).toBeNull();
  });

  it("ignores shortcuts while an input is focused or a modal dialog is open", () => {
    const input = fire({ key: "F4", code: "F4", target: { tagName: "INPUT" } });
    expect(ui.activePane).toBeNull();
    expect(input.preventDefault).not.toHaveBeenCalled();

    dialogs.dialog = { title: "t", fields: [], submitLabel: "确定" };
    fire({ key: "F4", code: "F4" });
    expect(ui.activePane).toBeNull();
    dialogs.closeDialog();

    fire({ key: "F4", code: "F4" });
    expect(ui.activePane).toBe("summary");
  });

  it("F2 jumps to the next bookmark and Ctrl+F2 toggles the selected row's bookmark", () => {
    const raw = [httpEv(1000), httpEv(2000), httpEv(3000)];
    for (const row of raw) store.ingest(row);
    store.flush();
    const rows = [...store.events];

    // Ctrl+F2 without a selection only prompts.
    fire({ key: "F2", code: "F2", ctrlKey: true });
    expect(notes.at(-1)).toEqual({ kind: "info", text: "请先选中一行" });

    selection.selected = rows[0];
    fire({ key: "F2", code: "F2", ctrlKey: true });
    expect(selection.bookmarkKeys).toEqual([eventKey(rows[0])]);
    expect(notes.at(-1)).toEqual({ kind: "ok", text: "已添加书签" });

    fire({ key: "F2", code: "F2", ctrlKey: true });
    expect(selection.bookmarkKeys).toEqual([]);
    expect(notes.at(-1)).toEqual({ kind: "ok", text: "已移除书签" });

    // F2 with no bookmarks reports info and leaves the selection alone.
    fire({ key: "F2", code: "F2" });
    expect(selection.selected).toBe(rows[0]);
    expect(notes.at(-1)).toEqual({ kind: "info", text: "没有书签" });

    selection.toggleBookmark(rows[1]);
    selection.toggleBookmark(rows[2]);
    selection.selected = rows[0];
    fire({ key: "F2", code: "F2" });
    expect(selection.selected).toBe(rows[1]);
    fire({ key: "F2", code: "F2" });
    expect(selection.selected).toBe(rows[2]);
    // Wraps around to the first bookmark after the last one.
    fire({ key: "F2", code: "F2" });
    expect(selection.selected).toBe(rows[1]);
  });

  it("Ctrl+Y resets the view without touching saved settings while Ctrl+Z undoes deletion", () => {
    for (const row of [httpEv(1000), httpEv(2000)]) store.ingest(row);
    store.flush();
    const rows = [...store.events];

    ui.setTheme("dark");
    ui.setLayout("right");
    ui.activePane = "summary";
    ui.panelOpen = true;
    ui.settingsMenu = "settings";
    ui.profileMenuOpen = true;
    ui.detailFocus = "response";
    selection.selected = rows[0];
    selection.query = "abc";
    selection.domain = "api.example.com";
    selection.sortKey = "status";
    selection.sortDir = "desc";

    fire({ key: "y", code: "KeyY", ctrlKey: true });
    expect(ui.activePane).toBeNull();
    expect(ui.messagesPaneOpen).toBe(false);
    expect(ui.panelOpen).toBe(false);
    expect(ui.settingsMenu).toBeNull();
    expect(ui.profileMenuOpen).toBe(false);
    expect(ui.detailFocus).toBe("request");
    expect(selection.selected).toBeUndefined();
    expect(selection.query).toBe("");
    expect(selection.domain).toBe("");
    expect(selection.sortKey).toBeNull();
    // Saved preferences are untouched by 重置界面.
    expect(ui.theme).toBe("dark");
    expect(ui.layout).toBe("right");
    expect(notes.at(-1)).toEqual({ kind: "info", text: "界面已重置" });

    // Delete the selected row, then Ctrl+Z restores it.
    selection.selected = rows[0];
    fire({ key: "Delete" });
    expect(store.events).toHaveLength(1);
    expect(selection.selected).toBeUndefined();
    expect(notes.at(-1)).toEqual({ kind: "ok", text: "已删除 1 行（Ctrl+Z 可撤销）" });

    fire({ key: "z", code: "KeyZ", ctrlKey: true });
    expect(store.events).toHaveLength(2);
    expect(store.events.map((e) => e.meta.timestamp_micros).sort()).toEqual([1000, 2000]);
    expect(notes.at(-1)).toEqual({ kind: "ok", text: "已恢复 1 行" });

    // Undo stack is now empty.
    fire({ key: "z", code: "KeyZ", ctrlKey: true });
    expect(notes.at(-1)).toEqual({ kind: "info", text: "没有可撤销的删除操作" });
  });

  it("Ctrl+1/Ctrl+2 move detail focus between the request and response panes", () => {
    fire({ key: "2", code: "Digit2", ctrlKey: true });
    expect(ui.detailFocus).toBe("response");
    fire({ key: "1", code: "Digit1", ctrlKey: true });
    expect(ui.detailFocus).toBe("request");
  });
});
