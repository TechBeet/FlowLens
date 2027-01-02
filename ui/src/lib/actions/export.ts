/**
 * Table/session/settings/HAR import-export actions (disk IO through the
 * shell's save_content/read_file/har_* commands).
 */
import { invoke } from "@tauri-apps/api/core";
import { svcCall, saveContent, harExport, harImport } from "../bridge";
import { buildRowContext, COLUMNS, rowCells } from "../columns";
import type { HttpEvent, TrafficEvent } from "../eventStore.svelte";
import {
  serializeSettings,
  parseSettings,
  serializeSession,
  parseSession,
  exportFilename,
  toJson,
  toTsv,
  toXml,
  visibleRows,
  type AppSettings,
} from "../export";
import { PREF_KEYS, removePref, getStorage } from "../prefs";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";
import { refreshProfiles, refreshRules } from "./rules";

const storage = getStorage();

export type ExportFmt = "excel" | "json" | "xml" | "tsv";

/** Export the visible (filtered + sorted) rows; unfiltered = everything. */
export async function exportTable(fmt: ExportFmt): Promise<void> {
  const evs = visibleRows(store.events, selection.rowFilter, selection.sortKey, selection.sortDir);
  ui.busy = true;
  try {
    let path: string;
    if (fmt === "excel") {
      const ctx = buildRowContext(evs);
      const grid: string[][] = [
        COLUMNS.map((c) => c.label),
        ...evs.map((ev) => {
          const cells = rowCells(ev, ctx);
          return COLUMNS.map((c) => String(cells[c.key] ?? ""));
        }),
      ];
      path = await invoke<string>("export_xlsx", {
        rowsJson: JSON.stringify(grid),
        path: "",
      });
    } else {
      const text = fmt === "tsv" ? toTsv(evs) : fmt === "json" ? toJson(evs) : toXml(evs);
      path = await saveContent(text, exportFilename(fmt));
    }
    feedback.notify("ok", `已导出 ${evs.length} 行 -> ${path}`);
  } catch (e) {
    feedback.notify("error", `导出失败: ${String(e)}`);
  } finally {
    ui.busy = false;
  }
}

/** 会话保存：current rows as a versioned JSON session file. */
export async function saveSession(): Promise<void> {
  try {
    const path = await saveContent(serializeSession(store.events), "flowlens-session.json");
    feedback.notify("ok", `会话已保存（${store.events.length} 行）-> ${path}`);
  } catch (e) {
    feedback.notify("error", `保存会话失败: ${String(e)}`);
  }
}

/** Generic path prompt (no file-picker plugin: type or paste a path). */
export function promptPath(
  title: string,
  label: string,
  submit: (path: string) => Promise<void> | void,
): void {
  dialogs.openDialog(
    { title, fields: [{ key: "path", label, value: "" }], submitLabel: "确定" },
    (vals) => {
      const p = String(vals.path ?? "").trim();
      if (p) void submit(p);
    },
  );
}

/** 会话打开：parse + validate, then ingest every row. */
export function openSession(): void {
  promptPath("打开会话", "会话文件路径", async (path) => {
    try {
      const text = await invoke<string>("read_file", { path });
      const rows = parseSession(text);
      for (const row of rows) store.ingest(row);
      store.flush();
      feedback.notify("ok", `已打开会话：${rows.length} 行`);
    } catch (e) {
      feedback.notify("error", `打开会话失败: ${String(e)}`);
    }
  });
}

/** SAZ（Fiddler 存档）与 Fiddler 导入是同一格式。 */
export function importSaz(): void {
  promptPath("从 SAZ / Fiddler 导入", "SAZ 文件路径", async (path) => {
    try {
      const rows = JSON.parse(await invoke<string>("import_saz", { path })) as TrafficEvent[];
      for (const row of rows) store.ingest(row);
      store.flush();
      feedback.notify("ok", `已导入 ${rows.length} 行`);
    } catch (e) {
      feedback.notify("error", `导入失败: ${String(e)}`);
    }
  });
}

export async function exportSettings(): Promise<void> {
  try {
    let rulesSnapshot: unknown;
    let rulesIncluded = false;
    try {
      rulesSnapshot = await svcCall("rules_export");
      rulesIncluded = true;
    } catch {
      // Older service: export preferences without the rules snapshot.
    }
    const cfg: AppSettings = {
      theme: ui.theme,
      layout: ui.layout,
      autoScroll: ui.autoScroll,
      showRaw: ui.showRaw,
      bookmarks: [...selection.bookmarkKeys],
      ...(rulesIncluded ? { rules: rulesSnapshot } : {}),
    };
    const path = await saveContent(serializeSettings(cfg), "flowlens-settings.json");
    feedback.notify(
      "ok",
      rulesIncluded
        ? `设置已导出 -> ${path}`
        : `设置已导出（规则配置不可用，已省略）-> ${path}`,
    );
  } catch (e) {
    feedback.notify("error", `导出设置失败: ${String(e)}`);
  }
}

export function importSettings(): void {
  promptPath("导入设置", "设置文件路径", async (path) => {
    try {
      const text = await invoke<string>("read_file", { path });
      const cfg = parseSettings(text);
      if (cfg.theme) ui.setTheme(cfg.theme);
      if (cfg.layout) ui.setLayout(cfg.layout);
      if (typeof cfg.autoScroll === "boolean") ui.setAutoScroll(cfg.autoScroll);
      if (typeof cfg.showRaw === "boolean") ui.setShowRaw(cfg.showRaw);
      if (Array.isArray(cfg.bookmarks)) {
        selection.bookmarkKeys = cfg.bookmarks;
        selection.persistBookmarks();
      }
      let rulesError = "";
      if (cfg.rules !== undefined) {
        try {
          await svcCall("rules_import", { data: cfg.rules });
          await refreshProfiles();
        } catch (e) {
          rulesError = String(e);
        }
      }
      await refreshRules();
      if (rulesError) feedback.notify("error", `设置已导入，但规则导入失败: ${rulesError}`);
      else feedback.notify("ok", "设置已导入");
    } catch (e) {
      feedback.notify("error", `导入设置失败: ${String(e)}`);
    }
  });
}

/** 重置设置：back to shipped defaults + clear persisted preference keys. */
export function resetSettings(): void {
  ui.theme = "light";
  ui.layout = "bottom";
  ui.autoScroll = true;
  ui.showRaw = false;
  removePref(storage, PREF_KEYS.theme);
  removePref(storage, PREF_KEYS.layout);
  removePref(storage, PREF_KEYS.autoScroll);
  removePref(storage, PREF_KEYS.showRaw);
  feedback.notify("ok", "设置已重置为默认值");
}

// HAR round trip (M4): the UI owns the transactions, so export passes
// them to the shell and import ingests the parsed rows back.
export async function exportHar(): Promise<void> {
  ui.busy = true;
  try {
    const httpRows = store.events.filter((e): e is HttpEvent => e.type === "http");
    const resolved = await harExport(httpRows, ui.harPath);
    feedback.notify("ok", `har: exported ${httpRows.length} transactions -> ${resolved}`);
  } catch (e) {
    feedback.notify("error", `har export failed: ${String(e)}`);
  } finally {
    ui.busy = false;
  }
}

export async function importHar(): Promise<void> {
  ui.busy = true;
  try {
    const rows = await harImport(ui.harPath);
    selection.selected = undefined;
    for (const row of rows) store.ingest(row as TrafficEvent);
    store.flush();
    feedback.notify("ok", `har: imported ${rows.length} transactions`);
  } catch (e) {
    feedback.notify("error", `har import failed: ${String(e)}`);
  } finally {
    ui.busy = false;
  }
}
