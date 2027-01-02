/**
 * HDP right-click menu dispatch. The former single switch is split by
 * category (copy / filter / highlight / autoresp / modify / redirect /
 * save / other); every leaf keeps the exact RPC payload and feedback text.
 */
import { saveContent, svcCall } from "../bridge";
import { COLUMNS, rowCells, type ColumnKey } from "../columns";
import { bodyText, rawHeaderText } from "../hdp";
import type { TrafficEvent } from "../eventStore.svelte";
import { capture } from "../stores/capture.svelte";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { rules } from "../stores/rules.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";
import { refreshRules } from "./rules";
import {
  clearAll,
  curlOf,
  gotoNextBookmark,
  removeSelectedRow,
  schemeOf,
} from "./selection";
import { copyText } from "./ui";

/**
 * Map HDP right-click dynamic condition keys to the backend Condition
 * schema (crates/flowlens-core/src/rules.rs): host / method / path_contains
 * / status / port / process. Unknown UI keys (app/url_prefix/domain/ip/
 * type/dur/size/speed) are translated to their closest backend field;
 * without this mapping the backend serde silently dropped the key, so
 * the rule matched EVERYTHING. Local-only dimensions (dur/size/speed)
 * fall back to path_contains-free empty condition and are enforced
 * client-side by the immediate store removal instead.
 */
export function conditionFrom(kind: string, value: string): Record<string, unknown> {
  switch (kind) {
    case "app":
      return { process: value };
    case "method":
      return { method: value };
    case "url_prefix":
      // HDP leaf label is 「URL 开头为=...」: prefix semantics.
      return { path_contains: value, path_op: "prefix" };
    case "domain": {
      // domain may carry "host:port" — split into host + port.
      const [h, p] = value.split(":");
      return p ? { host: h, port: Number(p) || 0 } : { host: h };
    }
    case "ip":
      // Real IP match: the backend strips any `:port` before comparing.
      return { ip: value };
    case "status":
      return { status: Number(value) || 0 };
    case "dur_min":
      // Menu payload is seconds (3 decimals); the engine matches µs.
      return { duration_min_micros: Math.round((Number(value) || 0) * 1e6) };
    case "size_min":
      // Menu payload is KB; the engine matches bytes.
      return { size_min: Math.round((Number(value) || 0) * 1024) };
    case "speed_max":
      // Menu payload is KB/s; the engine matches bytes/second, `<=`.
      return { speed_max_bps: Math.round((Number(value) || 0) * 1024) };
    case "type":
      // Full MIME string from the type column; the engine substring-matches.
      return { content_type: value };
    default:
      return {};
  }
}

interface MenuCtx {
  ev: TrafficEvent;
  col: ColumnKey | null;
  cells: Record<ColumnKey, string>;
  host: string;
  path: string;
  condition: Record<string, unknown>;
  payload: Record<string, string>;
}

export async function onMenuAction(
  action: string,
  payload?: Record<string, string>,
): Promise<void> {
  const m = dialogs.menu;
  dialogs.menu = null;
  if (!m) return;
  const ev = m.ev;
  const cells = rowCells(ev, selection.rowCtx);
  const host = ev.type === "http" ? (ev.host ?? "") : ev.type === "tls" ? (ev.sni ?? "") : "";
  const path = ev.type === "http" ? ev.path : "";
  const condition = ev.type === "http" ? { host: ev.host, path_contains: ev.path } : {};
  const ctx: MenuCtx = {
    ev,
    col: m.col,
    cells,
    host,
    path,
    condition,
    // Dynamic leaf payloads from cascading submenus (过滤掉/高亮/仅捕获).
    payload: payload ?? {},
  };
  if (await handleCopy(action, ctx)) return;
  if (await handleFilter(action, ctx)) return;
  if (await handleHighlight(action, ctx)) return;
  if (await handleAutoRespond(action, ctx)) return;
  if (await handleModifyHeaders(action, ctx)) return;
  if (await handleRedirect(action, ctx)) return;
  if (await handleSave(action, ctx)) return;
  await handleOther(action, ctx);
}

async function handleCopy(action: string, ctx: MenuCtx): Promise<boolean> {
  const { ev, col, cells } = ctx;
  switch (action) {
    case "copy-cell": {
      const text = col
        ? col === "idx"
          ? String(store.events.indexOf(ev) + 1)
          : cells[col]
        : cells.url;
      await copyText(text, "单元格");
      return true;
    }
    case "copy-url":
      await copyText(cells.url, " URL");
      return true;
    case "copy-resp":
      await copyText(
        ev.type === "http" ? bodyText(ev, "response") : JSON.stringify(ev, null, 2),
        "响应内容",
      );
      return true;
    case "copy-req":
      await copyText(
        ev.type === "http" ? bodyText(ev, "request") : JSON.stringify(ev, null, 2),
        "请求内容",
      );
      return true;
    case "copy-headers": {
      const text =
        ev.type === "http"
          ? [rawHeaderText(ev, "request"), "", rawHeaderText(ev, "response")].join("\n")
          : "";
      await copyText(text, "头部");
      return true;
    }
    case "copy-row":
      await copyText(
        COLUMNS.map((c) =>
          c.key === "idx" ? String(store.events.indexOf(ev) + 1) : cells[c.key],
        ).join("\t"),
        "行",
      );
      return true;
    case "copy-curl":
      await copyText(curlOf(ev), " cURL");
      return true;
    default:
      return false;
  }
}

async function handleFilter(action: string, ctx: MenuCtx): Promise<boolean> {
  const { ev, condition, payload: p } = ctx;
  switch (action) {
    case "fo-app":
    case "fo-url":
    case "fo-method":
    case "fo-ip": {
      // 过滤掉 leaves: apply the concrete filter locally + register rule.
      const kind = p.kind ?? "app";
      const value = p.value ?? "";
      try {
        await svcCall("rules_add", {
          rule: {
            name: `filter-${kind}`,
            action: { type: "filter" },
            condition: conditionFrom(kind, value),
          },
        });
        // Local immediate filter: remove matching rows.
        if (kind === "app") {
          const rowCtx = selection.rowCtx;
          store.removeWhere(
            (row) => row.meta.process?.name === value || rowCells(row, rowCtx).app === value,
          );
        } else if (kind === "url_prefix") {
          store.removeWhere((row) => row.type === "http" && (row.path ?? "").startsWith(value));
        } else if (kind === "method") {
          store.removeWhere((row) => row.type === "http" && row.method === value);
        } else if (kind === "ip") {
          // Same rule the engine runs: peer address, port stripped.
          const strip = (a: string): string => a.replace(/^\[|\]$/g, "").replace(/:\d+$/, "");
          const want = strip(value).toLowerCase();
          store.removeWhere(
            (row) =>
              row.type === "http" && strip(row.tx?.ip_addr ?? "").toLowerCase() === want,
          );
        }
        feedback.notify("ok", `已过滤 ${kind}=${value}`);
      } catch (e) {
        feedback.notify("error", `过滤失败: ${String(e)}`);
      }
      return true;
    }
    case "fo-new":
      // Open the real filter-rule builder (HDP: 新建自定义规则).
      dialogs.openRuleDialog("filter");
      return true;
    case "fo-view":
      // Open the rule list pane preset to 过滤 rules (HDP: 查看所有规则).
      ui.openPane("filter");
      rules.filterKind = "filter";
      return true;
    case "filter-out": {
      try {
        await svcCall("rules_add", {
          rule: { name: "filter-out", action: { type: "filter" }, condition },
        });
        if (ev.type === "http") {
          store.removeWhere(
            (row) => row.type === "http" && row.host === ctx.host && row.path === ctx.path,
          );
        } else {
          store.removeWhere((row) => row === ev);
        }
        feedback.notify("ok", "已添加过滤规则");
      } catch (e) {
        feedback.notify("error", `过滤失败: ${String(e)}`);
      }
      return true;
    }
    default:
      return false;
  }
}

async function handleHighlight(action: string, ctx: MenuCtx): Promise<boolean> {
  const { ev, condition, payload: p } = ctx;
  switch (action) {
    case "hl-app":
    case "hl-url":
    case "hl-type":
    case "hl-status":
    case "hl-method":
    case "hl-domain":
    case "hl-ip":
    case "hl-dur":
    case "hl-size":
    case "hl-speed": {
      const kind = p.kind ?? "app";
      const value = p.value ?? "";
      const color = "#ffe58f";
      try {
        await svcCall("rules_add", {
          rule: {
            name: `highlight-${kind}`,
            action: { type: "highlight", color },
            condition: conditionFrom(kind, value),
          },
        });
        ev.meta.highlight = color;
        feedback.notify("ok", `已高亮 ${kind}=${value}`);
      } catch (e) {
        feedback.notify("error", `高亮失败: ${String(e)}`);
      }
      return true;
    }
    case "hl-new":
      dialogs.openRuleDialog("highlight");
      return true;
    case "hl-view":
      ui.openPane("highlight");
      return true;
    case "highlight": {
      const color = "#ffe58f";
      try {
        await svcCall("rules_add", {
          rule: { name: "highlight", action: { type: "highlight", color }, condition },
        });
        ev.meta.highlight = color;
        feedback.notify("ok", "已高亮并添加规则");
      } catch (e) {
        feedback.notify("error", `高亮失败: ${String(e)}`);
      }
      return true;
    }
    default:
      return false;
  }
}

async function handleAutoRespond(action: string, ctx: MenuCtx): Promise<boolean> {
  const { ev, condition } = ctx;
  switch (action) {
    case "ar-503":
    case "ar-302":
    case "ar-200":
    case "ar-file": {
      const statusCode = action === "ar-503" ? 503 : action === "ar-302" ? 302 : 200;
      try {
        await svcCall("rules_add", {
          rule: {
            name: `mock-${statusCode}`,
            action: { type: "mock", status: statusCode, headers: [], body: "ok" },
            condition,
          },
        });
        feedback.notify("ok", `已添加自动响应 ${statusCode}`);
      } catch (e) {
        feedback.notify("error", `添加自动响应失败: ${String(e)}`);
      }
      return true;
    }
    case "ar-new":
      dialogs.openRuleDialog("autoresp");
      return true;
    case "ar-view":
      ui.openPane("filter");
      rules.filterKind = "mock";
      return true;
    case "auto-respond": {
      dialogs.openDialog(
        {
          title: "自动响应",
          note: "匹配该请求时在本地直接返回模拟响应",
          fields: [
            { key: "status", label: "状态码", value: "200" },
            {
              key: "body",
              label: "响应体",
              value: ev.type === "http" ? bodyText(ev, "response") || "ok" : "ok",
            },
          ],
          submitLabel: "添加规则",
        },
        async (vals) => {
          try {
            await svcCall("rules_add", {
              rule: {
                name: "auto-respond",
                action: {
                  type: "mock",
                  status: Number(vals.status) || 200,
                  headers: [],
                  body: vals.body,
                },
                condition,
              },
            });
            feedback.notify("ok", "已添加自动响应规则");
          } catch (e) {
            feedback.notify("error", `添加规则失败: ${String(e)}`);
          }
        },
      );
      return true;
    }
    default:
      return false;
  }
}

async function handleModifyHeaders(action: string, ctx: MenuCtx): Promise<boolean> {
  const { condition } = ctx;
  switch (action) {
    case "mh-cors":
    case "mh-nocache":
    case "mh-delcookie": {
      const set: [string, string][] = [];
      if (action === "mh-cors") {
        set.push(["Access-Control-Allow-Origin", "*"], ["Access-Control-Allow-Methods", "*"]);
      } else if (action === "mh-nocache") {
        set.push(["Cache-Control", "no-cache"]);
      }
      // Backend `Modify.remove` is a plain list of header names.
      const remove: string[] = action === "mh-delcookie" ? ["Cookie"] : [];
      try {
        await svcCall("rules_add", {
          rule: { name: `modify-${action}`, action: { type: "modify", set, remove, body: null }, condition },
        });
        feedback.notify("ok", "已添加修改头部规则");
      } catch (e) {
        feedback.notify("error", `添加规则失败: ${String(e)}`);
      }
      return true;
    }
    case "mh-new":
      dialogs.openRuleDialog("modheader");
      return true;
    case "mh-view":
      ui.openPane("filter");
      rules.filterKind = "modify";
      return true;
    case "modify-headers": {
      dialogs.openDialog(
        {
          title: "修改头部",
          note: "重放时替换或追加请求头",
          fields: [
            { key: "name", label: "头部名称", value: "x-flowlens" },
            { key: "value", label: "头部值", value: "" },
          ],
          submitLabel: "添加规则",
        },
        async (vals) => {
          try {
            await svcCall("rules_add", {
              rule: {
                name: "modify-headers",
                action: {
                  type: "modify",
                  set: [[vals.name, vals.value]],
                  remove: [],
                  body: null,
                },
                condition,
              },
            });
            feedback.notify("ok", "已添加修改头部规则");
          } catch (e) {
            feedback.notify("error", `添加规则失败: ${String(e)}`);
          }
        },
      );
      return true;
    }
    default:
      return false;
  }
}

async function handleRedirect(action: string, ctx: MenuCtx): Promise<boolean> {
  const { host, condition, payload: p } = ctx;
  switch (action) {
    case "rd-8080":
    case "rd-44301": {
      const target = p.target ?? "127.0.0.1:8080";
      try {
        await svcCall("rules_add", {
          // Backend lane is `tcp_redirect { addr }` (`ip:port`).
          rule: { name: `redirect-${target}`, action: { type: "tcp_redirect", addr: target }, condition },
        });
        feedback.notify("ok", `已重定向到 ${target}`);
      } catch (e) {
        feedback.notify("error", `重定向失败: ${String(e)}`);
      }
      return true;
    }
    case "rd-new":
      dialogs.openRuleDialog("redirect");
      return true;
    case "rd-view":
      ui.openPane("filter");
      rules.filterKind = "redirect";
      return true;
    case "redirect": {
      dialogs.openDialog(
        {
          title: "重定向连接",
          note: "重放时把连接重定向到另一个主机/端口",
          fields: [
            { key: "host", label: "目标主机", value: host },
            { key: "port", label: "端口", value: "443" },
          ],
          submitLabel: "添加规则",
        },
        async (vals) => {
          try {
            // Unified HDP 「重定向连接」 semantics: `tcp_redirect { addr }`.
            const addr = `${String(vals.host ?? "").trim()}:${Number(vals.port) || 443}`;
            await svcCall("rules_add", {
              rule: {
                name: `redirect-${addr}`,
                action: { type: "tcp_redirect", addr },
                condition,
              },
            });
            feedback.notify("ok", "已添加重定向规则");
          } catch (e) {
            feedback.notify("error", `添加规则失败: ${String(e)}`);
          }
        },
      );
      return true;
    }
    default:
      return false;
  }
}

async function handleSave(action: string, ctx: MenuCtx): Promise<boolean> {
  const { ev } = ctx;
  if (action !== "save-req" && action !== "save-res" && action !== "save-headers") return false;
  const stamp = ev.meta.timestamp_micros;
  let content: string;
  let filename: string;
  if (action === "save-headers") {
    const lines = (ev.type === "http" ? ev.detail?.request_headers ?? [] : []).map(
      ([k, v]) => `${k}: ${v}`,
    );
    const resp = (ev.type === "http" ? ev.detail?.response_headers ?? [] : []).map(
      ([k, v]) => `${k}: ${v}`,
    );
    content = [`--- 请求头部 ---`, ...lines, ``, `--- 响应头部 ---`, ...resp, ``].join("\r\n");
    filename = `flowlens-headers-${stamp}.txt`;
  } else {
    const side = action === "save-req" ? "request" : "response";
    content = ev.type === "http" ? bodyText(ev, side) : JSON.stringify(ev, null, 2);
    filename = `flowlens-${side}-${stamp}.txt`;
  }
  try {
    const saved = await saveContent(content, filename);
    feedback.notify("ok", `已保存到 ${saved}`);
  } catch (e) {
    feedback.notify("error", `保存失败: ${String(e)}`);
  }
  return true;
}

async function handleOther(action: string, ctx: MenuCtx): Promise<void> {
  const { ev, cells, host, payload: p } = ctx;
  switch (action) {
    case "bookmark":
      selection.toggleBookmark(ev);
      break;
    case "edit-send":
      if (ev.type !== "http" || !ev.tx) {
        feedback.notify("error", "该行不支持编辑并发送");
        break;
      }
      // Full request editor (method / URL / headers / body) -> real send.
      dialogs.editSend = { ev, scheme: schemeOf(ev) };
      break;
    case "only-capture": {
      // Push a backend interception whitelist (CaptureConfig) through
      // capture_start so the hijack layer only intercepts this app, and
      // register an only_capture rule so the panel/status bar reflect it.
      // The app label may carry an arch suffix ("chrome.exe x64") and an
      // optional ".exe" — strip both to get the lowercase .exe stem the
      // backend matches ("chrome"). Falls back to the raw process name.
      const raw = (p.value || ev.meta.process?.name || "").trim();
      const stem = raw
        .replace(/\s+x(86|64|arm64)$/i, "")
        .replace(/\.exe.*$/i, "")
        .toLowerCase();
      if (!stem || stem === "—") {
        feedback.notify("error", "该行没有可用的应用程序");
        break;
      }
      capture.whitelist = {
        ...capture.whitelist,
        process_whitelist: [stem],
        domain_whitelist: [],
        blacklist_mode: false,
        capture_all: false,
      };
      try {
        await svcCall("rules_add", {
          rule: {
            name: `仅捕获来自 ${stem} 的流量`,
            condition: { process: stem },
            action: { type: "only_capture" },
          },
        });
        // Hot-update the running engine (idempotent start when already
        // running). Whitelist keys mirror the backend serde struct.
        await svcCall("capture_start", { mode: "http_only", whitelist: capture.whitelistPayload() });
        capture.setState("capturing");
        store.reset();
        selection.clearBookmarks();
        selection.selected = undefined;
        await refreshRules();
        feedback.notify("ok", `仅捕获来自 ${stem} 的流量`);
      } catch (e) {
        feedback.notify("error", `设置仅捕获失败: ${String(e)}`);
      }
      break;
    }
    case "only-new":
      dialogs.openRuleDialog("onlycapture");
      break;
    case "bookmark-next":
      gotoNextBookmark(ev);
      break;
    case "bookmark-clear":
      selection.clearBookmarks();
      feedback.notify("ok", "已清除所有书签");
      break;
    case "h2-tree": {
      const sid = ev.meta.session_id;
      const rows = store.events.filter(
        (row) => row.type === "http" && (sid !== undefined ? row.meta.session_id === sid : row === ev),
      );
      const lines = rows.map((row) =>
        row.type === "http"
          ? `${row.method} ${row.path}  →  ${row.status ?? "-"}  (${row.protocol ?? "http1"}${
              row.stream_id !== undefined ? `, 流 ${row.stream_id}` : ""
            })`
          : "",
      );
      dialogs.treeView = {
        title: `连接树视图 · 会话 ${sid ?? "?"}`,
        lines: [
          `连接 #${sid ?? "?"}  域名: ${host || "-"}`,
          `IP: ${cells.ip}  协议: ${ev.type === "http" ? (ev.protocol ?? "http1") : "-"}`,
          "",
          ...lines,
        ],
      };
      break;
    }
    case "delete-selected":
      removeSelectedRow(ev);
      break;
    case "clear-all":
      clearAll();
      feedback.notify("ok", "已清空列表");
      break;
  }
}
