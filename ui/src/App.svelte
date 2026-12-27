<script lang="ts">
  import { tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import TrafficTable from "./lib/TrafficTable.svelte";
  import DetailPanel from "./lib/DetailPanel.svelte";
  import ContextMenu from "./lib/ContextMenu.svelte";
  import { createEventStore, type HttpEvent, type TrafficEvent } from "./lib/eventStore.svelte";
  import { makeSyntheticEvents } from "./lib/synthetic";
  import { runFpsProbe } from "./lib/fpsProbe";
  import { ROW_KINDS, filterEvents, type RowFilter, type RowKind } from "./lib/filter";
  import {
    COLUMNS,
    buildRowContext,
    deriveFacets,
    rowCells,
    sortEvents,
    summarize,
    type ColumnKey,
    type SortDir,
  } from "./lib/columns";
  import SidePanel from "./lib/SidePanel.svelte";
  import SideRail from "./lib/SideRail.svelte";
  import AuxPanes, { type PaneId } from "./lib/AuxPanes.svelte";
  import RuleDialogs from "./lib/RuleDialogs.svelte";
  import "./lib/theme.css";
  import { bodyText, rawHeaderText } from "./lib/hdp";
  import { sendRequest } from "./lib/request";
  import { toJson, toTsv, toXml, serializeSession, parseSession } from "./lib/export";
  import {
    bridgeStatus,
    harExport,
    harImport,
    onTrafficBatch,
    onEventsLagged,
    openProxySettings,
    probeConfig,
    probeReport,
    saveContent,
    svcCall,
    systemProxyStatus,
    type ProbeConfig,
    type SystemProxyStatus,
  } from "./lib/bridge";

  const store = createEventStore();
  let table: TrafficTable | undefined = $state();
  let mode = $state<"live" | "fps" | "stress" | "replay">("live");
  let status = $state("init");
  let busy = $state(false);

  // Top toolbar + row selection (HDP layout: toolbar / rail / table /
  // structure / bottom request|response detail / status bar).
  let query = $state("");
  let kind = $state(""); // "" = 所有类型
  // Low-level rows (raw packets, connections, closes, TLS handshakes) are
  // hidden by default so the table shows decrypted request/URL rows; tick
  // the checkbox (or pick a kind explicitly) to inspect them.
  let showRaw = $state(false);
  let selected = $state<TrafficEvent | undefined>();

  // Structured facets — HDP's dropdown filters; empty string = all.
  let app = $state("");
  let domain = $state("");
  let typeFilter = $state("");
  let statusFilter = $state("");
  let method = $state("");

  let autoScroll = $state(true);
  let panelOpen = $state(false);
  // 右侧"消息/事件"浮层：默认隐藏，点击左侧 rail 的"消息"按钮切换。
  let messagesPaneOpen = $state(false);

  // HDP theme + layout + active auxiliary pane (Task 1/2/4/7/8/9).
  let theme = $state<"light" | "dark">("light");
  let layout = $state<"bottom" | "right">("bottom");
  let activePane = $state<PaneId | null>(null);
  let ruleDialog = $state<
    "highlight" | "filter" | "mcp" | "autoresp" | "modheader" | "redirect" | null
  >(null);
  /** Live MCP bridge connection count (from `mcp_status`). */
  let mcpClients = $state(0);
  /** Detail-panel focus side, driven by Ctrl+1 / Ctrl+2. */
  let detailFocus = $state<"request" | "response">("request");
  let mcpStatus = $state("就绪，等待连接");
  // Real rule list exposed to the Filter/Highlight auxiliary panes.
  let rules = $state<{
    name: string;
    kind: string;
    hits: number;
    condition?: Record<string, unknown>;
  }[]>([]);
  /** Full backend rule objects (ids/enabled) for toggle + export. */
  let rulesRaw = $state<Record<string, unknown>[]>([]);
  let settingsMenuOpen = $state(false);

  // Column-header sorting (P6.1); null = capture order (probe-stable).
  let sortKey = $state<ColumnKey | null>(null);
  let sortDir = $state<SortDir | null>(null);

  // Local proxy fallback status (auto mode without administrator rights).
  interface ProxyInfo {
    listen: string;
    ca_pem_path: string;
    ca_status: string;
    ca_pem?: string;
    running?: boolean;
    transparent?: boolean;
    engine?: string;
  }
  let proxyInfo = $state<ProxyInfo | null>(null);
  let proxyNote = $state("");
  let systemProxy = $state<SystemProxyStatus | null>(null);
  // True when the local proxy is running but Windows traffic is not pointed
  // at it, which is the usual reason "apps are not captured".
  let proxyRoutingMissing = $derived.by(() => {
    if (proxyInfo?.engine !== "proxy" || !proxyInfo?.running) return false;
    if (!systemProxy) return false;
    const listen = proxyInfo.listen || "";
    if (!systemProxy.enabled) return true;
    return listen !== "" && !systemProxy.server.includes(listen);
  });

  // HDP right-click menu, dialogs and bookmarks.
  let menu = $state<{
    x: number;
    y: number;
    ev: TrafficEvent;
    col: ColumnKey | null;
  } | null>(null);
  let bookmarks = $state<TrafficEvent[]>([]);

  // Backend interception whitelist (CaptureConfig). The right-click
  // "仅捕获来自 X" pushes a process-only whitelist through capture_start;
  // an empty whitelist stays passive (all traffic passes, zero impact).
  // This is the backend hijack layer; the local filter/highlight rules in
  // onMenuAction remain the UI display layer and continue to coexist.
  interface WhitelistConfig {
    process_whitelist: string[];
    domain_whitelist: string[];
    blacklist_mode: boolean;
    /** When true, hijack HTTPS for all apps (proxy software is still exempt). */
    capture_all: boolean;
  }
  let whitelist = $state<WhitelistConfig>({
    process_whitelist: [],
    domain_whitelist: [],
    blacklist_mode: false,
    capture_all: true, // ← 新增：默认全局捕获
  });
  // Bottom status-bar summary of the active capture mode.
  let whitelistSummary = $derived.by(() => {
    if (whitelist.capture_all) {
      return "捕获: 全局(所有应用)";
    }
    const procs = whitelist.process_whitelist;
    if (procs.length === 0 && whitelist.domain_whitelist.length === 0) {
      return "捕获: 被动(全部放行)";
    }
    const parts: string[] = [];
    if (procs.length) parts.push(...procs);
    if (whitelist.domain_whitelist.length) parts.push(...whitelist.domain_whitelist);
    return `捕获: 仅 [${parts.join(", ")}]`;
  });

  let dialog = $state<{
    title: string;
    note?: string;
    fields: { key: string; label: string; value: string }[];
    submitLabel: string;
  } | null>(null);
  let dialogSubmit: ((vals: Record<string, string>) => void | Promise<void>) | null = null;
  let treeView = $state<{ title: string; lines: string[] } | null>(null);

  async function refreshProxy(): Promise<void> {
    try {
      const v = (await svcCall("proxy_status")) as Record<string, unknown>;
      proxyInfo = {
        listen: String(v.listen ?? ""),
        ca_pem_path: String(v.ca_pem_path ?? ""),
        ca_status: String(v.ca_status ?? "not_installed"),
        ca_pem: String(v.ca_pem ?? ""),
        running: Boolean(v.running),
        transparent: Boolean(v.transparent),
        engine: String(v.engine ?? ""),
      };
      // Proxy status stays in the drawer; the MCP line is refreshed from
      // the backend's real mcp_status (bridge process count) below.
    } catch {
      // Service unavailable: the drawer shows the fallback status.
    }
    try {
      systemProxy = await systemProxyStatus();
    } catch {
      systemProxy = null;
    }
  }

  /** Real MCP endpoint status: live bridge process count from the service. */
  async function refreshMcpStatus(): Promise<void> {
    try {
      const v = (await svcCall("mcp_status")) as Record<string, unknown>;
      mcpStatus = String(v.text ?? "就绪，等待连接");
      mcpClients = Number(v.clients ?? 0);
      mcpEnabled = v.enabled !== false;
    } catch {
      mcpStatus = "服务未运行";
      mcpClients = 0;
    }
  }

  async function installCa(): Promise<void> {
    try {
      const res = (await svcCall("ca_install", { scope: "user" })) as Record<string, unknown>;
      proxyNote = `CA 证书已安装（${String(res.status ?? "")}）`;
      status = proxyNote;
      await refreshProxy();
    } catch (e) {
      status = `CA 安装失败: ${String(e)}`;
    }
  }

  /** Refresh the rule list from the backend; used by Filter/Highlight panes. */
  async function refreshRules(): Promise<void> {
    try {
      const v = (await svcCall("rules_list")) as Record<string, unknown>;
      const raw = (v.rules as unknown[]) ?? [];
      rulesRaw = raw.map((r) => r as Record<string, unknown>);
      rules = rulesRaw.map((obj) => {
        return {
          name: String(obj.name ?? ""),
          kind: String((obj.action as Record<string, unknown>)?.type ?? ""),
          hits: Number(obj.hits ?? 0),
          condition: (obj.condition as Record<string, unknown>) ?? {},
        };
      });
    } catch {
      rules = [];
      rulesRaw = [];
    }
  }

  /** Pane checkbox in the highlight list: persist the enabled flag. */
  async function onToggleRule(name: string, enabled: boolean): Promise<void> {
    try {
      const target = rulesRaw.find((r) => String(r.name ?? "") === name);
      if (!target) return;
      target.enabled = enabled;
      await svcCall("rules_update", { rule: target });
      status = `${enabled ? "已启用" : "已禁用"}规则 ${name}`;
      await refreshRules();
    } catch (e) {
      status = `更新规则失败: ${String(e)}`;
    }
  }

  /** Pane 导出 button: dump this rule kind as a JSON file. */
  async function exportRules(kind: "filter" | "highlight"): Promise<void> {
    try {
      const picked = rulesRaw.filter(
        (r) => String((r.action as Record<string, unknown> | undefined)?.type ?? "") === kind,
      );
      const path = await saveContent(
        JSON.stringify(picked, null, 2),
        `flowlens-${kind}-rules.json`,
      );
      status = `已导出 ${picked.length} 条${kind === "filter" ? "过滤" : "高亮"}规则 -> ${path}`;
    } catch (e) {
      status = `导出规则失败: ${String(e)}`;
    }
  }

  /* ================= export / import / session ================= */
  type ExportFmt = "excel" | "json" | "xml" | "tsv";

  /** Export the whole table (HDP 导出为 Excel/JSON/XML/TSV; Ctrl+E = Excel). */
  async function exportTable(fmt: ExportFmt): Promise<void> {
    const evs = store.events;
    busy = true;
    try {
      let path: string;
      if (fmt === "excel") {
        const grid: string[][] = [
          COLUMNS.map((c) => c.label),
          ...evs.map((ev) => {
            const cells = rowCells(ev, buildRowContext(evs));
            return COLUMNS.map((c) => String(cells[c.key] ?? ""));
          }),
        ];
        path = await invoke<string>("export_xlsx", {
          rowsJson: JSON.stringify(grid),
          path: "",
        });
      } else {
        const text =
          fmt === "tsv" ? toTsv(evs) : fmt === "json" ? toJson(evs) : toXml(evs);
        path = await saveContent(text, `flowlens-export.${fmt === "tsv" ? "tsv" : fmt}`);
      }
      status = `已导出 ${evs.length} 行 -> ${path}`;
    } catch (e) {
      status = `导出失败: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  /** 会话保存：current rows as a versioned JSON session file. */
  async function saveSession(): Promise<void> {
    try {
      const path = await saveContent(
        serializeSession(store.events),
        "flowlens-session.json",
      );
      status = `会话已保存（${store.events.length} 行）-> ${path}`;
    } catch (e) {
      status = `保存会话失败: ${String(e)}`;
    }
  }

  /** Generic path prompt (no file-picker plugin: type or paste a path). */
  function promptPath(
    title: string,
    label: string,
    submit: (path: string) => Promise<void> | void,
  ): void {
    openDialog(
      { title, fields: [{ key: "path", label, value: "" }], submitLabel: "确定" },
      (vals) => {
        const p = String(vals.path ?? "").trim();
        if (p) void submit(p);
      },
    );
  }

  /** 会话打开：parse + validate, then ingest every row. */
  function openSession(): void {
    promptPath("打开会话", "会话文件路径", async (path) => {
      try {
        const text = await invoke<string>("read_file", { path });
        const rows = parseSession(text);
        for (const row of rows) store.ingest(row);
        store.flush();
        status = `已打开会话：${rows.length} 行`;
      } catch (e) {
        status = `打开会话失败: ${String(e)}`;
      }
    });
  }

  /** SAZ（Fiddler 存档）与 Fiddler 导入是同一格式。 */
  function importSaz(): void {
    promptPath("从 SAZ / Fiddler 导入", "SAZ 文件路径", async (path) => {
      try {
        const rows = JSON.parse(await invoke<string>("import_saz", { path })) as TrafficEvent[];
        for (const row of rows) store.ingest(row);
        store.flush();
        status = `已导入 ${rows.length} 行`;
      } catch (e) {
        status = `导入失败: ${String(e)}`;
      }
    });
  }

  /* ================= settings menu ================= */
  const PANE_MENU: [PaneId, string][] = [
    ["structure", "结构"], ["summary", "摘要"], ["timeline", "时间线"],
    ["messages", "消息/事件"], ["replay", "提交器"], ["transform", "转换"],
    ["filter", "筛选"], ["highlight", "高亮"],
    ["stats-domain", "按域名统计"], ["stats-content", "按内容类型统计"],
    ["stats-duration", "按耗时统计"], ["stats-size", "按大小统计"],
  ];

  let mcpEnabled = $state(true);

  async function toggleMcpEnabled(): Promise<void> {
    try {
      const v = (await svcCall("mcp_set_enabled", { enabled: !mcpEnabled })) as {
        enabled: boolean;
      };
      mcpEnabled = v.enabled;
      status = `MCP 已${mcpEnabled ? "启用" : "禁用"}`;
      await refreshMcpStatus();
    } catch (e) {
      status = `MCP 开关失败: ${String(e)}`;
    }
  }

  async function exportSettings(): Promise<void> {
    try {
      const cfg = JSON.stringify({ theme, layout, autoScroll, showRaw }, null, 2);
      const path = await saveContent(cfg, "flowlens-settings.json");
      status = `设置已导出 -> ${path}`;
    } catch (e) {
      status = `导出设置失败: ${String(e)}`;
    }
  }

  function importSettings(): void {
    promptPath("导入设置", "设置文件路径", async (path) => {
      try {
        const cfg = JSON.parse(await invoke<string>("read_file", { path })) as Record<string, unknown>;
        if (cfg.theme === "light" || cfg.theme === "dark") theme = cfg.theme;
        if (cfg.layout === "bottom" || cfg.layout === "right") layout = cfg.layout;
        if (typeof cfg.autoScroll === "boolean") autoScroll = cfg.autoScroll;
        if (typeof cfg.showRaw === "boolean") showRaw = cfg.showRaw;
        status = "设置已导入";
      } catch (e) {
        status = `导入设置失败: ${String(e)}`;
      }
    });
  }

  /** 重置设置：back to shipped defaults (theme/layout/scroll). */
  function resetSettings(): void {
    theme = "light";
    layout = "bottom";
    autoScroll = true;
    showRaw = false;
    status = "设置已重置为默认值";
  }

  /** 重置界面：close panes/focus/filters without touching settings. */
  function resetUi(): void {
    activePane = null;
    messagesPaneOpen = false;
    detailFocus = "request";
    selected = undefined;
    query = "";
    kind = "";
    autoScroll = true;
    status = "界面已重置";
  }

  function showAbout(): void {
    openDialog(
      {
        title: "关于",
        note: "FlowLens — 本地 HTTP 调试与流量捕获工具\n对标 HTTP Debugger Pro 的界面与功能规格。",
        fields: [],
        submitLabel: "关闭",
      },
      () => {},
    );
  }

  // Load rules once on mount; the MCP line follows the real endpoint state.
  $effect(() => {
    void refreshRules();
    void refreshMcpStatus();
  });

  // The MCP dialog shows live status: re-poll each time it opens.
  $effect(() => {
    if (ruleDialog === "mcp") void refreshMcpStatus();
  });

  function openDialog(
    cfg: {
      title: string;
      note?: string;
      fields: { key: string; label: string; value: string }[];
      submitLabel: string;
    },
    submit: (vals: Record<string, string>) => void | Promise<void>,
  ): void {
    dialog = cfg;
    dialogSubmit = submit;
  }

  /**
   * netfilter2.sys（HDP 的内核驱动，**不随 FlowLens 分发**）路径配置：
   * 用户填写本机已有副本的完整路径，保存后由 FlowLensSvc 注册并加载
   * `FlowLensNf` 驱动服务。保存无副作用，部署在下次开始捕获时执行。
   */
  async function openNfDriverDialog(): Promise<void> {
    let st: { path?: string | null; service_installed?: boolean; service_running?: boolean } = {};
    try {
      st = (await svcCall("nf_driver_status", {})) as typeof st;
    } catch {
      /* 后端未起也允许先配置路径 */
    }
    const state = st.service_running
      ? "服务运行中"
      : st.service_installed
        ? "服务已安装（未运行）"
        : "服务未安装";
    openDialog(
      {
        title: "netfilter2.sys 驱动路径",
        note:
          `netfilter2.sys 是 HTTP Debugger Pro 的驱动文件，不随 FlowLens 分发（版权）。` +
          `请填写本机已有该文件的完整路径（如 C:\\Program Files (x86)\\HTTPDebuggerPro\\drv2\\x64\\netfilter2.sys），` +
          `保存后由 FlowLens 注册并加载；留空则停用。当前状态：${state}。保存后需重新开始捕获生效。`,
        fields: [{ key: "path", label: "驱动文件路径", value: st.path ?? "" }],
        submitLabel: "保存",
      },
      async (vals) => {
        try {
          const v = (await svcCall("nf_driver_set_path", { path: vals.path ?? "" })) as {
            path?: string | null;
          };
          status = v.path ? `netfilter 驱动路径已保存: ${v.path}` : "netfilter 驱动路径已清除";
        } catch (e) {
          status = `保存失败: ${String(e)}`;
        }
      },
    );
  }

  async function submitDialog(): Promise<void> {
    const current = dialog;
    const submit = dialogSubmit;
    if (!current || !submit) return;
    const vals: Record<string, string> = {};
    for (const f of current.fields) vals[f.key] = f.value;
    dialog = null;
    dialogSubmit = null;
    await submit(vals);
  }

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
  function conditionFrom(kind: string, value: string): Record<string, unknown> {
    switch (kind) {
      case "app":
        return { process: value };
      case "method":
        return { method: value };
      case "url_prefix":
        return { path_contains: value };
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

  // SideRail dispatch (HDP left toolbar). Toggles the active auxiliary pane;
  // "settings" / "system" / "tray" / "gauge" open dialogs or menus instead.
  function onRailPick(id: string): void {
    switch (id) {
      case "composer":
      case "convert":
      case "structure":
      case "summary":
      case "timeline":
      case "filter":
      case "highlight":
        activePane = activePane === id ? null : (id as PaneId);
        break;
      case "messages":
        // 消息/事件面板：独立浮层，不与 activePane 联动。
        messagesPaneOpen = !messagesPaneOpen;
        break;
      case "settings":
        settingsMenuOpen = !settingsMenuOpen;
        break;
      case "back":
        activePane = null;
        settingsMenuOpen = false;
        break;
      case "system":
        // System menu: the settings menu carries the window/exit entries.
        settingsMenuOpen = !settingsMenuOpen;
        break;
      case "tray":
        // Tray behavior mirrors the settings menu (no separate tray yet).
        settingsMenuOpen = !settingsMenuOpen;
        break;
      case "gauge":
        // Statistics dashboard: first stats pane (HDP gauge dropdown).
        activePane = activePane === "stats-domain" ? null : "stats-domain";
        break;
      case "autoresp":
        // Auto-responder rule builder (HDP 新建自定义规则 for auto responses).
        ruleDialog = "autoresp";
        break;
      default:
        activePane = null;
    }
  }

  async function copyText(text: string, label: string): Promise<void> {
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
    status = `已复制${label}`;
  }

  function eventUrl(ev: TrafficEvent): string {
    return rowCells(ev, rowCtx).url;
  }

  function curlOf(ev: TrafficEvent): string {
    if (ev.type !== "http") return "";
    const lines = [`curl -X ${ev.method} '${eventUrl(ev)}'`];
    for (const [k, v] of ev.detail?.request_headers ?? []) {
      if (k.toLowerCase() === "content-length") continue;
      lines.push(`  -H '${k}: ${v.replace(/'/g, "'\\''")}'`);
    }
    const body = bodyText(ev, "request");
    if (body) {
      lines.push(`  --data-raw '${body.replace(/'/g, "'\\''")}'`);
    }
    return lines.join(" \\\n");
  }

  function removeSelectedRow(ev: TrafficEvent): void {
    undoStack.push([ev]);
    const count = store.removeWhere((row) => row === ev);
    if (selected === ev) selected = undefined;
    status = `已删除 ${count} 行（Ctrl+Y 可重做）`;
  }

  function onKeydown(event: KeyboardEvent): void {
    if (event.key === "Escape") {
      if (menu) menu = null;
      if (dialog) {
        dialog = null;
        dialogSubmit = null;
      }
      if (treeView) treeView = null;
      return;
    }
    if (dialog || treeView || menu) return;
    const tag = (event.target as HTMLElement | null)?.tagName ?? "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    // HDP shortcut map: F2/F4/F5/F6, Shift+2..7 pane jumps, Ctrl+1/2 focus,
    // Ctrl+E export, Ctrl+Y redo, Ctrl+L clear, Del remove.
    const k = event.key;
    if (k === "F2") {
      event.preventDefault();
      if (event.ctrlKey) {
        activePane = "filter";
        status = "已打开规则列表（编辑规则）";
      } else {
        ruleDialog = "filter";
      }
      return;
    }
    if (k === "F4") {
      event.preventDefault();
      activePane = activePane === "filter" ? null : "filter";
      return;
    }
    if (k === "F5") {
      // Refresh: rules, MCP line and proxy drawer all re-poll the backend.
      event.preventDefault();
      void refreshRules();
      void refreshMcpStatus();
      void refreshProxy();
      status = "已刷新";
      return;
    }
    if (k === "F6") {
      event.preventDefault();
      activePane = activePane === "highlight" ? null : "highlight";
      return;
    }
    if (event.shiftKey && event.code === "Digit2") {
      event.preventDefault();
      activePane = activePane === "structure" ? null : "structure";
      return;
    }
    if (event.shiftKey && event.code === "Digit3") {
      event.preventDefault();
      activePane = activePane === "summary" ? null : "summary";
      return;
    }
    if (event.shiftKey && event.code === "Digit4") {
      event.preventDefault();
      activePane = activePane === "timeline" ? null : "timeline";
      return;
    }
    if (event.shiftKey && event.code === "Digit5") {
      event.preventDefault();
      messagesPaneOpen = !messagesPaneOpen;
      return;
    }
    if (event.shiftKey && event.code === "Digit7") {
      event.preventDefault();
      activePane = activePane === "composer" ? null : "composer";
      return;
    }
    if (event.ctrlKey && (event.code === "Digit1" || event.code === "Digit2")) {
      event.preventDefault();
      detailFocus = event.code === "Digit1" ? "request" : "response";
      return;
    }
    if (event.ctrlKey && k.toLowerCase() === "y") {
      event.preventDefault();
      undoLastRemove();
      return;
    }
    if (event.ctrlKey && k.toLowerCase() === "e") {
      // HDP Ctrl+E: export the table as Excel.
      event.preventDefault();
      void exportTable("excel");
      return;
    }
    if (event.key === "Delete" && selected) {
      event.preventDefault();
      removeSelectedRow(selected);
    } else if (event.ctrlKey && event.key.toLowerCase() === "l") {
      event.preventDefault();
      clearAll();
      status = "已清空列表";
    }
  }

  async function onMenuAction(action: string, payload?: Record<string, string>): Promise<void> {
    const m = menu;
    menu = null;
    if (!m) return;
    const ev = m.ev;
    const cells = rowCells(ev, rowCtx);
    const host = ev.type === "http" ? (ev.host ?? "") : ev.type === "tls" ? (ev.sni ?? "") : "";
    const path = ev.type === "http" ? ev.path : "";
    const condition = ev.type === "http" ? { host: ev.host, path_contains: ev.path } : {};
    // Dynamic leaf payloads from cascading submenus (过滤掉/高亮/仅捕获).
    const p = payload ?? {};
    switch (action) {
      case "copy-cell": {
        const col = m.col;
        const text = col
          ? col === "idx"
            ? String(store.events.indexOf(ev) + 1)
            : cells[col]
          : cells.url;
        await copyText(text, "单元格");
        break;
      }
      case "copy-url":
        await copyText(cells.url, " URL");
        break;
      case "copy-resp":
        await copyText(
          ev.type === "http" ? bodyText(ev, "response") : JSON.stringify(ev, null, 2),
          "响应内容",
        );
        break;
      case "copy-req":
        await copyText(
          ev.type === "http" ? bodyText(ev, "request") : JSON.stringify(ev, null, 2),
          "请求内容",
        );
        break;
      case "copy-headers": {
        const text =
          ev.type === "http"
            ? [rawHeaderText(ev, "request"), "", rawHeaderText(ev, "response")].join("\n")
            : "";
        await copyText(text, "头部");
        break;
      }
      case "copy-row":
        await copyText(
          COLUMNS.map((c) =>
            c.key === "idx" ? String(store.events.indexOf(ev) + 1) : cells[c.key],
          ).join("\t"),
          "行",
        );
        break;
      case "copy-curl":
        await copyText(curlOf(ev), " cURL");
        break;
      case "bookmark": {
        const exists = bookmarks.includes(ev);
        bookmarks = exists ? bookmarks.filter((b) => b !== ev) : [...bookmarks, ev];
        status = exists ? "已移除书签" : "已添加书签";
        break;
      }
      case "edit-send": {
        if (ev.type !== "http" || !ev.tx) {
          status = "该行不支持编辑并发送";
          break;
        }
        const id = `${ev.tx.connection_id}-${ev.meta.timestamp_micros}`;
        openDialog(
          {
            title: "编辑并发送",
            note: "修改请求体后通过重放发送（请求头修改请使用“修改头部”规则）",
            fields: [{ key: "body", label: "请求体", value: bodyText(ev, "request") }],
            submitLabel: "发送",
          },
          async (vals) => {
            try {
              const res = (await svcCall("replay_start", {
                ids: [id],
                delay_ms: 0,
                edits: { set: [], remove: [], body: vals.body ? vals.body : null },
              })) as { accepted?: number };
              status = `已提交重放（${res?.accepted ?? 0}）`;
            } catch (e) {
              status = `重放失败: ${String(e)}`;
            }
          },
        );
        break;
      }
      case "only-capture": {
        // Push a backend interception whitelist (CaptureConfig) through
        // capture_start so the hijack layer only intercepts this app. The
        // app label may carry an arch suffix ("chrome.exe x64") and an
        // optional ".exe" — strip both to get the lowercase .exe stem the
        // backend matches ("chrome"). Falls back to the raw process name.
        const raw = (p.value || ev.meta.process?.name || "").trim();
        const stem = raw
          .replace(/\s+x(86|64|arm64)$/i, "")
          .replace(/\.exe.*$/i, "")
          .toLowerCase();
        if (!stem || stem === "—") {
          status = "该行没有可用的应用程序";
          break;
        }
        whitelist = {
          process_whitelist: [stem],
          domain_whitelist: [],
          blacklist_mode: false,
          capture_all: false,
        };
        try {
          // Hot-update the running engine (idempotent start when already
          // running). Whitelist keys mirror the backend serde struct.
          await svcCall("capture_start", { mode: "http_only", whitelist });
          store.reset();
          selected = undefined;
          status = `仅捕获来自 ${stem} 的流量`;
        } catch (e) {
          status = `设置仅捕获失败: ${String(e)}`;
        }
        break;
      }
      case "only-new": {
        // Open the highlight dialog as a stand-in for the "new only-capture
        // rule" builder (HDP-equivalent; real rule editor is a future task).
        ruleDialog = "filter";
        break;
      }
      // ---- cascading dynamic leaves (HDP builds concrete conditions) ----
      case "bookmark-next": {
        const idx = bookmarks.indexOf(ev);
        const next = bookmarks[idx + 1] ?? bookmarks[0];
        if (next) {
          selected = next;
          status = "已跳转到下一个书签";
        }
        break;
      }
      case "bookmark-clear": {
        bookmarks = [];
        status = "已清除所有书签";
        break;
      }
      case "fo-app":
      case "fo-url":
      case "fo-method":
      case "fo-ip": {
        // 过滤掉 leaves: apply the concrete filter locally + register rule.
        const kind = p.kind ?? "app";
        const value = p.value ?? "";
        try {
          await svcCall("rules_add", {
            rule: { name: `filter-${kind}`, action: { type: "filter" }, condition: conditionFrom(kind, value) },
          });
          // Local immediate filter: remove matching rows.
          if (kind === "app") {
            store.removeWhere((row) => row.meta.process?.name === value || rowCells(row, rowCtx).app === value);
          } else if (kind === "url_prefix") {
            store.removeWhere((row) => row.type === "http" && (row.path ?? "").startsWith(value));
          } else if (kind === "method") {
            store.removeWhere((row) => row.type === "http" && row.method === value);
          } else if (kind === "ip") {
            // Same rule the engine runs: peer address, port stripped.
            const strip = (a: string): string => a.replace(/^\[|\]$/g, "").replace(/:\d+$/, "");
            const want = strip(value).toLowerCase();
            store.removeWhere((row) => row.type === "http" && strip(row.tx?.ip_addr ?? "").toLowerCase() === want);
          }
          status = `已过滤 ${kind}=${value}`;
        } catch (e) {
          status = `过滤失败: ${String(e)}`;
        }
        break;
      }
      case "fo-new":
        // Open the real filter-rule builder (HDP: 新建自定义规则).
        ruleDialog = "filter";
        break;
      case "fo-view":
        // Open the rule list pane (HDP: 查看所有规则).
        activePane = "filter";
        break;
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
            rule: { name: `highlight-${kind}`, action: { type: "highlight", color }, condition: conditionFrom(kind, value) },
          });
          ev.meta.highlight = color;
          status = `已高亮 ${kind}=${value}`;
        } catch (e) {
          status = `高亮失败: ${String(e)}`;
        }
        break;
      }
      case "hl-new":
        ruleDialog = "highlight";
        break;
      case "hl-view":
        activePane = "highlight";
        break;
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
          status = `已添加自动响应 ${statusCode}`;
        } catch (e) {
          status = `添加自动响应失败: ${String(e)}`;
        }
        break;
      }
      case "ar-new":
        ruleDialog = "autoresp";
        break;
      case "ar-view":
        activePane = "filter";
        break;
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
          status = "已添加修改头部规则";
        } catch (e) {
          status = `添加规则失败: ${String(e)}`;
        }
        break;
      }
      case "mh-new":
        ruleDialog = "modheader";
        break;
      case "mh-view":
        activePane = "filter";
        break;
      case "rd-8080":
      case "rd-44301": {
        const target = p.target ?? "127.0.0.1:8080";
        try {
          await svcCall("rules_add", {
            // Backend lane is `tcp_redirect { addr }` (`ip:port`).
            rule: { name: `redirect-${target}`, action: { type: "tcp_redirect", addr: target }, condition },
          });
          status = `已重定向到 ${target}`;
        } catch (e) {
          status = `重定向失败: ${String(e)}`;
        }
        break;
      }
      case "rd-new":
        ruleDialog = "redirect";
        break;
      case "rd-view":
        activePane = "filter";
        break;
      case "filter-out": {
        try {
          await svcCall("rules_add", {
            rule: { name: "filter-out", action: { type: "filter" }, condition },
          });
          if (ev.type === "http") {
            store.removeWhere(
              (row) => row.type === "http" && row.host === host && row.path === path,
            );
          } else {
            store.removeWhere((row) => row === ev);
          }
          status = "已添加过滤规则";
        } catch (e) {
          status = `过滤失败: ${String(e)}`;
        }
        break;
      }
      case "highlight": {
        const color = "#ffe58f";
        try {
          await svcCall("rules_add", {
            rule: { name: "highlight", action: { type: "highlight", color }, condition },
          });
          ev.meta.highlight = color;
          status = "已高亮并添加规则";
        } catch (e) {
          status = `高亮失败: ${String(e)}`;
        }
        break;
      }
      case "auto-respond": {
        openDialog(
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
              status = "已添加自动响应规则";
            } catch (e) {
              status = `添加规则失败: ${String(e)}`;
            }
          },
        );
        break;
      }
      case "modify-headers": {
        openDialog(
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
              status = "已添加修改头部规则";
            } catch (e) {
              status = `添加规则失败: ${String(e)}`;
            }
          },
        );
        break;
      }
      case "redirect": {
        openDialog(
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
              await svcCall("rules_add", {
                rule: {
                  name: "redirect",
                  action: {
                    type: "host_redirect",
                    host: vals.host,
                    port: Number(vals.port) || 443,
                  },
                  condition,
                },
              });
              status = "已添加重定向规则";
            } catch (e) {
              status = `添加规则失败: ${String(e)}`;
            }
          },
        );
        break;
      }
      case "save-req":
      case "save-res":
      case "save-headers": {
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
          content = [
            `--- 请求头部 ---`,
            ...lines,
            ``,
            `--- 响应头部 ---`,
            ...resp,
            ``,
          ].join("\r\n");
          filename = `flowlens-headers-${stamp}.txt`;
        } else {
          const side = action === "save-req" ? "request" : "response";
          content =
            ev.type === "http"
              ? bodyText(ev, side)
              : JSON.stringify(ev, null, 2);
          filename = `flowlens-${side}-${stamp}.txt`;
        }
        try {
          const saved = await saveContent(content, filename);
          status = `已保存到 ${saved}`;
        } catch (e) {
          status = `保存失败: ${String(e)}`;
        }
        break;
      }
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
        treeView = {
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
        status = "已清空列表";
        break;
    }
  }

  const KIND_LABEL: Record<RowKind, string> = {
    packet: "数据包",
    connection: "连接",
    http: "HTTP",
    closed: "关闭",
    tls: "TLS",
    ws: "WebSocket",
    sse: "SSE",
  };

  const LOW_LEVEL_KINDS: readonly RowKind[] = ["packet", "connection", "closed", "tls"];
  let rowFilter = $derived<RowFilter>({
    kinds:
      kind !== ""
        ? [kind as RowKind]
        : showRaw
          ? null
          : ROW_KINDS.filter((k) => !LOW_LEVEL_KINDS.includes(k)),
    query,
    app,
    domain,
    type: typeFilter,
    status: statusFilter,
    method,
  });
  let filtered = $derived(filterEvents(store.events, rowFilter));

  // Latest failed/undecrypted HTTPS row → HDP's top warning banner.
  let lastUndecrypted = $derived.by(() => {
    for (let i = store.events.length - 1; i >= 0; i--) {
      const ev = store.events[i];
      if (ev.type !== "http") continue;
      const hdp = ev.detail?.hdp;
      if (hdp?.is_error) {
        return {
          app: ev.meta.process?.name || hdp.application || "应用",
          host: ev.host || hdp.server_name || "服务器",
        };
      }
    }
    return null;
  });
  function howToFix() {
    panelOpen = true;
    proxyNote =
      "HTTPS 未能解密：请确认 FlowLens CA 证书已安装并受信任，然后重试该请求。若目标站点启用了证书固定（pinning），该应用可能拒绝 MITM 证书。";
    if (proxyInfo?.ca_status === "not_installed") void installCa();
  }
  // Precomputed lookups for the 14-column table (P6.1) and the facets.
  let rowCtx = $derived(buildRowContext(store.events));
  let facets = $derived(deriveFacets(store.events));
  let sorted = $derived(sortEvents(filtered, sortKey, sortDir, rowCtx));

  // Bottom status bar summary (HDP): "N 个请求 X.XXX KB, Y.Y ms" using the
  // summed hdp content_size (fallback body bytes) and durations.
  let summary = $derived.by(() => {
    const s = summarize(store.events);
    return {
      requests: s.requests,
      kb: (s.bytes / 1024).toFixed(3),
      // HDP status bar shows elapsed SECONDS, not milliseconds.
      seconds: (s.micros / 1e6).toFixed(1),
    };
  });

  let running = $derived(status === "capturing");
  /** Capture health for the drawer's status field (historically misnamed mcpOn). */
  let captureOk = $derived(
    status === "connected" ||
      status === "capturing" ||
      status.startsWith("start failed") ||
      status.startsWith("stop failed"),
  );
  let selectedScheme = $derived<"http" | "https">(
    selected?.type === "http" &&
      selected.host !== undefined &&
      rowCtx.tlsHosts.has(selected.host.toLowerCase())
      ? "https"
      : "http",
  );

  // Every status transition is mirrored on the shell stdout: probe runs are
  // automated, so "it just stopped" must be observable from the outside.
  $effect(() => {
    void invoke("frontend_log", { message: `status: ${status}` }).catch(() => {});
  });

  // 自动滚动: follow the tail while rows arrive (probe runs keep it off
  // because they drive the scroll position themselves).
  $effect(() => {
    if (!autoScroll || mode !== "live") return;
    const count = sorted.length;
    void count;
    if (table) table.scrollTo(table.maxScroll());
  });

  /** Column-header click: asc -> desc -> back to capture order. */
  function toggleSort(key: ColumnKey): void {
    if (sortKey !== key) {
      sortKey = key;
      sortDir = "asc";
    } else if (sortDir === "asc") {
      sortDir = "desc";
    } else {
      sortKey = null;
      sortDir = null;
    }
  }

  function ingestSynthetic(count: number): void {
    selected = undefined;
    const batch = makeSyntheticEvents(count);
    // Ingest in chunks so the store's pending cap is exercised like live data.
    underChunks(batch, 1000, (chunk) => {
      for (const ev of chunk) store.ingest(ev);
      store.flush();
    });
  }

  function underChunks<T>(items: T[], size: number, fn: (chunk: T[]) => void): void {
    for (let i = 0; i < items.length; i += size) fn(items.slice(i, i + size));
  }

  async function runFps(cfg: ProbeConfig): Promise<void> {
    mode = "fps";
    status = `fps: rendering ${cfg.rows} rows`;
    ingestSynthetic(cfg.rows);
    await tick();
    if (!table) throw new Error("table not mounted");
    const report = await runFpsProbe(
      { scrollTo: (y) => table!.scrollTo(y), maxScroll: () => table!.maxScroll() },
      { durationMs: cfg.durationMs, speedPxPerFrame: cfg.speedPxPerFrame },
    );
    const full = { mode: "fps", rows: cfg.rows, ...report };
    status = `fps: P5=${report.fpsP5} P50=${report.fpsP50} (${report.frames} frames)`;
    await probeReport(full);
  }

  async function runStress(cfg: ProbeConfig): Promise<void> {
    mode = "stress";
    status = "stress: waiting for bridge";
    const deadline = Date.now() + 10_000;
    while (!(await bridgeStatus()).subscribed) {
      if (Date.now() > deadline) throw new Error("bridge never subscribed");
      await new Promise((r) => setTimeout(r, 100));
    }

    let received = 0;
    let laggedSkipped = 0;
    const unlistenBatch = await onTrafficBatch((events) => {
      received += events.length;
    });
    const unlistenLag = await onEventsLagged((skipped) => {
      laggedSkipped += skipped;
    });

    // 10k deterministic packets replayed by the mock engine: the whole
    // svc -> pipe -> shell -> webview path is under test.
    const line =
      '{"direction":"outbound","hex":"4500003c000000004006b1bd0a0000010a00000201bb0050"}';
    const script = new Array(cfg.events).fill(line).join("\n");

    status = `stress: sending ${cfg.events} events`;
    const startedAt = performance.now();
    await svcCall("capture_start", { mode: "all_ip", script });

    while (received < cfg.events && performance.now() - startedAt < 30_000) {
      await new Promise((r) => setTimeout(r, 50));
    }
    const elapsedMs = Math.round(performance.now() - startedAt);
    const serviceStats = await svcCall("get_stats");
    unlistenBatch();
    unlistenLag();

    const report = {
      mode: "stress",
      expected: cfg.events,
      received,
      laggedSkipped,
      dropped: cfg.events - received,
      elapsedMs,
      eventsPerSecond: Math.round((received / elapsedMs) * 1000),
      serviceStats,
      ts: new Date().toISOString(),
    };
    status = `stress: received ${received}/${cfg.events} in ${elapsedMs}ms`;
    await probeReport(report);
  }

  /**
   * W5 replay probe (m2-smoke channel 2): run the mock HTTP conversation
   * through svc -> pipe -> shell -> webview and report what actually
   * landed in the table, so the script can assert rows end-to-end.
   */
  async function runReplay(cfg: ProbeConfig): Promise<void> {
    mode = "replay";
    status = "replay: waiting for bridge";
    const deadline = Date.now() + 10_000;
    while (!(await bridgeStatus()).subscribed) {
      if (Date.now() > deadline) throw new Error("bridge never subscribed");
      await new Promise((r) => setTimeout(r, 100));
    }

    store.reset();
    selected = undefined;
    const unlisten = await onTrafficBatch((events) => {
      for (const ev of events) store.ingest(ev);
    });

    status = "replay: capturing";
    const params: Record<string, unknown> = { mode: "http_only" };
    // A non-empty script replays through the mock engine; without one the
    // capture runs against the real engine (m2-real leg).
    if (cfg.script) params.script = cfg.script;
    await svcCall("capture_start", params);

    const counts = () => {
      let http = 0;
      let conn = 0;
      let closed = 0;
      let detail = 0;
      for (const ev of store.events) {
        if (ev.type === "http") {
          http += 1;
          if (ev.detail) detail += 1;
        } else if (ev.type === "connection") conn += 1;
        else if (ev.type === "closed") closed += 1;
      }
      return { http, conn, closed, detail };
    };

    // Wait for the whole conversation: connection open, http transaction,
    // close. The mock engine finishes the script and stops the capture.
    const started = performance.now();
    let c = counts();
    while ((c.http < 1 || c.conn < 1 || c.closed < 1) && performance.now() - started < 15_000) {
      await new Promise((r) => setTimeout(r, 100));
      c = counts();
    }
    unlisten();

    const httpRows = store.events.filter((e): e is HttpEvent => e.type === "http");
    // Column model cells for the first http row: the smoke asserts the
    // HDP-style 14 columns actually render decoded values (P6.1/P6.6).
    const firstHttp = httpRows[0];
    const httpCells = firstHttp ? rowCells(firstHttp, rowCtx) : null;
    const report = {
      mode: "replay",
      storeRows: store.events.length,
      connectionRows: c.conn,
      httpRows: c.http,
      closedRows: c.closed,
      detailRows: c.detail,
      httpHostOk: httpRows.some((h) => h.host === "smoke.test"),
      httpMethodOk: httpRows.some((h) => h.method === "GET" && h.path === "/smoke"),
      httpStatusOk: httpRows.some((h) => h.status === 200),
      httpHosts: httpRows.map((h) => h.host ?? ""),
      columnCount: table?.columnCount() ?? 0,
      httpCells,
      httpDetailHeaders: firstHttp?.detail?.request_headers.length ?? 0,
      renderedRows: table?.renderedCount() ?? 0,
      elapsedMs: Math.round(performance.now() - started),
      ts: new Date().toISOString(),
    };
    status = `replay: ${report.storeRows} rows, http=${report.httpRows}, rendered=${report.renderedRows}`;
    await probeReport(report);
  }

  async function runLive(): Promise<void> {
    mode = "live";
    try {
      await onTrafficBatch((events) => {
        for (const ev of events) store.ingest(ev);
      });
      const info = (await svcCall("ping")) as Record<string, unknown>;
      status = info?.pong === true ? "connected" : "ping failed";
      await refreshProxy();
      // 打开即自动开始抓包（HDP 默认行为）；若服务端已在抓包，
      // startCapture 内部会把 "already running" 视作正常状态。
      if (info?.pong === true) await startCapture();
    } catch (e) {
      status = `service unavailable: ${String(e)}`;
    }
  }

  async function startCapture(): Promise<void> {
    busy = true;
    try {
      store.reset();
      selected = undefined;
      // A normal (toolbar) start clears any earlier right-click whitelist so
      // the backend returns to passive "capture everything" mode.
      whitelist = { process_whitelist: [], domain_whitelist: [], blacklist_mode: false, capture_all: true };
      const res = (await svcCall("capture_start", { mode: "http_only", whitelist })) as Record<
        string,
        unknown
      >;
      status = "capturing";
      if (res?.engine === "proxy") {
        const proxy = (res.proxy ?? {}) as Record<string, unknown>;
        const listen = String(proxy.listen ?? res.listen ?? "127.0.0.1:18080");
        proxyNote = `已启动本地代理 ${listen}。请把系统代理指向该地址，并安装 CA 证书以解密 HTTPS。`;
        await refreshProxy();
        proxyInfo = { ...(proxyInfo ?? { listen, ca_pem_path: "", ca_status: "not_installed" }), listen };
      } else {
        proxyNote = "";
        await refreshProxy();
      }
    } catch (e) {
      const message = String(e);
      // The service may already be capturing (for example from a previous
      // session); treat that as running instead of surfacing a false error.
      if (message.includes("already running")) {
        status = "capturing";
        await refreshProxy();
      } else {
        status = `start failed: ${message}`;
      }
    } finally {
      busy = false;
    }
  }

  async function stopCapture(): Promise<void> {
    busy = true;
    try {
      await svcCall("capture_stop");
      status = "stopped";
      await refreshProxy();
    } catch (e) {
      status = `stop failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  function toggleCapture(): void {
    if (running) void stopCapture();
    else void startCapture();
  }

  function clearAll(): void {
    if (store.events.length > 0) undoStack.push([...store.events]);
    store.reset();
    selected = undefined;
  }

  // Ctrl+Y redo: rows removed by Delete / Ctrl+L are restored here.
  let undoStack: TrafficEvent[][] = [];
  function undoLastRemove(): void {
    const rows = undoStack.pop();
    if (!rows || rows.length === 0) {
      status = "没有可重做的操作";
      return;
    }
    for (const row of rows) store.ingest(row);
    store.flush();
    status = `已恢复 ${rows.length} 行`;
  }

  // HAR round trip (M4): the UI owns the transactions, so export passes
  // them to the shell and import ingests the parsed rows back.
  let harPath = $state("");

  async function exportHar(): Promise<void> {
    busy = true;
    try {
      const httpRows = store.events.filter((e): e is HttpEvent => e.type === "http");
      const resolved = await harExport(httpRows, harPath);
      status = `har: exported ${httpRows.length} transactions -> ${resolved}`;
    } catch (e) {
      status = `har export failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

  async function importHar(): Promise<void> {
    busy = true;
    try {
      const rows = await harImport(harPath);
      selected = undefined;
      for (const row of rows) store.ingest(row as TrafficEvent);
      store.flush();
      status = `har: imported ${rows.length} transactions`;
    } catch (e) {
      status = `har import failed: ${String(e)}`;
    } finally {
      busy = false;
    }
  }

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
        status = `probe failed: ${String(e)}`;
      }
    })();
    return () => {
      cancelled = true;
    };
  });
</script>

<svelte:window onkeydown={onKeydown} />

<div class="shell" data-theme={theme} class:layout-right={layout === "right"}>
  <!-- HDP top toolbar: capture controls, dropdown filters, search. -->
  <header class="toolbar">
    <span class="app-title">FlowLens</span>
    <span class="tsep"></span>
    <button
      class="toolbtn primary"
      class:running
      onclick={toggleCapture}
      disabled={busy || mode !== "live"}
      title={running ? "停止捕获" : "开始捕获"}
    >
      <span class="glyph">{running ? "■" : "●"}</span>{running ? "停止捕获" : "开始捕获"}
    </button>
    <button class="toolbtn" onclick={clearAll} title="清空当前列表 (Ctrl+L)">
      <span class="glyph">🧹</span>清空
    </button>
    <span class="tsep"></span>
    <select class="facet" bind:value={app} aria-label="按应用筛选">
      <option value="">所有应用</option>
      {#each facets.apps as name (name)}
        <option value={name}>{name}</option>
      {/each}
    </select>
    <select class="facet" bind:value={domain} aria-label="按域名筛选">
      <option value="">所有域名</option>
      {#each facets.domains as name (name)}
        <option value={name}>{name}</option>
      {/each}
    </select>
    <select class="facet" bind:value={typeFilter} aria-label="按类型筛选">
      <option value="">所有类型</option>
      <optgroup label="数据">
        <option value="json">JSON</option>
        <option value="xml">XML</option>
        <option value="form">表单数据</option>
      </optgroup>
      <optgroup label="常规">
        <option value="html">网页</option>
        <option value="text">文本</option>
        <option value="binary">二进制</option>
        <option value="none">无类型</option>
      </optgroup>
      <optgroup label="资源">
        <option value="image">图片</option>
        <option value="css">CSS</option>
        <option value="js">JavaScript</option>
      </optgroup>
      {#each facets.types as name (name)}
        <option value={name}>{name}</option>
      {/each}
    </select>
    <span class="grow"></span>
    <input class="search" placeholder="筛选请求" bind:value={query} aria-label="筛选请求" />
    <span class="tsep"></span>
    <span class="rule-label">规则：</span>
    <select class="facet rule-select" aria-label="规则选择器">
      <option>Main</option>
    </select>
  </header>

  {#if lastUndecrypted}
    <div class="proxy-banner error-banner">
      <span>HTTPS from {lastUndecrypted.app} to {lastUndecrypted.host} was not decrypted.</span>
      <button onclick={howToFix}>How to fix</button>
    </div>
  {/if}
  {#if proxyInfo?.transparent && proxyInfo.ca_status === "not_installed"}
    <div class="proxy-banner">
      <b>透明抓包运行中</b> — 无需系统代理，但需要安装 CA 证书才能解密 HTTPS。
      <button onclick={() => void installCa()}>安装 CA 证书</button>
    </div>
  {/if}
  {#if proxyInfo?.engine === "proxy" && proxyInfo?.running}
    <div class="proxy-banner">
      <span>
        本地代理运行中：<b>{proxyInfo.listen}</b> — 将系统代理设置为该地址即可抓取浏览器 HTTP/HTTPS 流量。
      </span>
      {#if proxyInfo.ca_status === "not_installed"}
        <button onclick={() => void installCa()}>安装 CA 证书</button>
      {:else}
        <span class="ok">CA 已安装（{proxyInfo.ca_status}）</span>
      {/if}
      <button onclick={() => void copyText(proxyInfo?.listen ?? "", "代理地址")}>复制地址</button>
      {#if proxyRoutingMissing}
        <div class="proxy-warn">
          <b>系统代理未指向本代理</b>（当前：{systemProxy?.enabled
            ? systemProxy?.server || "已启用"
            : "未启用"}）— 浏览器/应用流量不会进入 FlowLens。
          <button onclick={() => void openProxySettings()}>打开代理设置</button>
        </div>
      {/if}
    </div>
  {/if}

  <div class="body">
    <!-- HDP left vertical icon rail (13 buttons with tooltips). -->
    <SideRail active={activePane ?? ""} onpick={onRailPick} />

    {#if panelOpen}
      <aside class="drawer">
        <section class="pane">
          <h2>捕获</h2>
          <div class="kv">
            <span class="k">状态</span>
            <span class="v" class:ok={captureOk} class:bad={status.startsWith("service unavailable")}>
              {status}
            </span>
            <span class="k">模式</span><span class="v">{mode}</span>
            <span class="k">引擎</span><span class="v">{proxyInfo?.engine ?? "—"}</span>
            <span class="k">代理地址</span><span class="v">{proxyInfo?.listen ?? "—"}</span>
            <span class="k">CA 状态</span>
            <span
              class="v"
              class:ok={proxyInfo?.ca_status?.startsWith("installed")}
              class:bad={proxyInfo?.ca_status === "not_installed"}
            >
              {proxyInfo?.ca_status ?? "—"}
            </span>
          </div>
          <div class="controls proxy-controls">
            <button onclick={() => void installCa()}>安装 CA 证书</button>
            <button onclick={() => void refreshProxy()}>刷新代理状态</button>
          </div>
          {#if proxyNote}
            <p class="proxy-note">{proxyNote}</p>
          {/if}
        </section>
        <section class="pane">
          <h2>统计</h2>
          <div class="kv">
            <span class="k">行数</span><span class="v">{store.events.length}</span>
            <span class="k">显示</span><span class="v">{filtered.length}</span>
            <span class="k">数据包</span><span class="v">{store.stats.packets}</span>
            <span class="k">字节</span><span class="v">{store.stats.bytes}</span>
            <span class="k">丢弃</span>
            <span class="v" class:danger={store.stats.droppedEvents > 0}>
              {store.stats.droppedEvents}
            </span>
          </div>
        </section>
        <section class="pane">
          <h2>高级筛选</h2>
          <div class="kv">
            <span class="k">状态</span>
            <select class="facet" bind:value={statusFilter} aria-label="按状态筛选">
              <option value="">所有状态</option>
              {#each facets.statuses as name (name)}
                <option value={name}>{name}</option>
              {/each}
            </select>
            <span class="k">方法</span>
            <select class="facet" bind:value={method} aria-label="按方法筛选">
              <option value="">所有方法</option>
              {#each facets.methods as name (name)}
                <option value={name}>{name}</option>
              {/each}
            </select>
            <span class="k">类别</span>
            <select class="facet" bind:value={kind} aria-label="按行类别筛选">
              <option value="">所有类别</option>
              {#each ROW_KINDS as k (k)}
                <option value={k}>{KIND_LABEL[k]}</option>
              {/each}
            </select>
          </div>
          <label class="raw-toggle" title="显示数据包、连接、关闭、TLS 等底层行">
            <input type="checkbox" bind:checked={showRaw} />底层包
          </label>
        </section>
        <section class="pane">
          <h2>HAR</h2>
          <input class="path" placeholder="路径（留空 = %TEMP%\flowlens.har）" bind:value={harPath} />
          <div class="controls">
            <button onclick={() => void exportHar()} disabled={busy}>导出</button>
            <button onclick={() => void importHar()} disabled={busy}>导入</button>
          </div>
        </section>
      </aside>
    {/if}

    <div class="workspace">
      <div class="main">
        <div class="table-wrap">
          <TrafficTable
            bind:this={table}
            events={sorted}
            context={rowCtx}
            sortKey={sortKey}
            sortDir={sortDir}
            onsort={toggleSort}
            {selected}
            onselect={(ev) => (selected = ev)}
            bookmarked={bookmarks}
            oncontextmenu={(ev, col, x, y) => (menu = { ev, col, x, y })}
          />
          {#if sorted.length === 0}
            <div class="empty-hint">
              {#if whitelist.capture_all}
                <div class="empty-title">正在捕获：等待 HTTPS 流量...</div>
                <div class="empty-sub">打开任意应用访问 HTTPS 站点，流量将在此显示</div>
              {:else}
                <div class="empty-title">被动模式：所有流量放行</div>
                <div class="empty-sub">点击"开始捕获"或右键"仅捕获来自 X"以启用抓包</div>
              {/if}
            </div>
          {/if}
        </div>
        {#if messagesPaneOpen}
          <aside class="sidepanel-overlay">
            <button class="sidepanel-close" title="关闭" onclick={() => (messagesPaneOpen = false)}>×</button>
            <SidePanel event={selected} firstTs={rowCtx.firstTs} />
          </aside>
        {/if}
      </div>

      <!-- HDP bottom detail pane: 请求详情 | 响应详情 side by side. -->
      <div class="detail-wrap" class:collapsed={!selected}>
        <DetailPanel event={selected} scheme={selectedScheme} bind:focusSide={detailFocus} />
      </div>

      <!-- HDP auxiliary pane (结构/摘要/时间线/消息/提交器/转换/筛选/高亮). -->
      {#if activePane}
        <div class="aux-pane">
          <AuxPanes
            pane={activePane}
            event={selected}
            events={store.events}
            rules={rules}
            onsend={async (vals) => {
              // P0-1: the composer issues a real HTTP request through the
              // shell's send_request command (scheme-checked, 30s timeout,
              // 10MB response cap).
              try {
                const proto =
                  vals.proto === "HTTP/1.1"
                    ? "http/1.1"
                    : vals.proto === "HTTP/2"
                      ? "http/2"
                      : "auto";
                const res = await sendRequest({
                  method: vals.method,
                  url: vals.url,
                  proto,
                  headers: vals.headers ?? "",
                  body: vals.body || undefined,
                });
                status = `已发送 ${vals.method} ${vals.url} → ${res.status} ${res.status_text}`;
              } catch (e) {
                status = `发送失败: ${String(e)}`;
              }
            }}
            onnew={(kind) => (ruleDialog = kind)}
            onToggle={(name, enabled) => void onToggleRule(name, enabled)}
            onexport={(kind) => void exportRules(kind)}
            onswitchpane={(pane) => (activePane = pane)}
          />
        </div>
      {/if}
    </div>
  </div>

  <footer class="statusbar">
    <label class="sb-check"><input type="checkbox" bind:checked={autoScroll} /> 自动滚动</label>
    <span class="sb-mode" title="后端拦截白名单（右键“仅捕获来自 X”可切换）">{whitelistSummary}</span>
    <span class="grow"></span>
    {#if status && status !== "init"}
      <span class="sb-status" title={status}>{status}</span>
    {/if}
    <span class="sb-mcp" class:on={mcpEnabled} title={mcpStatus}
      >MCP: {mcpEnabled ? "开" : "关"}{mcpClients > 0 ? ` (${mcpClients})` : ""}</span
    >
    <span class="sb-sum">
      {summary.requests} 个请求 {summary.kb} KB, {summary.seconds} 秒
    </span>
  </footer>

  <!-- HDP rule dialogs (高亮规则 / 过滤规则 / MCP 服务器设置). -->
  {#if ruleDialog}
    <RuleDialogs
      dialog={ruleDialog}
      open={true}
      apps={facets.apps}
      status={mcpStatus}
      onclose={() => (ruleDialog = null)}
      onsave={(vals, kind) => {
        // Real persistence: translate dialog fields into a backend rule.
        const addRule = (rule: Record<string, unknown>, label: string): void => {
          svcCall("rules_add", { rule })
            .then(() => (status = `已保存${label}`))
            .catch((e) => (status = `保存${label}失败: ${String(e)}`));
        };
        if ("column" in vals) {
          // Highlight dialog (HighlightRuleVals).
          const kindMap: Record<string, string> = {
            用户: "user", 应用程序: "app", 状态: "status", 方法: "method",
            类型: "type", 域名: "domain", IP地址: "ip",
          };
          const k = kindMap[vals.column] ?? "app";
          addRule(
            {
              name: vals.name || `highlight-${k}`,
              action: { type: "highlight", color: vals.darkColor },
              condition: conditionFrom(k, vals.value),
            },
            `高亮规则 ${vals.name || k}`,
          );
        } else if ("app" in vals) {
          // Filter dialog (FilterRuleVals).
          addRule(
            {
              name: vals.name || "filter-custom",
              action: { type: "filter" },
              condition: {
                ...(vals.urlValue ? { path_contains: vals.urlValue } : {}),
                ...(vals.app ? { process: vals.app } : {}),
                ...(vals.method ? { method: vals.method } : {}),
                // Real IP condition — persisted and matched by the engine.
                ...(vals.ip ? { ip: vals.ip } : {}),
              },
            },
            `过滤规则 ${vals.name || "custom"}`,
          );
        } else if ("op" in vals) {
          // Modify-header dialog (ModHeaderRuleVals).
          addRule(
            {
              name: vals.name || "modify-header",
              action: {
                type: "modify",
                set: vals.op === "set" && vals.header ? [[vals.header, vals.value]] : [],
                remove: vals.op === "remove" && vals.header ? [vals.header] : [],
                body: null,
              },
              condition: vals.urlValue ? { path_contains: vals.urlValue } : {},
            },
            `修改头部规则 ${vals.name || ""}`.trim(),
          );
        } else if ("target" in vals) {
          // Redirect dialog (RedirectRuleVals).
          addRule(
            {
              name: vals.name || `redirect-${vals.target}`,
              action: { type: "tcp_redirect", addr: vals.target },
              condition: vals.urlValue ? { path_contains: vals.urlValue } : {},
            },
            `重定向规则 ${vals.name || vals.target}`,
          );
        } else if ("status" in vals) {
          // Auto-responder dialog (AutoRespRuleVals).
          addRule(
            {
              name: vals.name || "autoresp",
              action: { type: "mock", status: vals.status, headers: [], body: vals.body },
              condition: vals.urlValue ? { path_contains: vals.urlValue } : {},
            },
            `自动响应规则 ${vals.name || ""}`.trim(),
          );
        }
        void kind;
        // The dialog closes itself after save (unless its pin is latched).
      }}
      ontest={async () => {
        // Real MCP test: control-plane ping + tools/list round trip.
        try {
          await svcCall("ping");
          const v = (await svcCall("tools/list")) as { tools?: unknown[] };
          const n = Array.isArray(v.tools) ? v.tools.length : 0;
          status = `MCP 测试通过：${n} 个工具可用`;
        } catch (e) {
          status = `MCP 测试失败: ${String(e)}`;
        }
        await refreshMcpStatus();
      }}
    />
  {/if}

  <!-- HDP gear settings menu: theme / layout / panes / rules / MCP /
       export-import / reset / about. -->
  {#if settingsMenuOpen}
    <div class="modal-backdrop" role="presentation" onmousedown={() => (settingsMenuOpen = false)}>
      <div class="settings-menu" role="menu">
        <div class="sm-section">
          <div class="sm-head">主题</div>
          <button class="sm-item" role="menuitem" onclick={() => (theme = "light")}>
            浅色 {#if theme === "light"}✓{/if}
          </button>
          <button class="sm-item" role="menuitem" onclick={() => (theme = "dark")}>
            深色 {#if theme === "dark"}✓{/if}
          </button>
        </div>
        <div class="sm-section">
          <div class="sm-head">布局</div>
          <button class="sm-item" role="menuitem" onclick={() => (layout = "bottom")}>
            底部 {#if layout === "bottom"}✓{/if}
          </button>
          <button class="sm-item" role="menuitem" onclick={() => (layout = "right")}>
            右侧 {#if layout === "right"}✓{/if}
          </button>
        </div>
        <div class="sm-section">
          <div class="sm-head">窗格</div>
          {#each PANE_MENU as [id, label]}
            <button
              class="sm-item"
              role="menuitem"
              onclick={() => {
                if (id === "messages") messagesPaneOpen = !messagesPaneOpen;
                else activePane = activePane === id ? null : id;
                settingsMenuOpen = false;
              }}
            >
              {(id === "messages" ? messagesPaneOpen : activePane === id) ? "✓ " : ""}{label}
            </button>
          {/each}
        </div>
        <div class="sm-section">
          <div class="sm-head">规则</div>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "highlight"; settingsMenuOpen = false; }}>高亮规则…</button>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "filter"; settingsMenuOpen = false; }}>过滤规则…</button>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "autoresp"; settingsMenuOpen = false; }}>自动响应规则…</button>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "modheader"; settingsMenuOpen = false; }}>修改头部规则…</button>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "redirect"; settingsMenuOpen = false; }}>重定向规则…</button>
          <button class="sm-item" role="menuitem" onclick={() => { ruleDialog = "mcp"; settingsMenuOpen = false; }}>MCP 服务器…</button>
        </div>
        <div class="sm-section">
          <div class="sm-head">MCP</div>
          <button class="sm-item" role="menuitemcheckbox" aria-checked={mcpEnabled} onclick={() => { void toggleMcpEnabled(); settingsMenuOpen = false; }}>
            启用 MCP {#if mcpEnabled}✓{/if}
          </button>
        </div>
        <div class="sm-section">
          <div class="sm-head">抓包引擎</div>
          <button class="sm-item" role="menuitem" onclick={() => { void openNfDriverDialog(); settingsMenuOpen = false; }}>netfilter 驱动路径…</button>
        </div>
        <div class="sm-section">
          <div class="sm-head">导出 / 导入</div>
          <button class="sm-item" role="menuitem" onclick={() => { void exportTable("excel"); settingsMenuOpen = false; }}>导出为 Excel（Ctrl+E）</button>
          <button class="sm-item" role="menuitem" onclick={() => { void exportTable("json"); settingsMenuOpen = false; }}>导出为 JSON</button>
          <button class="sm-item" role="menuitem" onclick={() => { void exportTable("xml"); settingsMenuOpen = false; }}>导出为 XML</button>
          <button class="sm-item" role="menuitem" onclick={() => { void exportTable("tsv"); settingsMenuOpen = false; }}>导出为 TSV</button>
          <button class="sm-item" role="menuitem" onclick={() => { void saveSession(); settingsMenuOpen = false; }}>保存会话…</button>
          <button class="sm-item" role="menuitem" onclick={() => { openSession(); settingsMenuOpen = false; }}>打开会话…</button>
          <button class="sm-item" role="menuitem" onclick={() => { void exportSettings(); settingsMenuOpen = false; }}>导出设置…</button>
          <button class="sm-item" role="menuitem" onclick={() => { importSettings(); settingsMenuOpen = false; }}>导入设置…</button>
          <button class="sm-item" role="menuitem" onclick={() => { importSaz(); settingsMenuOpen = false; }}>从 SAZ / Fiddler 导入…</button>
          <button class="sm-item" role="menuitem" onclick={() => { settingsMenuOpen = false; promptPath("从 HAR 导入", "HAR 文件路径", async (p) => { harPath = p; await importHar(); }); }}>从 HAR 导入…</button>
        </div>
        <div class="sm-section">
          <div class="sm-head">重置</div>
          <button class="sm-item" role="menuitem" onclick={() => { resetSettings(); settingsMenuOpen = false; }}>重置设置</button>
          <button class="sm-item" role="menuitem" onclick={() => { resetUi(); settingsMenuOpen = false; }}>重置界面</button>
        </div>
        <div class="sm-section">
          <button class="sm-item" role="menuitem" onclick={() => { showAbout(); settingsMenuOpen = false; }}>关于…</button>
          <button class="sm-item" role="menuitem" onclick={openProxySettings}>代理设置…</button>
        </div>
      </div>
    </div>
  {/if}

  {#if menu}
    <ContextMenu
      x={menu.x}
      y={menu.y}
      ev={menu.ev}
      ctx={rowCtx}
      canReplay={menu.ev.type === "http" && !!menu.ev.tx}
      hasReqBody={menu.ev.type === "http" && !!bodyText(menu.ev, "request")}
      hasRespBody={menu.ev.type === "http" && !!bodyText(menu.ev, "response")}
      onaction={onMenuAction}
      onclose={() => (menu = null)}
    />
  {/if}

  {#if dialog}
    <div class="modal-backdrop" role="presentation">
      <div class="modal" role="dialog" aria-modal="true" aria-label={dialog.title} tabindex="-1">
        <h3>{dialog.title}</h3>
        {#if dialog.note}<p class="mnote">{dialog.note}</p>{/if}
        {#each dialog.fields as f (f.key)}
          <label class="mfield">
            <span>{f.label}</span>
            <input bind:value={f.value} />
          </label>
        {/each}
        <div class="mbtns">
          <button
            onclick={() => {
              dialog = null;
              dialogSubmit = null;
            }}>取消</button
          >
          <button class="primary" onclick={() => void submitDialog()}>{dialog.submitLabel}</button>
        </div>
      </div>
    </div>
  {/if}

  {#if treeView}
    <div class="modal-backdrop" role="presentation">
      <div
        class="modal tree-modal"
        role="dialog"
        aria-modal="true"
        aria-label={treeView.title}
        tabindex="-1"
      >
        <h3>{treeView.title}</h3>
        <pre>{treeView.lines.join("\n")}</pre>
        <div class="mbtns">
          <button onclick={() => (treeView = null)}>关闭</button>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    background: var(--bg);
    color: var(--text);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
  }

  /* ---------- top toolbar ---------- */
  .toolbar {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 8px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
  }
  .toolbtn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 2px 9px;
    cursor: pointer;
    white-space: nowrap;
  }
  .toolbtn:hover:not(:disabled) {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .toolbtn:disabled {
    opacity: 0.45;
    cursor: default;
  }
  .toolbtn .glyph {
    font-size: 10px;
    color: var(--status-5xx);
  }
  .toolbtn.primary .glyph {
    color: var(--status-2xx);
  }
  .toolbtn.running .glyph {
    color: var(--status-5xx);
  }
  .tsep {
    width: 1px;
    align-self: stretch;
    background: var(--border);
    margin: 0 3px;
  }
  .facet {
    font: inherit;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 2px 4px;
    max-width: 132px;
    cursor: pointer;
  }
  .raw-toggle {
    display: inline-flex;
    align-items: center;
    gap: 3px;
    font-size: 12px;
    color: var(--text-dim);
    white-space: nowrap;
    cursor: pointer;
    user-select: none;
  }
  .raw-toggle input {
    margin: 0;
    cursor: pointer;
  }
  .facet:focus {
    border-color: var(--accent);
    outline: none;
  }
  .grow {
    flex: 1;
  }
  .search {
    width: 210px;
    font: inherit;
    font-size: 12px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 3px 8px;
    outline: none;
  }
  .search:focus {
    border-color: var(--accent);
  }

  /* ---------- body: rail + drawer + workspace ---------- */
  .body {
    display: flex;
    flex: 1 1 auto;
    min-height: 0;
    min-width: 0;
  }
  .rail {
    flex: none;
    width: 32px;
    background: var(--bg-raised);
    border-right: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    align-items: center;
    padding-top: 4px;
    gap: 2px;
  }
  .railbtn {
    width: 26px;
    height: 26px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: none;
    border: 1px solid transparent;
    border-radius: 2px;
    color: var(--text-dim);
    font-size: 14px;
    cursor: pointer;
  }
  .railbtn:hover {
    background: var(--row-hover);
    color: var(--accent);
  }
  .railbtn.on {
    background: var(--row-selected);
    border-color: var(--border);
    color: var(--text);
  }
  .drawer {
    flex: none;
    width: 220px;
    background: var(--bg-input);
    border-right: 1px solid var(--border);
    padding: 8px 10px;
    display: flex;
    flex-direction: column;
    gap: 14px;
    overflow-y: auto;
    min-width: 0;
  }
  .pane h2 {
    font-size: 12px;
    color: var(--accent);
    margin: 0 0 6px;
    font-weight: 600;
  }
  .kv {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 4px 10px;
    font-size: 12px;
  }
  .kv .k {
    color: var(--text-dim);
  }
  .kv .v {
    text-align: right;
    font-family: Consolas, "Cascadia Mono", monospace;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .kv .v.ok {
    color: var(--status-2xx);
  }
  .kv .v.bad,
  .kv .v.danger {
    color: var(--status-5xx);
  }
  .path {
    width: 100%;
    box-sizing: border-box;
    font: inherit;
    font-size: 11px;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--text);
    padding: 3px 6px;
    margin-bottom: 6px;
    outline: none;
  }
  .path:focus {
    border-color: var(--accent);
  }
  .controls {
    display: flex;
    gap: 6px;
  }
  .controls button {
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 2px 10px;
    cursor: pointer;
  }
  .controls button:hover:not(:disabled) {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .controls button:disabled {
    opacity: 0.45;
    cursor: default;
  }

  /* ---------- workspace: main (table | structure) over detail ---------- */
  .workspace {
    flex: 1;
    min-width: 0;
    min-height: 0;
    display: grid;
    /* detail-wrap 无选中行时高度由其自身 collapsed 类控制（24px），
       有选中行时恢复到 200px。 */
    grid-template-rows: minmax(0, 1fr) auto;
  }
  .main {
    position: relative;
    min-height: 0;
    min-width: 0;
    display: grid;
    /* SidePanel 已改为浮层，主表格占满整列。 */
    grid-template-columns: minmax(0, 1fr);
  }
  .main.no-struct {
    grid-template-columns: minmax(0, 1fr);
  }
  .table-wrap {
    min-height: 0;
    min-width: 0;
    background: var(--bg);
    position: relative;
  }
  .empty-hint {
    position: absolute;
    inset: 0;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    pointer-events: none;
    color: var(--text-dim);
    text-align: center;
    padding: 24px;
  }
  .empty-hint .empty-title {
    font-size: 14px;
    font-weight: 600;
    color: var(--text);
  }
  .empty-hint .empty-sub {
    font-size: 12px;
    color: var(--text-dim);
  }
  /* SidePanel 浮层：默认隐藏，点击 rail 按钮后以右侧 overlay 显示，
     不再挤压主表格的列宽。 */
  .sidepanel-overlay {
    position: absolute;
    top: 0;
    right: 0;
    bottom: 0;
    width: 320px;
    min-width: 280px;
    background: var(--bg);
    border-left: 1px solid var(--border);
    box-shadow: -2px 0 8px rgba(0, 0, 0, 0.2);
    z-index: 20;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .sidepanel-overlay > :global(.side) {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }
  .sidepanel-close {
    position: absolute;
    top: 4px;
    right: 4px;
    z-index: 2;
    width: 20px;
    height: 20px;
    padding: 0;
    background: var(--bg-input);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 2px;
    cursor: pointer;
    font-size: 12px;
    line-height: 1;
  }
  .sidepanel-close:hover {
    color: var(--text);
    border-color: var(--accent);
  }
  .detail-wrap {
    min-height: 0;
    min-width: 0;
    height: 200px;
    display: flex;
    flex-direction: column;
    border-top: 1px solid var(--border);
    background: var(--bg);
    overflow: hidden;
    transition: height 0.15s ease;
  }
  /* 底部详情区无选中行时折叠为一条细条，不占用 25% 高度。 */
  .detail-wrap.collapsed {
    height: 24px;
  }
  .detail-wrap.collapsed > * {
    display: none;
  }
  .detail-wrap.collapsed::before {
    content: "请求/响应详情（选中一行以查看）";
    flex: none;
    display: block;
    padding: 4px 10px;
    font-size: 11px;
    color: var(--text-dim);
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
  }
  .dtabs {
    flex: none;
    display: flex;
    align-items: center;
    gap: 2px;
    background: var(--bg-raised);
    border-bottom: 1px solid var(--border);
    padding: 0 6px;
  }
  .dtab {
    font: inherit;
    font-size: 12px;
    background: none;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    padding: 4px 12px;
    cursor: pointer;
  }
  .dtab:hover {
    color: var(--text);
  }
  .dtab.active {
    color: var(--accent);
    border-bottom-color: var(--accent);
    font-weight: 600;
  }
  .dtab-count {
    margin-left: auto;
    font-size: 11px;
    color: var(--text-dim);
    font-family: Consolas, "Cascadia Mono", monospace;
  }

  /* ---------- bottom status bar ---------- */
  .statusbar {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 3px 10px;
    background: var(--bg-raised);
    border-top: 1px solid var(--border);
    font-size: 12px;
    color: var(--text-dim);
  }
  .sb-check {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    cursor: pointer;
    user-select: none;
    white-space: nowrap;
  }
  .sb-check input {
    margin: 0;
  }
  .sb-mcp {
    color: var(--text-dim);
    white-space: nowrap;
  }
  .sb-mcp.on {
    color: var(--accent);
    font-weight: 600;
  }
  .sb-mode {
    color: var(--text-dim);
    white-space: nowrap;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
  }
  .sb-status {
    color: var(--text-dim);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 40%;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
  }
  .sb-sum {
    color: var(--accent);
    font-weight: 600;
    white-space: nowrap;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .sb-proxy {
    color: var(--status-3xx);
    white-space: nowrap;
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
  }
  .proxy-controls {
    margin-top: 6px;
    flex-wrap: wrap;
  }
  .proxy-banner {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    padding: 4px 10px;
    background: var(--row-hover);
    border-bottom: 1px solid var(--border);
    color: var(--status-3xx);
    font-size: 12px;
    flex: 0 0 auto;
  }
  .proxy-banner .proxy-warn {
    flex: 1 0 100%;
    display: flex;
    align-items: center;
    gap: 6px;
    padding-top: 3px;
    border-top: 1px dashed var(--border);
    color: var(--status-3xx);
  }
  .proxy-banner .proxy-warn b {
    font-family: inherit;
    color: var(--status-5xx);
  }
  .proxy-banner b {
    font-family: Consolas, "Cascadia Mono", monospace;
    color: var(--status-3xx);
  }
  .proxy-banner .ok {
    color: var(--status-2xx);
  }
  .proxy-banner button {
    font: inherit;
    font-size: 11px;
    padding: 2px 8px;
    border: 1px solid var(--border);
    border-radius: 2px;
    background: var(--bg-input);
    color: var(--status-3xx);
    cursor: pointer;
    white-space: nowrap;
  }
  .proxy-banner button:hover {
    background: var(--bg-input);
  }
  .proxy-note {
    margin: 8px 0 0;
    padding: 6px 8px;
    background: var(--row-hover);
    border: 1px solid var(--border);
    border-radius: 2px;
    color: var(--status-3xx);
    font-size: 11px;
    line-height: 1.5;
  }
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    background: rgba(0, 0, 0, 0.5);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  .modal {
    min-width: 340px;
    max-width: 520px;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    box-shadow: 2px 4px 16px rgba(0, 0, 0, 0.5);
    padding: 12px 14px;
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
    color: var(--text);
  }
  .modal h3 {
    margin: 0 0 6px;
    font-size: 13px;
    color: var(--accent);
  }
  .mnote {
    margin: 0 0 8px;
    color: var(--text-dim);
    font-size: 11px;
  }
  .mfield {
    display: grid;
    grid-template-columns: 72px 1fr;
    align-items: center;
    gap: 8px;
    margin-bottom: 6px;
  }
  .mfield input {
    font: inherit;
    font-size: 12px;
    padding: 3px 6px;
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    outline: none;
  }
  .mfield input:focus {
    border-color: var(--accent);
  }
  .mbtns {
    display: flex;
    justify-content: flex-end;
    gap: 6px;
    margin-top: 10px;
  }
  .mbtns button {
    font: inherit;
    font-size: 12px;
    background: var(--bg-input);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 2px;
    padding: 3px 12px;
    cursor: pointer;
  }
  .mbtns button:hover {
    background: var(--bg-input);
    border-color: var(--accent);
  }
  .mbtns button.primary {
    background: var(--bg-raised);
    color: var(--text);
    border-color: var(--border);
  }
  .mbtns button.primary:hover {
    background: var(--bg-raised);
  }
  .tree-modal pre {
    margin: 0;
    padding: 8px;
    background: var(--bg-raised);
    border: 1px solid var(--border);
    font-family: Consolas, "Cascadia Mono", monospace;
    font-size: 11px;
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 320px;
    overflow: auto;
    color: var(--text);
  }

  /* ---------- HDP title / rule selector ---------- */
  .app-title {
    font-weight: 600;
    font-size: 12px;
    color: var(--text, var(--text));
    white-space: nowrap;
  }
  .rule-label {
    font-size: 12px;
    color: var(--text-dim, var(--text-dim));
    white-space: nowrap;
  }
  .rule-select {
    min-width: 70px;
  }

  /* ---------- HDP auxiliary pane ---------- */
  .aux-pane {
    flex: none;
    height: 220px;
    border-top: 1px solid var(--border, var(--border));
    background: var(--bg-raised, var(--bg-raised));
    overflow: auto;
  }

  /* ---------- HDP gear settings menu ---------- */
  .settings-menu {
    position: fixed;
    top: 40px;
    right: 12px;
    min-width: 180px;
    padding: 4px 0;
    background: var(--bg-raised, var(--bg-raised));
    border: 1px solid var(--border, var(--border));
    box-shadow: 2px 3px 10px rgba(0, 0, 0, 0.5);
    z-index: 60;
  }
  .sm-section {
    padding: 2px 0;
  }
  .sm-head {
    padding: 4px 14px 2px;
    font-size: 11px;
    color: var(--text-dim, var(--text-dim));
  }
  .sm-item {
    display: flex;
    justify-content: space-between;
    width: 100%;
    box-sizing: border-box;
    padding: 4px 14px;
    background: none;
    border: none;
    font: inherit;
    font-size: 12px;
    color: var(--text, var(--text));
    text-align: left;
    cursor: pointer;
  }
  .sm-item:hover {
    background: var(--accent, var(--row-selected));
    color: #fff;
  }

  /* ---------- right layout (detail pane on right) ---------- */
  .shell.layout-right .workspace {
    grid-template-columns: minmax(0, 1fr) 42%;
    grid-template-rows: minmax(0, 1fr);
  }
  .shell.layout-right .table-wrap {
    grid-column: 1;
    grid-row: 1;
  }
  .shell.layout-right .detail-wrap {
    grid-column: 2;
    grid-row: 1;
    width: auto;
    min-width: 320px;
    height: auto;
    border-top: none;
    border-left: 1px solid var(--border, var(--border));
  }
  /* right 布局下 detail 折叠时仍保持右侧一条细窄边条 */
  .shell.layout-right .detail-wrap.collapsed {
    width: 32px;
    min-width: 32px;
  }
  .shell.layout-right .detail-wrap.collapsed::before {
    writing-mode: vertical-rl;
    padding: 8px 4px;
  }
</style>
