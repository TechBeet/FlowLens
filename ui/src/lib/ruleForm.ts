/**
 * Pure mappings between the HDP rule dialogs and the backend `Rule` schema
 * (`crates/flowlens-core/src/rules.rs`). No Svelte/DOM dependencies so the
 * round trips and validations are unit-testable under vitest.
 *
 * `Condition` carries `#[serde(deny_unknown_fields)]` on the backend, so
 * every builder below emits only known keys.
 */

export type HeaderPair = [string, string];

export interface RuleCondition {
  host?: string;
  method?: string;
  path_contains?: string;
  path_op?: "contains" | "prefix" | "exact";
  status?: number;
  port?: number;
  process?: string;
  content_type?: string;
  ip?: string;
  duration_min_micros?: number;
  size_min?: number;
  speed_max_bps?: number;
  field?: string;
  op?: "equals" | "contains" | "prefix" | "suffix" | "regex";
  value?: string;
  use_regex?: boolean;
}

export type RuleAction =
  | { type: "filter" }
  | { type: "only_capture" }
  | { type: "mock"; status: number; headers: HeaderPair[]; body: string }
  | {
      type: "modify";
      set: HeaderPair[];
      remove: string[];
      body: null;
      response_set?: HeaderPair[];
      response_remove?: string[];
    }
  | { type: "host_redirect"; host: string; port?: number }
  | { type: "tcp_redirect"; addr: string }
  | {
      type: "highlight";
      color: string;
      light_color?: string;
      dark_color?: string;
      bold?: boolean;
      whole_row?: boolean;
    }
  | { type: "ws_modify"; find: string; replace: string };

export interface BackendRule {
  id?: number;
  name: string;
  enabled?: boolean;
  condition: RuleCondition;
  action: RuleAction;
  pause_on_match?: boolean;
}

/* ------------------------- dialog value shapes ------------------------ */

export interface HighlightRuleVals {
  name: string;
  column: string;
  operator: string;
  value: string;
  useRegex: boolean;
  darkColor: string;
  lightColor: string;
  bold: boolean;
  wholeRow: boolean;
}

export interface FilterRuleVals {
  name: string;
  urlMatch: string;
  urlValue: string;
  app: string;
  method: string;
  ip: string;
}

/** 仅捕获 rules share the filter form layout; only the action differs. */
export type OnlyCaptureRuleVals = FilterRuleVals;

export interface AutoRespRuleVals {
  name: string;
  urlValue: string;
  status: number;
  headersText: string;
  body: string;
  useFile: boolean;
  filePath: string;
}

export interface ModHeaderRuleVals {
  name: string;
  urlValue: string;
  setText: string;
  removeText: string;
  responseSetText: string;
  responseRemoveText: string;
}

export interface RedirectRuleVals {
  name: string;
  urlValue: string;
  target: string;
}

export type RuleVals =
  | HighlightRuleVals
  | FilterRuleVals
  | AutoRespRuleVals
  | ModHeaderRuleVals
  | RedirectRuleVals;

export type RuleFormKind =
  | "highlight"
  | "filter"
  | "onlycapture"
  | "autoresp"
  | "modheader"
  | "redirect";

export type FormResult<T> = { ok: true; value: T } | { ok: false; error: string };

function fail(error: string): { ok: false; error: string } {
  return { ok: false, error };
}

/* --------------------------- option tables ---------------------------- */

export const HIGHLIGHT_COLUMNS = [
  "URL",
  "应用程序",
  "状态",
  "方法",
  "类型",
  "域名",
  "IP地址",
] as const;

export const HIGHLIGHT_OPS = ["相同", "包含", "开头为", "结尾为", "正则"] as const;

export const FILTER_URL_OPS = ["完全匹配", "开头为", "包含"] as const;

export const FILTER_METHODS = ["(全部)", "GET", "POST", "PUT", "DELETE", "OPTIONS"] as const;

/** 「查看所有规则」/ filter pane type dropdown values. */
export const FILTER_KIND_OPTIONS = [
  { value: "all", label: "全部" },
  { value: "filter", label: "过滤" },
  { value: "mock", label: "自动响应" },
  { value: "modify", label: "修改头部" },
  { value: "redirect", label: "重定向" },
] as const;

const COLUMN_TO_FIELD: Record<string, string> = {
  URL: "url",
  应用程序: "process",
  状态: "status",
  方法: "method",
  类型: "type",
  域名: "domain",
  IP地址: "ip",
};

const FIELD_TO_COLUMN: Record<string, string> = {
  url: "URL",
  process: "应用程序",
  status: "状态",
  method: "方法",
  type: "类型",
  domain: "域名",
  ip: "IP地址",
};

const OPERATOR_TO_OP: Record<string, RuleCondition["op"]> = {
  相同: "equals",
  包含: "contains",
  开头为: "prefix",
  结尾为: "suffix",
  正则: "regex",
};

const OP_TO_OPERATOR: Record<string, string> = {
  equals: "相同",
  contains: "包含",
  prefix: "开头为",
  suffix: "结尾为",
  regex: "正则",
};

const VALID_OPS = ["equals", "contains", "prefix", "suffix", "regex"] as const;
const VALID_FIELDS = [
  "url",
  "host",
  "method",
  "path",
  "status",
  "type",
  "process",
  "ip",
  "domain",
  "duration",
  "size",
  "speed",
] as const;

const URL_MATCH_TO_OP: Record<string, "exact" | "prefix" | "contains"> = {
  完全匹配: "exact",
  开头为: "prefix",
  包含: "contains",
};

const OP_TO_URL_MATCH: Record<string, string> = {
  exact: "完全匹配",
  prefix: "开头为",
  contains: "包含",
};

const RULE_KIND_LABELS: Record<string, string> = {
  filter: "过滤",
  only_capture: "仅捕获",
  mock: "自动响应",
  modify: "修改头部",
  tcp_redirect: "重定向",
  host_redirect: "重定向",
  highlight: "高亮",
  ws_modify: "WS 修改",
};

export function ruleKindLabel(kind: string): string {
  return RULE_KIND_LABELS[kind] ?? kind;
}

/** Group backend action types under the filter pane's dropdown categories. */
export function filterCategoryOf(kind: string): string {
  switch (kind) {
    case "filter":
      return "filter";
    case "mock":
      return "mock";
    case "modify":
      return "modify";
    case "tcp_redirect":
    case "host_redirect":
      return "redirect";
    default:
      return kind;
  }
}

/* -------------------------- shared validation ------------------------- */

const HEX_COLOR = /^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$/;

export function isValidHexColor(color: string): boolean {
  return HEX_COLOR.test(color);
}

/** Returns an error message or null when `pattern` compiles. */
export function validateRegex(pattern: string): string | null {
  try {
    new RegExp(pattern);
    return null;
  } catch (e) {
    return `非法正则表达式: ${e instanceof Error ? e.message : String(e)}`;
  }
}

/**
 * Front-end mirror of the backend `validate_host_port`: `host:port` with a
 * 1-65535 port; IPv6 literals must be bracketed (`[addr]:port`).
 */
export function validateHostPort(addr: string): string | null {
  const err = "目标地址格式无效：应为 host:port（IPv6 使用 [addr]:port，端口 1-65535）";
  const text = addr.trim();
  if (!text || /\s/.test(text)) return err;
  let host: string;
  let portText: string;
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    if (end < 0) return err;
    host = text.slice(1, end);
    const rest = text.slice(end + 1);
    if (!rest.startsWith(":")) return err;
    portText = rest.slice(1);
  } else {
    const idx = text.lastIndexOf(":");
    if (idx < 0) return err;
    host = text.slice(0, idx);
    portText = text.slice(idx + 1);
    if (host.includes(":") || host.includes("[") || host.includes("]")) return err;
  }
  if (!host.trim() || host.includes("[")) return err;
  if (!/^\d+$/.test(portText)) return err;
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return err;
  return null;
}

/** Parse multi-line `Name: Value` header pairs (blank lines ignored). */
export function parseHeaderLines(text: string): {
  headers: HeaderPair[];
  error: string | null;
} {
  const headers: HeaderPair[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line) continue;
    const idx = line.indexOf(":");
    if (idx <= 0) {
      return { headers: [], error: `第 ${i + 1} 行格式无效：应为 Name: Value` };
    }
    const name = line.slice(0, idx).trim();
    const value = line.slice(idx + 1).trim();
    if (!name) return { headers: [], error: `第 ${i + 1} 行缺少头部名称` };
    headers.push([name, value]);
  }
  return { headers, error: null };
}

/** Parse comma/newline separated header names. */
export function parseHeaderNames(text: string): string[] {
  return text
    .split(/[\r\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatHeaderLines(pairs: readonly HeaderPair[]): string {
  return pairs.map(([k, v]) => `${k}: ${v}`).join("\n");
}

/* ------------------------------ builders ------------------------------ */

function operatorOf(operator: string): RuleCondition["op"] | undefined {
  if (OPERATOR_TO_OP[operator]) return OPERATOR_TO_OP[operator];
  return (VALID_OPS as readonly string[]).includes(operator)
    ? (operator as RuleCondition["op"])
    : undefined;
}

function highlightFieldOf(column: string): string | undefined {
  if (COLUMN_TO_FIELD[column]) return COLUMN_TO_FIELD[column];
  return (VALID_FIELDS as readonly string[]).includes(column) ? column : undefined;
}

export function highlightRuleFrom(vals: HighlightRuleVals): FormResult<BackendRule> {
  const field = highlightFieldOf(vals.column);
  if (!field) return fail(`不支持的列：${vals.column || "（空）"}`);
  const op = vals.useRegex ? "regex" : operatorOf(vals.operator);
  if (!op) return fail(`不支持的表达式：${vals.operator || "（空）"}`);
  const useRegex = vals.useRegex || op === "regex";
  if (!vals.value) return fail("请输入匹配值");
  if (useRegex) {
    const regexErr = validateRegex(vals.value);
    if (regexErr) return fail(regexErr);
  }
  if (!isValidHexColor(vals.darkColor)) {
    return fail(`深色主题颜色无效：${vals.darkColor}（应为 #rgb 或 #rrggbb）`);
  }
  if (!isValidHexColor(vals.lightColor)) {
    return fail(`浅色主题颜色无效：${vals.lightColor}（应为 #rgb 或 #rrggbb）`);
  }
  const condition: RuleCondition = { field, op, value: vals.value };
  if (useRegex) condition.use_regex = true;
  const name = vals.name.trim() || `highlight-${field}`;
  const action: RuleAction = {
    type: "highlight",
    color: vals.darkColor,
    light_color: vals.lightColor,
    dark_color: vals.darkColor,
    bold: vals.bold,
    whole_row: vals.wholeRow,
  };
  return { ok: true, value: { name, condition, action } };
}

function filterConditionFrom(vals: FilterRuleVals): FormResult<RuleCondition> {
  const condition: RuleCondition = {};
  const url = vals.urlValue.trim();
  if (url) {
    const op = URL_MATCH_TO_OP[vals.urlMatch];
    if (!op) return fail(`不支持的 URL 匹配方式：${vals.urlMatch || "（空）"}`);
    condition.path_contains = url;
    condition.path_op = op;
  }
  const app = vals.app.trim();
  if (app) condition.process = app;
  const method = vals.method.trim();
  if (method && method !== "(全部)") condition.method = method;
  const ip = vals.ip.trim();
  if (ip) condition.ip = ip;
  if (Object.keys(condition).length === 0) {
    return fail("请至少填写一项（URL、应用程序、方法或 IP 地址）。");
  }
  return { ok: true, value: condition };
}

export function filterRuleFrom(vals: FilterRuleVals): FormResult<BackendRule> {
  const cond = filterConditionFrom(vals);
  if (!cond.ok) return cond;
  return {
    ok: true,
    value: {
      name: vals.name.trim() || "filter-custom",
      condition: cond.value,
      action: { type: "filter" },
    },
  };
}

export function onlyCaptureRuleFrom(vals: OnlyCaptureRuleVals): FormResult<BackendRule> {
  const cond = filterConditionFrom(vals);
  if (!cond.ok) return cond;
  return {
    ok: true,
    value: {
      name: vals.name.trim() || "only-capture",
      condition: cond.value,
      action: { type: "only_capture" },
    },
  };
}

export function autoRespRuleFrom(
  vals: AutoRespRuleVals,
  fileBody?: string,
): FormResult<BackendRule> {
  const status = Number(vals.status);
  if (!Number.isInteger(status) || status < 100 || status > 599) {
    return fail("状态码无效：请输入 100-599 之间的整数");
  }
  const parsed = parseHeaderLines(vals.headersText ?? "");
  if (parsed.error) return fail(parsed.error);
  let body: string;
  if (vals.useFile) {
    const filePath = vals.filePath.trim();
    if (!filePath) return fail("请填写本地文件路径");
    if (fileBody === undefined) return fail("使用文件时未能读取文件内容");
    body = fileBody;
  } else {
    body = vals.body ?? "";
  }
  const url = vals.urlValue.trim();
  const condition: RuleCondition = url ? { path_contains: url } : {};
  return {
    ok: true,
    value: {
      name: vals.name.trim() || "autoresp",
      condition,
      action: { type: "mock", status, headers: parsed.headers, body },
    },
  };
}

export function modHeaderRuleFrom(vals: ModHeaderRuleVals): FormResult<BackendRule> {
  const set = parseHeaderLines(vals.setText ?? "");
  if (set.error) return fail(`设置请求头：${set.error}`);
  const responseSet = parseHeaderLines(vals.responseSetText ?? "");
  if (responseSet.error) return fail(`设置响应头：${responseSet.error}`);
  const remove = parseHeaderNames(vals.removeText ?? "");
  const responseRemove = parseHeaderNames(vals.responseRemoveText ?? "");
  if (
    set.headers.length === 0 &&
    remove.length === 0 &&
    responseSet.headers.length === 0 &&
    responseRemove.length === 0
  ) {
    return fail("请至少填写一项要设置或删除的请求头/响应头");
  }
  const action: RuleAction = {
    type: "modify",
    set: set.headers,
    remove,
    body: null,
    ...(responseSet.headers.length > 0 ? { response_set: responseSet.headers } : {}),
    ...(responseRemove.length > 0 ? { response_remove: responseRemove } : {}),
  };
  const url = vals.urlValue.trim();
  const condition: RuleCondition = url ? { path_contains: url } : {};
  return {
    ok: true,
    value: {
      name: vals.name.trim() || "modify-header",
      condition,
      action,
    },
  };
}

export function redirectRuleFrom(vals: RedirectRuleVals): FormResult<BackendRule> {
  const addr = vals.target.trim();
  const err = validateHostPort(addr);
  if (err) return fail(err);
  const url = vals.urlValue.trim();
  const condition: RuleCondition = url ? { path_contains: url } : {};
  return {
    ok: true,
    value: {
      name: vals.name.trim() || `redirect-${addr}`,
      condition,
      action: { type: "tcp_redirect", addr },
    },
  };
}

export function buildRuleFromVals(
  kind: RuleFormKind,
  vals: RuleVals,
): FormResult<BackendRule> {
  switch (kind) {
    case "highlight":
      return highlightRuleFrom(vals as HighlightRuleVals);
    case "filter":
      return filterRuleFrom(vals as FilterRuleVals);
    case "onlycapture":
      return onlyCaptureRuleFrom(vals as FilterRuleVals);
    case "autoresp":
      return autoRespRuleFrom(vals as AutoRespRuleVals);
    case "modheader":
      return modHeaderRuleFrom(vals as ModHeaderRuleVals);
    case "redirect":
      return redirectRuleFrom(vals as RedirectRuleVals);
  }
}

/* ------------------------- rule → dialog prefill ---------------------- */

function legacyHighlightCondition(cond: RuleCondition): {
  column: string;
  operator: string;
  value: string;
} {
  if (cond.host) return { column: "域名", operator: "相同", value: cond.host };
  if (cond.method) return { column: "方法", operator: "相同", value: cond.method };
  if (cond.status !== undefined) {
    return { column: "状态", operator: "相同", value: String(cond.status) };
  }
  if (cond.process) return { column: "应用程序", operator: "包含", value: cond.process };
  if (cond.content_type) return { column: "类型", operator: "包含", value: cond.content_type };
  if (cond.ip) return { column: "IP地址", operator: "相同", value: cond.ip };
  if (cond.path_contains !== undefined) {
    const operator =
      cond.path_op === "prefix" ? "开头为" : cond.path_op === "exact" ? "相同" : "包含";
    return { column: "URL", operator, value: cond.path_contains };
  }
  return { column: "URL", operator: "相同", value: "" };
}

export function highlightValsFrom(rule: BackendRule): HighlightRuleVals {
  const cond = rule.condition ?? {};
  const hl = rule.action.type === "highlight" ? rule.action : null;
  let column: string;
  let operator: string;
  let value: string;
  if (cond.field) {
    column = FIELD_TO_COLUMN[cond.field] ?? cond.field;
    const op = cond.op ?? "contains";
    operator = OP_TO_OPERATOR[op] ?? op;
    value = cond.value ?? "";
  } else {
    ({ column, operator, value } = legacyHighlightCondition(cond));
  }
  const useRegex = cond.use_regex === true || cond.op === "regex";
  if (useRegex) operator = "正则";
  const dark = hl?.dark_color ?? hl?.color ?? "#ffffff";
  const light = hl?.light_color ?? hl?.color ?? "#000000";
  return {
    name: rule.name ?? "",
    column,
    operator,
    value,
    useRegex,
    darkColor: dark,
    lightColor: light,
    bold: hl?.bold === true,
    wholeRow: hl?.whole_row === true,
  };
}

export function filterValsFrom(rule: BackendRule): FilterRuleVals {
  const cond = rule.condition ?? {};
  const urlValue = cond.path_contains ?? "";
  const urlMatch = cond.path_op ? (OP_TO_URL_MATCH[cond.path_op] ?? "包含") : "包含";
  return {
    name: rule.name ?? "",
    urlMatch: urlValue ? urlMatch : "完全匹配",
    urlValue,
    app: cond.process ?? "",
    method: cond.method ?? "",
    ip: cond.ip ?? "",
  };
}

export function onlyCaptureValsFrom(rule: BackendRule): OnlyCaptureRuleVals {
  return filterValsFrom(rule);
}

export function autoRespValsFrom(rule: BackendRule): AutoRespRuleVals {
  const cond = rule.condition ?? {};
  const mock = rule.action.type === "mock" ? rule.action : null;
  return {
    name: rule.name ?? "",
    urlValue: cond.path_contains ?? "",
    status: mock?.status ?? 200,
    headersText: formatHeaderLines(mock?.headers ?? []),
    body: mock?.body ?? "",
    useFile: false,
    filePath: "",
  };
}

export function modHeaderValsFrom(rule: BackendRule): ModHeaderRuleVals {
  const cond = rule.condition ?? {};
  const mod = rule.action.type === "modify" ? rule.action : null;
  return {
    name: rule.name ?? "",
    urlValue: cond.path_contains ?? "",
    setText: formatHeaderLines(mod?.set ?? []),
    removeText: (mod?.remove ?? []).join(", "),
    responseSetText: formatHeaderLines(mod?.response_set ?? []),
    responseRemoveText: (mod?.response_remove ?? []).join(", "),
  };
}

export function redirectValsFrom(rule: BackendRule): RedirectRuleVals {
  const cond = rule.condition ?? {};
  let target = "";
  if (rule.action.type === "tcp_redirect") target = rule.action.addr;
  else if (rule.action.type === "host_redirect") {
    target = rule.action.port
      ? `${rule.action.host}:${rule.action.port}`
      : rule.action.host;
  }
  return { name: rule.name ?? "", urlValue: cond.path_contains ?? "", target };
}

/** Dialog kind that edits `rule`, or null for rules without a dialog. */
export function dialogKindForRule(
  rule: { action?: unknown } | null | undefined,
): RuleFormKind | null {
  const type = (rule?.action as { type?: string } | undefined)?.type;
  switch (type) {
    case "highlight":
      return "highlight";
    case "filter":
      return "filter";
    case "only_capture":
      return "onlycapture";
    case "mock":
      return "autoresp";
    case "modify":
      return "modheader";
    case "tcp_redirect":
    case "host_redirect":
      return "redirect";
    default:
      return null;
  }
}
