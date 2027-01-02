/**
 * Rule list / profile RPC actions: refresh, profile CRUD, enable/delete/
 * edit, only-capture fallback, dialog save and JSON export.
 */
import type { AuxRule } from "../AuxPanes.svelte";
import { saveContent, svcCall } from "../bridge";
import type { BackendRule, RuleFormKind, RuleVals } from "../ruleForm";
import { buildRuleFromVals, dialogKindForRule, ruleKindLabel } from "../ruleForm";
import { capture } from "../stores/capture.svelte";
import { dialogs } from "../stores/dialogs.svelte";
import { feedback } from "../stores/feedback.svelte";
import { rules } from "../stores/rules.svelte";
import { ui } from "../stores/ui.svelte";

/** Refresh the rule list from the backend; used by Filter/Highlight panes. */
export async function refreshRules(): Promise<void> {
  try {
    const v = (await svcCall("rules_list")) as Record<string, unknown>;
    const raw = (v.rules as unknown[]) ?? [];
    rules.rulesRaw = raw.map((r) => r as Record<string, unknown>);
    rules.rules = rules.rulesRaw.map((obj) => {
      const action = (obj.action as Record<string, unknown>) ?? {};
      return {
        id: Number(obj.id ?? 0),
        name: String(obj.name ?? ""),
        kind: String(action.type ?? ""),
        enabled: obj.enabled !== false,
        hits: Number(obj.hits ?? 0),
        condition: (obj.condition as Record<string, unknown>) ?? {},
        action,
      };
    });
    if (typeof v.profile === "string" && v.profile) rules.ruleProfile = v.profile;
    if (Array.isArray(v.profiles)) {
      const list = (v.profiles as unknown[]).map((p) => String(p)).filter(Boolean);
      if (list.length > 0) rules.ruleProfiles = list;
    }
  } catch {
    rules.rules = [];
    rules.rulesRaw = [];
  }
}

/** Apply a `{profiles, current}` response from the profile RPCs. */
function applyProfiles(v: unknown, fallbackCurrent?: string): void {
  const o = v && typeof v === "object" ? (v as Record<string, unknown>) : {};
  if (Array.isArray(o.profiles)) {
    const list = (o.profiles as unknown[]).map((p) => String(p)).filter(Boolean);
    if (list.length > 0) rules.ruleProfiles = list;
  }
  if (typeof o.current === "string" && o.current) rules.ruleProfile = o.current;
  else if (fallbackCurrent) rules.ruleProfile = fallbackCurrent;
  if (!rules.ruleProfiles.includes(rules.ruleProfile)) {
    rules.ruleProfile = rules.ruleProfiles[0] ?? "Main";
  }
}

/** Load rule profiles; older services without the RPC degrade to Main. */
export async function refreshProfiles(): Promise<void> {
  try {
    const v = await svcCall("rules_profiles_list");
    applyProfiles(v);
  } catch {
    if (!rules.ruleProfiles.includes(rules.ruleProfile)) rules.ruleProfiles = ["Main"];
    if (!rules.ruleProfile) rules.ruleProfile = "Main";
  }
}

export async function selectProfile(name: string): Promise<void> {
  ui.profileMenuOpen = false;
  if (name === rules.ruleProfile) return;
  try {
    const v = await svcCall("rules_profiles_select", { name });
    applyProfiles(v, name);
    await refreshRules();
    feedback.notify("ok", `已切换到规则配置 ${rules.ruleProfile}`);
  } catch (e) {
    feedback.notify("error", `切换规则配置失败: ${String(e)}`);
  }
}

export function createProfile(): void {
  ui.profileMenuOpen = false;
  dialogs.openDialog(
    {
      title: "新建规则配置",
      note: "为新配置命名（切换后新流量按该配置的规则执行）",
      fields: [{ key: "name", label: "配置名称", value: "" }],
      submitLabel: "创建",
    },
    async (vals) => {
      const name = String(vals.name ?? "").trim();
      if (!name) {
        feedback.notify("error", "配置名称不能为空");
        return;
      }
      try {
        const v = await svcCall("rules_profiles_create", { name });
        applyProfiles(v, name);
        await refreshRules();
        feedback.notify("ok", `已创建规则配置 ${name}`);
      } catch (e) {
        feedback.notify("error", `创建规则配置失败: ${String(e)}`);
      }
    },
  );
}

export function renameProfile(): void {
  ui.profileMenuOpen = false;
  dialogs.openDialog(
    {
      title: "重命名规则配置",
      note: `当前配置：${rules.ruleProfile}`,
      fields: [{ key: "name", label: "新名称", value: rules.ruleProfile }],
      submitLabel: "重命名",
    },
    async (vals) => {
      const to = String(vals.name ?? "").trim();
      if (!to || to === rules.ruleProfile) return;
      try {
        const v = await svcCall("rules_profiles_rename", { from: rules.ruleProfile, to });
        applyProfiles(v, to);
        await refreshRules();
        feedback.notify("ok", `已重命名为 ${to}`);
      } catch (e) {
        feedback.notify("error", `重命名规则配置失败: ${String(e)}`);
      }
    },
  );
}

export function deleteProfile(): void {
  ui.profileMenuOpen = false;
  if (rules.ruleProfiles.length <= 1) {
    feedback.notify("error", "至少保留一个规则配置");
    return;
  }
  const name = rules.ruleProfile;
  dialogs.openDialog(
    {
      title: "删除规则配置",
      note: `确定删除配置「${name}」？该配置中的规则将一并删除。`,
      fields: [],
      submitLabel: "删除",
    },
    async () => {
      try {
        const v = await svcCall("rules_profiles_delete", { name });
        applyProfiles(v);
        await refreshRules();
        feedback.notify("ok", `已删除规则配置 ${name}`);
      } catch (e) {
        feedback.notify("error", `删除规则配置失败: ${String(e)}`);
      }
    },
  );
}

/** Pane checkbox in a rule list: persist the enabled flag. */
export async function onToggleRule(id: number, enabled: boolean): Promise<void> {
  const target = rules.rulesRaw.find((r) => Number(r.id) === id);
  if (!target) return;
  const name = String(target.name ?? "");
  const wasOnlyCapture =
    String((target.action as Record<string, unknown> | undefined)?.type ?? "") === "only_capture";
  try {
    await svcCall("rules_set_enabled", { id, enabled });
    feedback.notify("ok", `${enabled ? "已启用" : "已禁用"}规则 ${name}`);
    await refreshRules();
    // Disabling the last enabled only_capture rule lifts the capture restriction.
    if (
      wasOnlyCapture &&
      !enabled &&
      !rules.rules.some((r) => r.kind === "only_capture" && r.enabled)
    ) {
      await restoreGlobalCapture(false);
    }
  } catch (e) {
    feedback.notify("error", `更新规则失败: ${String(e)}`);
  }
}

/** Disable every enabled only_capture rule and reset capture to global. */
export async function restoreGlobalCapture(report = true): Promise<void> {
  try {
    const enabledOnly = rules.rulesRaw.filter(
      (r) =>
        String((r.action as Record<string, unknown> | undefined)?.type ?? "") === "only_capture" &&
        r.enabled !== false,
    );
    for (const r of enabledOnly) {
      await svcCall("rules_set_enabled", { id: Number(r.id), enabled: false });
    }
    capture.resetToGlobal();
    if (capture.running) {
      await svcCall("capture_start", { mode: "http_only", whitelist: capture.whitelistPayload() });
    }
    await refreshRules();
    if (report) feedback.notify("ok", "已恢复全局捕获");
  } catch (e) {
    feedback.notify("error", `恢复全局捕获失败: ${String(e)}`);
  }
}

/** Pane edit button: open the matching dialog prefilled with the rule. */
export function onEditRule(rule: AuxRule): void {
  const raw = rules.rulesRaw.find((r) => Number(r.id) === Number(rule.id ?? -1));
  if (!raw) {
    feedback.notify("error", "找不到对应的规则");
    return;
  }
  const kind = dialogKindForRule(raw);
  if (!kind) {
    feedback.notify("info", "该规则类型暂不支持在对话框中编辑");
    return;
  }
  dialogs.openRuleDialog(kind, raw as unknown as BackendRule);
}

/** Pane delete button: remove the rule and lift only-capture if it was the last. */
export async function onDeleteRule(id: number): Promise<void> {
  const target = rules.rulesRaw.find((r) => Number(r.id) === id);
  const name = String(target?.name ?? "");
  const wasOnlyCapture =
    String((target?.action as Record<string, unknown> | undefined)?.type ?? "") === "only_capture";
  try {
    await svcCall("rules_remove", { id });
    feedback.notify("ok", `已删除规则 ${name}`.trim());
    await refreshRules();
    if (wasOnlyCapture && !rules.rules.some((r) => r.kind === "only_capture" && r.enabled)) {
      await restoreGlobalCapture(false);
      feedback.notify("info", "已恢复全局捕获");
    }
  } catch (e) {
    feedback.notify("error", `删除规则失败: ${String(e)}`);
  }
}

/** Rule dialog save: validates, maps to a backend rule and adds/updates it. */
export async function saveRuleDialog(vals: RuleVals, kind: RuleFormKind): Promise<string | void> {
  const built = buildRuleFromVals(kind, vals);
  if (!built.ok) {
    feedback.notify("error", built.error);
    return built.error;
  }
  const rule = built.value;
  const label = ruleKindLabel(rule.action.type);
  const editing = dialogs.editingRule;
  try {
    if (editing && editing.id !== undefined) {
      const update = {
        ...rule,
        id: editing.id,
        enabled: editing.enabled !== false,
        pause_on_match: editing.pause_on_match === true,
      };
      await svcCall("rules_update", { rule: update });
      dialogs.editingRule = null;
      feedback.notify("ok", `已更新${label}规则 ${rule.name}`);
    } else {
      await svcCall("rules_add", { rule });
      feedback.notify("ok", `已保存${label}规则 ${rule.name}`);
    }
    await refreshRules();
    return;
  } catch (e) {
    const message = `保存失败: ${e instanceof Error ? e.message : String(e)}`;
    feedback.notify("error", `保存${label}规则失败: ${String(e)}`);
    return message;
  }
}

/** Pane 导出 button: dump this rule kind as a JSON file. */
export async function exportRules(kind: "filter" | "highlight"): Promise<void> {
  try {
    const picked = rules.rulesRaw.filter(
      (r) => String((r.action as Record<string, unknown> | undefined)?.type ?? "") === kind,
    );
    const path = await saveContent(JSON.stringify(picked, null, 2), `flowlens-${kind}-rules.json`);
    feedback.notify(
      "ok",
      `已导出 ${picked.length} 条${kind === "filter" ? "过滤" : "高亮"}规则 -> ${path}`,
    );
  } catch (e) {
    feedback.notify("error", `导出规则失败: ${String(e)}`);
  }
}
