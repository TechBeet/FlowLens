/**
 * Shared save round trip for the rule dialogs: validate the form values with
 * the pure `ruleForm` mapper first, then hand them to the caller's `onsave`.
 * A returned/validated error message keeps the dialog open with an inline
 * error; `null` means the rule was saved.
 */
import { buildRuleFromVals, type RuleFormKind, type RuleVals } from "../ruleForm";

export type RuleSaveFn = (
  vals: RuleVals,
  kind: RuleFormKind,
) => Promise<string | void> | string | void;

export async function submitRuleForm(
  kind: RuleFormKind,
  vals: RuleVals,
  onsave: RuleSaveFn,
): Promise<string | null> {
  const check = buildRuleFromVals(kind, vals);
  if (!check.ok) return check.error;
  try {
    const res = await onsave(vals, kind);
    if (typeof res === "string" && res) return res;
    return null;
  } catch (e) {
    return e instanceof Error ? e.message : String(e);
  }
}
