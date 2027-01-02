/**
 * Backend rule list + rule profile state (规则：Main selector).
 */

export interface RuleRow {
  id: number;
  name: string;
  kind: string;
  enabled: boolean;
  hits: number;
  condition: Record<string, unknown>;
  action: Record<string, unknown>;
}

class RulesStore {
  /** Real rule list exposed to the Filter/Highlight auxiliary panes. */
  rules = $state<RuleRow[]>([]);
  /** Full backend rule objects (ids/enabled) for toggle + export. */
  rulesRaw = $state<Record<string, unknown>[]>([]);
  /** Rule profiles (规则：Main selector). */
  ruleProfile = $state("Main");
  ruleProfiles = $state<string[]>(["Main"]);
  /** Filter pane type drop-down preset (「查看所有规则」 leaves). */
  filterKind = $state("all");
}

export const rules = new RulesStore();
