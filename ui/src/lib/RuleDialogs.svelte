<script lang="ts" module>
  /**
   * RuleDialogs — HDP modal dialogs dispatcher.
   *
   * Thin dispatcher: `dialog` selects one explicit variant component under
   * ./dialogs (highlight / filter / onlycapture / autoresp / modheader /
   * redirect / mcp). Each variant owns its form state, validation display and
   * save round trip; field → backend-rule mapping lives in ./ruleForm.
   */
  export type DialogKind =
    | "highlight"
    | "filter"
    | "onlycapture"
    | "autoresp"
    | "modheader"
    | "redirect"
    | "mcp";
</script>

<script lang="ts">
  import "./theme.css";
  import type { BackendRule, RuleFormKind, RuleVals } from "./ruleForm";
  import AutoRespRuleDialog from "./dialogs/AutoRespRuleDialog.svelte";
  import FilterRuleDialog from "./dialogs/FilterRuleDialog.svelte";
  import HighlightRuleDialog from "./dialogs/HighlightRuleDialog.svelte";
  import McpDialog from "./dialogs/McpDialog.svelte";
  import ModHeaderRuleDialog from "./dialogs/ModHeaderRuleDialog.svelte";
  import OnlyCaptureRuleDialog from "./dialogs/OnlyCaptureRuleDialog.svelte";
  import RedirectRuleDialog from "./dialogs/RedirectRuleDialog.svelte";

  interface Props {
    /** Which dialog body to render. Rendered only when `open` is true. */
    dialog: DialogKind;
    open: boolean;
    onclose: () => void;
    /**
     * Save callback. A returned string is treated as an inline error (the
     * dialog stays open); resolving without an error closes it unless the
     * pin latches it open.
     */
    onsave?: (vals: RuleVals, kind: RuleFormKind) => Promise<string | void> | string | void;
    /** Filter dialog: selectable application names. */
    apps?: string[];
    /** Existing rule being edited (null = create a new rule). */
    initial?: BackendRule | null;
    /** MCP dialog status line text (live, from `mcp_status`). */
    status?: string;
    /** MCP dialog: run a real connectivity test (ping + tools/list). */
    ontest?: () => void;
    /** MCP dialog: real enabled state (controlled, from `mcp_status`). */
    mcpEnabled?: boolean;
    /** MCP dialog: checkbox toggle (App wires it to `mcp_set_enabled`). */
    onmcpchange?: (enabled: boolean) => void;
  }
  let {
    dialog,
    open,
    onclose,
    onsave = () => {},
    apps = [],
    initial = null,
    status = "",
    ontest = () => {},
    mcpEnabled = false,
    onmcpchange = () => {},
  }: Props = $props();

  // Reset the form each time a dialog is (re)opened: the variant is keyed on
  // the dialog kind and the `initial` rule identity, so a new target remounts
  // it with fresh prefill state.
  let keySeq = 0;
  const initialKeys = new WeakMap<BackendRule, number>();

  function initialKey(rule: BackendRule | null): string {
    if (!rule) return "new";
    let id = initialKeys.get(rule);
    if (id === undefined) {
      id = ++keySeq;
      initialKeys.set(rule, id);
    }
    return `rule-${id}`;
  }

  const renderKey = $derived(`${dialog}:${initialKey(initial)}`);
</script>

{#if open}
  {#key renderKey}
    {#if dialog === "highlight"}
      <HighlightRuleDialog {initial} {onsave} {onclose} />
    {:else if dialog === "filter"}
      <FilterRuleDialog {apps} {initial} {onsave} {onclose} />
    {:else if dialog === "onlycapture"}
      <OnlyCaptureRuleDialog {apps} {initial} {onsave} {onclose} />
    {:else if dialog === "autoresp"}
      <AutoRespRuleDialog {initial} {onsave} {onclose} />
    {:else if dialog === "modheader"}
      <ModHeaderRuleDialog {initial} {onsave} {onclose} />
    {:else if dialog === "redirect"}
      <RedirectRuleDialog {initial} {onsave} {onclose} />
    {:else if dialog === "mcp"}
      <McpDialog {status} {ontest} {mcpEnabled} {onmcpchange} {onclose} />
    {/if}
  {/key}
{/if}
