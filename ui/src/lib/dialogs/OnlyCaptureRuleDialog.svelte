<script lang="ts">
  import type { BackendRule } from "../ruleForm";
  import FilterRuleForm from "./FilterRuleForm.svelte";
  import type { RuleSaveFn } from "./ruleSubmit";

  interface Props {
    apps?: string[];
    initial?: BackendRule | null;
    onsave?: RuleSaveFn;
    onclose: () => void;
  }
  let { apps = [], initial = null, onsave = () => {}, onclose }: Props = $props();
</script>

<FilterRuleForm kind="onlycapture" {apps} {initial} {onsave} {onclose} />
