<script lang="ts">
  import { untrack } from "svelte";
  import { redirectValsFrom, type BackendRule, type RedirectRuleVals } from "../ruleForm";
  import DialogShell, { type DialogAction } from "./DialogShell.svelte";
  import FormRow from "./FormRow.svelte";
  import { submitRuleForm, type RuleSaveFn } from "./ruleSubmit";

  interface Props {
    initial?: BackendRule | null;
    onsave?: RuleSaveFn;
    onclose: () => void;
  }
  let { initial = null, onsave = () => {}, onclose }: Props = $props();

  const start = untrack(() => initial);
  let form = $state<RedirectRuleVals>(
    start ? redirectValsFrom(start) : { name: "", urlValue: "", target: "127.0.0.1:8080" },
  );
  let error = $state("");

  async function save(): Promise<void> {
    const vals: RedirectRuleVals = { ...form };
    const err = await submitRuleForm("redirect", vals, onsave);
    error = err ?? "";
    if (!err) onclose();
  }

  const actions: DialogAction[] = [
    { label: "关闭", onclick: () => onclose() },
    { label: "确定", primary: true, onclick: () => void save() },
  ];
</script>

<DialogShell
  title="重定向规则"
  {error}
  note="匹配的连接将改连到目标地址（TCP 层重定向）。"
  {actions}
>
  <FormRow label="规则名称">
    <input class="rdlg-grow" type="text" bind:value={form.name} placeholder="规则名称" />
  </FormRow>

  <FormRow label="匹配 URL">
    <input
      class="rdlg-grow"
      type="text"
      bind:value={form.urlValue}
      placeholder="包含此路径时重定向"
    />
  </FormRow>

  <FormRow label="目标地址">
    <input
      class="rdlg-grow"
      type="text"
      bind:value={form.target}
      placeholder="host:port（IPv6 用 [addr]:port）"
    />
  </FormRow>
</DialogShell>
