<script lang="ts">
  import { untrack } from "svelte";
  import { modHeaderValsFrom, type BackendRule, type ModHeaderRuleVals } from "../ruleForm";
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
  let form = $state<ModHeaderRuleVals>(
    start
      ? modHeaderValsFrom(start)
      : {
          name: "",
          urlValue: "",
          setText: "",
          removeText: "",
          responseSetText: "",
          responseRemoveText: "",
        },
  );
  let error = $state("");

  async function save(): Promise<void> {
    const vals: ModHeaderRuleVals = { ...form };
    const err = await submitRuleForm("modheader", vals, onsave);
    error = err ?? "";
    if (!err) onclose();
  }

  const actions: DialogAction[] = [
    { label: "关闭", onclick: () => onclose() },
    { label: "确定", primary: true, onclick: () => void save() },
  ];
</script>

<DialogShell title="修改头部规则" {error} {actions}>
  <FormRow label="规则名称">
    <input class="rdlg-grow" type="text" bind:value={form.name} placeholder="规则名称" />
  </FormRow>

  <FormRow label="匹配 URL">
    <input
      class="rdlg-grow"
      type="text"
      bind:value={form.urlValue}
      placeholder="包含此路径时生效"
    />
  </FormRow>

  <FormRow label="设置请求头（每行一个 Name: Value）" layout="stack">
    <textarea rows="3" bind:value={form.setText} placeholder="X-Custom: value"></textarea>
  </FormRow>

  <FormRow label="删除请求头（逗号或换行分隔名称）" layout="stack">
    <textarea rows="2" bind:value={form.removeText} placeholder="Cookie, X-Old"></textarea>
  </FormRow>

  <FormRow label="设置响应头（每行一个 Name: Value）" layout="stack">
    <textarea
      rows="3"
      bind:value={form.responseSetText}
      placeholder="Access-Control-Allow-Origin: *"
    ></textarea>
  </FormRow>

  <FormRow label="删除响应头（逗号或换行分隔名称）" layout="stack">
    <textarea rows="2" bind:value={form.responseRemoveText} placeholder="Server"></textarea>
  </FormRow>
</DialogShell>
