<script lang="ts">
  import { untrack } from "svelte";
  import {
    HIGHLIGHT_COLUMNS,
    HIGHLIGHT_OPS,
    highlightValsFrom,
    type BackendRule,
    type HighlightRuleVals,
  } from "../ruleForm";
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
  let form = $state<HighlightRuleVals>(
    start
      ? highlightValsFrom(start)
      : {
          name: "",
          column: "URL",
          operator: "相同",
          value: "",
          useRegex: false,
          darkColor: "#ffffff",
          lightColor: "#000000",
          bold: false,
          wholeRow: false,
        },
  );
  let error = $state("");
  /** Latched open: keep the dialog up after saving for the next rule. */
  let pinned = $state(false);

  async function save(): Promise<void> {
    const vals: HighlightRuleVals = { ...form };
    const err = await submitRuleForm("highlight", vals, onsave);
    error = err ?? "";
    if (!err && !pinned) onclose();
  }

  const actions: DialogAction[] = [
    { label: "关闭", onclick: () => onclose() },
    { label: "确定", primary: true, onclick: () => void save() },
  ];
</script>

<DialogShell title="高亮规则" {error} pinnable bind:pinned {actions}>
  <FormRow label="规则名称" as="group">
    <input class="rdlg-grow" type="text" bind:value={form.name} placeholder="规则名称" />
    <button type="button" class="rdlg-btn" onclick={() => void save()}>保存</button>
  </FormRow>

  <FormRow label="列">
    <select bind:value={form.column}>
      {#each HIGHLIGHT_COLUMNS as c (c)}
        <option value={c}>{c}</option>
      {/each}
    </select>
  </FormRow>

  <FormRow label="表达式">
    <select bind:value={form.operator}>
      {#each HIGHLIGHT_OPS as o (o)}
        <option value={o}>{o}</option>
      {/each}
    </select>
  </FormRow>

  <FormRow label="值">
    <input class="rdlg-grow" type="text" bind:value={form.value} />
  </FormRow>

  <FormRow label="">
    <input type="checkbox" bind:checked={form.useRegex} />
    <span>使用正则表</span>
  </FormRow>

  <FormRow label="深色主题颜色">
    <input type="color" bind:value={form.darkColor} />
    <span class="rdlg-lbl">浅色主题颜色</span>
    <input type="color" bind:value={form.lightColor} />
  </FormRow>

  <FormRow label="">
    <input type="checkbox" bind:checked={form.bold} />
    <span>加粗</span>
    <input type="checkbox" bind:checked={form.wholeRow} />
    <span>整行</span>
  </FormRow>
</DialogShell>
