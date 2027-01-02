<script lang="ts">
  import { untrack } from "svelte";
  import {
    FILTER_METHODS,
    FILTER_URL_OPS,
    filterValsFrom,
    type BackendRule,
    type FilterRuleVals,
  } from "../ruleForm";
  import DialogShell, { type DialogAction } from "./DialogShell.svelte";
  import FormRow from "./FormRow.svelte";
  import { submitRuleForm, type RuleSaveFn } from "./ruleSubmit";

  interface Props {
    /** `filter` (drop matches) or `onlycapture` (keep only matches). */
    kind: "filter" | "onlycapture";
    apps?: string[];
    initial?: BackendRule | null;
    onsave?: RuleSaveFn;
    onclose: () => void;
  }
  let { kind, apps = [], initial = null, onsave = () => {}, onclose }: Props = $props();

  const start = untrack(() => initial);
  let form = $state<FilterRuleVals>(
    start
      ? filterValsFrom(start)
      : { name: "", urlMatch: "完全匹配", urlValue: "", app: "", method: "", ip: "" },
  );
  let error = $state("");

  const appOptions = $derived<string[]>(
    form.app && !apps.includes(form.app) ? [...apps, form.app] : [...apps],
  );
  const methodOptions = $derived<string[]>(
    form.method && !FILTER_METHODS.includes(form.method as (typeof FILTER_METHODS)[number])
      ? [...FILTER_METHODS, form.method]
      : [...FILTER_METHODS],
  );

  async function save(): Promise<void> {
    const vals: FilterRuleVals = {
      ...form,
      method: form.method === "(全部)" ? "" : form.method,
    };
    const err = await submitRuleForm(kind, vals, onsave);
    error = err ?? "";
    if (!err) onclose();
  }

  const actions: DialogAction[] = [
    { label: "关闭", onclick: () => onclose() },
    { label: "确定", primary: true, onclick: () => void save() },
  ];
</script>

<DialogShell
  title={kind === "onlycapture" ? "仅捕获规则" : "过滤规则"}
  {error}
  note={kind === "onlycapture"
    ? "匹配的流量将被保留，其余流量将被丢弃。"
    : "匹配的流量将被永久丢弃；之后无法恢复或查看。"}
  {actions}
>
  <FormRow label="规则名称" as="group">
    <input class="rdlg-grow" type="text" bind:value={form.name} placeholder="规则名称" />
    <button type="button" class="rdlg-btn" onclick={() => void save()}>保存</button>
  </FormRow>

  <FormRow label="URL">
    <select bind:value={form.urlMatch}>
      {#each FILTER_URL_OPS as o (o)}
        <option value={o}>{o}</option>
      {/each}
    </select>
    <input class="rdlg-grow" type="text" bind:value={form.urlValue} />
  </FormRow>

  <FormRow label="应用程序">
    <select bind:value={form.app}>
      <option value="">(全部)</option>
      {#each appOptions as a (a)}
        <option value={a}>{a}</option>
      {/each}
    </select>
  </FormRow>

  <FormRow label="方法">
    <select bind:value={form.method}>
      {#each methodOptions as m (m)}
        <option value={m === "(全部)" ? "" : m}>{m}</option>
      {/each}
    </select>
  </FormRow>

  <FormRow label="IP地址">
    <input class="rdlg-grow" type="text" bind:value={form.ip} />
  </FormRow>
</DialogShell>
