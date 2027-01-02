<script lang="ts">
  import { untrack } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { autoRespValsFrom, type AutoRespRuleVals, type BackendRule } from "../ruleForm";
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
  let form = $state<AutoRespRuleVals>(
    start
      ? autoRespValsFrom(start)
      : {
          name: "",
          urlValue: "",
          status: 200,
          headersText: "",
          body: "ok",
          useFile: false,
          filePath: "",
        },
  );
  let error = $state("");
  let reading = $state(false);

  async function save(): Promise<void> {
    error = "";
    let vals: AutoRespRuleVals = { ...form };
    if (vals.useFile) {
      const path = vals.filePath.trim();
      if (!path) {
        error = "请填写本地文件路径";
        return;
      }
      reading = true;
      try {
        const content = await invoke<string>("read_file", { path });
        vals = { ...vals, body: content, useFile: false, filePath: "" };
      } catch (e) {
        error = `读取文件失败: ${e instanceof Error ? e.message : String(e)}`;
        return;
      } finally {
        reading = false;
      }
    }
    const err = await submitRuleForm("autoresp", vals, onsave);
    if (err) {
      error = err;
      return;
    }
    onclose();
  }

  const actions = $derived<DialogAction[]>([
    { label: "关闭", onclick: () => onclose() },
    {
      label: reading ? "读取文件…" : "确定",
      primary: true,
      onclick: () => void save(),
      disabled: reading,
    },
  ]);
</script>

<DialogShell
  title="自动响应规则"
  {error}
  note="匹配的请求将被本地应答，不再发往服务器。"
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
      placeholder="包含此路径时响应"
    />
  </FormRow>

  <FormRow label="返回状态码">
    <input
      class="rdlg-status-num"
      type="number"
      min="100"
      max="599"
      value={form.status}
      oninput={(e) => (form.status = Number(e.currentTarget.value))}
    />
    <span class="rdlg-hint">100-599</span>
  </FormRow>

  <FormRow label="响应头（每行一个 Name: Value）" layout="stack">
    <textarea rows="3" bind:value={form.headersText} placeholder="Content-Type: application/json"
    ></textarea>
  </FormRow>

  <FormRow label="响应体" as="group">
    <input type="checkbox" bind:checked={form.useFile} />
    <span>使用文件</span>
    {#if form.useFile}
      <input
        class="rdlg-grow"
        type="text"
        bind:value={form.filePath}
        placeholder="本地文件路径（.html/.htm/.xml/.css/.js/.txt/.json）"
      />
    {/if}
  </FormRow>

  {#if !form.useFile}
    <FormRow label="响应体内容" layout="stack">
      <textarea rows="5" bind:value={form.body}></textarea>
    </FormRow>
  {/if}
</DialogShell>
