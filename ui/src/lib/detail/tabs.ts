/**
 * Tab model for the HDP-style request|response panes:
 * Request: 头部 / 内容 / 原始 / JSON / 表单数据 / URL 参数
 * Response: 头部 / 内容 / 原始 / JSON
 */
export interface TabItem<K extends string = string> {
  key: K;
  label: string;
}

export type ReqTab = "headers" | "content" | "raw" | "json" | "form" | "query";
export type RespTab = "headers" | "content" | "raw" | "json";

export const REQ_TABS: TabItem<ReqTab>[] = [
  { key: "headers", label: "头部" },
  { key: "content", label: "内容" },
  { key: "raw", label: "原始" },
  { key: "json", label: "JSON" },
  { key: "form", label: "表单数据" },
  { key: "query", label: "URL 参数" },
];

export const RESP_TABS: TabItem<RespTab>[] = [
  { key: "headers", label: "头部" },
  { key: "content", label: "内容" },
  { key: "raw", label: "原始" },
  { key: "json", label: "JSON" },
];
