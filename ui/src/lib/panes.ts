/**
 * Bottom aux-pane identifiers shared by the SideRail, App and AuxPanes.
 *
 * App imports this module so the rail ids, the pane switcher and the
 * `<AuxPanes pane={...}>` prop all agree on one canonical set of ids.
 */

export type AuxPaneId =
  | "structure"
  | "summary"
  | "timeline"
  | "messages"
  | "replay"
  | "transform"
  | "filter"
  | "highlight"
  | "stats-domain"
  | "stats-content"
  | "stats-duration"
  | "stats-size";

/** Display title of every pane (the aux-pane header / rail tooltip). */
export const PANE_LABELS: Record<AuxPaneId, string> = {
  structure: "结构",
  summary: "摘要",
  timeline: "时间线",
  messages: "消息",
  replay: "提交器",
  transform: "转换",
  filter: "筛选",
  highlight: "高亮",
  "stats-domain": "按域名统计",
  "stats-content": "按内容类型统计",
  "stats-duration": "按耗时统计",
  "stats-size": "按大小统计",
};
