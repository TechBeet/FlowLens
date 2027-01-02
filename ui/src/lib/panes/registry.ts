/**
 * Auxiliary pane registry: maps each canonical `AuxPaneId` (plus the legacy
 * `composer` / `convert` aliases) to its standalone pane component and the
 * AuxPanes props that component consumes.
 *
 * AuxPanes.svelte is a thin dispatcher over this table; adding a pane means
 * adding one component under ./panes and one entry here.
 */
import type { Component } from "svelte";
import type { TrafficEvent } from "../eventStore.svelte";
import type { AuxPaneId } from "../panes";
import type { SentResponse } from "../request";
import type { AuxRule, PaneId } from "./types";
import StructurePane from "./StructurePane.svelte";
import SummaryPane from "./SummaryPane.svelte";
import TimelinePane from "./TimelinePane.svelte";
import ComposerPane from "./ComposerPane.svelte";
import ConvertPane from "./ConvertPane.svelte";
import FilterPane from "./FilterPane.svelte";
import HighlightPane from "./HighlightPane.svelte";
import MessagesPane from "../MessagesPane.svelte";
import StatsPanes from "../StatsPanes.svelte";

/** All props AuxPanes can hand to a pane component. */
export interface PaneProps {
  pane: PaneId;
  event?: TrafficEvent;
  events?: TrafficEvent[];
  /** Real rule list from the backend (rules_list). */
  rules?: AuxRule[];
  /** Initial composer request-header text (one `名称: 值` per line). */
  headers?: string;
  /** Composer send callback (real `send_request`); resolves with the reply. */
  onsend?: (vals: {
    method: string;
    url: string;
    proto: string;
    body: string;
    headers?: string;
  }) => Promise<SentResponse | undefined>;
  /** Unified App feedback channel (response save result). */
  onnotify?: (kind: "info" | "ok" | "error", text: string) => void;
  /** 「+ 新建」on the filter / only-capture / highlight toolbars. */
  onnew?: (kind: "filter" | "onlycapture" | "highlight") => void;
  /** Rule checkbox toggle: App persists `rules_set_enabled`. */
  onToggle?: (id: number, enabled: boolean) => void;
  /** Rule edit button: App opens the matching dialog prefilled. */
  onedit?: (rule: AuxRule) => void;
  /** Rule delete button: App calls `rules_remove`. */
  ondelete?: (id: number) => void;
  /** 「查看所有规则」/ filter pane type dropdown preset from App. */
  filterKindPreset?: string;
  /** Filter pane type dropdown changed (keeps App's preset in sync). */
  onfilterkindchange?: (kind: string) => void;
  /** 「导出」on the filter / highlight toolbars (App saves a JSON file). */
  onexport?: (kind: "filter" | "highlight") => void;
  /** Bottom switch bar of the 转换 pane. */
  onswitchpane?: (pane: AuxPaneId) => void;
  /** Capture start (offsets in 消息/事件). */
  firstTs?: number;
  /** Active domain facet (structure highlighting). */
  currentDomain?: string;
  /** Row jump callback (messages / stats representative rows). */
  onselect?: (ev: TrafficEvent) => void;
  /** Structure pane: filter the main table by domain (toggle = 取消). */
  onfilterdomain?: (host: string, toggle?: boolean) => void;
  /** Content statistics: filter the main table by content type. */
  onfiltertype?: (type: string) => void;
}

export interface PaneEntry {
  /** Standalone component rendering this pane. */
  component: Component<PaneProps>;
  /** AuxPanes props this pane consumes (forwarded by `resolvePaneProps`). */
  props: readonly (keyof PaneProps)[];
}

const STATS_PANE: PaneEntry = {
  component: StatsPanes,
  props: ["pane", "events", "onselect", "onfilterdomain", "onfiltertype"],
};

/** Canonical pane table — one entry per `AuxPaneId`. */
const PANES: Record<AuxPaneId, PaneEntry> = {
  structure: {
    component: StructurePane,
    props: ["events", "currentDomain", "onfilterdomain"],
  },
  summary: {
    component: SummaryPane,
    props: ["event"],
  },
  timeline: {
    component: TimelinePane,
    props: ["events"],
  },
  messages: {
    component: MessagesPane,
    props: ["event", "events", "firstTs", "onselect"],
  },
  replay: {
    component: ComposerPane,
    props: ["headers", "onsend", "onnotify"],
  },
  transform: {
    component: ConvertPane,
    props: ["pane", "onswitchpane"],
  },
  filter: {
    component: FilterPane,
    props: [
      "rules",
      "filterKindPreset",
      "onfilterkindchange",
      "onnew",
      "onToggle",
      "onedit",
      "ondelete",
      "onexport",
    ],
  },
  highlight: {
    component: HighlightPane,
    props: ["rules", "onnew", "onToggle", "onedit", "ondelete", "onexport"],
  },
  "stats-domain": STATS_PANE,
  "stats-content": STATS_PANE,
  "stats-duration": STATS_PANE,
  "stats-size": STATS_PANE,
};

/** Legacy pane aliases accepted by AuxPanes (pre-existing call sites). */
const ALIASES: Record<"composer" | "convert", AuxPaneId> = {
  composer: "replay",
  convert: "transform",
};

/** Canonical `AuxPaneId` behind a legacy `composer` / `convert` alias. */
export function canonicalPaneId(pane: PaneId): AuxPaneId {
  if (pane === "composer") return ALIASES.composer;
  if (pane === "convert") return ALIASES.convert;
  return pane;
}

/** Registry lookup for one pane id (aliases resolve to their canonical entry). */
export function resolvePane(pane: PaneId): PaneEntry {
  return PANES[canonicalPaneId(pane)];
}

/** Props forwarded to the pane component: its registry `props` + `pane`. */
export function resolvePaneProps(pane: PaneId, ctx: PaneProps): PaneProps {
  const entry = resolvePane(pane);
  const out: Record<string, unknown> = { pane: ctx.pane };
  for (const key of entry.props) out[key] = ctx[key];
  return out as unknown as PaneProps;
}

/** Every canonical pane id covered by the registry. */
export const REGISTERED_PANE_IDS = Object.keys(PANES) as AuxPaneId[];
