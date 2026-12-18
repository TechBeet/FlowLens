/** Tauri command wrappers: the only place that talks to the desktop shell. */
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type { TrafficEvent } from "./eventStore.svelte";

/** One Svc JSON-RPC call, forwarded by the shell's pipe client. */
export async function svcCall(method: string, params?: unknown): Promise<unknown> {
  return invoke("svc_call", { method, params: params ?? null });
}

/** Subscribe to the shell's forwarded `traffic-batch` stream. */
export async function onTrafficBatch(cb: (events: TrafficEvent[]) => void): Promise<UnlistenFn> {
  return listen<{ events: TrafficEvent[] }>("traffic-batch", (event) =>
    cb(event.payload?.events ?? []),
  );
}

/** Subscribe to explicit lag notifications from the service bus. */
export async function onEventsLagged(cb: (skipped: number) => void): Promise<UnlistenFn> {
  return listen<{ skipped: number }>("events-lagged", (event) => cb(event.payload?.skipped ?? 0));
}

export interface ProbeConfig {
  mode: "live" | "fps" | "stress" | "replay";
  rows: number;
  events: number;
  durationMs: number;
  speedPxPerFrame: number;
  /** Mock replay script (FLOWLENS_PROBE=rows/replay modes). */
  script: string;
  out: string;
  exitOnFinish: boolean;
}

export async function probeConfig(): Promise<ProbeConfig> {
  return invoke<ProbeConfig>("probe_config");
}

/** Hand a probe report to the shell (writes JSON, optionally exits). */
export async function probeReport(report: unknown): Promise<void> {
  await invoke("probe_report", { report });
}

export interface BridgeStatus {
  subscribed: boolean;
  last_error: string | null;
}

export async function bridgeStatus(): Promise<BridgeStatus> {
  return invoke<BridgeStatus>("bridge_status");
}
