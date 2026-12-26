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

/** One paged read of an offloaded body (M4 BlobRef, hex payload). */
export interface BlobPage {
  data_hex: string;
  page_offset: number;
  page_len: number;
  total_len: number;
}

/** Page a body slice out of the service's blob store. */
export async function blobRead(
  ref: { store_id: number; offset: number; len: number },
  pageOffset = 0,
  pageLen = 64 * 1024,
): Promise<BlobPage> {
  return svcCall("blob_read", {
    store_id: ref.store_id,
    offset: ref.offset,
    len: ref.len,
    page_offset: pageOffset,
    page_len: pageLen,
  }) as Promise<BlobPage>;
}

/** Hex payload -> display text (lossy, like the inline body field). */
export function hexToText(hex: string): string {
  const bytes = new Uint8Array(Math.floor(hex.length / 2));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return new TextDecoder("utf-8").decode(bytes);
}

/** Export HTTP transactions as HAR1.2; returns the resolved path. */
export async function harExport(events: unknown[], path: string): Promise<string> {
  return invoke<string>("har_export", { eventsJson: JSON.stringify(events), path });
}

/** Import a HAR1.2 file back into `traffic-event` JSON. */
export async function harImport(path: string): Promise<unknown[]> {
  const json = await invoke<string>("har_import", { path });
  return JSON.parse(json) as unknown[];
}

/** Save a text payload (context-menu 保存内容); returns the resolved path. */
export async function saveContent(content: string, filename: string): Promise<string> {
  return invoke<string>("save_content", { content, filename });
}

export interface SystemProxyStatus {
  enabled: boolean;
  server: string;
}

/** Read-only snapshot of the Windows system proxy (never modifies it). */
export async function systemProxyStatus(): Promise<SystemProxyStatus> {
  return invoke<SystemProxyStatus>("system_proxy_status");
}

export async function openProxySettings(): Promise<void> {
  return invoke<void>("open_proxy_settings");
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
