/**
 * Capture lifecycle, proxy/CA status, MCP switch and the capture-status
 * drawer's focus hook.
 */
import { tick } from "svelte";
import { svcCall } from "../bridge";
import { capture } from "../stores/capture.svelte";
import { feedback } from "../stores/feedback.svelte";
import { selection, store } from "../stores/selection.svelte";
import { ui } from "../stores/ui.svelte";

export async function refreshProxy(): Promise<void> {
  try {
    const v = (await svcCall("proxy_status")) as Record<string, unknown>;
    capture.proxyInfo = {
      listen: String(v.listen ?? ""),
      ca_pem_path: String(v.ca_pem_path ?? ""),
      ca_status: String(v.ca_status ?? "not_installed"),
      ca_pem: String(v.ca_pem ?? ""),
      running: Boolean(v.running),
      transparent: Boolean(v.transparent),
      engine: String(v.engine ?? ""),
    };
    // Proxy status stays in the drawer; the MCP line is refreshed from
    // the backend's real mcp_status (bridge process count) below.
  } catch {
    // Service unavailable: the drawer shows the fallback status.
  }
}

/** Real MCP endpoint status: live bridge process count from the service. */
export async function refreshMcpStatus(): Promise<void> {
  try {
    const v = (await svcCall("mcp_status")) as Record<string, unknown>;
    capture.mcpStatus = String(v.text ?? "就绪，等待连接");
    capture.mcpClients = Number(v.clients ?? 0);
    capture.mcpEnabled = v.enabled !== false;
  } catch {
    capture.mcpStatus = "服务未运行";
    capture.mcpClients = 0;
  }
}

export async function installCa(): Promise<void> {
  try {
    const res = (await svcCall("ca_install", { scope: "user" })) as Record<string, unknown>;
    capture.proxyNote = `CA 证书已安装（${String(res.status ?? "")}）`;
    feedback.notify("ok", capture.proxyNote);
    await refreshProxy();
  } catch (e) {
    feedback.notify("error", `CA 安装失败: ${String(e)}`);
  }
}

/** Real MCP switch shared by the settings menu and the dialog checkbox. */
export async function setMcpEnabled(enabled: boolean): Promise<void> {
  try {
    const v = (await svcCall("mcp_set_enabled", { enabled })) as { enabled?: boolean };
    capture.mcpEnabled = typeof v.enabled === "boolean" ? v.enabled : enabled;
    feedback.notify("ok", `MCP 已${capture.mcpEnabled ? "启用" : "禁用"}`);
    await refreshMcpStatus();
  } catch (e) {
    feedback.notify("error", `MCP 开关失败: ${String(e)}`);
  }
}

export async function toggleMcpEnabled(): Promise<void> {
  await setMcpEnabled(!capture.mcpEnabled);
}

export type CaptureScopeKey = "capture_all_ports" | "capture_loopback" | "block_quic";

/** Push the current CaptureConfig; capture_start hot-updates a running engine. */
export async function pushWhitelist(): Promise<void> {
  if (!capture.running) return;
  try {
    await svcCall("capture_start", { mode: "http_only", whitelist: capture.whitelistPayload() });
  } catch (e) {
    feedback.notify("error", `更新捕获范围失败: ${String(e)}`);
  }
}

/** Toggle one capture-scope flag and hot-update the running backend. */
export async function setCaptureScope(key: CaptureScopeKey, value: boolean): Promise<void> {
  capture.whitelist = { ...capture.whitelist, [key]: value };
  await pushWhitelist();
}

export async function startCapture(): Promise<void> {
  ui.busy = true;
  try {
    store.reset();
    capture.lagSkipped = 0;
    selection.clearBookmarks();
    selection.selected = undefined;
    // A normal (toolbar) start clears any earlier right-click whitelist so
    // the backend returns to passive "capture everything" mode, while the
    // capture-scope toggles (ports/loopback/QUIC) are preserved.
    capture.resetToGlobal();
    await svcCall("capture_start", { mode: "http_only", whitelist: capture.whitelistPayload() });
    capture.setState("capturing");
    capture.proxyNote = "";
    await refreshProxy();
  } catch (e) {
    const message = String(e);
    // The service may already be capturing (for example from a previous
    // session); treat that as running instead of surfacing a false error.
    if (message.includes("already running")) {
      capture.setState("capturing");
      await refreshProxy();
    } else {
      capture.setState(`start failed: ${message}`);
      feedback.notify("error", `开始捕获失败: ${message}`);
    }
  } finally {
    ui.busy = false;
  }
}

export async function stopCapture(): Promise<void> {
  ui.busy = true;
  try {
    await svcCall("capture_stop");
    capture.setState("stopped");
    await refreshProxy();
  } catch (e) {
    capture.setState(`stop failed: ${String(e)}`);
    feedback.notify("error", `停止捕获失败: ${String(e)}`);
  } finally {
    ui.busy = false;
  }
}

export function toggleCapture(): void {
  if (capture.running) void stopCapture();
  else void startCapture();
}

/** Poll `get_status` and mirror `running` onto the toolbar state. */
export async function syncCaptureState(): Promise<void> {
  try {
    const v = (await svcCall("get_status")) as Record<string, unknown>;
    const running = Boolean(v.running);
    if (running && capture.state !== "capturing") capture.setState("capturing");
    else if (!running && capture.state === "capturing") capture.setState("stopped");
    else if (!running && capture.state === "init") capture.setState("connected");
  } catch {
    // Service down: keep the last known state.
  }
}

let caButtonEl: HTMLButtonElement | undefined;

/** Capture drawer registers its CA button so the banner can focus it. */
export function registerCaButton(el: HTMLButtonElement | undefined): void {
  caButtonEl = el;
}

export async function openCaHelp(): Promise<void> {
  ui.activePane = null;
  ui.messagesPaneOpen = false;
  ui.settingsMenu = null;
  ui.panelOpen = true;
  await tick();
  caButtonEl?.focus();
}
