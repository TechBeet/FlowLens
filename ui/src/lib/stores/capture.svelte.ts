/**
 * Capture state machine, proxy/CA status, interception whitelist and MCP
 * endpoint status.
 */
import { feedback } from "./feedback.svelte";
import { rules } from "./rules.svelte";

export type CaptureMode = "live" | "fps" | "stress" | "replay";

/** MITM / transparent-capture status reported through `proxy_status`. */
export interface ProxyInfo {
  listen: string;
  ca_pem_path: string;
  ca_status: string;
  ca_pem?: string;
  running?: boolean;
  transparent?: boolean;
  engine?: string;
}

/**
 * Backend interception whitelist (CaptureConfig). The right-click
 * "仅捕获来自 X" pushes a process-only whitelist through capture_start;
 * an empty whitelist stays passive (all traffic passes, zero impact).
 */
export interface WhitelistConfig {
  process_whitelist: string[];
  domain_whitelist: string[];
  blacklist_mode: boolean;
  /** When true, hijack HTTPS for all apps (proxy software is still exempt). */
  capture_all: boolean;
  /** Capture every TCP port instead of only 80/443 (default true). */
  capture_all_ports?: boolean;
  /** Capture loopback traffic 127.0.0.1 / ::1 (default true). */
  capture_loopback?: boolean;
  /** Drop non-proxy UDP 443 (QUIC) to force a TCP 443 fallback (default true). */
  block_quic?: boolean;
}

class CaptureStore {
  /** Capture state machine (`init`/`connected`/`capturing`/`stopped`). */
  state = $state("init");
  mode = $state<CaptureMode>("live");
  proxyInfo = $state<ProxyInfo | null>(null);
  proxyNote = $state("");
  /** Events skipped by the service event pump lag notifications. */
  lagSkipped = $state(0);
  whitelist = $state<WhitelistConfig>({
    process_whitelist: [],
    domain_whitelist: [],
    blacklist_mode: false,
    capture_all: true, // 默认全局捕获
    capture_all_ports: true,
    capture_loopback: true,
    block_quic: true,
  });
  /** Live MCP bridge connection count (from `mcp_status`). */
  mcpClients = $state(0);
  mcpStatus = $state("就绪，等待连接");
  mcpEnabled = $state(false);

  running = $derived(this.state === "capturing");
  /** Capture health for the drawer's status field (historically misnamed mcpOn). */
  captureOk = $derived(
    this.state === "connected" ||
      this.state === "capturing" ||
      this.state.startsWith("start failed") ||
      this.state.startsWith("stop failed"),
  );
  /** Enabled only_capture rules drive the status bar's only-capture mode. */
  enabledOnlyCapture = $derived(rules.rules.filter((r) => r.kind === "only_capture" && r.enabled));
  /** Status bar capture mode label. */
  captureModeText = $derived.by(() => {
    if (!this.running) return "捕获: 已停止";
    if (this.enabledOnlyCapture.length > 0) {
      const targets = this.enabledOnlyCapture.map((r) => {
        const process = r.condition?.process;
        return typeof process === "string" && process.trim() ? process : r.name;
      });
      return `捕获: 仅 ${targets.join(", ")}`;
    }
    if (!this.whitelist.capture_all && this.whitelist.process_whitelist.length > 0) {
      return `捕获: 仅 ${this.whitelist.process_whitelist.join(", ")}`;
    }
    return "捕获: 全局 (所有应用)";
  });
  /** True while any only-capture restriction (rule or whitelist) is active. */
  onlyCaptureActive = $derived(
    this.running &&
      (this.enabledOnlyCapture.length > 0 ||
        (!this.whitelist.capture_all && this.whitelist.process_whitelist.length > 0)),
  );

  /**
   * CaptureConfig payload with the capture-scope flags always present
   * (defaults true for older payloads / test fixtures).
   */
  whitelistPayload(): WhitelistConfig {
    return {
      ...this.whitelist,
      capture_all_ports: this.whitelist.capture_all_ports ?? true,
      capture_loopback: this.whitelist.capture_loopback ?? true,
      block_quic: this.whitelist.block_quic ?? true,
    };
  }

  /** Clear the process/domain whitelist back to global capture, keeping scope flags. */
  resetToGlobal(): void {
    this.whitelist = {
      process_whitelist: [],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: true,
      capture_all_ports: this.whitelist.capture_all_ports ?? true,
      capture_loopback: this.whitelist.capture_loopback ?? true,
      block_quic: this.whitelist.block_quic ?? true,
    };
  }

  /** Capture state transitions also feed the frontend_log effect. */
  setState(next: string): void {
    this.state = next;
    feedback.setStatus(next);
  }
}

export const capture = new CaptureStore();
