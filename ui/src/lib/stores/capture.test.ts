/**
 * Capture store tests (align-hdp-parity Task 11.1): status bar capture mode
 * text and the only-capture active flag derived from enabled only_capture
 * rules and the legacy whitelist.
 */
import { beforeEach, describe, expect, it } from "vitest";
import { capture } from "./capture.svelte";
import { rules, type RuleRow } from "./rules.svelte";

function rule(over: Partial<RuleRow> = {}): RuleRow {
  return {
    id: 1,
    name: "only-chrome",
    kind: "only_capture",
    enabled: true,
    hits: 0,
    condition: {},
    action: { type: "only_capture" },
    ...over,
  };
}

beforeEach(() => {
  capture.state = "init";
  capture.whitelist = {
    process_whitelist: [],
    domain_whitelist: [],
    blacklist_mode: false,
    capture_all: true,
  };
  rules.rules = [];
  rules.rulesRaw = [];
});

describe("capture mode text", () => {
  it("reports stopped when capture is not running", () => {
    expect(capture.captureModeText).toBe("捕获: 已停止");
    expect(capture.onlyCaptureActive).toBe(false);

    capture.whitelist = {
      process_whitelist: ["chrome.exe"],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: false,
    };
    expect(capture.captureModeText).toBe("捕获: 已停止");
    expect(capture.onlyCaptureActive).toBe(false);
  });

  it("reports global mode when running with no enabled only_capture rule or whitelist", () => {
    capture.state = "capturing";
    expect(capture.captureModeText).toBe("捕获: 全局 (所有应用)");
    expect(capture.onlyCaptureActive).toBe(false);

    rules.rules = [
      rule({ id: 1, enabled: false, condition: { process: "chrome.exe" } }),
      rule({ id: 2, name: "hl", kind: "highlight", condition: { process: "chrome.exe" } }),
    ];
    expect(capture.captureModeText).toBe("捕获: 全局 (所有应用)");
    expect(capture.onlyCaptureActive).toBe(false);
  });

  it("derives 捕获: 仅 <process> from enabled only_capture rules", () => {
    capture.state = "capturing";
    rules.rules = [rule({ id: 1, name: "chrome-rule", condition: { process: "chrome.exe" } })];
    expect(capture.enabledOnlyCapture).toHaveLength(1);
    expect(capture.captureModeText).toBe("捕获: 仅 chrome.exe");
    expect(capture.onlyCaptureActive).toBe(true);

    // Missing/blank process falls back to the rule name.
    rules.rules = [rule({ id: 2, name: "clip", condition: { process: "   " } })];
    expect(capture.captureModeText).toBe("捕获: 仅 clip");

    rules.rules = [
      rule({ id: 1, condition: { process: "chrome.exe" } }),
      rule({ id: 2, condition: { process: "msedge.exe" } }),
    ];
    expect(capture.captureModeText).toBe("捕获: 仅 chrome.exe, msedge.exe");
  });

  it("supports the legacy process whitelist mode and returns global once reset", () => {
    capture.state = "capturing";
    capture.whitelist = {
      process_whitelist: ["foo.exe"],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: false,
    };
    expect(capture.captureModeText).toBe("捕获: 仅 foo.exe");
    expect(capture.onlyCaptureActive).toBe(true);

    capture.whitelist = { ...capture.whitelist, capture_all: true };
    expect(capture.captureModeText).toBe("捕获: 全局 (所有应用)");
    expect(capture.onlyCaptureActive).toBe(false);
  });

  it("normalizes capture-scope flags in the whitelist payload", () => {
    capture.whitelist = {
      process_whitelist: [],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: true,
    };
    expect(capture.whitelistPayload()).toEqual({
      process_whitelist: [],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: true,
      capture_all_ports: true,
      capture_loopback: true,
      block_quic: true,
    });
    capture.whitelist = {
      ...capture.whitelist,
      capture_all_ports: false,
      capture_loopback: false,
      block_quic: false,
    };
    expect(capture.whitelistPayload().block_quic).toBe(false);
    capture.resetToGlobal();
    // Resetting the process whitelist keeps the user's scope toggles.
    expect(capture.whitelist.capture_all_ports).toBe(false);
    expect(capture.whitelist.capture_loopback).toBe(false);
    expect(capture.whitelist.block_quic).toBe(false);
  });
});
