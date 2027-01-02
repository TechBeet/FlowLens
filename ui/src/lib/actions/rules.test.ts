/**
 * Rule action tests (align-hdp-parity Task 11.1): restoring global capture
 * disables every enabled only_capture rule, clears the whitelist and
 * restarts capture in global mode when running.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { restoreGlobalCapture } from "./rules";
import { capture } from "../stores/capture.svelte";
import { feedback } from "../stores/feedback.svelte";
import { rules } from "../stores/rules.svelte";

const mocks = vi.hoisted(() => ({
  svcCall: vi.fn(),
  saveContent: vi.fn(),
}));

vi.mock("../bridge", () => ({
  svcCall: mocks.svcCall,
  saveContent: mocks.saveContent,
}));

type BackendRuleObj = Record<string, unknown>;

function onlyRule(id: number, process: string, enabled = true): BackendRuleObj {
  return {
    id,
    name: `only-${id}`,
    enabled,
    condition: { process },
    action: { type: "only_capture" },
  };
}

let serverRules: BackendRuleObj[] = [];
let calls: { method: string; params: unknown }[] = [];
let notes: { kind: string; text: string }[] = [];

beforeEach(() => {
  serverRules = [];
  calls = [];
  notes = [];
  mocks.svcCall.mockReset();
  mocks.saveContent.mockReset();
  mocks.svcCall.mockImplementation(async (method: string, params?: unknown) => {
    calls.push({ method, params });
    if (method === "rules_list") {
      return { rules: serverRules, profile: "Main", profiles: ["Main"] };
    }
    if (method === "rules_set_enabled") {
      const p = params as { id: number; enabled: boolean };
      serverRules = serverRules.map((r) =>
        Number(r.id) === p.id ? { ...r, enabled: p.enabled } : r,
      );
      return {};
    }
    return {};
  });
  capture.state = "init";
  capture.whitelist = {
    process_whitelist: [],
    domain_whitelist: [],
    blacklist_mode: false,
    capture_all: true,
  };
  rules.rules = [];
  rules.rulesRaw = [];
  rules.ruleProfile = "Main";
  rules.ruleProfiles = ["Main"];
  feedback.feedback = null;
  vi.spyOn(feedback, "notify").mockImplementation((kind, text) => {
    notes.push({ kind, text });
    feedback.feedback = { kind, text };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("restoreGlobalCapture", () => {
  it("disables enabled only_capture rules, resets the whitelist and restarts global capture", async () => {
    serverRules = [
      onlyRule(1, "chrome.exe"),
      onlyRule(2, "msedge.exe"),
      onlyRule(3, "old.exe", false),
      {
        id: 4,
        name: "filter-ads",
        enabled: true,
        condition: { path_contains: "/ads" },
        action: { type: "filter" },
      },
    ];
    rules.rulesRaw = serverRules;
    capture.state = "capturing";
    capture.whitelist = {
      process_whitelist: ["chrome.exe"],
      domain_whitelist: ["example.com"],
      blacklist_mode: true,
      capture_all: false,
    };

    await restoreGlobalCapture();

    const toggles = calls.filter((c) => c.method === "rules_set_enabled").map((c) => c.params);
    expect(toggles).toEqual([
      { id: 1, enabled: false },
      { id: 2, enabled: false },
    ]);
    const start = calls.find((c) => c.method === "capture_start");
    expect(start?.params).toEqual({
      mode: "http_only",
      whitelist: {
        process_whitelist: [],
        domain_whitelist: [],
        blacklist_mode: false,
        capture_all: true,
        capture_all_ports: true,
        capture_loopback: true,
        block_quic: true,
      },
    });
    expect(capture.whitelist).toEqual({
      process_whitelist: [],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: true,
      capture_all_ports: true,
      capture_loopback: true,
      block_quic: true,
    });
    // The refreshed list only keeps the unrelated enabled filter rule.
    expect(rules.rules.filter((r) => r.enabled).map((r) => r.name)).toEqual(["filter-ads"]);
    expect(capture.captureModeText).toBe("捕获: 全局 (所有应用)");
    expect(capture.onlyCaptureActive).toBe(false);
    expect(notes).toEqual([{ kind: "ok", text: "已恢复全局捕获" }]);
  });

  it("does not restart capture when stopped and stays silent with report=false", async () => {
    serverRules = [onlyRule(1, "chrome.exe")];
    rules.rulesRaw = serverRules;
    capture.state = "stopped";
    capture.whitelist = {
      process_whitelist: ["chrome.exe"],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: false,
    };

    await restoreGlobalCapture(false);

    expect(calls.map((c) => c.method)).toEqual(["rules_set_enabled", "rules_list"]);
    expect(capture.whitelist.capture_all).toBe(true);
    expect(rules.rulesRaw[0]?.enabled).toBe(false);
    expect(notes).toEqual([]);
  });

  it("reports an error and leaves the whitelist untouched when a rule update fails", async () => {
    serverRules = [onlyRule(1, "chrome.exe")];
    rules.rulesRaw = serverRules;
    capture.state = "capturing";
    const restricted = {
      process_whitelist: ["chrome.exe"],
      domain_whitelist: [],
      blacklist_mode: false,
      capture_all: false,
    };
    capture.whitelist = { ...restricted };
    mocks.svcCall.mockImplementation(async (method: string, params?: unknown) => {
      calls.push({ method, params });
      if (method === "rules_set_enabled") throw new Error("rpc down");
      return {};
    });

    await restoreGlobalCapture();

    expect(notes).toEqual([
      { kind: "error", text: "恢复全局捕获失败: Error: rpc down" },
    ]);
    expect(capture.whitelist).toEqual(restricted);
    expect(calls.some((c) => c.method === "capture_start")).toBe(false);
  });
});
