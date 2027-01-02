// @vitest-environment jsdom
/**
 * Status bar component tests (align-hdp-parity Task 11.1): capture mode,
 * feedback kind styling/text, MCP state, summary formatting and the
 * only-capture 「恢复全局」 action.
 */
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/svelte";
import StatusBar from "./StatusBar.svelte";

const SUMMARY = { requests: 12, bytes: 2 * 1024, micros: 1_200_000 };

describe("StatusBar", () => {
  it("renders capture mode, MCP state and the request/KB/seconds summary", () => {
    const { container } = render(StatusBar, {
      props: { mode: "捕获: 全局 (所有应用)", mcpEnabled: false, summary: SUMMARY },
    });
    expect(screen.getByText("捕获: 全局 (所有应用)")).toBeTruthy();
    expect(screen.getByText("MCP: 关")).toBeTruthy();
    expect(screen.getByText("12 个请求")).toBeTruthy();
    expect(screen.getByText("2.0 KB")).toBeTruthy();
    expect(screen.getByText("1.2 秒")).toBeTruthy();
    expect(container.querySelector(".sb-mcp")?.classList.contains("on")).toBe(false);
    // 「恢复全局」 only appears in only-capture mode (onrestore provided).
    expect(screen.queryByRole("button", { name: "恢复全局" })).toBeNull();
  });

  it("shows feedback text with its kind class and updates when props change", async () => {
    const { rerender } = render(StatusBar, {
      props: {
        mode: "捕获: 已停止",
        feedback: { kind: "ok", text: "已导出 3 行" },
        mcpEnabled: true,
        summary: { requests: 0, bytes: 0, micros: 0 },
      },
    });
    const ok = screen.getByText("已导出 3 行");
    expect(ok.classList.contains("ok")).toBe(true);
    expect(ok.classList.contains("error")).toBe(false);
    expect(screen.getByText("MCP: 开").classList.contains("on")).toBe(true);
    expect(screen.getByText("0 个请求")).toBeTruthy();
    expect(screen.getByText("0.0 KB")).toBeTruthy();
    expect(screen.getByText("0.0 秒")).toBeTruthy();

    await rerender({ feedback: { kind: "error", text: "导出失败: disk full" } });
    const error = screen.getByText("导出失败: disk full");
    expect(error.classList.contains("error")).toBe(true);
    expect(error.classList.contains("ok")).toBe(false);

    await rerender({ feedback: { kind: "info", text: "已定位到对应行" } });
    expect(screen.getByText("已定位到对应行").classList.contains("info")).toBe(true);

    await rerender({ feedback: null });
    expect(screen.queryByText("已定位到对应行")).toBeNull();
  });

  it("shows a dropped counter only when events were lost", async () => {
    const { rerender } = render(StatusBar, {
      props: { mode: "捕获: 全局 (所有应用)", mcpEnabled: false, summary: SUMMARY, dropped: 0 },
    });
    expect(screen.queryByText(/丢弃/)).toBeNull();

    await rerender({ dropped: 7 });
    expect(screen.getByText("丢弃 7")).toBeTruthy();

    await rerender({ dropped: 0 });
    expect(screen.queryByText(/丢弃/)).toBeNull();
  });

  it("shows 恢复全局 only when onrestore is set and invokes it on click", async () => {
    const onrestore = vi.fn();
    const { rerender } = render(StatusBar, {
      props: {
        mode: "捕获: 仅 chrome.exe",
        mcpEnabled: false,
        summary: SUMMARY,
        onrestore,
      },
    });
    expect(screen.getByText("捕获: 仅 chrome.exe")).toBeTruthy();
    const button = screen.getByRole("button", { name: "恢复全局" });
    await fireEvent.click(button);
    expect(onrestore).toHaveBeenCalledTimes(1);

    await rerender({ mode: "捕获: 全局 (所有应用)", onrestore: undefined });
    expect(screen.queryByRole("button", { name: "恢复全局" })).toBeNull();
  });
});
