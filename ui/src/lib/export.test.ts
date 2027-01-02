import { describe, expect, it } from "vitest";
import {
  EMPTY_FILTER,
  type RowFilter,
} from "./filter";
import {
  exportFilename,
  exportStamp,
  parseSettings,
  serializeSettings,
  visibleRows,
  type AppSettings,
} from "./export";
import type { EventMeta, HttpEvent } from "./eventStore.svelte";

function meta(timestamp_micros: number, pid = 100, name = "chrome.exe"): EventMeta {
  return {
    schema_version: 1,
    session_id: 1,
    timestamp_micros,
    direction: "outbound",
    process: { pid, name, arch: "x64", match_quality: "exact" },
  };
}

function http(over: Partial<HttpEvent> = {}): HttpEvent {
  return {
    type: "http",
    meta: meta(1_700_000_000_000_000),
    host: "api.example.com",
    method: "GET",
    path: "/v1/items",
    status: 200,
    content_type: "application/json",
    request_bytes: 100,
    response_bytes: 200,
    duration_micros: 50_000,
    engine: "proxy",
    ...over,
  };
}

describe("export helpers", () => {
  it("formats local-time export stamps and timestamped filenames", () => {
    const fixed = new Date(2027, 0, 2, 15, 30, 0);
    expect(exportStamp(fixed)).toBe("20270102-153000");
    expect(exportFilename("json", fixed)).toBe("flowlens-export-20270102-153000.json");
    expect(exportFilename(".tsv", fixed)).toBe("flowlens-export-20270102-153000.tsv");
    expect(exportFilename("xml", new Date(2026, 11, 31, 9, 5, 7))).toBe(
      "flowlens-export-20261231-090507.xml",
    );
  });

  it("exports exactly the filtered + sorted visible rows (identity = all rows)", () => {
    const rows = [
      http({ meta: meta(1), status: 200, method: "GET", duration_micros: 300_000 }),
      http({ meta: meta(2), status: 404, method: "POST", duration_micros: 100_000 }),
      http({ meta: meta(3), status: 200, method: "POST", duration_micros: 200_000 }),
    ];
    // Unfiltered, unsorted -> same rows in store order.
    expect(visibleRows(rows, EMPTY_FILTER)).toEqual(rows);

    const filter: RowFilter = { ...EMPTY_FILTER, status: "200" };
    expect(visibleRows(rows, filter).map((e) => e.meta.timestamp_micros)).toEqual([1, 3]);

    // Same pipeline as the table: sort by duration ascending on visible rows.
    const sorted = visibleRows(rows, filter, "dur", "asc");
    expect(sorted.map((e) => (e.type === "http" ? e.duration_micros : 0))).toEqual([200_000, 300_000]);

    const byMethod = visibleRows(rows, { ...EMPTY_FILTER, method: "POST" });
    expect(byMethod.map((e) => e.meta.timestamp_micros)).toEqual([2, 3]);
  });

  it("round-trips settings documents including the rules snapshot", () => {
    const settings: AppSettings = {
      theme: "dark",
      layout: "right",
      autoScroll: false,
      showRaw: true,
      bookmarks: ["1000:http:1:100", "2000:http:1:100"],
      rules: {
        version: 1,
        current: "Main",
        profiles: { Main: [{ name: "hide-ads", action: { type: "filter" } }] },
      },
    };
    const text = serializeSettings(settings);
    expect(parseSettings(text)).toEqual(settings);
    expect(parseSettings(text).rules).toEqual(settings.rules);

    // Without a rules snapshot the field stays absent.
    const noRules: AppSettings = {
      theme: "dark",
      layout: "right",
      autoScroll: false,
      showRaw: true,
      bookmarks: ["1000:http:1:100", "2000:http:1:100"],
    };
    const parsed = parseSettings(serializeSettings(noRules));
    expect("rules" in parsed).toBe(false);
    expect(parsed.theme).toBe("dark");
  });

  it("validates imported settings and rejects malformed input", () => {
    expect(() => parseSettings("{not json")).toThrow(/设置解析失败/);
    // Invalid enum/flag values are ignored instead of corrupting state.
    expect(
      parseSettings({
        theme: "neon",
        layout: "left",
        autoScroll: "yes",
        showRaw: 1,
        bookmarks: ["ok", 42, null],
        rules: { version: 1 },
      }),
    ).toEqual({ bookmarks: ["ok"], rules: { version: 1 } });
    expect(() => parseSettings("[]")).toThrow(/设置解析失败/);
  });
});
