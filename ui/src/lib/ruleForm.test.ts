/**
 * Rule dialog → backend rule mapping tests (align-hdp-parity Task 6 /
 * 6.5): every dialog field survives the round trip, invalid input is
 * rejected with a message and no unknown condition keys are emitted.
 */
import { describe, expect, it } from "vitest";
import {
  HIGHLIGHT_COLUMNS,
  HIGHLIGHT_OPS,
  FILTER_URL_OPS,
  autoRespRuleFrom,
  autoRespValsFrom,
  buildRuleFromVals,
  dialogKindForRule,
  filterCategoryOf,
  filterRuleFrom,
  filterValsFrom,
  highlightRuleFrom,
  highlightValsFrom,
  modHeaderRuleFrom,
  modHeaderValsFrom,
  onlyCaptureRuleFrom,
  parseHeaderLines,
  parseHeaderNames,
  redirectRuleFrom,
  redirectValsFrom,
  ruleKindLabel,
  validateHostPort,
  validateRegex,
  type AutoRespRuleVals,
  type BackendRule,
  type FilterRuleVals,
  type HighlightRuleVals,
} from "./ruleForm";

const HIGHLIGHT_BASE: HighlightRuleVals = {
  name: "",
  column: "URL",
  operator: "相同",
  value: "/api",
  useRegex: false,
  darkColor: "#ffd966",
  lightColor: "#ffd966",
  bold: true,
  wholeRow: true,
};

const FILTER_BASE: FilterRuleVals = {
  name: "",
  urlMatch: "完全匹配",
  urlValue: "",
  app: "",
  method: "",
  ip: "",
};

const AUTO_BASE: AutoRespRuleVals = {
  name: "",
  urlValue: "/api",
  status: 200,
  headersText: "",
  body: "ok",
  useFile: false,
  filePath: "",
};

function ok<T>(res: { ok: true; value: T } | { ok: false; error: string }): T {
  if (!res.ok) throw new Error(`expected ok, got error: ${res.error}`);
  return res.value;
}

function err(res: { ok: true; value: unknown } | { ok: false; error: string }): string {
  if (res.ok) throw new Error("expected error, got ok");
  return res.error;
}

describe("highlight dialog mapping", () => {
  it("exposes only backend-supported columns and operators", () => {
    expect([...HIGHLIGHT_COLUMNS]).toEqual([
      "URL",
      "应用程序",
      "状态",
      "方法",
      "类型",
      "域名",
      "IP地址",
    ]);
    expect([...HIGHLIGHT_OPS]).toEqual(["相同", "包含", "开头为", "结尾为", "正则"]);
  });

  it("maps column/operator/value/colors/bold/wholeRow to condition + action", () => {
    const rule = ok(
      highlightRuleFrom({
        ...HIGHLIGHT_BASE,
        name: "api-red",
        column: "域名",
        operator: "开头为",
        value: "api.",
        darkColor: "#112233",
        lightColor: "#ffd966",
      }),
    );
    expect(rule.name).toBe("api-red");
    expect(rule.condition).toEqual({
      field: "domain",
      op: "prefix",
      value: "api.",
    });
    expect(rule.action).toEqual({
      type: "highlight",
      color: "#112233",
      light_color: "#ffd966",
      dark_color: "#112233",
      bold: true,
      whole_row: true,
    });
  });

  it("maps every supported column to its backend field", () => {
    const expected: Record<string, string> = {
      URL: "url",
      应用程序: "process",
      状态: "status",
      方法: "method",
      类型: "type",
      域名: "domain",
      IP地址: "ip",
    };
    for (const [column, field] of Object.entries(expected)) {
      const rule = ok(highlightRuleFrom({ ...HIGHLIGHT_BASE, column, value: "x" }));
      expect(rule.condition.field).toBe(field);
      expect(rule.name).toBe(`highlight-${field}`);
    }
  });

  it("maps operators and the regex checkbox", () => {
    const ops: [string, string][] = [
      ["相同", "equals"],
      ["包含", "contains"],
      ["开头为", "prefix"],
      ["结尾为", "suffix"],
    ];
    for (const [label, op] of ops) {
      const rule = ok(highlightRuleFrom({ ...HIGHLIGHT_BASE, operator: label }));
      expect(rule.condition.op).toBe(op);
      expect(rule.condition.use_regex).toBeUndefined();
    }
    const regex = ok(
      highlightRuleFrom({
        ...HIGHLIGHT_BASE,
        operator: "包含",
        useRegex: true,
        value: "^https://.*\\.example\\.com",
      }),
    );
    expect(regex.condition.op).toBe("regex");
    expect(regex.condition.use_regex).toBe(true);
    const regexLabel = ok(
      highlightRuleFrom({ ...HIGHLIGHT_BASE, operator: "正则", value: "^/v[0-9]+" }),
    );
    expect(regexLabel.condition.op).toBe("regex");
    expect(regexLabel.condition.use_regex).toBe(true);
  });

  it("rejects invalid regex, empty value, bad column and bad colors", () => {
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, useRegex: true, value: "(" }))).toContain(
      "非法正则",
    );
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, value: "" }))).toContain("匹配值");
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, column: "用户" }))).toContain("不支持的列");
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, operator: "模糊" }))).toContain(
      "不支持的表达式",
    );
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, darkColor: "red" }))).toContain("颜色无效");
    expect(err(highlightRuleFrom({ ...HIGHLIGHT_BASE, lightColor: "#12" }))).toContain("颜色无效");
  });

  it("prefills the dialog from a highlight rule round trip", () => {
    const rule = ok(
      highlightRuleFrom({
        name: "regex-url",
        column: "URL",
        operator: "正则",
        value: "^https://.*\\.example\\.com",
        useRegex: true,
        darkColor: "#334455",
        lightColor: "#ffd966",
        bold: true,
        wholeRow: false,
      }),
    );
    const vals = highlightValsFrom(rule);
    expect(vals).toEqual({
      name: "regex-url",
      column: "URL",
      operator: "正则",
      value: "^https://.*\\.example\\.com",
      useRegex: true,
      darkColor: "#334455",
      lightColor: "#ffd966",
      bold: true,
      wholeRow: false,
    });
  });

  it("prefills legacy menu highlight rules without field/op", () => {
    const legacy: BackendRule = {
      name: "highlight-domain",
      condition: { host: "example.com" },
      action: { type: "highlight", color: "#ffe58f" },
    };
    const vals = highlightValsFrom(legacy);
    expect(vals.column).toBe("域名");
    expect(vals.operator).toBe("相同");
    expect(vals.value).toBe("example.com");
    expect(vals.useRegex).toBe(false);
    expect(vals.darkColor).toBe("#ffe58f");
    expect(vals.lightColor).toBe("#ffe58f");
    expect(vals.bold).toBe(false);
    expect(vals.wholeRow).toBe(false);
  });
});

describe("filter dialog mapping", () => {
  it("maps URL match modes to path_op and omits unknown fields", () => {
    const cases: [string, string][] = [
      ["完全匹配", "exact"],
      ["开头为", "prefix"],
      ["包含", "contains"],
    ];
    expect([...FILTER_URL_OPS]).toEqual(["完全匹配", "开头为", "包含"]);
    for (const [label, op] of cases) {
      const rule = ok(
        filterRuleFrom({ ...FILTER_BASE, urlMatch: label, urlValue: "/ads/", name: "f" }),
      );
      expect(rule.action).toEqual({ type: "filter" });
      expect(rule.condition).toEqual({ path_contains: "/ads/", path_op: op });
      const allowed = new Set(["path_contains", "path_op", "process", "method", "ip"]);
      for (const key of Object.keys(rule.condition)) expect(allowed.has(key)).toBe(true);
    }
  });

  it("omits path_op when the URL value is empty", () => {
    const rule = ok(
      filterRuleFrom({
        ...FILTER_BASE,
        urlMatch: "完全匹配",
        urlValue: "   ",
        app: "chrome.exe",
        method: "POST",
        ip: "1.2.3.4",
      }),
    );
    expect(rule.condition).toEqual({
      process: "chrome.exe",
      method: "POST",
      ip: "1.2.3.4",
    });
    expect(rule.name).toBe("filter-custom");
  });

  it("rejects an empty condition", () => {
    expect(err(filterRuleFrom({ ...FILTER_BASE }))).toContain("至少填写一项");
    expect(err(filterRuleFrom({ ...FILTER_BASE, method: "(全部)" }))).toContain("至少填写一项");
  });

  it("rejects an unsupported URL match mode", () => {
    expect(err(filterRuleFrom({ ...FILTER_BASE, urlMatch: "正则", urlValue: "/ads/" }))).toContain(
      "不支持的 URL 匹配方式",
    );
  });

  it("prefills the filter dialog from a backend rule", () => {
    const rule = ok(
      filterRuleFrom({
        name: "ads",
        urlMatch: "开头为",
        urlValue: "/ads/",
        app: "msedge.exe",
        method: "GET",
        ip: "93.184.216.34",
      }),
    );
    expect(filterValsFrom(rule)).toEqual({
      name: "ads",
      urlMatch: "开头为",
      urlValue: "/ads/",
      app: "msedge.exe",
      method: "GET",
      ip: "93.184.216.34",
    });
    // Missing path_op defaults to the backend's `contains` semantics.
    const legacy: BackendRule = {
      name: "legacy",
      condition: { path_contains: "/x" },
      action: { type: "filter" },
    };
    expect(filterValsFrom(legacy).urlMatch).toBe("包含");
  });
});

describe("only-capture rule dialog mapping", () => {
  it("uses the filter form fields with the only_capture action", () => {
    const rule = ok(
      onlyCaptureRuleFrom({ ...FILTER_BASE, app: "chrome.exe", urlMatch: "开头为", urlValue: "/api" }),
    );
    expect(rule.action).toEqual({ type: "only_capture" });
    expect(rule.condition).toEqual({
      path_contains: "/api",
      path_op: "prefix",
      process: "chrome.exe",
    });
    expect(rule.name).toBe("only-capture");
    expect(filterValsFrom(rule).app).toBe("chrome.exe");
  });

  it("requires at least one condition item", () => {
    expect(err(onlyCaptureRuleFrom({ ...FILTER_BASE }))).toContain("至少填写一项");
  });
});

describe("auto-responder dialog mapping", () => {
  it("parses status, headers and body", () => {
    const rule = ok(
      autoRespRuleFrom({
        name: "mock-api",
        urlValue: "/api",
        status: 503,
        headersText: "Content-Type: application/json\nX-Trace: abc:def\n",
        body: '{"ok":false}',
        useFile: false,
        filePath: "",
      }),
    );
    expect(rule.condition).toEqual({ path_contains: "/api" });
    expect(rule.action).toEqual({
      type: "mock",
      status: 503,
      headers: [
        ["Content-Type", "application/json"],
        ["X-Trace", "abc:def"],
      ],
      body: '{"ok":false}',
    });
  });

  it("uses the file content as the body when 使用文件 is checked", () => {
    const rule = ok(
      autoRespRuleFrom(
        {
          ...AUTO_BASE,
          useFile: true,
          filePath: "C:\\tmp\\page.html",
          body: "ignored",
        },
        "<html>hello</html>",
      ),
    );
    const action = rule.action;
    expect(action.type).toBe("mock");
    if (action.type === "mock") {
      expect(action.body).toBe("<html>hello</html>");
      expect(action.status).toBe(200);
    }
    expect(rule.condition).toEqual({ path_contains: "/api" });
  });

  it("rejects invalid status, bad headers and missing file info", () => {
    expect(err(autoRespRuleFrom({ ...AUTO_BASE, status: 99 }))).toContain("状态码无效");
    expect(err(autoRespRuleFrom({ ...AUTO_BASE, status: 600 }))).toContain("状态码无效");
    expect(err(autoRespRuleFrom({ ...AUTO_BASE, status: 200.5 }))).toContain("状态码无效");
    expect(err(autoRespRuleFrom({ ...AUTO_BASE, headersText: "bad-line" }))).toContain("格式无效");
    expect(
      err(autoRespRuleFrom({ ...AUTO_BASE, useFile: true, filePath: "" }, "x")),
    ).toContain("文件路径");
    expect(
      err(autoRespRuleFrom({ ...AUTO_BASE, useFile: true, filePath: "C:\\a.html" })),
    ).toContain("未能读取");
  });

  it("prefills the auto-responder dialog from a mock rule", () => {
    const rule: BackendRule = {
      name: "mock-json",
      condition: { path_contains: "/v1" },
      action: {
        type: "mock",
        status: 201,
        headers: [["Content-Type", "application/json"]],
        body: "{}",
      },
    };
    expect(autoRespValsFrom(rule)).toEqual({
      name: "mock-json",
      urlValue: "/v1",
      status: 201,
      headersText: "Content-Type: application/json",
      body: "{}",
      useFile: false,
      filePath: "",
    });
  });
});

describe("modify-headers dialog mapping", () => {
  it("supports multiple request and response headers", () => {
    const rule = ok(
      modHeaderRuleFrom({
        name: "cors",
        urlValue: "/api",
        setText: "Access-Control-Allow-Origin: *\nX-One: 1",
        removeText: "Cookie, X-Old\nX-Two",
        responseSetText: "X-Resp: yes\nCache-Control: no-store",
        responseRemoveText: "Server",
      }),
    );
    expect(rule.condition).toEqual({ path_contains: "/api" });
    expect(rule.action).toEqual({
      type: "modify",
      set: [
        ["Access-Control-Allow-Origin", "*"],
        ["X-One", "1"],
      ],
      remove: ["Cookie", "X-Old", "X-Two"],
      body: null,
      response_set: [
        ["X-Resp", "yes"],
        ["Cache-Control", "no-store"],
      ],
      response_remove: ["Server"],
    });
  });

  it("omits empty response arrays and rejects no-op/invalid input", () => {
    const onlyReq = ok(
      modHeaderRuleFrom({
        name: "",
        urlValue: "",
        setText: "X-A: b",
        removeText: "",
        responseSetText: "",
        responseRemoveText: "",
      }),
    );
    expect(onlyReq.condition).toEqual({});
    expect(onlyReq.name).toBe("modify-header");
    expect(onlyReq.action.type).toBe("modify");
    if (onlyReq.action.type === "modify") {
      expect(onlyReq.action.response_set).toBeUndefined();
      expect(onlyReq.action.response_remove).toBeUndefined();
    }
    expect(
      err(
        modHeaderRuleFrom({
          name: "",
          urlValue: "",
          setText: "",
          removeText: "",
          responseSetText: "",
          responseRemoveText: "",
        }),
      ),
    ).toContain("至少填写一项");
    expect(
      err(
        modHeaderRuleFrom({
          name: "",
          urlValue: "",
          setText: "no-colon",
          removeText: "",
          responseSetText: "",
          responseRemoveText: "",
        }),
      ),
    ).toContain("设置请求头");
    expect(
      err(
        modHeaderRuleFrom({
          name: "",
          urlValue: "",
          setText: "",
          removeText: "",
          responseSetText: "bad",
          responseRemoveText: "",
        }),
      ),
    ).toContain("设置响应头");
  });

  it("prefills the modify dialog including response headers", () => {
    const rule: BackendRule = {
      name: "cors",
      condition: { path_contains: "/api" },
      action: {
        type: "modify",
        set: [["X-A", "1"]],
        remove: ["Cookie"],
        body: null,
        response_set: [["X-R", "2"]],
        response_remove: ["Server"],
      },
    };
    expect(modHeaderValsFrom(rule)).toEqual({
      name: "cors",
      urlValue: "/api",
      setText: "X-A: 1",
      removeText: "Cookie",
      responseSetText: "X-R: 2",
      responseRemoveText: "Server",
    });
  });
});

describe("redirect dialog mapping", () => {
  it("validates host:port and builds a tcp_redirect rule", () => {
    expect(validateHostPort("127.0.0.1:8080")).toBeNull();
    expect(validateHostPort("localhost:443")).toBeNull();
    expect(validateHostPort("[::1]:8080")).toBeNull();
    expect(validateHostPort("example.com:65535")).toBeNull();

    expect(validateHostPort("example.com")).toContain("目标地址格式无效");
    expect(validateHostPort("example.com:0")).toContain("目标地址格式无效");
    expect(validateHostPort("example.com:65536")).toContain("目标地址格式无效");
    expect(validateHostPort("example.com:abc")).toContain("目标地址格式无效");
    expect(validateHostPort("::1:8080")).toContain("目标地址格式无效");
    expect(validateHostPort("ho st:80")).toContain("目标地址格式无效");
    expect(validateHostPort(":80")).toContain("目标地址格式无效");

    const rule = ok(
      redirectRuleFrom({ name: "", urlValue: "/api", target: "[::1]:8080" }),
    );
    expect(rule.action).toEqual({ type: "tcp_redirect", addr: "[::1]:8080" });
    expect(rule.condition).toEqual({ path_contains: "/api" });
    expect(rule.name).toBe("redirect-[::1]:8080");
    expect(err(redirectRuleFrom({ name: "", urlValue: "", target: "bad" }))).toContain(
      "目标地址格式无效",
    );
  });

  it("prefills tcp and legacy host redirects", () => {
    expect(
      redirectValsFrom({
        name: "r",
        condition: { path_contains: "/x" },
        action: { type: "tcp_redirect", addr: "127.0.0.1:8080" },
      }),
    ).toEqual({ name: "r", urlValue: "/x", target: "127.0.0.1:8080" });
    expect(
      redirectValsFrom({
        name: "legacy",
        condition: {},
        action: { type: "host_redirect", host: "example.com", port: 8443 },
      }).target,
    ).toBe("example.com:8443");
  });
});

describe("shared helpers", () => {
  it("parses header lines and name lists strictly", () => {
    expect(parseHeaderLines("A: 1\n\nB: 2:3")).toEqual({
      headers: [
        ["A", "1"],
        ["B", "2:3"],
      ],
      error: null,
    });
    expect(parseHeaderLines("no-colon").error).toContain("格式无效");
    expect(parseHeaderLines(": value").error).not.toBeNull();
    expect(parseHeaderNames("Cookie, X-A\nX-B\n, ")).toEqual(["Cookie", "X-A", "X-B"]);
  });

  it("validates regex syntax", () => {
    expect(validateRegex("^https://.*\\.example\\.com")).toBeNull();
    expect(validateRegex("(")).toContain("非法正则");
  });

  it("dispatches by kind and maps rule kinds to labels/categories", () => {
    const byKind = ok(
      buildRuleFromVals("onlycapture", { ...FILTER_BASE, app: "chrome.exe" }),
    );
    expect(byKind.action).toEqual({ type: "only_capture" });

    expect(dialogKindForRule({ action: { type: "highlight" } })).toBe("highlight");
    expect(dialogKindForRule({ action: { type: "only_capture" } })).toBe("onlycapture");
    expect(dialogKindForRule({ action: { type: "mock" } })).toBe("autoresp");
    expect(dialogKindForRule({ action: { type: "modify" } })).toBe("modheader");
    expect(dialogKindForRule({ action: { type: "tcp_redirect" } })).toBe("redirect");
    expect(dialogKindForRule({ action: { type: "host_redirect" } })).toBe("redirect");
    expect(dialogKindForRule({ action: { type: "ws_modify" } })).toBeNull();

    expect(ruleKindLabel("only_capture")).toBe("仅捕获");
    expect(ruleKindLabel("mock")).toBe("自动响应");
    expect(filterCategoryOf("tcp_redirect")).toBe("redirect");
    expect(filterCategoryOf("host_redirect")).toBe("redirect");
    expect(filterCategoryOf("ws_modify")).toBe("ws_modify");
  });
});
