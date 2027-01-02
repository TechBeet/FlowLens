<script lang="ts">
  // HDP right-click menu with full cascading submenus. Dynamic leaf labels
  // are derived from the clicked row so "过滤掉" / "高亮" / "仅捕获" show
  // concrete conditions (应用程序=GTWall.exe, URL 开头为=http://..., 方法=GET).
  import type { TrafficEvent } from "./eventStore.svelte";
  import { appOf, domainOf, ipOf, statusText, typeOf, durationOf, contentBytesOf, fmtDuration, fmtKb } from "./columns";
  import type { RowContext } from "./columns";

  interface Props {
    x: number;
    y: number;
    ev: TrafficEvent;
    ctx: RowContext;
    /** Whether the clicked row supports replay (has a transaction id). */
    canReplay?: boolean;
    hasReqBody?: boolean;
    hasRespBody?: boolean;
    onaction: (action: string, payload?: Record<string, string>) => void;
    onclose: () => void;
  }
  let {
    x,
    y,
    ev,
    ctx,
    canReplay = false,
    hasReqBody = false,
    hasRespBody = false,
    onaction,
    onclose,
  }: Props = $props();

  // ---- dynamic row-derived values (HDP builds leaves from the selected row) ----
  const app = $derived(appOf(ev));
  const domain = $derived(domainOf(ev));
  const ip = $derived(ipOf(ev, ctx));
  const status = $derived(statusText(ev));
  const type = $derived(typeOf(ev));
  const method = $derived(ev.type === "http" ? ev.method : "GET");
  const path = $derived(ev.type === "http" ? ev.path || "" : "");
  const durSec = $derived.by(() => {
    const d = durationOf(ev);
    return d === undefined ? "0.000" : fmtDuration(d);
  });
  const sizeKb = $derived.by(() => {
    const b = contentBytesOf(ev);
    return b === null ? "0.000" : fmtKb(b);
  });
  // Speed = size / duration (KB/s). HDP highlight leaf is "速度<=X KB/秒".
  const speedKbs = $derived.by(() => {
    const b = contentBytesOf(ev);
    const d = durationOf(ev);
    if (b === null || !d || d <= 0) return "0.000";
    const secs = d / 1000.0;
    return (b / 1024 / secs).toFixed(3);
  });

  // ---- open-submenu state (only one branch open at a time, HDP style) ----
  let openBranch = $state<string | null>(null);
  function toggle(id: string): void {
    openBranch = openBranch === id ? null : id;
  }

  const COPY_ITEMS = $derived([
    { action: "copy-cell", label: "单元格文本" },
    { action: "copy-url", label: "URL" },
    { action: "copy-resp", label: "响应内容", disabled: !hasRespBody },
    { action: "copy-req", label: "请求内容", disabled: !hasReqBody },
    { action: "copy-headers", label: "头部" },
    { action: "copy-row", label: "行" },
    { action: "copy-curl", label: "复制为 cURL" },
  ]);

  // 过滤掉 dynamic leaves (HDP builds these from the selected row).
  const FILTER_OUT_LEAVES = $derived(
    [
      { action: "fo-app", label: `应用程序=${app}`, payload: { kind: "app", value: app } },
      { action: "fo-url", label: `URL 开头为=${path}`, payload: { kind: "url_prefix", value: path } },
      { action: "fo-method", label: `方法=${method}`, payload: { kind: "method", value: method } },
      { action: "fo-ip", label: `IP 地址=${ip}`, payload: { kind: "ip", value: ip } },
    ].filter((l) => l.payload.value && l.payload.value !== "—") as { action: string; label: string; payload: Record<string, string> }[],
  );

  // 高亮 dynamic leaves.
  const HIGHLIGHT_LEAVES = $derived(
    [
      { action: "hl-app", label: `应用程序=${app}`, payload: { kind: "app", value: app } },
      { action: "hl-url", label: `URL 开头为=${path}`, payload: { kind: "url_prefix", value: path } },
      { action: "hl-type", label: `类型=${type}`, payload: { kind: "type", value: type } },
      { action: "hl-status", label: `状态=${status}`, payload: { kind: "status", value: status } },
      { action: "hl-method", label: `方法=${method}`, payload: { kind: "method", value: method } },
      { action: "hl-domain", label: `域名=${domain}`, payload: { kind: "domain", value: domain } },
      { action: "hl-ip", label: `IP 地址=${ip}`, payload: { kind: "ip", value: ip } },
      { action: "hl-dur", label: `耗时>=${durSec} 秒`, payload: { kind: "dur_min", value: durSec } },
      { action: "hl-size", label: `大小>=${sizeKb} KB`, payload: { kind: "size_min", value: sizeKb } },
      { action: "hl-speed", label: `速度<=${speedKbs} KB/秒`, payload: { kind: "speed_max", value: speedKbs } },
    ].filter((l) => l.payload.value && l.payload.value !== "—") as { action: string; label: string; payload: Record<string, string> }[],
  );

  function run(action: string, payload?: Record<string, string>): void {
    openBranch = null;
    onaction(action, payload);
  }

  function onKey(event: KeyboardEvent): void {
    if (event.key === "Escape") {
      if (openBranch) openBranch = null;
      else onclose();
    }
  }

  // Keep the menu inside the viewport.
  let left = $derived(Math.max(4, Math.min(x, (globalThis.innerWidth ?? 1200) - 240)));
  let top = $derived(Math.max(4, Math.min(y, (globalThis.innerHeight ?? 800) - 420)));
</script>

<svelte:window onkeydown={onKey} />

<div
  class="backdrop"
  role="presentation"
  onmousedown={(e) => {
    if (e.target === e.currentTarget) onclose();
  }}
  oncontextmenu={(e) => {
    e.preventDefault();
    onclose();
  }}
>
  <div class="menu" role="menu" style="left: {left}px; top: {top}px" tabindex="-1">
    <!-- 复制 ▸ -->
    <button
      class="item"
      class:open={openBranch === "copy"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("copy")}
    >
      <span>复制</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "copy"}
      <div class="submenu" role="menu">
        {#each COPY_ITEMS as item (item.action)}
          <button
            class="item sub"
            role="menuitem"
            disabled={item.disabled}
            onclick={() => run(item.action)}
          >
            {item.label}
          </button>
        {/each}
      </div>
    {/if}

    <!-- 书签 ▸ -->
    <button
      class="item"
      class:open={openBranch === "bookmark"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("bookmark")}
    >
      <span>书签</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "bookmark"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("bookmark")}>
          切换书签 <span class="key">Ctrl+F2</span>
        </button>
        <button class="item sub" role="menuitem" onclick={() => run("bookmark-next")}>
          下一个书签 <span class="key">F2</span>
        </button>
        <button class="item sub" role="menuitem" onclick={() => run("bookmark-clear")}>清除所有书签</button>
      </div>
    {/if}

    <button class="item" role="menuitem" disabled={!canReplay} onclick={() => run("edit-send")}>
      编辑并发送
    </button>

    <div class="sep"></div>

    <!-- 仅捕获 ▸ -->
    <button
      class="item"
      class:open={openBranch === "only"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("only")}
    >
      <span>仅捕获</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "only"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("only-capture", { kind: "app", value: app })}>
          仅捕获来自 {app} 的流量
        </button>
        <button class="item sub" role="menuitem" onclick={() => run("only-new")}>新建仅捕获规则</button>
      </div>
    {/if}

    <!-- 过滤掉 ▸ -->
    <button
      class="item"
      class:open={openBranch === "fo"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("fo")}
    >
      <span>过滤掉</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "fo"}
      <div class="submenu" role="menu">
        {#each FILTER_OUT_LEAVES as l (l.action)}
          <button class="item sub" role="menuitem" onclick={() => run(l.action, l.payload)}>{l.label}</button>
        {/each}
        <div class="sep"></div>
        <button class="item sub" role="menuitem" onclick={() => run("fo-new")}>新建过滤规则</button>
        <button class="item sub" role="menuitem" onclick={() => run("fo-view")}>查看所有规则</button>
      </div>
    {/if}

    <!-- 高亮 ▸ -->
    <button
      class="item"
      class:open={openBranch === "hl"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("hl")}
    >
      <span>高亮</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "hl"}
      <div class="submenu" role="menu">
        {#each HIGHLIGHT_LEAVES as l (l.action)}
          <button class="item sub" role="menuitem" onclick={() => run(l.action, l.payload)}>{l.label}</button>
        {/each}
        <div class="sep"></div>
        <button class="item sub" role="menuitem" onclick={() => run("hl-new")}>新建自定义规则</button>
        <button class="item sub" role="menuitem" onclick={() => run("hl-view")}>查看所有规则</button>
      </div>
    {/if}

    <!-- 自动响应 ▸ -->
    <button
      class="item"
      class:open={openBranch === "ar"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("ar")}
    >
      <span>自动响应</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "ar"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("ar-503")}>503 服务不可用</button>
        <button class="item sub" role="menuitem" onclick={() => run("ar-302")}>302 Found</button>
        <button class="item sub" role="menuitem" onclick={() => run("ar-200")}>200 OK</button>
        <button class="item sub" role="menuitem" onclick={() => run("ar-file")}>使用文件</button>
        <div class="sep"></div>
        <button class="item sub" role="menuitem" onclick={() => run("ar-new")}>新建自定义规则</button>
        <button class="item sub" role="menuitem" onclick={() => run("ar-view")}>查看所有规则</button>
      </div>
    {/if}

    <!-- 修改头部 ▸ -->
    <button
      class="item"
      class:open={openBranch === "mh"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("mh")}
    >
      <span>修改头部</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "mh"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("mh-cors")}>添加 CORS 头部</button>
        <button class="item sub" role="menuitem" onclick={() => run("mh-nocache")}>禁用缓存</button>
        <button class="item sub" role="menuitem" onclick={() => run("mh-delcookie")}>删除 Cookie</button>
        <div class="sep"></div>
        <button class="item sub" role="menuitem" onclick={() => run("mh-new")}>新建自定义规则</button>
        <button class="item sub" role="menuitem" onclick={() => run("mh-view")}>查看所有规则</button>
      </div>
    {/if}

    <!-- 重定向连接 ▸ -->
    <button
      class="item"
      class:open={openBranch === "rd"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("rd")}
    >
      <span>重定向连接</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "rd"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("rd-8080", { target: "127.0.0.1:8080" })}>
          重定向到 127.0.0.1:8080
        </button>
        <button class="item sub" role="menuitem" onclick={() => run("rd-44301", { target: "127.0.0.1:44301" })}>
          重定向到 127.0.0.1:44301
        </button>
        <div class="sep"></div>
        <button class="item sub" role="menuitem" onclick={() => run("rd-new")}>新建自定义规则</button>
        <button class="item sub" role="menuitem" onclick={() => run("rd-view")}>查看所有规则</button>
      </div>
    {/if}

    <div class="sep"></div>

    <button
      class="item"
      class:open={openBranch === "save"}
      role="menuitem"
      aria-haspopup="true"
      onclick={() => toggle("save")}
    >
      <span>保存内容</span><span class="arrow">▸</span>
    </button>
    {#if openBranch === "save"}
      <div class="submenu" role="menu">
        <button class="item sub" role="menuitem" onclick={() => run("save-req")}>保存请求内容</button>
        <button class="item sub" role="menuitem" onclick={() => run("save-res")}>保存响应内容</button>
        <button class="item sub" role="menuitem" onclick={() => run("save-headers")}>保存头部</button>
      </div>
    {/if}
    <button class="item" role="menuitem" onclick={() => run("h2-tree")}>HTTP/2 连接树视图</button>

    <div class="sep"></div>

    <button class="item" role="menuitem" onclick={() => run("delete-selected")}>
      删除选中项 <span class="key">Del</span>
    </button>
    <button class="item" role="menuitem" onclick={() => run("clear-all")}>
      清空 <span class="key">Ctrl+L</span>
    </button>
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 50;
    background: transparent;
  }
  .menu {
    position: fixed;
    min-width: 200px;
    max-height: 80vh;
    overflow-y: auto;
    padding: 3px 0;
    background: var(--bg-raised, #ffffff);
    color: var(--text, #1a1a1a);
    border: 1px solid var(--border, #c8c8c8);
    box-shadow: 2px 3px 10px rgba(0, 0, 0, 0.5);
    font-family: "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
    font-size: 12px;
    outline: none;
  }
  .item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    box-sizing: border-box;
    padding: 4px 22px 4px 14px;
    background: none;
    border: none;
    font: inherit;
    color: inherit;
    text-align: left;
    cursor: pointer;
    white-space: nowrap;
    gap: 12px;
  }
  .item:hover:not(:disabled),
  .item.open {
    background: var(--accent, #0078d4);
    color: #ffffff;
  }
  .item:disabled {
    color: var(--text-dim, #6b6b6b);
    cursor: default;
  }
  .submenu {
    margin: 0;
    padding: 2px 0;
    background: var(--bg-input, #ffffff);
    border-top: 1px solid var(--border, #c8c8c8);
    border-bottom: 1px solid var(--border, #c8c8c8);
  }
  .item.sub {
    padding-left: 30px;
  }
  .arrow {
    color: var(--text-dim, #6b6b6b);
    font-size: 10px;
  }
  .key {
    color: var(--text-dim, #6b6b6b);
    font-size: 11px;
    font-family: Consolas, "Cascadia Mono", monospace;
  }
  .sep {
    height: 1px;
    margin: 3px 0;
    background: var(--border, #c8c8c8);
  }
</style>
