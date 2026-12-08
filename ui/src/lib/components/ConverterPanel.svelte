<script lang="ts">
  // URL / Base64 / Hex converter — pure frontend utility, no backend needed.
  // Matches HTTP Debugger Pro's built-in converter.

  type Tab = 'url' | 'base64' | 'hex';

  let { sessionData } = $props();

  let activeTab = $state<Tab>('hex');

  // URL encoding
  let urlInput = $state('');
  let urlEncoded = $state('');
  let urlDecoded = $state('');

  // Base64
  let base64Input = $state('');
  let base64Encoded = $state('');
  let base64Decoded = $state('');

  // Hex
  let hexInput = $state('');
  let hexEncoded = $state('');
  let hexDecoded = $state('');

  // 当 sessionData 变化时，自动填充 Hex 输入框 (#59 Hex 原始字节同源)
  $effect(() => {
    const body = (sessionData as any)?.body;
    if (body) {
      const bytes = typeof body === 'string'
        ? Array.from(body).map((c: string) => c.charCodeAt(0))
        : Array.from(body as Uint8Array);
      hexInput = bytes.map((b: number) => b.toString(16).padStart(2, '0')).join(' ');
    }
  });

  // URL encode/decode
  $effect(() => {
    if (urlInput) {
      try {
        urlEncoded = encodeURIComponent(urlInput);
      } catch {
        urlEncoded = '编码错误';
      }
      try {
        urlDecoded = decodeURIComponent(urlInput);
      } catch {
        urlDecoded = '解码错误（输入不是有效的 URL 编码）';
      }
    } else {
      urlEncoded = '';
      urlDecoded = '';
    }
  });

  // Base64 encode/decode
  $effect(() => {
    if (base64Input) {
      try {
        base64Encoded = btoa(unescape(encodeURIComponent(base64Input)));
      } catch {
        base64Encoded = '编码错误';
      }
      try {
        base64Decoded = decodeURIComponent(escape(atob(base64Input)));
      } catch {
        base64Decoded = '解码错误（输入不是有效的 Base64）';
      }
    } else {
      base64Encoded = '';
      base64Decoded = '';
    }
  });

  // Hex encode/decode
  $effect(() => {
    if (hexInput) {
      try {
        hexEncoded = hexInput.split('').map(c => c.charCodeAt(0).toString(16).padStart(2, '0')).join(' ');
      } catch {
        hexEncoded = '编码错误';
      }
      try {
        const clean = hexInput.replace(/\s+/g, '');
        if (clean.length % 2 !== 0) {
          hexDecoded = '解码错误（Hex 字符串长度必须为偶数）';
        } else {
          hexDecoded = clean.match(/.{2}/g)?.map(b => String.fromCharCode(parseInt(b, 16))).join('') ?? '解码错误';
        }
      } catch {
        hexDecoded = '解码错误（输入不是有效的 Hex）';
      }
    } else {
      hexEncoded = '';
      hexDecoded = '';
    }
  });

  function copyToClipboard(text: string) {
    if (text && !text.startsWith('编码错误') && !text.startsWith('解码错误')) {
      navigator.clipboard.writeText(text).catch(() => {});
    }
  }

  function clearInput(tab: Tab) {
    if (tab === 'url') urlInput = '';
    if (tab === 'base64') base64Input = '';
    if (tab === 'hex') hexInput = '';
  }
</script>

<div class="panel-card h-full fade-in">
  <!-- Header -->
  <div class="panel-card-header flex items-center justify-between">
    <div class="flex items-center gap-2">
      <span class="w-2 h-2 rounded-full bg-indigo-500 dark:bg-indigo-400"></span>
      <h2 class="text-sm font-semibold text-gray-900 dark:text-gray-100">转换器</h2>
    </div>
  </div>

  <!-- Tab bar -->
  <div class="flex border-b border-gray-100 dark:border-surface-700">
    {#each ['url', 'base64', 'hex'] as tab}
      <button
        onclick={() => activeTab = tab as Tab}
        class="flex-1 px-3 py-2 text-xs font-medium {activeTab === tab
          ? 'text-primary-600 dark:text-primary-400 border-b-2 border-primary-600 dark:border-primary-400 bg-primary-50 dark:bg-primary-900/10'
          : 'text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-300 hover:bg-gray-50 dark:hover:bg-surface-700'}"
      >
        {tab === 'url' ? 'URL' : tab === 'base64' ? 'Base64' : 'Hex'}
      </button>
    {/each}
  </div>

  <div class="panel-card-body p-4 space-y-4">
    <!-- URL Tab -->
    {#if activeTab === 'url'}
      <div class="space-y-3">
        <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">原始文本</span>
        <textarea id="urlInput" bind:value={urlInput}
          rows="3"
          class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
          placeholder="输入要编码或解码的文本..."
        ></textarea>
        <div class="grid grid-cols-2 gap-3">
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">URL 编码</span>
            <div class="relative">
              <textarea
                value={urlEncoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(urlEncoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">URL 解码</span>
            <div class="relative">
              <textarea
                value={urlDecoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(urlDecoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('url')} class="tb-btn text-xs">
          清空
        </button>
      </div>
    {/if}

    <!-- Base64 Tab -->
    {#if activeTab === 'base64'}
      <div class="space-y-3">
        <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">原始文本</span>
        <textarea id="base64Input" bind:value={base64Input}
          rows="3"
          class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
          placeholder="输入要编码或解码的文本..."
        ></textarea>
        <div class="grid grid-cols-2 gap-3">
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">Base64 编码</span>
            <div class="relative">
              <textarea
                value={base64Encoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(base64Encoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">Base64 解码</span>
            <div class="relative">
              <textarea
                value={base64Decoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(base64Decoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('base64')} class="tb-btn text-xs">
          清空
        </button>
      </div>
    {/if}

    <!-- Hex Tab -->
    {#if activeTab === 'hex'}
      <div class="space-y-3">
        <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider">原始文本</span>
        <textarea id="hexInput" bind:value={hexInput}
          rows="3"
          class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-600 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
          placeholder="输入要编码或解码的文本..."
        ></textarea>
        <div class="grid grid-cols-2 gap-3">
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">Hex 编码</span>
            <div class="relative">
              <textarea
                value={hexEncoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(hexEncoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div class="relative">
            <span class="block text-[10px] font-medium text-gray-500 dark:text-gray-400 uppercase tracking-wider mb-1">Hex 解码</span>
            <div class="relative">
              <textarea
                value={hexDecoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-xs border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(hexDecoded)}
                class="absolute top-1 right-1 text-[10px] px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('hex')} class="tb-btn text-xs">
          清空
        </button>
      </div>
    {/if}
  </div>
</div>