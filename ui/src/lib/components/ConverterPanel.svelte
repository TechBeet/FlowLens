<script lang="ts">
  // URL / Base64 / Hex converter — pure frontend utility, no backend needed.
  // Matches HTTP Debugger Pro's built-in converter.

  type Tab = 'url' | 'base64' | 'hex';

  let activeTab = $state<Tab>('url');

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

<div class="bg-white dark:bg-surface-800 rounded-lg shadow-lg border border-gray-200 dark:border-surface-700 h-full flex flex-col">
  <!-- Header -->
  <div class="p-4 border-b dark:border-surface-700 flex justify-between items-center">
    <h2 class="text-lg font-semibold text-gray-900 dark:text-gray-100">🔧 转换器</h2>
  </div>

  <!-- Tab bar -->
  <div class="flex border-b dark:border-surface-700">
    {#each ['url', 'base64', 'hex'] as tab}
      <button
        onclick={() => activeTab = tab as Tab}
        class="flex-1 px-4 py-2 text-sm font-medium {activeTab === tab
          ? 'text-primary-600 dark:text-primary-400 border-b-2 border-primary-600 dark:border-primary-400'
          : 'text-gray-500 dark:text-gray-400 hover:text-gray-700 dark:hover:text-gray-300'}"
      >
        {tab === 'url' ? 'URL' : tab === 'base64' ? 'Base64' : 'Hex'}
      </button>
    {/each}
  </div>

  <div class="flex-1 overflow-auto p-4 space-y-4">
    <!-- URL Tab -->
    {#if activeTab === 'url'}
      <div class="space-y-3">
        <div>
          <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">原始文本</label>
          <textarea
            bind:value={urlInput}
            rows="3"
            class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
            placeholder="输入要编码或解码的文本..."
          ></textarea>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">URL 编码</label>
            <div class="relative">
              <textarea
                value={urlEncoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100"
              ></textarea>
              <button
                onclick={() => copyToClipboard(urlEncoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">URL 解码</label>
            <div class="relative">
              <textarea
                value={urlDecoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100"
              ></textarea>
              <button
                onclick={() => copyToClipboard(urlDecoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('url')} class="text-xs px-3 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700">
          清空
        </button>
      </div>
    {/if}

    <!-- Base64 Tab -->
    {#if activeTab === 'base64'}
      <div class="space-y-3">
        <div>
          <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">原始文本</label>
          <textarea
            bind:value={base64Input}
            rows="3"
            class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
            placeholder="输入要编码或解码的文本..."
          ></textarea>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Base64 编码</label>
            <div class="relative">
              <textarea
                value={base64Encoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100"
              ></textarea>
              <button
                onclick={() => copyToClipboard(base64Encoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Base64 解码</label>
            <div class="relative">
              <textarea
                value={base64Decoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100"
              ></textarea>
              <button
                onclick={() => copyToClipboard(base64Decoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('base64')} class="text-xs px-3 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700">
          清空
        </button>
      </div>
    {/if}

    <!-- Hex Tab -->
    {#if activeTab === 'hex'}
      <div class="space-y-3">
        <div>
          <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">原始文本</label>
          <textarea
            bind:value={hexInput}
            rows="3"
            class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100"
            placeholder="输入要编码或解码的文本..."
          ></textarea>
        </div>
        <div class="grid grid-cols-2 gap-3">
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Hex 编码</label>
            <div class="relative">
              <textarea
                value={hexEncoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100 font-mono"
              ></textarea>
              <button
                onclick={() => copyToClipboard(hexEncoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
          <div>
            <label class="block text-sm font-medium text-gray-700 dark:text-gray-300 mb-1">Hex 解码</label>
            <div class="relative">
              <textarea
                value={hexDecoded}
                rows="3"
                readonly
                class="w-full px-3 py-2 text-sm border border-gray-300 dark:border-surface-600 rounded bg-gray-50 dark:bg-surface-600 text-gray-900 dark:text-gray-100"
              ></textarea>
              <button
                onclick={() => copyToClipboard(hexDecoded)}
                class="absolute top-1 right-1 text-xs px-2 py-1 bg-gray-200 dark:bg-surface-500 rounded hover:bg-gray-300 dark:hover:bg-surface-400"
              >
                复制
              </button>
            </div>
          </div>
        </div>
        <button onclick={() => clearInput('hex')} class="text-xs px-3 py-1 border border-gray-300 dark:border-surface-600 rounded hover:bg-gray-100 dark:hover:bg-surface-700">
          清空
        </button>
      </div>
    {/if}
  </div>
</div>
