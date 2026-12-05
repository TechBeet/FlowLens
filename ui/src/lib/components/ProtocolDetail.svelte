<script lang="ts">
  import WebSocketDetail from './WebSocketDetail.svelte';
  import GrpcDetail from './GrpcDetail.svelte';
  import SseDetail from './SseDetail.svelte';

  let { detail = null } = $props();

  function getProtocol(d: any): string {
    return d?.protocol ?? 'http';
  }
</script>

{#if getProtocol(detail) === 'websocket'}
  <WebSocketDetail {detail} />
{:else if getProtocol(detail) === 'grpc'}
  <GrpcDetail {detail} />
{:else if getProtocol(detail) === 'sse'}
  <SseDetail {detail} />
{:else}
  <div class="text-center py-8 text-gray-500 dark:text-gray-400">
    <p>此协议不支持专用详情视图</p>
    <p class="text-sm mt-1">当前协议: {getProtocol(detail)}</p>
  </div>
{/if}