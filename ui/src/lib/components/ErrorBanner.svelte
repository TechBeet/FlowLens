<script lang="ts">
  let { message = null } = $props();
</script>

{#if message}
  <div class="mb-4 p-3 bg-red-50 dark:bg-red-900/30 border border-red-200 dark:border-red-800 rounded-lg text-red-700 dark:text-red-300 text-sm">
    {message}
  </div>
{/if}