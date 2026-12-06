<script lang="ts">
  import { onMount } from 'svelte';
  import { invoke } from '@tauri-apps/api/core';

  let { domains = [], selectedDomain = null, onDomainChange = () => {} } = $props();

  let localDomains = $state(domains);

  onMount(async () => {
    try {
      const result = await invoke('get_domain_policy');
      const rules = (result as any).rules;
      localDomains = rules.map((r: any) => r.domain);
    } catch (e) {
      console.error('Failed to load domains:', e);
    }
  });

  const handleChange = (e: Event) => {
    const target = e.target as HTMLSelectElement;
    const value = target.value;
    const newValue = value === '' ? null : value;
    selectedDomain = newValue;
    onDomainChange(newValue);
  };
</script>

<div class="relative">
  <select
    bind:value={selectedDomain}
    onchange={handleChange}
    class="w-full px-3 py-2 border border-gray-300 dark:border-surface-600 rounded-md shadow-sm bg-white dark:bg-surface-700 text-gray-900 dark:text-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-500"
  >
    <option value="">All Domains</option>
    {#each localDomains as domain}
      <option value={domain}>{domain}</option>
    {/each}
  </select>
  <div class="pointer-events-none absolute inset-y-0 right-0 flex items-center pr-3">
    <svg xmlns="http://www.w3.org/2000/svg" class="h-5 w-5 text-gray-400" viewBox="0 0 20 20" fill="currentColor">
      <path fill-rule="evenodd" d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" clip-rule="evenodd" />
    </svg>
  </div>
</div>