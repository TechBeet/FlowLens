<script lang="ts">
  import TrafficTable from '$lib/components/TrafficTable.svelte';
  import DetailPanel from '$lib/components/DetailPanel.svelte';
  import SettingsView from '$lib/components/SettingsView.svelte';
  import { onMount } from 'svelte';
  
  // Mock data/state for now
  let transactions: any[] = [];
  let selectedTransactionId: number | null = null;
  let viewMode: 'table' | 'details' = 'table';
  
  onMount(() => {
    // In a real app, this would call Tauri API: invoke('list_transactions')
    transactions = [
      { id: 1, url: "https://api.example.com/data", method: "GET", size: 1024, time: "12ms" },
      { id: 2, url: "http://localhost:8080/health", method: "GET", size: 50, time: "2ms" },
    ];
  });
</script>

<div class="space-y-6">
  <h2 class="text-2xl font-semibold">Traffic Overview</h2>

  <!-- Main Content Area: Table or Details -->
  {#if viewMode === 'table'}
    <TrafficTable transactions={transactions} on:select={($id) => { selectedTransactionId = $id; viewMode = 'details'; }} />
  {:else}
    <DetailPanel transaction={transactions.find(t => t.id === selectedTransactionId)} />
  {/if}

  <!-- Settings Panel -->
  <SettingsView />
</div>