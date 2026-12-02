$ErrorActionPreference = 'Stop'
Set-Location 'D:\github\FlowLens'

function Commit-Group {
    param([string]$Name, [string[]]$Paths)
    if (-not $Paths -or $Paths.Count -eq 0) { return }
    git reset -q
    foreach ($p in $Paths) {
        git add -- $p
    }
    $staged = @(git diff --cached --name-only)
    if ($staged.Count -eq 0) {
        Write-Host "SKIP $Name (nothing staged)"
        return
    }
    $files = ($staged | ForEach-Object { "`n- `$_" }) -join ''
    $msg = "chore(commit): $Name`n`nFiles:$files"
    git commit -q -m $msg
    Write-Host ("OK   {0}  [{1} files]" -f $Name, $staged.Count)
}

# 1. attic top-level docs + .gitignore
Commit-Group 'attic: top-level docs and gitignore' @(
    'attic/.gitignore','attic/SPEC.md','attic/UI_MATRIX.md','attic/implementation_plan.md'
)

# 2. attic flowlens-capture crate (old)
Commit-Group 'attic: old flowlens-capture crate' @(
    'attic/crates/flowlens-capture/driver.rs','attic/crates/flowlens-capture/pcap.rs'
)

# 3. attic flowlens-core crate (old)
Commit-Group 'attic: old flowlens-core crate' @(
    'attic/crates/flowlens-core/filter.rs','attic/crates/flowlens-core/intercept.rs',
    'attic/crates/flowlens-core/responder.rs','attic/crates/flowlens-core/rewrite.rs',
    'attic/crates/flowlens-core/settings.rs','attic/crates/flowlens-core/url_parser.rs'
)

# 4. attic flowlens-driver crate
Commit-Group 'attic: old flowlens-driver crate' @(
    'attic/crates/flowlens-driver/Cargo.toml','attic/crates/flowlens-driver/src/lib.rs',
    'attic/crates/flowlens-driver/src/windows.rs'
)

# 5. attic flowlens-installer crate
Commit-Group 'attic: old flowlens-installer crate' @(
    'attic/crates/flowlens-installer/Cargo.toml','attic/crates/flowlens-installer/src/lib.rs'
)

# 6. attic flowlens-integration crate
Commit-Group 'attic: old flowlens-integration crate' @(
    'attic/crates/flowlens-integration/Cargo.toml','attic/crates/flowlens-integration/src/lib.rs'
)

# 7. attic flowlens-mcp crate
Commit-Group 'attic: old flowlens-mcp crate' @(
    'attic/crates/flowlens-mcp/Cargo.toml','attic/crates/flowlens-mcp/src/json_rpc.rs',
    'attic/crates/flowlens-mcp/src/lib.rs','attic/crates/flowlens-mcp/src/named_pipe.rs',
    'attic/crates/flowlens-mcp/src/server.rs','attic/crates/flowlens-mcp/src/tools.rs',
    'attic/crates/flowlens-mcp/tests/mcp_e2e.rs'
)

# 8. attic flowlens-replay crate
Commit-Group 'attic: old flowlens-replay crate' @(
    'attic/crates/flowlens-replay/Cargo.toml','attic/crates/flowlens-replay/src/client.rs',
    'attic/crates/flowlens-replay/src/diff.rs','attic/crates/flowlens-replay/src/errors.rs',
    'attic/crates/flowlens-replay/src/fuzzer.rs','attic/crates/flowlens-replay/src/lib.rs'
)

# 9. attic flowlens-service crate
Commit-Group 'attic: old flowlens-service crate' @(
    'attic/crates/flowlens-service/Cargo.toml','attic/crates/flowlens-service/src/ipc.rs',
    'attic/crates/flowlens-service/src/main.rs','attic/crates/flowlens-service/src/service.rs'
)

# 10. attic flowlens-ui crate
Commit-Group 'attic: old flowlens-ui crate' @(
    'attic/crates/flowlens-ui/Cargo.toml','attic/crates/flowlens-ui/src/lib.rs',
    'attic/crates/flowlens-ui/src/tui.rs'
)

# 11. attic driver (kernel)
Commit-Group 'attic: old kernel driver sources' @(
    'attic/driver/Makefile','attic/driver/build.ps1','attic/driver/flowlens.inf',
    'attic/driver/setup.ps1','attic/driver/src/callout.c','attic/driver/src/flowlens_driver.h'
)

# 12. attic examples + src/main.rs
Commit-Group 'attic: old examples and src main' @(
    'attic/examples/basic_capture.rs','attic/examples/tls_example.rs','attic/src/main.rs'
)

# 13. attic ui build output + e2e + config
Commit-Group 'attic: old ui dist, e2e and configs' @(
    'attic/ui/dist/assets/index-1i0ZQPl1.js','attic/ui/dist/assets/index-BiyE-xU9.css',
    'attic/ui/dist/index.html','attic/ui/e2e/fixtures.ts','attic/ui/e2e/smoke.spec.ts',
    'attic/ui/index.html','attic/ui/package-lock.json','attic/ui/package.json',
    'attic/ui/playwright.config.ts','attic/ui/public/index.html','attic/ui/tsconfig.json',
    'attic/ui/vite.config.mjs','attic/ui/vitest.config.mts'
)

# 14. attic ui src-tauri manifest + build + capabilities + icons
Commit-Group 'attic: old ui tauri config, capabilities and icons' @(
    'attic/ui/src-tauri/Cargo.lock','attic/ui/src-tauri/Cargo.toml','attic/ui/src-tauri/build.rs',
    'attic/ui/src-tauri/capabilities/default.json','attic/ui/src-tauri/gen/schemas/acl-manifests.json',
    'attic/ui/src-tauri/gen/schemas/capabilities.json','attic/ui/src-tauri/gen/schemas/desktop-schema.json',
    'attic/ui/src-tauri/gen/schemas/windows-schema.json','attic/ui/src-tauri/icons/icon.ico',
    'attic/ui/src-tauri/icons/icon.png'
)

# 15. attic ui src-tauri src (rust backend)
Commit-Group 'attic: old ui tauri rust backend' @(
    'attic/ui/src-tauri/src/commands.rs','attic/ui/src-tauri/src/lib.rs',
    'attic/ui/src-tauri/src/logging.rs','attic/ui/src-tauri/src/main.rs',
    'attic/ui/src-tauri/src/proxy.rs','attic/ui/src-tauri/src/state.rs'
)

# 16. attic ui svelte components part 1
Commit-Group 'attic: old ui svelte components part 1' @(
    'attic/ui/src/App.svelte','attic/ui/src/components/ChartsPanel.svelte',
    'attic/ui/src/components/DetailPanel.svelte','attic/ui/src/components/FilterBar.svelte',
    'attic/ui/src/components/FilterBar.test.ts','attic/ui/src/components/Header.svelte',
    'attic/ui/src/components/ReplayHistory.svelte','attic/ui/src/components/RightPanel.svelte',
    'attic/ui/src/components/SettingsView.svelte'
)

# 17. attic ui svelte components part 2 + main.ts + styles
Commit-Group 'attic: old ui svelte components part 2 and styles' @(
    'attic/ui/src/components/Sidebar.svelte','attic/ui/src/components/SniDomainSelector.svelte',
    'attic/ui/src/components/StatsPanel.svelte','attic/ui/src/components/Toolbar.svelte',
    'attic/ui/src/components/TrafficTable.svelte','attic/ui/src/global.d.ts',
    'attic/ui/src/main.ts','attic/ui/src/styles/global.css'
)

# 18. attic ui lib generated types
Commit-Group 'attic: old ui generated types' @(
    'attic/ui/src/lib/generated/MatchQuality.ts','attic/ui/src/lib/generated/ProcessArch.ts',
    'attic/ui/src/lib/generated/ProcessInfo.ts','attic/ui/src/lib/generated/ProtocolKind.ts',
    'attic/ui/src/lib/generated/SessionId.ts','attic/ui/src/lib/generated/TrafficFilter.ts',
    'attic/ui/src/lib/generated/TrafficRow.ts','attic/ui/src/lib/generated/TrafficStats.ts',
    'attic/ui/src/lib/generated/TransportProtocol.ts','attic/ui/src/lib/generated/index.ts'
)

# 19. attic ui lib composables
Commit-Group 'attic: old ui composables' @(
    'attic/ui/src/lib/composables/eventSubscriber.ts','attic/ui/src/lib/composables/index.ts',
    'attic/ui/src/lib/composables/useFilter.test.ts','attic/ui/src/lib/composables/useFilter.ts',
    'attic/ui/src/lib/composables/useRewriteRules.ts','attic/ui/src/lib/composables/useStats.test.ts',
    'attic/ui/src/lib/composables/useStats.ts'
)

# 20. attic ui lib fixtures, api, rules, shortcuts, stores, theme, types
Commit-Group 'attic: old ui lib api, rules, stores, theme and types' @(
    'attic/ui/src/lib/__fixtures__/events.ts','attic/ui/src/lib/api.ts',
    'attic/ui/src/lib/rewriteRules.test.ts','attic/ui/src/lib/rewriteRules.ts',
    'attic/ui/src/lib/shortcuts.test.ts','attic/ui/src/lib/shortcuts.ts',
    'attic/ui/src/lib/stores/eventStore.svelte.test.ts','attic/ui/src/lib/stores/eventStore.svelte.ts',
    'attic/ui/src/lib/theme.css','attic/ui/src/lib/types.ts'
)

# 21. attic wpdlib (old npcap imports)
Commit-Group 'attic: old npcap import libraries' @(
    'attic/wpdlib/Packet.def','attic/wpdlib/Packet.lib','attic/wpdlib/README.md',
    'attic/wpdlib/regenerate.ps1','attic/wpdlib/wpcap.def','attic/wpdlib/wpcap.lib'
)

# 22. remove ui/ directory (moved to attic)
Commit-Group 'remove ui/ (archived into attic/)' @(
    'ui/src/App.svelte','ui/src/components/ChartsPanel.svelte','ui/src/components/FilterBar.svelte',
    'ui/src/components/Header.svelte','ui/src/components/StatsPanel.svelte','ui/src/components/Toolbar.svelte',
    'ui/src/styles/global.css','ui/src-tauri/src/commands.rs','ui/src-tauri/tauri.conf.json',
    'ui/src/main.ts','ui/tsconfig.json','ui/vite.config.mjs','ui/vitest.config.mts'
)

# 23. remove wpdlib/ (archived into attic/)
Commit-Group 'remove wpdlib/ (archived into attic/)' @(
    'wpdlib/Packet.def','wpdlib/Packet.lib','wpdlib/README.md',
    'wpdlib/regenerate.ps1','wpdlib/wpcap.def','wpdlib/wpcap.lib'
)

# 24. workspace manifest + lockfile
Commit-Group 'workspace: update Cargo manifest and lockfile' @(
    'Cargo.toml','Cargo.lock'
)

# 25. flowlens-capture crate updates
Commit-Group 'flowlens-capture: update manifest and sources' @(
    'crates/flowlens-capture/Cargo.toml','crates/flowlens-capture/src/lib.rs',
    'crates/flowlens-capture/src/windivert.rs'
)

# 26. flowlens-core crate updates
Commit-Group 'flowlens-core: update manifest and lib' @(
    'crates/flowlens-core/Cargo.toml','crates/flowlens-core/src/lib.rs'
)

# 27. flowlens-tls policy update
Commit-Group 'flowlens-tls: update policy' @(
    'crates/flowlens-tls/src/policy.rs'
)

# 28. new flowlens-engine crate
Commit-Group 'flowlens-engine: new capture engine crate' @(
    'crates/flowlens-engine/Cargo.toml','crates/flowlens-engine/src/lib.rs',
    'crates/flowlens-engine/src/mitm_listener.rs','crates/flowlens-engine/src/session_aggregator.rs'
)

# 29. reverse-engineering docs
Commit-Group 'docs: reverse-engineering HTTPDebugger Pro MCP' @(
    'docs/reverse-engineering/README.md','docs/reverse-engineering/http-debugger-pro-mcp.md'
)

Write-Host ''
Write-Host '=== final status ==='
git status --porcelain=v1
Write-Host ''
Write-Host '=== commit count (this batch) ==='
git log --oneline -40 | Measure-Object -Line