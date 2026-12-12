# Phase 2-4 Implementation Plan (ADR 0010)

## Phase 2: Unified Capture Pipeline & Event Model

### 2.1 Engine Trait (DONE - already implemented)
- [x] Unified `Engine` trait with WinDivert, Npcap, Mock implementations
- [x] Factory functions for all engine types
- [x] EngineConfig with default values

### 2.2 TCP Stream Reassembly (DONE - already implemented)
- [x] `StreamReassembler` with sequence number handling
- [x] Out-of-order buffering and drain
- [x] Retransmission detection
- [x] Gap policy (EmitGap, DropGap)
- [x] FIN/RST handling

### 2.3 SNI-Aware MITM TLS (DONE - already implemented)
- [x] `DomainPolicy` with ordered rules
- [x] `SniDecision` with intercept/passthrough
- [x] Per-SNI certificate generation
- [x] `MitmListener` with ClientHello peek
- [x] Passthrough for non-intercepted domains

### 2.4 TrafficEvent Model (NEEDS ENRICHMENT)
- [ ] Add `EventMeta` wrapper with session_id, timestamp, direction, process
- [ ] Ensure all events carry session_id once correlated
- [ ] PID 0 never surfaced (use None for unknown)

### 2.5 Tauri IPC Commands (NEEDS COMPLETION)
- [ ] `query_sessions` with pid/host/protocol/limit/offset
- [ ] `get_session_detail` - already done
- [ ] `get_stats` - packets, bytes, sessions, dropped, retransmissions
- [ ] `clear_events` - clear all events
- [ ] `list_devices` - already done
- [ ] `start_capture` / `stop_capture` - already done

### 2.6 Session Persistence (NEEDS WIRING)
- [ ] Wire `DiskStore` / `HybridStore` into `Engine`
- [ ] Implement `DiskStore::query` with index
- [ ] Background flush task (RingStore -> DiskStore)
- [ ] Session detail survives app restart

### 2.7 Process Attribution (NEEDS WFP)
- [ ] WFP-based attribution via `FwpmNetEventSubscribe`
- [ ] PID reuse guard with FILETIME
- [ ] Cache with TTL + background refresh
- [ ] `ProcessResolver` trait

## Phase 3: UI Integration

### 3.1 Session Detail Persistence
- [ ] `get_session_detail` returns full session from store
- [ ] `query_sessions` with pagination
- [ ] Session survives app restart

### 3.2 Domain/Path Grouping
- [ ] Implement `group_transactions_by_domain` command
- [ ] Return tree structure with counts and bytes

### 3.3 Theme Persistence
- [ ] `read_theme` / `write_theme` commands
- [ ] Persist to settings file
- [ ] Respect OS preference

### 3.4 Event Max Configuration
- [ ] `get_event_max` / `set_event_max` commands
- [ ] RingStore capacity configurable

### 3.5 Shortcut Registry
- [ ] `read_shortcuts` / `write_shortcuts` commands
- [ ] Key combo to action mapping

## Phase 4: CI/CD & Polish

### 4.1 CI Workflows
- [ ] `cargo test --workspace --all-targets` passes
- [ ] `cargo check --workspace` passes with 0 warnings
- [ ] `npm run build` succeeds
- [ ] `tsc --noEmit` passes

### 4.2 Code Quality
- [ ] Fix all compiler warnings
- [ ] Add missing tests for new features
- [ ] Document all public APIs

### 4.3 Release
- [ ] Version bump
- [ ] Changelog
- [ ] Tag release