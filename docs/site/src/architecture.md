# Architecture

## Capture backends and the auto selector

FlowLens captures through the `Engine` trait (`flowlens-capture`); three
implementations plug in behind it:

| Backend | Source | Notes |
|---|---|---|
| `wfp` | own kernel driver (`kernel/flowlens-driver`) + dual-ring shared section | **default target** since M8 W4 |
| `windivert` | WinDivert 2.2 (observe-only, M1) | the *configured fallback* |
| `mock` | in-process script | deterministic tests/E2E |

The preference `auto` (the default everywhere: CLI, SCM registry value,
service constructor) resolves through `flowlens_capture::select_backend`:

```
auto → probe \\.\flowlens-wfp (kernel self-check)
     ├─ device answers        → engine = wfp
     ├─ device missing/ denied → engine = windivert + explicit log line
     └─ nothing available      → honest error (both reasons included)
```

A start-time failure of the chosen WFP engine (driver unloaded between
probe and start) falls back to WinDivert exactly once, logs
`falling back to WinDivert (auto)` and reports the fallback in the
`capture_start` result (`"fallback": true`). Explicit `--engine wfp` /
`windivert` are **strict**: they never swap behind your back.

## The dual-ring shared section

One shared memory section (created by the driver, mapped into the
service by `IOCTL_GET_SECTION`) carries both directions:

```
[SectionHeader] [EventRing header + payload] [CommandRing header + payload]
   kernel → service: packets, ALE flow attribution (EVT_*)
   service → kernel: start/stop, inject, rule push-down (CMD_*)
```

Cursors are monotonic (mod 2^64) with a wrap-safe distance rule; a torn
or foreign mapping is rejected before any pointer is derived from it
(`SharedSection::from_mapped`). Every wire structure lives in
`flowlens-abi` — the kernel and user-mode builds compile the *same*
bytes and the *same* rule predicate.

## Attribution (M8 W2/W3)

Flow ownership resolves through one chain
(`flowlens_procattr::ProcResolver`), each tier answering only when the
tiers above it have not:

```
seeded rows (tests) → ALE flow context (EVT_FLOW_ATTR from the callout)
                    → ETW Kernel-Network backfill
                    → owner-PID table polling (250ms)
```

Rules pushed by the service (`CMD_PUSH_RULE`) are matched **below** the
service with the shared `RuleSpec::matches` predicate — user-mode and
kernel verdicts cannot drift (cross-side fuzz/test matrix).

## Competitor avoidance

The attribution callout registers as `FWP_ACTION_CALLOUT_INSPECTION`
(non-terminating) at `ALE_FLOW_ESTABLISHED_V4`, so it can never fight a
third-party AV's verdict callout; the service additionally refuses any
verdict-producing feature while one of the RE §1.3 competitor drivers
(`COMPETITOR_DRIVERS`,26 names) is present.
