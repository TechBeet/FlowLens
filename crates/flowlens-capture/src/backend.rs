//! Backend auto-selection (M8 W4 item 3): the default preference is
//! `auto` — **probe the own WFP driver first** (the kernel self-check),
//! fall back to WinDivert with an explicit log line, and fail honestly
//! when neither backend is available. WinDivert is the configured
//! fallback, never the default anymore (plan §W4: 默认后端切到 WFP).
//!
//! The decision functions are pure (probe results in, decision + log
//! line out) so the whole matrix is unit-testable; the real probes are
//! thin and only run at service start.

use flowlens_types::status::EngineKind;

use crate::{EngineError, WfpDevice};

/// What the startup self-check observed on this host.
#[derive(Debug, Clone)]
pub struct BackendProbe {
    /// Opening `\\.\flowlens-wfp` and mapping its section — the kernel
    /// half answered (Err carries why not, e.g. `DeviceNotFound` when
    /// the driver is not loaded or `NeedsElevation`).
    pub wfp: Result<(), String>,
    /// The WinDivert payload sits next to the executable (the M1
    /// backend needs `WinDivert.dll` + its `.sys` beside the exe).
    pub windivert: Result<(), String>,
}

/// Outcome of a selection: the concrete engine plus the explicit log
/// line to emit (`None` when nothing needs saying).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    /// Concrete backend to construct (never `Auto`).
    pub engine: EngineKind,
    /// Explicit fallback/reason line for the service log (plan W4:
    /// "自动回退 + 显式日志").
    pub log: Option<String>,
}

/// Resolve a preference against probe results.
///
/// * explicit `mock`/`wfp`/`windivert` are **strict** — the caller asked
///   for that backend and gets an honest error from `start`, not a
///   silent swap behind its back;
/// * `auto` probes WFP first, falls back to WinDivert with a log line,
///   and errors (both reasons included) when nothing is available.
pub fn select_backend(
    pref: EngineKind,
    probe: &BackendProbe,
) -> Result<BackendSelection, EngineError> {
    let pick = |engine, log| Ok(BackendSelection { engine, log });
    match pref {
        EngineKind::Mock => pick(EngineKind::Mock, None),
        EngineKind::Wfp => pick(EngineKind::Wfp, None),
        EngineKind::WinDivert => pick(EngineKind::WinDivert, None),
        EngineKind::Auto => match &probe.wfp {
            Ok(()) => pick(EngineKind::Wfp, None),
            Err(wfp_err) => match &probe.windivert {
                Ok(()) => pick(
                    EngineKind::WinDivert,
                    Some(format!(
                        "auto: WFP backend unavailable ({wfp_err}); falling back to WinDivert"
                    )),
                ),
                Err(wd_err) => Err(EngineError::Unsupported(format!(
                    "no capture backend available: WFP ({wfp_err}); WinDivert ({wd_err})"
                ))),
            },
        },
    }
}

/// Start-time self-check: when the preference was `auto` and the chosen
/// WFP engine failed to start (driver unloaded between probe and start,
/// Verifier reset, …), fall back to WinDivert — the caller logs
/// [`EngineError`] and retries. Explicit preferences never fall back.
pub fn fallback_after_start_failure(pref: EngineKind, resolved: EngineKind) -> Option<EngineKind> {
    if pref == EngineKind::Auto && resolved == EngineKind::Wfp {
        Some(EngineKind::WinDivert)
    } else {
        None
    }
}

/// Real WFP probe: open the device (kernel self-check). Non-elevated
/// hosts get `NeedsElevation` — an honest `Err` the selector logs.
pub fn probe_wfp() -> Result<(), String> {
    WfpDevice::open().map(|_| ()).map_err(|err| err.to_string())
}

/// Real WinDivert probe: the payload must sit next to this executable
/// (that is where the windivert crate puts it at build time and where
/// the installers ship it).
pub fn probe_windivert() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("own path: {e}"))?;
    let dir = exe
        .parent()
        .ok_or_else(|| format!("no parent dir for {}", exe.display()))?;
    let dll = dir.join("WinDivert.dll");
    if !dll.exists() {
        return Err(format!("missing {}", dll.display()));
    }
    let sys64 = dir.join("WinDivert64.sys");
    let sys32 = dir.join("WinDivert32.sys");
    if !sys64.exists() && !sys32.exists() {
        return Err(format!(
            "missing WinDivert64.sys/WinDivert32.sys in {}",
            dir.display()
        ));
    }
    Ok(())
}

/// Run both real probes (service/console startup self-check).
pub fn probe_backends() -> BackendProbe {
    BackendProbe {
        wfp: probe_wfp(),
        windivert: probe_windivert(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(wfp: Result<(), &str>, windivert: Result<(), &str>) -> BackendProbe {
        BackendProbe {
            wfp: wfp.map_err(str::to_string),
            windivert: windivert.map_err(str::to_string),
        }
    }

    #[test]
    fn auto_prefers_the_wfp_device_when_the_kernel_answers() {
        let sel =
            select_backend(EngineKind::Auto, &probe(Ok(()), Err("unused"))).expect("wfp available");
        assert_eq!(sel.engine, EngineKind::Wfp);
        assert_eq!(sel.log, None, "nothing to say when the primary works");
    }

    #[test]
    fn auto_falls_back_to_windivert_with_an_explicit_log_line() {
        let sel = select_backend(
            EngineKind::Auto,
            &probe(Err("DeviceNotFound (driver not loaded)"), Ok(())),
        )
        .expect("fallback available");
        assert_eq!(sel.engine, EngineKind::WinDivert);
        let log = sel.log.expect("the fallback must be said out loud");
        assert!(log.contains("falling back to WinDivert"), "{log}");
        assert!(log.contains("DeviceNotFound"), "the reason travels: {log}");
    }

    #[test]
    fn auto_fails_honestly_when_nothing_is_available() {
        let err = select_backend(
            EngineKind::Auto,
            &probe(Err("DeviceNotFound"), Err("missing WinDivert.dll")),
        )
        .expect_err("no backend");
        let text = err.to_string();
        assert!(text.contains("DeviceNotFound"), "{text}");
        assert!(text.contains("WinDivert.dll"), "{text}");
    }

    #[test]
    fn explicit_preferences_are_strict_and_never_probe() {
        // A stale probe must not influence an explicit choice.
        let stale = &probe(Err("x"), Err("y"));
        for (pref, want) in [
            (EngineKind::Wfp, EngineKind::Wfp),
            (EngineKind::WinDivert, EngineKind::WinDivert),
            (EngineKind::Mock, EngineKind::Mock),
        ] {
            let sel = select_backend(pref, stale).expect("strict pick");
            assert_eq!(sel.engine, want);
            assert_eq!(sel.log, None);
        }
    }

    #[test]
    fn only_auto_falls_back_after_a_failed_start() {
        assert_eq!(
            fallback_after_start_failure(EngineKind::Auto, EngineKind::Wfp),
            Some(EngineKind::WinDivert)
        );
        // Explicit wfp: the caller asked for it — surface the error.
        assert_eq!(
            fallback_after_start_failure(EngineKind::Wfp, EngineKind::Wfp),
            None
        );
        // Already on the fallback: nowhere further to go.
        assert_eq!(
            fallback_after_start_failure(EngineKind::Auto, EngineKind::WinDivert),
            None
        );
        assert_eq!(
            fallback_after_start_failure(EngineKind::Mock, EngineKind::Wfp),
            None
        );
    }
}
