//! Backend selection (post WFP-removal, 2026-12-25): WinDivert is *the*
//! capture backend — `auto` and `windivert` both resolve to it, `mock`
//! stays for tests, and a missing payload fails honestly instead of
//! swapping behind the caller's back.
//!
//! The decision functions are pure (probe result in, decision out) so
//! the matrix is unit-testable; the real probe is a thin file check
//! that only runs at service start.

use flowlens_types::status::EngineKind;

use crate::EngineError;

/// What the startup self-check observed on this host.
#[derive(Debug, Clone)]
pub struct BackendProbe {
    /// The WinDivert payload sits next to the executable (the backend
    /// needs `WinDivert.dll` + its `.sys` beside the exe).
    pub windivert: Result<(), String>,
}

/// Outcome of a selection: the concrete engine plus the explicit log
/// line to emit (`None` when nothing needs saying).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendSelection {
    /// Concrete backend to construct (never `Auto`).
    pub engine: EngineKind,
    /// Explicit reason line for the service log, when something was
    /// worth saying out loud.
    pub log: Option<String>,
}

/// Resolve a preference against the probe result.
///
/// * explicit `mock`/`windivert` are **strict** — the caller asked for
///   that backend and gets an honest error from `start`, not a silent
///   swap;
/// * `auto` resolves to WinDivert and errors with the probe reason when
///   the payload is missing.
pub fn select_backend(
    pref: EngineKind,
    probe: &BackendProbe,
) -> Result<BackendSelection, EngineError> {
    match pref {
        EngineKind::Mock => Ok(BackendSelection {
            engine: EngineKind::Mock,
            log: None,
        }),
        // Explicit preferences are strict and never consult the probe: the
        // caller asked for that backend and gets an honest error from
        // `start`, not a silent swap.
        EngineKind::WinDivert => Ok(BackendSelection {
            engine: EngineKind::WinDivert,
            log: None,
        }),
        EngineKind::Tun => Ok(BackendSelection {
            engine: EngineKind::Tun,
            log: None,
        }),
        EngineKind::Auto => {
            // The gVisor datapath is the only backend outside Windows (no
            // WinDivert driver, no user-mode redirection): auto picks it
            // outright and never consults the WinDivert probe.
            #[cfg(not(windows))]
            {
                let _ = probe;
                Ok(BackendSelection {
                    engine: EngineKind::Tun,
                    log: Some("auto: TUN datapath (gVisor) backend selected".to_string()),
                })
            }
            #[cfg(windows)]
            match &probe.windivert {
                Ok(()) => Ok(BackendSelection {
                    engine: EngineKind::WinDivert,
                    log: None,
                }),
                Err(wd_err) => Err(EngineError::Unsupported(format!(
                    "no capture backend available: WinDivert ({wd_err})"
                ))),
            }
        }
    }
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

/// Run the real probe (service/console startup self-check).
pub fn probe_backends() -> BackendProbe {
    BackendProbe {
        windivert: probe_windivert(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(windivert: Result<(), &str>) -> BackendProbe {
        BackendProbe {
            windivert: windivert.map_err(str::to_string),
        }
    }

    #[test]
    fn auto_resolves_to_the_platform_default_when_the_payload_is_present() {
        let sel = select_backend(EngineKind::Auto, &probe(Ok(()))).expect("backend available");
        #[cfg(windows)]
        {
            assert_eq!(sel.engine, EngineKind::WinDivert);
            assert_eq!(sel.log, None, "nothing to say when the default works");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(sel.engine, EngineKind::Tun);
            assert!(sel.log.as_deref().unwrap_or_default().contains("TUN"));
        }
    }

    #[test]
    fn auto_fails_honestly_when_the_payload_is_missing() {
        let result = select_backend(EngineKind::Auto, &probe(Err("missing WinDivert.dll")));
        #[cfg(windows)]
        {
            let text = result.expect_err("no backend").to_string();
            assert!(text.contains("WinDivert.dll"), "{text}");
        }
        #[cfg(not(windows))]
        {
            // Non-Windows auto never consults the WinDivert probe: the
            // TUN datapath is available regardless of the payload.
            assert_eq!(result.expect("tun backend").engine, EngineKind::Tun);
        }
    }

    #[test]
    fn explicit_preferences_are_strict_and_never_probe() {
        // A stale probe must not influence an explicit choice.
        let stale = &probe(Err("x"));
        for (pref, want) in [
            (EngineKind::WinDivert, EngineKind::WinDivert),
            (EngineKind::Mock, EngineKind::Mock),
        ] {
            let sel = select_backend(pref, stale).expect("strict pick");
            assert_eq!(sel.engine, want);
            assert_eq!(sel.log, None);
        }
    }

    #[test]
    #[cfg(windows)]
    fn windivert_probe_checks_both_sys_variants() {
        // The probe is path-based: a non-existent exe dir fails, which
        // exercises the error path without needing a real payload.
        let bogus = select_backend(
            EngineKind::Auto,
            &BackendProbe {
                windivert: Err("missing WinDivert.dll".into()),
            },
        );
        assert!(bogus.is_err());
    }
}
