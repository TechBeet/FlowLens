//! SCM integration (install / uninstall / start / stop / query) and the
//! service entry point.
//!
//! ## Failure recovery (DoD: Svc 崩溃自动重启)
//!
//! `install` writes a failure-actions policy through
//! `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)` (wrapped by
//! `Service::update_failure_actions`): restart after 5 s, then 10 s, then
//! 60 s, with the failure counter reset after a day of clean running. If the
//! policy cannot be written the freshly created service is deleted, so a
//! failed install never leaves a half-configured service behind.
//!
//! ## Why the recovery policy is not unit-tested
//!
//! Both `create_service` and `update_failure_actions` need a live SCM handle
//! and administrator rights, which a unit test cannot obtain on a normal
//! machine. The pure parts (`build_failure_actions`, argument parsing,
//! image-path composition) are tested; the privileged path is exercised by
//! `scripts/m1-smoke.ps1 -Elevated` and documented in `docs/M1_REPORT.md`.

use crate::serve::serve;
use flowlens_types::status::EngineKind;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceErrorControl,
    ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

/// Service name used by SCM and by the CLI (`sc query FlowLensSvc`).
pub const SERVICE_NAME: &str = "FlowLensSvc";
/// Human-readable display name.
pub const DISPLAY_NAME: &str = "FlowLens Capture Service";
/// Kernel-driver service name (M8 W4: the installers ship the driver
/// beside the exe and register it through this same code path).
pub const DRIVER_SERVICE_NAME: &str = "flowlens-wfp";
/// Driver image file name inside the install directory.
pub const DRIVER_FILE: &str = "flowlens-wfp.sys";
/// Display name of the kernel-driver service.
pub const DRIVER_DISPLAY_NAME: &str = "FlowLens WFP Driver";
/// `ERROR_SERVICE_DOES_NOT_EXIST` (`winerror.h`) — uninstall on a clean
/// machine is a no-op, not a failure.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
/// `ERROR_SERVICE_EXISTS` — an idempotent install re-creates instead.
const ERROR_SERVICE_EXISTS: i32 = 1073;
/// How long a stop may take before SCM assumes a hang.
const STOP_HINT: Duration = Duration::from_secs(30);

/// Restart policy: 5 s, 10 s, 60 s; counter resets after a day.
pub fn build_failure_actions() -> ServiceFailureActions {
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(60),
            },
        ]),
    }
}

/// Install the service pointing at `exe` (default: the running binary) with
/// the given capture engine baked into the launch arguments.
pub fn install(kind: EngineKind, exe: Option<PathBuf>) -> Result<PathBuf, String> {
    let exe = match exe {
        Some(p) => p,
        None => std::env::current_exe().map_err(|e| format!("cannot resolve own path: {e}"))?,
    };
    if !exe.exists() {
        return Err(format!("service binary not found: {}", exe.display()));
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("open service manager (administrator rights required): {e}"))?;

    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe.clone(),
        launch_arguments: vec![
            OsString::from("--run-as-service"),
            OsString::from("--engine"),
            OsString::from(kind.as_str()),
        ],
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };

    let service = match manager.create_service(&info, ServiceAccess::ALL_ACCESS) {
        Ok(service) => service,
        // Idempotent install (M8 W4: the installers run this on repair
        // and upgrade too): an existing service is stopped, deleted and
        // created again so the stored launch arguments always match
        // this build instead of silently keeping a stale engine.
        Err(windows_service::Error::Winapi(err))
            if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS) =>
        {
            {
                let existing = manager
                    .open_service(SERVICE_NAME, ServiceAccess::ALL_ACCESS)
                    .map_err(|e| format!("open existing service {SERVICE_NAME}: {e}"))?;
                stop_service(&existing)?;
                existing
                    .delete()
                    .map_err(|e| format!("delete existing service {SERVICE_NAME}: {e}"))?;
                // The handle must close BEFORE the recreate: the SCM only
                // finishes a deletion once every handle is gone, otherwise
                // CreateServiceW answers ERROR_SERVICE_MARKED_FOR_DELETE
                // (1072) — observed on a live repair run.
            }
            let mut recreated = None;
            let mut last: Option<windows_service::Error> = None;
            for _ in 0..20 {
                match manager.create_service(&info, ServiceAccess::ALL_ACCESS) {
                    Ok(service) => {
                        recreated = Some(service);
                        break;
                    }
                    Err(e) => {
                        last = Some(e);
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            match recreated {
                Some(service) => service,
                None => {
                    let e = last.expect("the loop ran at least once");
                    let code = match &e {
                        windows_service::Error::Winapi(io) => io.raw_os_error(),
                        _ => None,
                    };
                    return Err(format!(
                        "recreate service {SERVICE_NAME}: {e} (win32 {code:?})"
                    ));
                }
            }
        }
        Err(e) => {
            // The crate's Display hides the win32 code ("IO error in
            // winapi call") — surface it so mismatched error plumbing is
            // visible in the field instead of guessed at.
            let code = match &e {
                windows_service::Error::Winapi(io) => io.raw_os_error(),
                _ => None,
            };
            return Err(format!(
                "create service {SERVICE_NAME}: {e} (win32 {code:?})"
            ));
        }
    };

    // Rollback: a service that exists but never restarts is worse than no
    // service at all (it would silently drop capture on the first crash).
    if let Err(e) = service.update_failure_actions(build_failure_actions()) {
        let _ = service.delete();
        return Err(format!(
            "set failure recovery policy failed, service removed again: {e}"
        ));
    }

    // Kernel-driver half (M8 W4 driver install / service registration).
    register_driver(&manager, &exe)?;

    Ok(exe)
}

/// Stop a service and wait for `Stopped` (shared by install's
/// re-create path and uninstall).
fn stop_service(service: &windows_service::service::Service) -> Result<(), String> {
    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            wait_for_state(service, ServiceState::Stopped)?;
        }
    }
    Ok(())
}

/// Register the kernel driver that ships beside the exe (M8 W4) and
/// try to start it once.
///
/// Best-effort by design: an unsigned image on a testsigning-off host
/// must not fail the *user-mode* install — the `auto` backend selector
/// notices the missing device and falls back to WinDivert with an
/// explicit log line instead (plan W4). Registration itself failing is
/// an error: a staged `.sys` the SCM refuses is a broken package.
fn register_driver(manager: &ServiceManager, exe: &std::path::Path) -> Result<(), String> {
    let Some(dir) = exe.parent() else {
        return Ok(());
    };
    let sys = dir.join(DRIVER_FILE);
    if !sys.exists() {
        return Ok(()); // user-mode-only staging is a legal package
    }
    let info = ServiceInfo {
        name: OsString::from(DRIVER_SERVICE_NAME),
        display_name: OsString::from(DRIVER_DISPLAY_NAME),
        service_type: ServiceType::KERNEL_DRIVER,
        // AutoStart: after a reboot the device must exist again or the
        // `auto` selector would silently fall back forever (plan W4's
        // "default backend = WFP" only holds if the driver comes back).
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: sys,
        // Drivers take no launch arguments (the crate rejects them).
        launch_arguments: Vec::new(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };
    let service = match manager.create_service(&info, ServiceAccess::ALL_ACCESS) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(err))
            if err.raw_os_error() == Some(ERROR_SERVICE_EXISTS) =>
        {
            // Upgrade/repair: keep the existing registration (a running
            // driver keeps running; the image path is identical).
            return Ok(());
        }
        Err(e) => return Err(format!("create driver service {DRIVER_SERVICE_NAME}: {e}")),
    };
    if let Err(e) = service.start(&[] as &[&OsStr]) {
        eprintln!(
            "flowlens-svc: driver {DRIVER_SERVICE_NAME} registered but not started ({e}); \
             'auto' will fall back to WinDivert until the image loads \
             (signature/testsigning — see scripts/m8-g0-load.ps1)"
        );
    }
    Ok(())
}

/// Stop (if running) and delete the service — plus the kernel-driver
/// service when one is registered. Tolerant by design (M8 W4
/// installers): uninstalling on a machine where the service is already
/// gone is a no-op success, never a failed uninstall.
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open service manager (administrator rights required): {e}"))?;

    match manager.open_service(SERVICE_NAME, ServiceAccess::ALL_ACCESS) {
        Ok(service) => {
            stop_service(&service)?;
            service
                .delete()
                .map_err(|e| format!("delete service {SERVICE_NAME}: {e}"))?;
        }
        Err(windows_service::Error::Winapi(err))
            if err.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            // Already uninstalled: keep going so the driver half and the
            // caller's own cleanup still run.
        }
        Err(e) => return Err(format!("open service {SERVICE_NAME}: {e}")),
    }

    // Driver half (M8 W4): stop + delete, never blocking the uninstall
    // (a driver stuck in STOP_PENDING would otherwise wedge removal).
    if let Ok(driver) = manager.open_service(DRIVER_SERVICE_NAME, ServiceAccess::ALL_ACCESS) {
        if let Ok(status) = driver.query_status() {
            if status.current_state != ServiceState::Stopped {
                let _ = driver.stop();
                let _ = wait_for_state(&driver, ServiceState::Stopped);
            }
        }
        let _ = driver.delete();
    }
    Ok(())
}

pub fn start() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open service manager (administrator rights required): {e}"))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("open service {SERVICE_NAME}: {e}"))?;
    service
        .start(&[] as &[&OsStr])
        .map_err(|e| format!("start service {SERVICE_NAME}: {e}"))?;
    wait_for_state(&service, ServiceState::Running)
}

pub fn stop() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open service manager (administrator rights required): {e}"))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        )
        .map_err(|e| format!("open service {SERVICE_NAME}: {e}"))?;
    let status = service
        .query_status()
        .map_err(|e| format!("query service {SERVICE_NAME}: {e}"))?;
    if status.current_state == ServiceState::Stopped {
        return Ok(());
    }
    service
        .stop()
        .map_err(|e| format!("stop service {SERVICE_NAME}: {e}"))?;
    wait_for_state(&service, ServiceState::Stopped)
}

/// Query the SCM state (works without administrator rights).
pub fn query() -> Result<String, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open service manager: {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .map_err(|e| format!("service {SERVICE_NAME} is not installed: {e}"))?;
    let status = service
        .query_status()
        .map_err(|e| format!("query service {SERVICE_NAME}: {e}"))?;
    Ok(format!(
        "state={:?} pid={:?} exit={:?}",
        status.current_state, status.process_id, status.exit_code
    ))
}

/// Poll SCM until the service reaches `target` (bounded wait).
fn wait_for_state(
    service: &windows_service::service::Service,
    target: ServiceState,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + STOP_HINT;
    loop {
        let status = service
            .query_status()
            .map_err(|e| format!("query service {SERVICE_NAME}: {e}"))?;
        if status.current_state == target {
            return Ok(());
        }
        if std::time::Instant::now() > deadline {
            return Err(format!(
                "timed out waiting for {SERVICE_NAME} to reach {target:?} (currently {:?})",
                status.current_state
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------
// Service entry point
// ---------------------------------------------------------------------------

windows_service::define_windows_service!(ffi_service_main, service_main);

fn service_main(arguments: Vec<OsString>) {
    let kind = arguments
        .iter()
        .position(|a| a == "--engine")
        .and_then(|i| arguments.get(i + 1))
        .and_then(|v| parse_engine(v))
        // M8 W4 default: `auto` (WFP first, WinDivert fallback).
        .unwrap_or(EngineKind::Auto);

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot build tokio runtime");
            return;
        }
    };

    if let Err(e) = runtime.block_on(run_service(kind)) {
        tracing::error!(error = %e, "service run failed");
    }
}

fn parse_engine(value: &OsStr) -> Option<EngineKind> {
    EngineKind::from_name(value.to_str()?)
}

async fn run_service(kind: EngineKind) -> Result<(), String> {
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);

    let event_handler = move |event| -> ServiceControlHandlerResult {
        match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(true);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|e| format!("register control handler: {e}"))?;

    status_handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: windows_service::service::ServiceControlAccept::STOP,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: STOP_HINT,
            process_id: None,
        })
        .map_err(|e| format!("report Running: {e}"))?;

    let external_shutdown = async move {
        loop {
            if *stop_rx.borrow_and_update() {
                break;
            }
            if stop_rx.changed().await.is_err() {
                break;
            }
        }
    };

    let result = serve(kind, Vec::new(), external_shutdown).await;

    // StopPending before the slow part is already done (serve stops capture
    // before returning), so going straight to Stopped is honest here.
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: windows_service::service::ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::NO_ERROR,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    result.map_err(|e| format!("service loop: {e}"))
}

/// Blocking entry point called from `main` for `--run-as-service`.
pub fn run_as_service() -> Result<(), String> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| format!("start service dispatcher (launched by SCM?): {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_policy_restarts_three_times_with_backoff() {
        let actions = build_failure_actions();
        let list = actions.actions.expect("policy must carry actions");
        assert_eq!(list.len(), 3);
        for action in &list {
            assert_eq!(action.action_type, ServiceActionType::Restart);
        }
        assert_eq!(list[0].delay, Duration::from_secs(5));
        assert_eq!(list[1].delay, Duration::from_secs(10));
        assert_eq!(list[2].delay, Duration::from_secs(60));
        assert_eq!(
            actions.reset_period,
            ServiceFailureResetPeriod::After(Duration::from_secs(86_400))
        );
    }

    #[test]
    fn engine_flag_is_parsed_strictly() {
        assert_eq!(parse_engine(OsStr::new("mock")), Some(EngineKind::Mock));
        assert_eq!(parse_engine(OsStr::new("wfp")), Some(EngineKind::Wfp));
        // M8 W4: `auto` is a legal stored value (the installers write it).
        assert_eq!(parse_engine(OsStr::new("auto")), Some(EngineKind::Auto));
        assert_eq!(parse_engine(OsStr::new("nope")), None);
        assert_eq!(DRIVER_SERVICE_NAME, "flowlens-wfp");
        assert_eq!(DRIVER_FILE, "flowlens-wfp.sys");
    }

    #[test]
    fn install_rejects_a_missing_binary_before_touching_the_scm() {
        let err =
            install(EngineKind::Mock, Some(PathBuf::from(r"C:\missing\svc.exe"))).unwrap_err();
        assert!(err.contains("not found"), "unexpected error: {err}");
    }
}
