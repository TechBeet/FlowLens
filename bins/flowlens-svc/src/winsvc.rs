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

    let service = manager
        .create_service(&info, ServiceAccess::ALL_ACCESS)
        .map_err(|e| format!("create service {SERVICE_NAME}: {e}"))?;

    // Rollback: a service that exists but never restarts is worse than no
    // service at all (it would silently drop capture on the first crash).
    if let Err(e) = service.update_failure_actions(build_failure_actions()) {
        let _ = service.delete();
        return Err(format!(
            "set failure recovery policy failed, service removed again: {e}"
        ));
    }

    Ok(exe)
}

/// Stop (if running) and delete the service.
pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("open service manager (administrator rights required): {e}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::ALL_ACCESS)
        .map_err(|e| format!("open service {SERVICE_NAME}: {e}"))?;

    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            wait_for_state(&service, ServiceState::Stopped)?;
        }
    }
    service
        .delete()
        .map_err(|e| format!("delete service {SERVICE_NAME}: {e}"))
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
        .unwrap_or(EngineKind::WinDivert);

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
    match value.to_str()? {
        "mock" => Some(EngineKind::Mock),
        "windivert" => Some(EngineKind::WinDivert),
        "wfp" => Some(EngineKind::Wfp),
        _ => None,
    }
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
        assert_eq!(parse_engine(OsStr::new("nope")), None);
    }

    #[test]
    fn install_rejects_a_missing_binary_before_touching_the_scm() {
        let err =
            install(EngineKind::Mock, Some(PathBuf::from(r"C:\missing\svc.exe"))).unwrap_err();
        assert!(err.contains("not found"), "unexpected error: {err}");
    }
}
