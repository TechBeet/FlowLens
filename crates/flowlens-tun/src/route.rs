//! Routing takeover: force the default IPv4 route through the TUN device.
//!
//! Anti-loop note (v1 simplification): once the default route points at the
//! TUN device, the origin sockets that `flowlens-tun` opens must not re-enter
//! it. On Windows this is handled by binding the origin socket to the physical
//! NIC address; [`RouteConfig::gateway`] additionally installs a direct route
//! to the physical gateway as a fallback. Exact routing parameters are a
//! M9-1d on-device spike — the command shapes here are the cross-platform
//! skeleton, not yet the tuned values.

use std::net::Ipv4Addr;
use std::process::Command;
use thiserror::Error;

/// Errors from routing setup.
#[derive(Debug, Error)]
pub enum RouteError {
    #[error("route command failed: {0}")]
    Command(String),
    #[error("route config is missing the tun address/name required on this platform")]
    MissingConfig,
}

/// Parameters needed to install the takeover route.
#[derive(Debug, Clone, Default)]
pub struct RouteConfig {
    /// TUN interface address (used as the Windows default-route gateway).
    pub tun_addr: Option<Ipv4Addr>,
    /// TUN interface name (Linux/macOS device selector).
    pub tun_name: Option<String>,
    /// Physical gateway kept reachable directly (anti-loop fallback).
    pub gateway: Option<Ipv4Addr>,
}

/// A route takeover scope. `install` pushes the default route through the TUN
/// device; `remove` restores the original routing.
pub struct TunRoute {
    cfg: RouteConfig,
    installed: bool,
}

impl TunRoute {
    pub fn new(cfg: RouteConfig) -> Self {
        Self {
            cfg,
            installed: false,
        }
    }

    pub fn is_installed(&self) -> bool {
        self.installed
    }

    /// Install the default-route takeover.
    pub fn install(&mut self) -> Result<(), RouteError> {
        self.install_platform()?;
        self.installed = true;
        Ok(())
    }

    /// Remove the takeover route (idempotent).
    pub fn remove(&mut self) -> Result<(), RouteError> {
        if !self.installed {
            return Ok(());
        }
        self.remove_platform()?;
        self.installed = false;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn install_platform(&self) -> Result<(), RouteError> {
        let tun = self.cfg.tun_addr.ok_or(RouteError::MissingConfig)?;
        let tun = tun.to_string();
        run(
            "route",
            &[
                "add",
                "0.0.0.0",
                "mask",
                "0.0.0.0",
                tun.as_str(),
                "metric",
                "1",
            ],
        )?;
        if let Some(gw) = self.cfg.gateway {
            let gw = gw.to_string();
            run(
                "route",
                &[
                    "add",
                    gw.as_str(),
                    "mask",
                    "255.255.255.255",
                    gw.as_str(),
                    "metric",
                    "1",
                ],
            )?;
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn remove_platform(&self) -> Result<(), RouteError> {
        run("route", &["delete", "0.0.0.0", "mask", "0.0.0.0"])
    }

    #[cfg(target_os = "linux")]
    fn install_platform(&self) -> Result<(), RouteError> {
        let name = self
            .cfg
            .tun_name
            .as_deref()
            .ok_or(RouteError::MissingConfig)?;
        run("ip", &["route", "add", "default", "dev", name])
    }

    #[cfg(target_os = "linux")]
    fn remove_platform(&self) -> Result<(), RouteError> {
        let name = self
            .cfg
            .tun_name
            .as_deref()
            .ok_or(RouteError::MissingConfig)?;
        run("ip", &["route", "del", "default", "dev", name])
    }

    #[cfg(target_os = "macos")]
    fn install_platform(&self) -> Result<(), RouteError> {
        let name = self
            .cfg
            .tun_name
            .as_deref()
            .ok_or(RouteError::MissingConfig)?;
        run("route", &["add", "default", "-interface", name])
    }

    #[cfg(target_os = "macos")]
    fn remove_platform(&self) -> Result<(), RouteError> {
        let name = self
            .cfg
            .tun_name
            .as_deref()
            .ok_or(RouteError::MissingConfig)?;
        run("route", &["delete", "default", "-interface", name])
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    fn install_platform(&self) -> Result<(), RouteError> {
        Err(RouteError::MissingConfig)
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    fn remove_platform(&self) -> Result<(), RouteError> {
        Err(RouteError::MissingConfig)
    }
}

fn run(cmd: &str, args: &[&str]) -> Result<(), RouteError> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| RouteError::Command(e.to_string()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(RouteError::Command(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ))
    }
}
