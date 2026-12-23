//! Trust-store CA lifecycle tool for `scripts/m6-p6-smoke.ps1`
//! (P6.6: 真机"装 CA → 解密 HTTPS → UI 显示完整请求").
//!
//! Usage:
//! ```text
//! cargo run -p flowlens-tls --example ca_tool -- <command> [--ca-dir <dir>]
//!     [--scope user|machine] [--pem <out.pem>]
//! ```
//!
//! Commands:
//! - `generate`  load the CA at `--ca-dir` (or create it) and export `--pem`
//! - `status`    print the three-state store status as JSON
//! - `install`   add the CA to the `Root` store of `--scope` (default user)
//! - `uninstall` remove it from `--scope` (reports `removed: false` if absent)
//!
//! Every command prints one JSON object on stdout; failures exit 1 with the
//! error on stderr. The user scope needs no elevation, so the smoke runs the
//! install/uninstall round trip non-interactively.

use flowlens_tls::{
    check_ca_status, install_ca, load_ca, uninstall_ca, CaKeyAlgorithm, CaStatus,
    CertificateAuthority, StoreScope,
};

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn status_str(status: CaStatus) -> &'static str {
    match status {
        CaStatus::NotInstalled => "not_installed",
        CaStatus::InstalledUser => "installed_user",
        CaStatus::InstalledMachine => "installed_machine",
    }
}

fn scope_from(args: &[String]) -> StoreScope {
    match arg_value(args, "--scope").as_deref() {
        Some("machine") => StoreScope::LocalMachine,
        Some("user") | None => StoreScope::CurrentUser,
        Some(other) => {
            eprintln!("ca_tool: unknown --scope '{other}' (use user|machine)");
            std::process::exit(2);
        }
    }
}

fn scope_str(scope: StoreScope) -> &'static str {
    match scope {
        StoreScope::CurrentUser => "user",
        StoreScope::LocalMachine => "machine",
    }
}

/// Load the persisted CA at `--ca-dir`, generating and saving it on first
/// use so every command in the smoke talks about the same certificate.
fn load_or_generate(dir: &str) -> CertificateAuthority {
    match load_ca(std::path::Path::new(dir)) {
        Ok(ca) => ca,
        Err(e) => {
            eprintln!("# no loadable CA at {dir} ({e}); generating");
            let ca = CertificateAuthority::generate("FlowLens Local CA", CaKeyAlgorithm::Rsa2048)
                .expect("ca generation");
            flowlens_tls::save_ca(std::path::Path::new(dir), &ca, CaKeyAlgorithm::Rsa2048)
                .expect("save ca");
            ca
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().cloned() else {
        eprintln!("usage: ca_tool <generate|status|install|uninstall> [--ca-dir <dir>] [--scope user|machine] [--pem <path>]");
        std::process::exit(2);
    };
    let dir = arg_value(&args, "--ca-dir")
        .unwrap_or_else(|| flowlens_tls::default_ca_dir().display().to_string());

    let ca = load_or_generate(&dir);
    let der = ca.der().to_vec();

    match command.as_str() {
        "generate" => {
            if let Some(pem) = arg_value(&args, "--pem") {
                ca.export_pem(std::path::Path::new(&pem))
                    .expect("write ca pem");
            }
            println!(
                "{{\"action\":\"generate\",\"ca_dir\":\"{}\",\"status\":\"{}\"}}",
                dir.replace('\\', "\\\\"),
                status_str(check_ca_status(&der))
            );
        }
        "status" => {
            println!(
                "{{\"action\":\"status\",\"status\":\"{}\"}}",
                status_str(check_ca_status(&der))
            );
        }
        "install" => {
            let scope = scope_from(&args);
            match install_ca(&der, scope) {
                Ok(status) => println!(
                    "{{\"action\":\"install\",\"scope\":\"{}\",\"status\":\"{}\"}}",
                    scope_str(scope),
                    status_str(status)
                ),
                Err(e) => {
                    eprintln!("ca_tool: install failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        "uninstall" => {
            let scope = scope_from(&args);
            match uninstall_ca(&der, scope) {
                Ok(removed) => println!(
                    "{{\"action\":\"uninstall\",\"scope\":\"{}\",\"removed\":{removed}}}",
                    scope_str(scope)
                ),
                Err(e) => {
                    eprintln!("ca_tool: uninstall failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("ca_tool: unknown command '{other}'");
            std::process::exit(2);
        }
    }
}
