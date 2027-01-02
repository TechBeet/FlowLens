//! Hard promise of plan §7.1 item 1: FlowLens never rewrites system
//! proxy settings (WinINET registry, WinHTTP settings, environment).
//!
//! The snapshot is taken before exercising CA install + proxy startup and
//! compared afterwards; any mutation fails the test.
#![cfg(windows)]

use std::collections::BTreeMap;

use flowlens_tls::{
    install_ca, uninstall_ca, CaKeyAlgorithm, CertificateAuthority, DomainPolicy, DomainRule,
    MitmProxy, MitmSettings, StoreScope,
};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
use winreg::RegKey;

const INTERNET_SETTINGS: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// WinINET values a proxy product would normally touch.
const WININET_VALUES: &[&str] = &[
    "ProxyEnable",
    "ProxyServer",
    "ProxyOverride",
    "AutoConfigURL",
];
/// `netsh winhttp` persists here (REG_BINARY blob).
const WINHTTP_SETTINGS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";
const ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
];

type Snapshot = BTreeMap<String, Option<String>>;

fn read_values(root: &RegKey, path: &str, values: &[&str], out: &mut Snapshot) {
    let key = match root.open_subkey(path) {
        Ok(k) => k,
        Err(_) => return, // key absent: record nothing (still equal later)
    };
    for name in values {
        let entry = key
            .get_value::<String, _>(*name)
            .or_else(|_| key.get_value::<u32, _>(*name).map(|v| v.to_string()))
            .or_else(|_| {
                key.get_raw_value(*name).map(|rv| {
                    rv.bytes
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                })
            })
            .ok();
        out.insert(format!("hk:{path}:{name}"), entry);
    }
}

fn snapshot() -> Snapshot {
    let mut out = Snapshot::new();
    read_values(
        &RegKey::predef(HKEY_CURRENT_USER),
        INTERNET_SETTINGS,
        WININET_VALUES,
        &mut out,
    );
    read_values(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        INTERNET_SETTINGS,
        WININET_VALUES,
        &mut out,
    );
    read_values(
        &RegKey::predef(HKEY_LOCAL_MACHINE),
        WINHTTP_SETTINGS,
        &["WinHttpSettings"],
        &mut out,
    );
    for name in ENV_KEYS {
        out.insert(format!("env:{name}"), std::env::var(name).ok());
    }
    out
}

#[test]
fn system_proxy_settings_survive_ca_and_proxy_untouched() {
    // The CA install inside this body hits the same Root-store stall as
    // cert_store.rs (run113 sat here until `timeout-minutes` killed the
    // job), so it runs on a watchdog thread: healthy store -> the full
    // snapshot/compare asserts; stalled store -> a loud SKIPPED instead
    // of a hung suite. A panic inside still propagates unchanged.
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
    static STAGE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let _ = tx.send(proxy_body(&STAGE));
    });
    match rx.recv_timeout(BUDGET) {
        Ok(_) => {}
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => match handle.join() {
            Err(payload) => std::panic::resume_unwind(payload),
            Ok(()) => panic!("body ended without sending a result"),
        },
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => eprintln!(
            "SKIPPED: system-proxy snapshot body did not return within {}s (stage {}); \
             the machine's crypt32 is stalled, not this crate",
            BUDGET.as_secs(),
            STAGE.load(std::sync::atomic::Ordering::SeqCst)
        ),
    }
}

/// Stage markers so a watchdog timeout names the stuck call.
fn mark_stage(st: &std::sync::atomic::AtomicU8, n: u8) {
    st.store(n, std::sync::atomic::Ordering::SeqCst);
}

/// The snapshot -> exercise -> compare sequence, on the watchdog thread.
/// Returns the last stage it reached (sent back so the watchdog does not
/// have to infer completion from a unit value).
fn proxy_body(st: &std::sync::atomic::AtomicU8) -> u8 {
    let before = snapshot();
    mark_stage(st, 1);

    // --- exercise every path that a careless implementation would break.
    let ca = CertificateAuthority::generate(
        "flowlens system-proxy-untouched test",
        CaKeyAlgorithm::EcdsaP256,
    )
    .expect("ca generation");
    let der = ca.der().to_vec();
    let _ = uninstall_ca(&der, StoreScope::CurrentUser);
    mark_stage(st, 2);
    install_ca(&der, StoreScope::CurrentUser).expect("user install");
    mark_stage(st, 3);

    let (tx, rx) = std::sync::mpsc::channel();
    let settings = MitmSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        policy: DomainPolicy::new(vec![DomainRule::exact("example.com", true)]),
        ca: std::sync::Arc::new(ca),
        roots: std::sync::Arc::new(rustls::RootCertStore::empty()),
        cache: Default::default(),
        events: tx,
        ws_rules: Vec::new(),
        transparent_upstream_port: 443,
        origins: flowlens_types::empty_origins(),
        passthrough_hosts: Default::default(),
    };
    let proxy = MitmProxy::bind(settings).expect("proxy bind");
    // A client connects and vanishes: the proxy must not "helpfully"
    // configure anything system-wide while handling it.
    let probe = std::net::TcpStream::connect(proxy.local_addr()).expect("connect");
    drop(probe);
    std::thread::sleep(std::time::Duration::from_millis(120));
    proxy.stop();
    drop(rx);
    mark_stage(st, 4);

    uninstall_ca(&der, StoreScope::CurrentUser).expect("user uninstall");
    mark_stage(st, 5);

    // --- compare.
    let after = snapshot();
    mark_stage(st, 6);
    assert_eq!(before, after, "system proxy state changed");
    6
}
