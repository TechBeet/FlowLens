//! Hard promise of plan §7.1 item 1: FlowLens never rewrites system
//! proxy settings (WinINET registry, WinHTTP settings, environment).
//!
//! The snapshot is taken before exercising CA install + proxy startup and
//! compared afterwards; any mutation fails the test.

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
    let before = snapshot();

    // --- exercise every path that a careless implementation would break.
    let ca = CertificateAuthority::generate(
        "flowlens system-proxy-untouched test",
        CaKeyAlgorithm::EcdsaP256,
    )
    .expect("ca generation");
    let der = ca.der().to_vec();
    let _ = uninstall_ca(&der, StoreScope::CurrentUser);
    install_ca(&der, StoreScope::CurrentUser).expect("user install");

    let (tx, rx) = std::sync::mpsc::channel();
    let settings = MitmSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        policy: DomainPolicy::new(vec![DomainRule::exact("example.com", true)]),
        ca: std::sync::Arc::new(ca),
        roots: std::sync::Arc::new(rustls::RootCertStore::empty()),
        cache: Default::default(),
        events: tx,
    };
    let proxy = MitmProxy::bind(settings).expect("proxy bind");
    // A client connects and vanishes: the proxy must not "helpfully"
    // configure anything system-wide while handling it.
    let probe = std::net::TcpStream::connect(proxy.local_addr()).expect("connect");
    drop(probe);
    std::thread::sleep(std::time::Duration::from_millis(120));
    proxy.stop();
    drop(rx);

    uninstall_ca(&der, StoreScope::CurrentUser).expect("user uninstall");

    // --- compare.
    let after = snapshot();
    assert_eq!(before, after, "system proxy state changed");
}
