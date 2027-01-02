//! Runnable MITM proxy for `scripts/m3-smoke.ps1` (M3 DoD: `curl https://`
//! plaintext visible through the proxy).
//!
//! Usage:
//! ```text
//! cargo run -p flowlens-tls --example mitm_runner -- \
//!     --listen127.0.0.1:0 --ca-pem <out.pem> --decrypt example.com
//! ```
//! Prints `READY <addr>` on stdout once bound, then one JSON object per
//! [`MitmEvent`] as it happens, until the process is stopped.

use std::io::Write;
use std::sync::Arc;

use flowlens_tls::{
    CaKeyAlgorithm, CertificateAuthority, DomainPolicy, DomainRule, MitmEvent, MitmProxy,
    MitmSettings, ServerConfigCache, WsRewrite,
};

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
        .replace('\t', "\\t")
}

fn event_json(ev: &MitmEvent) -> String {
    match ev {
        MitmEvent::ClientAccepted { .. } => String::new(),
        MitmEvent::Connection {
            client,
            target,
            sni,
            decision,
            decrypted,
            tls,
        } => format!(
            "{{\"event\":\"connection\",\"client\":\"{client}\",\"target\":\"{}\",\"sni\":{},\"decision\":\"{}\",\"decrypted\":{decrypted},\"tls\":{tls}}}",
            escape(target),
            match sni {
                Some(s) => format!("\"{}\"", escape(s)),
                None => "null".to_string(),
            },
            match decision {
                flowlens_tls::SniDecision::Intercept => "intercept",
                flowlens_tls::SniDecision::Passthrough => "passthrough",
            },
        ),
        MitmEvent::Http(tx) => {
            let req_headers = tx
                .request_headers
                .iter()
                .map(|(k, v)| format!("[\"{}\",\"{}\"]", escape(k), escape(v)))
                .collect::<Vec<_>>()
                .join(",");
            let resp_headers = tx
                .response_headers
                .iter()
                .map(|(k, v)| format!("[\"{}\",\"{}\"]", escape(k), escape(v)))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{{\"event\":\"http\",\"sni\":{},\"method\":\"{}\",\"path\":\"{}\",\"host\":{},\"status\":{},\"request_headers\":[{req_headers}],\"response_headers\":[{resp_headers}],\"request_body\":{},\"response_body\":{}}}",
                match &tx.sni {
                    Some(s) => format!("\"{}\"", escape(s)),
                    None => "null".to_string(),
                },
                escape(&tx.method),
                escape(&tx.path),
                match &tx.host {
                    Some(h) => format!("\"{}\"", escape(h)),
                    None => "null".to_string(),
                },
                match tx.status {
                    Some(s) => s.to_string(),
                    None => "null".to_string(),
                },
                match &tx.request_body {
                    Some(b) => format!("\"{}\"", escape(b)),
                    None => "null".to_string(),
                },
                match &tx.response_body {
                    Some(b) => format!("\"{}\"", escape(b)),
                    None => "null".to_string(),
                },
            )
        }
        MitmEvent::VerifyError { sni, error, .. } => format!(
            "{{\"event\":\"verify_error\",\"sni\":{},\"error\":\"{}\"}}",
            match sni {
                Some(s) => format!("\"{}\"", escape(s)),
                None => "null".to_string(),
            },
            escape(error)
        ),
        MitmEvent::Error { client, error } => {
            format!("{{\"event\":\"error\",\"client\":\"{client}\",\"error\":\"{}\"}}", escape(error))
        }
    }
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let listen = arg_value(&args, "--listen").unwrap_or_else(|| "127.0.0.1:0".into());
    let ca_pem_path = arg_value(&args, "--ca-pem").unwrap_or_else(|| "flowlens-ca.pem".into());
    let decrypt: Vec<String> = args
        .iter()
        .position(|a| a == "--decrypt")
        .and_then(|i| args.get(i + 1..))
        .map(|v| v.to_vec())
        .unwrap_or_default();

    let ca = match arg_value(&args, "--ca-dir") {
        Some(dir) => {
            // First use generates and persists; later runs reload the same
            // machine-protected CA (plan §7.2 首次生成).
            let dir = std::path::PathBuf::from(dir);
            match flowlens_tls::load_ca(&dir) {
                Ok(ca) => {
                    eprintln!("# reloaded CA from {}", dir.display());
                    ca
                }
                Err(e) => {
                    eprintln!("# no loadable CA at {} ({e}); generating", dir.display());
                    let ca = CertificateAuthority::generate(
                        "FlowLens Local CA",
                        CaKeyAlgorithm::Rsa2048,
                    )
                    .expect("ca generation");
                    flowlens_tls::save_ca(&dir, &ca, CaKeyAlgorithm::Rsa2048).expect("save ca");
                    ca
                }
            }
        }
        None => CertificateAuthority::generate("FlowLens Local CA", CaKeyAlgorithm::Rsa2048)
            .expect("ca generation"),
    };
    ca.export_pem(std::path::Path::new(&ca_pem_path))
        .expect("write ca pem");
    let mut policy = DomainPolicy::passthrough_all();
    for domain in &decrypt {
        policy.add(DomainRule::parse(domain, true));
    }

    let (tx, rx) = std::sync::mpsc::channel();
    // Optional WebSocket frame rewrites (P-ws demo channel):
    //   --ws-modify <path-substr>:<find>:<replace>   (repeatable;
    //   find/replace must not contain ':')
    let ws_rules: Vec<WsRewrite> = args
        .windows(2)
        .filter(|w| w[0] == "--ws-modify")
        .filter_map(|w| {
            let parts: Vec<&str> = w[1].splitn(3, ':').collect();
            if parts.len() == 3 && !parts[1].is_empty() {
                Some(WsRewrite {
                    path_contains: if parts[0].is_empty() {
                        None
                    } else {
                        Some(parts[0].to_string())
                    },
                    host: None,
                    find: parts[1].as_bytes().to_vec(),
                    replace: parts[2].as_bytes().to_vec(),
                })
            } else {
                eprintln!("# ignoring malformed --ws-modify (want path:find:replace)");
                None
            }
        })
        .collect();

    let settings = MitmSettings {
        listen: listen.parse().expect("--listen must be host:port"),
        policy,
        ca: Arc::new(ca),
        roots: Arc::new(rustls_native_roots()),
        cache: Arc::new(std::sync::Mutex::new(ServerConfigCache::default())),
        events: tx,
        ws_rules,
        transparent_upstream_port: 443,
        origins: flowlens_types::empty_origins(),
        passthrough_hosts: Default::default(),
    };
    let proxy = MitmProxy::bind(settings).expect("proxy bind");

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    writeln!(out, "READY {}", proxy.local_addr()).expect("ready line");
    writeln!(out, "CA_PEM {}", ca_pem_path).expect("ca line");
    let _ = out.flush();

    // Events stream to stdout as JSON lines; the proxy runs until killed.
    while let Ok(ev) = rx.recv() {
        let line = event_json(&ev);
        if line.is_empty() {
            continue;
        }
        println!("{line}");
        let _ = std::io::stdout().flush();
    }
}

/// Upstream trust: the machine's native roots (the same set curl uses),
/// loaded through rustls-native-certs.
fn rustls_native_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    let (added, _invalid) = roots.add_parsable_certificates(loaded.certs);
    if loaded.errors.is_empty() {
        eprintln!("# native roots: {added} added");
    } else {
        eprintln!(
            "# native roots: {added} added, {} load error(s): {:?}",
            loaded.errors.len(),
            loaded.errors[0]
        );
    }
    roots
}
