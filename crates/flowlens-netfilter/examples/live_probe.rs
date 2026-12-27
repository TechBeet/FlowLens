use flowlens_netfilter::{NetfilterClient, NfEvent};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn preview(data: &[u8], max: usize) -> String {
    let n = data.len().min(max);
    data[..n]
        .iter()
        .map(|&b| {
            if b.is_ascii_graphic() || b == b' ' {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

fn main() {
    let secs: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(20);
    // mode 0 = reinject only; mode 1 = zero-len cmd2 prime on first send per flow
    let mode: u32 = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let client = match NetfilterClient::connect(flowlens_netfilter::DEFAULT_DEVICE_PATH) {
        Ok(c) => c,
        Err(e) => {
            println!("connect failed: {}", e);
            return;
        }
    };
    println!(
        "connected ring1={:#x}/{} ring2={:#x}/{} mode={}",
        client.ring1_user_va() as u64,
        client.ring1_size(),
        client.ring2_user_va() as u64,
        client.ring2_size(),
        mode
    );
    if let Err(e) = client.enable_capture_all_tcp() {
        println!("enable_capture_all_tcp failed: {}", e);
    }
    if let Err(e) = client.enable_stream_capture() {
        println!("enable_stream_capture failed: {}", e);
    }
    println!("capture enabled, running {}s ...", secs);

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let _worker = std::thread::spawn(move || {
        let mut tally: BTreeMap<u32, usize> = BTreeMap::new();
        let mut primed: BTreeSet<u64> = BTreeSet::new();
        let mut injected_send = 0usize;
        let mut injected_recv = 0usize;
        while !stop2.load(Ordering::Relaxed) {
            let n = match client.wait_event() {
                Ok(n) => n,
                Err(e) => {
                    println!("wait_event err: {}", e);
                    break;
                }
            };
            let events = match client.drain_batch(n) {
                Ok(ev) => ev,
                Err(e) => {
                    println!("drain err: {}", e);
                    continue;
                }
            };
            for e in events {
                *tally.entry(e.type_).or_default() += 1;
                match e.type_ {
                    NfEvent::TYPE_STREAM_SEND | NfEvent::TYPE_STREAM_RECV if e.len > 0 => {
                        if mode == 1 && e.type_ == NfEvent::TYPE_STREAM_SEND && primed.insert(e.id)
                        {
                            let pr = client.inject_recv(e.id, &[]);
                            println!("[PRIME] zero-len cmd2 id={:#x} -> {:?}", e.id, pr);
                        }
                        let dir = if e.type_ == NfEvent::TYPE_STREAM_SEND {
                            "SEND"
                        } else {
                            "RECV"
                        };
                        let r = if e.type_ == NfEvent::TYPE_STREAM_SEND {
                            injected_send += 1;
                            client.inject_send(e.id, &e.payload)
                        } else {
                            injected_recv += 1;
                            client.inject_recv(e.id, &e.payload)
                        };
                        println!(
                            "[{}] type={} id={:#x} len={} head={:?} inject={:?}",
                            dir,
                            e.type_,
                            e.id,
                            e.len,
                            preview(&e.payload, 100),
                            r
                        );
                    }
                    NfEvent::TYPE_STREAM_SEND | NfEvent::TYPE_STREAM_RECV => {
                        println!("[STREAM-EMPTY] type={} id={:#x}", e.type_, e.id);
                    }
                    t => {
                        if mode == 2 && !e.payload.is_empty() {
                            let hex: String =
                                e.payload.iter().map(|b| format!("{b:02x}")).collect();
                            println!("[EV] type={} id={:#x} len={} hex={}", t, e.id, e.len, hex);
                        } else {
                            println!("[EV] type={} id={:#x} len={}", t, e.id, e.len);
                        }
                    }
                }
            }
            println!(
                "-- tally {:?} injected send={} recv={}",
                tally, injected_send, injected_recv
            );
            let _ = std::io::stdout().flush();
        }
    });

    std::thread::sleep(Duration::from_secs(secs));
    stop.store(true, Ordering::Relaxed);
    // wait_event is a blocking ReadFile; exit the process directly so the
    // kernel closes the handle and tears down capture.
    std::process::exit(0);
}
