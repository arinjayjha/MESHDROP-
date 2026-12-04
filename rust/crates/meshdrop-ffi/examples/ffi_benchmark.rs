//! Phase 7 benchmark of the exact API surface the Android app uses: two `MeshDropNode`s in one
//! process, real QUIC + TLS 1.3 over loopback, pairing, and approved sends with progress
//! callbacks (default FFI chunking, sender-side staging excluded).
//!
//! ```text
//! cargo run --release -p meshdrop-ffi --example ffi_benchmark -- [runs] [sizes MB, comma-separated]
//! ```
//! Set `MESHDROP_BENCH_DIR` to choose where payloads are written (default: system temp).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use meshdrop_ffi::{
    IncomingOffer, MeshDropNode, NearbyDevice, NodeConfig, NodeEventListener, TransferOutcome,
    TransferProgress, TransferResult,
};

enum Ev {
    Offer(u64),
    Progress,
    Done(TransferResult),
}

struct L(Mutex<mpsc::Sender<Ev>>);
impl L {
    fn send(&self, e: Ev) {
        let _ = self.0.lock().unwrap().send(e);
    }
}
impl NodeEventListener for L {
    fn on_incoming_offer(&self, o: IncomingOffer) {
        self.send(Ev::Offer(o.request_id));
    }
    fn on_offer_closed(&self, _: u64) {}
    fn on_transfer_progress(&self, _: TransferProgress) {
        self.send(Ev::Progress);
    }
    fn on_transfer_finished(&self, r: TransferResult) {
        self.send(Ev::Done(r));
    }
    fn on_receiver_stopped(&self, _: Option<String>) {}
    fn on_device_found(&self, _: NearbyDevice) {}
    fn on_device_lost(&self, _: String) {}
}

fn node(home: &Path, name: &str) -> (Arc<MeshDropNode>, mpsc::Receiver<Ev>) {
    let (tx, rx) = mpsc::channel();
    let n = MeshDropNode::new(
        NodeConfig {
            home_dir: home.to_string_lossy().into_owned(),
            device_name: name.into(),
            platform: "bench".into(),
            app_version: "0".into(),
            receive_port: 0,
        },
        Arc::new(L(Mutex::new(tx))),
    )
    .expect("node");
    (n, rx)
}

fn wait<T>(rx: &mpsc::Receiver<Ev>, mut f: impl FnMut(Ev) -> Option<T>) -> T {
    loop {
        let ev = rx.recv_timeout(Duration::from_secs(120)).expect("event");
        if let Some(v) = f(ev) {
            return v;
        }
    }
}

fn stats(label: &str, mut ms: Vec<f64>, mb: Option<f64>) {
    ms.sort_by(f64::total_cmp);
    let n = ms.len();
    let median = ms[n / 2];
    let p95 = ms[((n as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(n - 1)];
    let rate = |t: f64| {
        mb.map_or(String::new(), |m| {
            format!(" ({:.1} MB/s)", m / (t / 1000.0))
        })
    };
    println!(
        "{label:<28} n={n:<3} min {:>9.2} ms{} | median {:>9.2} ms{} | p95 {:>9.2} ms",
        ms[0],
        rate(ms[0]),
        median,
        rate(median),
        p95
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
    let sizes: Vec<u64> = args
        .get(2)
        .map_or_else(|| "10,100".into(), Clone::clone)
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    let base = std::env::var_os("MESHDROP_BENCH_DIR")
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join(format!("meshdrop-ffi-bench-{}", std::process::id()));
    std::fs::create_dir_all(&base).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // Node start (identity load + runtime) and pairing latency.
    let mut start_ms = Vec::new();
    let mut pair_ms = Vec::new();
    let (mut alice, mut alice_rx, mut bob, mut bob_rx) = (None, None, None, None);
    for i in 0..runs.max(3) {
        let t = Instant::now();
        let (a, arx) = node(&base.join(format!("alice{i}")), "Alice");
        start_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        let (b, brx) = node(&base.join(format!("bob{i}")), "Bob");
        a.start_receiver(base.join("dest").to_string_lossy().into_owned(), false)
            .unwrap();
        let session = a.start_pairing(60, vec!["127.0.0.1".into()]).unwrap();
        let t = Instant::now();
        let (x, y) = rt
            .block_on(async { tokio::join!(session.wait(), b.join_pairing(session.invite_uri())) });
        x.unwrap();
        y.unwrap();
        pair_ms.push(t.elapsed().as_secs_f64() * 1000.0);
        (alice, alice_rx, bob, bob_rx) = (Some(a), Some(arx), Some(b), Some(brx));
    }
    let (alice, alice_rx, bob, bob_rx) = (
        alice.unwrap(),
        alice_rx.unwrap(),
        bob.unwrap(),
        bob_rx.unwrap(),
    );
    stats("node start (new identity)", start_ms, None);
    stats("QR pairing (QUIC+TLS+proofs)", pair_ms, None);

    for size_mb in sizes {
        let src = base.join(format!("payload-{size_mb}.bin"));
        {
            use std::io::Write;
            let mut f = std::io::BufWriter::new(std::fs::File::create(&src).unwrap());
            let block: Vec<u8> = (0..1_048_576u32)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
                .collect();
            for _ in 0..size_mb {
                f.write_all(&block).unwrap();
            }
        }
        let mb = size_mb as f64 * 1.048_576;
        let mut total_ms = Vec::new();
        let mut progress_events = 0usize;
        for _ in 0..runs {
            let t = Instant::now();
            bob.send_files(
                alice.device_id(),
                None,
                vec![src.to_string_lossy().into_owned()],
                None,
            )
            .unwrap();
            let req = wait(
                &alice_rx,
                |e| if let Ev::Offer(r) = e { Some(r) } else { None },
            );
            alice.respond_to_offer(req, true, None).unwrap();
            let done = wait(&bob_rx, |e| match e {
                Ev::Done(r) => Some(r),
                Ev::Progress => {
                    progress_events += 1;
                    None
                }
                Ev::Offer(_) => None,
            });
            total_ms.push(t.elapsed().as_secs_f64() * 1000.0);
            assert_eq!(done.outcome, TransferOutcome::Completed, "{done:?}");
            let r = wait(
                &alice_rx,
                |e| if let Ev::Done(r) = e { Some(r) } else { None },
            );
            for f in r.files {
                if let Some(p) = f.path {
                    let _ = std::fs::remove_file(p);
                }
            }
        }
        stats(
            &format!("send {size_mb} MiB (offer→done)"),
            total_ms,
            Some(mb),
        );
        println!(
            "{:<28} {:.1} per run",
            "  progress callbacks",
            progress_events as f64 / runs as f64
        );
        let _ = std::fs::remove_file(&src);
    }
    drop(alice);
    drop(bob);
    drop(rt);
    let _ = std::fs::remove_dir_all(&base);
}
