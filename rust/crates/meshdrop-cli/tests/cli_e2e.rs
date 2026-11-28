//! End-to-end tests spawning independent `meshdrop-cli` OS processes.

#![allow(clippy::expect_used)]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "meshdrop-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn deterministic_data(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add(((i * 31) ^ (i >> 5)) as u8))
        .collect()
}

fn keygen(bin: &str, cert: &Path, key: &Path, name: &str) -> String {
    let out = Command::new(bin)
        .args(["keygen", "--cert"])
        .arg(cert)
        .arg("--key")
        .arg(key)
        .args(["--name", name])
        .output()
        .expect("run keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("  Fingerprint : "))
        .expect("fingerprint line")
        .trim()
        .to_string()
}

struct SpawnedReceiver {
    child: Child,
    bound_addr: String,
    progress_rx: mpsc::Receiver<String>,
    lines_rx: mpsc::Receiver<String>,
    reader_thread: JoinHandle<()>,
}

fn spawn_receiver(bin: &str, extra_args: &[&str]) -> SpawnedReceiver {
    let mut child = Command::new(bin)
        .args(["receive", "--bind", "127.0.0.1:0"])
        .args(extra_args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn receiver process");

    let stdout_pipe = child.stdout.take().expect("take receiver stdout");
    let (addr_tx, addr_rx) = mpsc::channel();
    let (prog_tx, prog_rx) = mpsc::channel();
    let (lines_tx, lines_rx) = mpsc::channel();

    let reader_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout_pipe);
        let mut all_lines = Vec::new();
        let mut line = String::new();
        let mut sent_addr = false;
        while let Ok(n) = reader.read_line(&mut line) {
            if n == 0 {
                break;
            }
            if !sent_addr {
                if let Some(addr) = line.strip_prefix("  Address     : ") {
                    let _ = addr_tx.send(addr.trim().to_string());
                    sent_addr = true;
                }
            }
            if line.contains("[Recv]") {
                let _ = prog_tx.send(line.clone());
            }
            all_lines.push(line.clone());
            line.clear();
        }
        let _ = lines_tx.send(all_lines.join(""));
    });

    let bound_addr = addr_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("receiver printed bound Address line");

    SpawnedReceiver {
        child,
        bound_addr,
        progress_rx: prog_rx,
        lines_rx,
        reader_thread,
    }
}

fn wait_receiver(mut rx: SpawnedReceiver, timeout: Duration) -> (std::process::ExitStatus, String) {
    let started = Instant::now();
    let status = loop {
        if let Some(status) = rx.child.try_wait().expect("try_wait receiver") {
            break status;
        }
        assert!(
            started.elapsed() < timeout,
            "receiver process timed out after {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let stdout = rx
        .lines_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("collect receiver stdout");
    let _ = rx.reader_thread.join();
    (status, stdout)
}

#[test]
fn two_independent_cli_processes_communicate_over_quic() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp = TempDirGuard::new("e2e-meta");

    let recv_cert = temp.path().join("receiver.crt");
    let recv_key = temp.path().join("receiver.key");
    let send_cert = temp.path().join("sender.crt");
    let send_key = temp.path().join("sender.key");

    let recv_fp = keygen(bin, &recv_cert, &recv_key, "ReceiverCLI");
    let send_fp = keygen(bin, &send_cert, &send_key, "SenderCLI");

    let receiver = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
            "--metadata-only",
        ],
    );

    let sender_out = Command::new(bin)
        .args(["send", "--connect", &receiver.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args([
            "--peer-fingerprint",
            &recv_fp,
            "--offer-name",
            "e2e-demo.txt",
            "--offer-size",
            "2048",
            "--ping",
        ])
        .output()
        .expect("run sender process");

    let (status, receiver_stdout) = wait_receiver(receiver, Duration::from_secs(10));
    let sender_stdout = String::from_utf8_lossy(&sender_out.stdout);
    assert!(
        status.success(),
        "receiver failed: stdout={receiver_stdout}"
    );
    assert!(
        sender_out.status.success(),
        "sender failed: stdout={sender_stdout}, stderr={}",
        String::from_utf8_lossy(&sender_out.stderr)
    );
    assert!(sender_stdout.contains("Offer Result: ACCEPTED"));
    assert!(sender_stdout.contains("Negotiated  : v1.0"));
    assert!(sender_stdout.contains("Ping RTT="));
    assert!(receiver_stdout.contains("Decision    : AUTO-ACCEPT"));
    assert!(receiver_stdout.contains("Session completed: accepted=true"));
}

#[test]
fn cli_transfers_files_and_handles_collisions_across_processes() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp = TempDirGuard::new("e2e-phase2-files");

    let recv_cert = temp.path().join("receiver.crt");
    let recv_key = temp.path().join("receiver.key");
    let send_cert = temp.path().join("sender.crt");
    let send_key = temp.path().join("sender.key");
    let src_dir = temp.path().join("src");
    let dst_dir = temp.path().join("dst");
    let state_dir = temp.path().join("sender-state");
    std::fs::create_dir_all(&src_dir).expect("create src");
    std::fs::create_dir_all(&dst_dir).expect("create dst");

    let recv_fp = keygen(bin, &recv_cert, &recv_key, "RecvP2");
    let send_fp = keygen(bin, &send_cert, &send_key, "SendP2");

    let f_empty = src_dir.join("empty.txt");
    let f_alpha = src_dir.join("alpha.txt");
    let f_big = src_dir.join("bundle.bin");
    let d_alpha_1 = b"MeshDrop first alpha file".to_vec();
    let d_big = deterministic_data(4 * 1024 * 1024 + 777, 19);
    std::fs::write(&f_empty, b"").expect("write empty");
    std::fs::write(&f_alpha, &d_alpha_1).expect("write alpha");
    std::fs::write(&f_big, &d_big).expect("write big");

    // 1. Multi-file bundle transfer (empty + small + multi-MB)
    let rx1 = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--destination",
            dst_dir.to_str().expect("utf8"),
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
            "--headroom-bytes",
            "0",
        ],
    );

    let tx1 = Command::new(bin)
        .args(["send", "--connect", &rx1.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--peer-fingerprint", &recv_fp, "--chunk-size", "65536"])
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--file")
        .arg(&f_empty)
        .arg("--file")
        .arg(&f_alpha)
        .arg("--file")
        .arg(&f_big)
        .output()
        .expect("run multi-file send");

    let (rx1_status, rx1_stdout) = wait_receiver(rx1, Duration::from_secs(15));
    let tx1_stdout = String::from_utf8_lossy(&tx1.stdout);
    assert!(rx1_status.success(), "receiver 1 failed: {rx1_stdout}");
    assert!(
        tx1.status.success(),
        "sender 1 failed: stdout={tx1_stdout}, stderr={}",
        String::from_utf8_lossy(&tx1.stderr)
    );
    assert!(tx1_stdout.contains("Status      : COMPLETED"));
    assert!(tx1_stdout.contains("Negotiated  : v1.1"));

    assert_eq!(std::fs::read(dst_dir.join("empty.txt")).expect("r1"), b"");
    assert_eq!(
        std::fs::read(dst_dir.join("alpha.txt")).expect("r2"),
        d_alpha_1
    );
    assert_eq!(
        std::fs::read(dst_dir.join("bundle.bin")).expect("r3"),
        d_big
    );
    assert!(
        std::fs::read_dir(&state_dir)
            .expect("read state dir")
            .next()
            .is_none(),
        "sender state cleaned up on completion"
    );

    // 2. Duplicate filename delivery creates alpha (1).txt instead of overwriting alpha.txt
    let d_alpha_2 = b"Second non-colliding alpha version!".to_vec();
    std::fs::write(&f_alpha, &d_alpha_2).expect("write alpha 2");

    let rx2 = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--destination",
            dst_dir.to_str().expect("utf8"),
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
            "--headroom-bytes",
            "0",
        ],
    );
    let tx2 = Command::new(bin)
        .args(["send", "--connect", &rx2.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--peer-fingerprint", &recv_fp])
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--file")
        .arg(&f_alpha)
        .output()
        .expect("run collision send");
    let (rx2_status, _) = wait_receiver(rx2, Duration::from_secs(10));
    assert!(rx2_status.success());
    assert!(tx2.status.success());
    assert_eq!(
        std::fs::read(dst_dir.join("alpha.txt")).expect("orig alpha intact"),
        d_alpha_1
    );
    assert_eq!(
        std::fs::read(dst_dir.join("alpha (1).txt")).expect("renamed alpha written"),
        d_alpha_2
    );
}

#[test]
fn cli_rejection_exits_nonzero_and_leaves_no_destination_file() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp = TempDirGuard::new("e2e-phase2-reject");

    let recv_cert = temp.path().join("receiver.crt");
    let recv_key = temp.path().join("receiver.key");
    let send_cert = temp.path().join("sender.crt");
    let send_key = temp.path().join("sender.key");
    let dst_dir = temp.path().join("dst");
    let state_dir = temp.path().join("sender-state");
    let src_file = temp.path().join("secret.bin");
    std::fs::create_dir_all(&dst_dir).expect("create dst");
    std::fs::write(&src_file, b"sensitive offer").expect("write src");

    let recv_fp = keygen(bin, &recv_cert, &recv_key, "RecvReject");
    let _send_fp = keygen(bin, &send_cert, &send_key, "SendReject");

    let rx = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--destination",
            dst_dir.to_str().expect("utf8"),
            "--auto-reject",
            "--reject-reason",
            "policy denied",
            "--once",
            "--headroom-bytes",
            "0",
        ],
    );

    let tx = Command::new(bin)
        .args(["send", "--connect", &rx.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--peer-fingerprint", &recv_fp])
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--file")
        .arg(&src_file)
        .output()
        .expect("run rejected send");

    let _ = wait_receiver(rx, Duration::from_secs(10));
    assert!(
        !tx.status.success(),
        "rejected transfer should fail CLI exit"
    );
    let stderr = String::from_utf8_lossy(&tx.stderr);
    assert!(stderr.contains("policy denied"), "stderr={stderr}");
    assert!(!dst_dir.join("secret.bin").exists());
}

#[test]
fn cli_interrupted_transfer_resumes_across_independent_processes() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp = TempDirGuard::new("e2e-phase2-resume");

    let recv_cert = temp.path().join("receiver.crt");
    let recv_key = temp.path().join("receiver.key");
    let send_cert = temp.path().join("sender.crt");
    let send_key = temp.path().join("sender.key");
    let dst_dir = temp.path().join("dst");
    let state_dir = temp.path().join("sender-state");
    let src_file = temp.path().join("movie.bin");
    std::fs::create_dir_all(&dst_dir).expect("create dst");

    // 32 MiB @ 64 KiB (512 chunks) guarantees durable checkpoints before transfer completes.
    let movie_bytes = deterministic_data(32 * 1024 * 1024, 42);
    std::fs::write(&src_file, &movie_bytes).expect("write movie");

    let recv_fp = keygen(bin, &recv_cert, &recv_key, "RecvResume");
    let send_fp = keygen(bin, &send_cert, &send_key, "SendResume");

    let mut rx1 = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--destination",
            dst_dir.to_str().expect("utf8"),
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
            "--headroom-bytes",
            "0",
        ],
    );

    let mut tx1 = Command::new(bin)
        .args(["send", "--connect", &rx1.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--peer-fingerprint", &recv_fp, "--chunk-size", "65536"])
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--file")
        .arg(&src_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sender 1");

    // Wait until receiver 1 emits first durable checkpoint progress, then kill receiver mid-flight!
    let _first_prog = rx1
        .progress_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("receiver 1 committed durable checkpoint before kill");
    let _ = rx1.child.kill();
    let _ = rx1.child.wait();
    let _ = rx1.reader_thread.join();

    // Sender 1 should observe disconnect cleanly and keep <transfer_id>.sender.cbor on disk.
    let _ = tx1.wait().expect("wait sender 1");
    assert!(!dst_dir.join("movie.bin").exists());

    let state_entry = std::fs::read_dir(&state_dir)
        .expect("read state dir")
        .filter_map(Result::ok)
        .find(|e| e.file_name().to_string_lossy().ends_with(".sender.cbor"))
        .expect("sender resume record saved");
    let tid_hex = state_entry
        .file_name()
        .to_string_lossy()
        .trim_end_matches(".sender.cbor")
        .to_string();

    // Restart receiver #2 against the SAME destination root -> startup retains staged transfer!
    let rx2 = spawn_receiver(
        bin,
        &[
            "--cert",
            recv_cert.to_str().expect("utf8"),
            "--key",
            recv_key.to_str().expect("utf8"),
            "--destination",
            dst_dir.to_str().expect("utf8"),
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
            "--headroom-bytes",
            "0",
        ],
    );

    let tx_resume = Command::new(bin)
        .args(["resume", "--connect", &rx2.bound_addr, "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--transfer-id", &tid_hex])
        .arg("--state-dir")
        .arg(&state_dir)
        .output()
        .expect("run resume command");

    let (rx2_status, rx2_stdout) = wait_receiver(rx2, Duration::from_secs(20));
    let resume_stdout = String::from_utf8_lossy(&tx_resume.stdout);
    assert!(rx2_status.success(), "receiver 2 failed: {rx2_stdout}");
    assert!(
        tx_resume.status.success(),
        "resume failed: stdout={resume_stdout}, stderr={}",
        String::from_utf8_lossy(&tx_resume.stderr)
    );
    assert!(rx2_stdout.contains("retained=1 resumable"));
    assert!(resume_stdout.contains("Status      : COMPLETED"));
    assert_eq!(
        std::fs::read(dst_dir.join("movie.bin")).expect("read resumed movie"),
        movie_bytes
    );
    assert!(std::fs::read_dir(&state_dir)
        .expect("read state dir")
        .next()
        .is_none());
}

#[test]
fn receiver_refuses_unpinned_auto_accept_at_cli_startup() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp_dir = std::env::temp_dir().join(format!("meshdrop-cli-policy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");

    let recv_cert = temp_dir.join("receiver.crt");
    let recv_key = temp_dir.join("receiver.key");
    let keygen = Command::new(bin)
        .args(["keygen", "--cert"])
        .arg(&recv_cert)
        .arg("--key")
        .arg(&recv_key)
        .output()
        .expect("run keygen");
    assert!(keygen.status.success());

    let out = Command::new(bin)
        .args(["receive", "--bind", "127.0.0.1:0", "--cert"])
        .arg(&recv_cert)
        .arg("--key")
        .arg(&recv_key)
        .args(["--auto-accept", "--once"])
        .output()
        .expect("run unsafe receive");

    assert!(!out.status.success(), "unpinned auto-accept must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--auto-accept requires --allowed-peer-fingerprint"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}
