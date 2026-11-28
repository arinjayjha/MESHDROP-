//! End-to-end tests spawning independent `meshdrop-cli` OS processes.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[test]
fn two_independent_cli_processes_communicate_over_quic() {
    let bin = env!("CARGO_BIN_EXE_meshdrop-cli");
    let temp_dir = std::env::temp_dir().join(format!("meshdrop-cli-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");

    let recv_cert = temp_dir.join("receiver.crt");
    let recv_key = temp_dir.join("receiver.key");
    let send_cert = temp_dir.join("sender.crt");
    let send_key = temp_dir.join("sender.key");

    let recv_keygen = Command::new(bin)
        .args(["keygen", "--cert"])
        .arg(&recv_cert)
        .arg("--key")
        .arg(&recv_key)
        .args(["--name", "ReceiverCLI"])
        .output()
        .expect("run keygen for receiver");
    assert!(recv_keygen.status.success(), "receiver keygen failed");

    let recv_stdout = String::from_utf8_lossy(&recv_keygen.stdout);
    let recv_fp = recv_stdout
        .lines()
        .find_map(|line| line.strip_prefix("  Fingerprint : "))
        .expect("receiver fingerprint line")
        .trim()
        .to_string();

    let send_keygen = Command::new(bin)
        .args(["keygen", "--cert"])
        .arg(&send_cert)
        .arg("--key")
        .arg(&send_key)
        .args(["--name", "SenderCLI"])
        .output()
        .expect("run keygen for sender");
    assert!(send_keygen.status.success(), "sender keygen failed");

    let send_stdout = String::from_utf8_lossy(&send_keygen.stdout);
    let send_fp = send_stdout
        .lines()
        .find_map(|line| line.strip_prefix("  Fingerprint : "))
        .expect("sender fingerprint line")
        .trim()
        .to_string();

    // Bind directly to 127.0.0.1:0 so the OS assigns an unused UDP port atomically
    // with zero probe-and-release port race.
    let mut receiver = Command::new(bin)
        .args(["receive", "--bind", "127.0.0.1:0", "--cert"])
        .arg(&recv_cert)
        .arg("--key")
        .arg(&recv_key)
        .args([
            "--allowed-peer-fingerprint",
            &send_fp,
            "--auto-accept",
            "--once",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn receiver process");

    let recv_stdout_pipe = receiver.stdout.take().expect("take receiver stdout");
    let (addr_tx, addr_rx) = mpsc::channel();
    let (lines_tx, lines_rx) = mpsc::channel();

    let reader_thread = std::thread::spawn(move || {
        let mut reader = BufReader::new(recv_stdout_pipe);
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
            all_lines.push(line.clone());
            line.clear();
        }
        let _ = lines_tx.send(all_lines.join(""));
    });

    let bound_addr = addr_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("receiver printed bound Address line");

    let started = Instant::now();
    let sender_out = Command::new(bin)
        .args(["send", "--connect", &bound_addr, "--cert"])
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

    let status = loop {
        if let Some(status) = receiver.try_wait().expect("try_wait receiver") {
            break status;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "receiver process timed out"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let receiver_stdout = lines_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("collect receiver stdout");
    let _ = reader_thread.join();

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

    let _ = std::fs::remove_dir_all(&temp_dir);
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
