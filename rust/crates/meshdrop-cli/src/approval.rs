//! Cancellation-safe, single-reader interactive approval coordinator.
//!
//! Instead of spawning a blocking `tokio::task::spawn_blocking` `stdin.read_line()`
//! task per incoming offer (which would leak blocked threads on repeated timeouts),
//! `ApprovalBroker` owns **one** dedicated reader thread for the process lifetime
//! and tags each prompt with a monotonic `request_id`. Expired or cancelled requests
//! are removed immediately, and any late input arriving for an expired `request_id`
//! is discarded rather than applied to another transfer.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::thread;

use tokio::sync::oneshot;

/// Maximum queued approval requests awaiting user input.
pub const MAX_PENDING_APPROVAL_QUEUE: usize = 16;

enum ReaderCommand {
    Ask { request_id: u64, prompt: String },
    Shutdown,
}

struct QueuedRequest {
    request_id: u64,
    summary: String,
    prompt: String,
    response_tx: oneshot::Sender<Result<(), Option<String>>>,
}

struct ActivePrompt {
    request_id: u64,
    response_tx: oneshot::Sender<Result<(), Option<String>>>,
}

struct BrokerState {
    active: Option<ActivePrompt>,
    queue: VecDeque<QueuedRequest>,
    shutting_down: bool,
    reader_busy: bool,
    cmd_tx: Option<std_mpsc::Sender<ReaderCommand>>,
    out: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl BrokerState {
    fn promote_next_if_idle(&mut self) {
        if self.shutting_down || self.reader_busy || self.active.is_some() {
            return;
        }
        let Some(next) = self.queue.pop_front() else {
            return;
        };
        if let Ok(mut out) = self.out.lock() {
            let _ = writeln!(out, "\n{}", next.summary);
            let _ = out.flush();
        }
        let Some(cmd_tx) = &self.cmd_tx else {
            let _ = next
                .response_tx
                .send(Err(Some("Approval reader unavailable".to_string())));
            return;
        };
        let req_id = next.request_id;
        let prompt = next.prompt;
        self.active = Some(ActivePrompt {
            request_id: req_id,
            response_tx: next.response_tx,
        });
        self.reader_busy = true;
        if cmd_tx
            .send(ReaderCommand::Ask {
                request_id: req_id,
                prompt,
            })
            .is_err()
        {
            self.reader_busy = false;
            if let Some(active) = self.active.take() {
                let _ = active
                    .response_tx
                    .send(Err(Some("Approval reader closed".to_string())));
            }
        }
    }

    fn cancel_or_expire(&mut self, request_id: u64, reason: &str) {
        if let Some(active) = &self.active {
            if active.request_id == request_id {
                if let Some(active) = self.active.take() {
                    let _ = active.response_tx.send(Err(Some(reason.to_string())));
                }
                if let Ok(mut out) = self.out.lock() {
                    let _ = writeln!(
                        out,
                        "\n[Approval #{request_id}] {reason}. Late input for #{request_id} will be ignored."
                    );
                    let _ = out.flush();
                }
                return;
            }
        }
        if let Some(pos) = self.queue.iter().position(|q| q.request_id == request_id) {
            if let Some(removed) = self.queue.remove(pos) {
                let _ = removed.response_tx.send(Err(Some(reason.to_string())));
            }
        }
    }

    fn handle_reader_answer(&mut self, request_id: u64, line: Option<String>) {
        self.reader_busy = false;

        if let Some(active) = &self.active {
            if active.request_id == request_id {
                if let Some(active) = self.active.take() {
                    let decision = match line {
                        Some(text)
                            if matches!(text.trim().to_ascii_lowercase().as_str(), "y" | "yes") =>
                        {
                            Ok(())
                        }
                        Some(_) => Err(Some("Declined by receiver user".to_string())),
                        None => Err(Some("Receiver input closed".to_string())),
                    };
                    let _ = active.response_tx.send(decision);
                }
            } else if let Ok(mut out) = self.out.lock() {
                let _ = writeln!(
                    out,
                    "[Approval #{request_id}] Expired/cancelled; stale input discarded."
                );
                let _ = out.flush();
            }
        } else if let Ok(mut out) = self.out.lock() {
            let _ = writeln!(
                out,
                "[Approval #{request_id}] Expired/cancelled; stale input discarded."
            );
            let _ = out.flush();
        }

        self.promote_next_if_idle();
    }
}

/// Process-wide approval coordinator backed by a single dedicated input reader thread.
#[derive(Clone)]
pub struct ApprovalBroker {
    next_id: Arc<AtomicU64>,
    state: Arc<Mutex<BrokerState>>,
}

impl ApprovalBroker {
    /// Creates an [`ApprovalBroker`] reading interactively from `std::io::stdin()`
    /// and writing prompts to `std::io::stdout()`.
    #[must_use]
    pub fn stdio() -> Self {
        Self::with_io(
            Box::new(BufReader::new(io::stdin())),
            Box::new(io::stdout()),
        )
    }

    /// Creates an [`ApprovalBroker`] using caller-supplied `BufRead` and `Write`
    /// streams (primarily for deterministic automated testing).
    #[must_use]
    pub fn with_io(mut reader: Box<dyn BufRead + Send>, writer: Box<dyn Write + Send>) -> Self {
        let (cmd_tx, cmd_rx) = std_mpsc::channel::<ReaderCommand>();
        let out = Arc::new(Mutex::new(writer));
        let state = Arc::new(Mutex::new(BrokerState {
            active: None,
            queue: VecDeque::new(),
            shutting_down: false,
            reader_busy: false,
            cmd_tx: Some(cmd_tx),
            out: Arc::clone(&out),
        }));

        let thread_state = Arc::clone(&state);
        let thread_out = Arc::clone(&out);
        let _ = thread::Builder::new()
            .name("meshdrop-approval-reader".to_string())
            .spawn(move || {
                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        ReaderCommand::Shutdown => break,
                        ReaderCommand::Ask { request_id, prompt } => {
                            if let Ok(mut w) = thread_out.lock() {
                                let _ = write!(w, "{prompt}");
                                let _ = w.flush();
                            }
                            let mut line = String::new();
                            let answer = match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => None,
                                Ok(_) => Some(line),
                            };
                            let mut guard = thread_state
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            guard.handle_reader_answer(request_id, answer);
                            if guard.shutting_down {
                                break;
                            }
                        }
                    }
                }
            });

        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            state,
        }
    }

    /// Enqueues an approval request, awaits the user's response, and automatically
    /// cancels/cleans up the request if the future is dropped (e.g., on timeout or
    /// `ShutdownSignal` cancellation).
    pub async fn request_approval(&self, summary: String) -> Result<(), Option<String>> {
        let request_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();

        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if guard.shutting_down {
                return Err(Some("Receiver shutting down".to_string()));
            }
            if guard.queue.len() >= MAX_PENDING_APPROVAL_QUEUE {
                return Err(Some("Approval queue full".to_string()));
            }
            guard.queue.push_back(QueuedRequest {
                request_id,
                summary,
                prompt: format!("[Approval #{request_id}] Accept incoming transfer offer? [y/N]: "),
                response_tx: tx,
            });
            guard.promote_next_if_idle();
        }

        let mut drop_guard = PendingApprovalGuard {
            request_id,
            state: Arc::clone(&self.state),
            completed: false,
        };

        let res = match rx.await {
            Ok(decision) => decision,
            Err(_) => Err(Some("Approval cancelled".to_string())),
        };
        drop_guard.completed = true;
        res
    }

    /// Shuts down the broker and rejects all pending/queued approval requests.
    pub fn shutdown(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.shutting_down = true;
        if let Some(active) = guard.active.take() {
            let _ = active
                .response_tx
                .send(Err(Some("Receiver shutting down".to_string())));
        }
        while let Some(queued) = guard.queue.pop_front() {
            let _ = queued
                .response_tx
                .send(Err(Some("Receiver shutting down".to_string())));
        }
        if let Some(cmd_tx) = guard.cmd_tx.take() {
            let _ = cmd_tx.send(ReaderCommand::Shutdown);
        }
    }

    /// Returns `(has_active, queued_len)` for diagnostics and testing.
    #[cfg(test)]
    fn queue_snapshot(&self) -> (bool, usize) {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (guard.active.is_some(), guard.queue.len())
    }
}

struct PendingApprovalGuard {
    request_id: u64,
    state: Arc<Mutex<BrokerState>>,
    completed: bool,
}

impl Drop for PendingApprovalGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.cancel_or_expire(self.request_id, "Approval expired or cancelled");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::Duration;

    /// Thread-safe in-memory pipe implementing `BufRead` for deterministic TTY tests.
    struct TestLineReader {
        rx: std_mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
        pos: usize,
    }

    impl TestLineReader {
        fn pair() -> (std_mpsc::Sender<Vec<u8>>, Box<dyn BufRead + Send>) {
            let (tx, rx) = std_mpsc::channel();
            let reader = BufReader::new(Self {
                rx,
                buf: Vec::new(),
                pos: 0,
            });
            (tx, Box::new(reader))
        }
    }

    impl Read for TestLineReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.buf.len() {
                match self.rx.recv() {
                    Ok(chunk) => {
                        self.buf = chunk;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let available = &self.buf[self.pos..];
            let n = available.len().min(out.len());
            out[..n].copy_from_slice(&available[..n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[tokio::test]
    async fn normal_approval_and_rejection_and_sequential_offers() {
        let (input_tx, reader) = TestLineReader::pair();
        let broker = ApprovalBroker::with_io(reader, Box::new(io::sink()));

        let t1 = {
            let b = broker.clone();
            tokio::spawn(async move { b.request_approval("Offer 1".to_string()).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        input_tx.send(b"y\n".to_vec()).expect("send y");
        assert!(t1.await.expect("join 1").is_ok());

        let t2 = {
            let b = broker.clone();
            tokio::spawn(async move { b.request_approval("Offer 2".to_string()).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        input_tx.send(b"n\n".to_vec()).expect("send n");
        assert!(t2.await.expect("join 2").is_err());

        broker.shutdown();
    }

    #[tokio::test]
    async fn timed_out_approval_ignores_stale_input_and_does_not_affect_next_request() {
        let (input_tx, reader) = TestLineReader::pair();
        let broker = ApprovalBroker::with_io(reader, Box::new(io::sink()));

        // Request #1 times out after 50ms while reader is blocked waiting for line #1.
        let r1 = tokio::time::timeout(
            Duration::from_millis(50),
            broker.request_approval("Offer 1 (will timeout)".to_string()),
        )
        .await;
        assert!(r1.is_err(), "Offer 1 should time out");
        assert_eq!(broker.queue_snapshot(), (false, 0));

        // Request #2 arrives and sits in queue until stale line for #1 clears the reader.
        let b2 = broker.clone();
        let r2 = tokio::spawn(async move { b2.request_approval("Offer 2".to_string()).await });
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Send "y\n" intended for expired #1: MUST be discarded and MUST NOT approve #2!
        input_tx.send(b"y\n".to_vec()).expect("send stale y");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!r2.is_finished(), "stale 'y' for #1 must never approve #2");

        // Now send explicit "n\n" for #2: #2 receives the rejection cleanly.
        input_tx.send(b"n\n".to_vec()).expect("send n for #2");
        assert!(r2.await.expect("join 2").is_err());

        broker.shutdown();
    }

    #[tokio::test]
    async fn repeated_timeouts_do_not_break_receiver_and_simultaneous_queue_works() {
        let (input_tx, reader) = TestLineReader::pair();
        let broker = ApprovalBroker::with_io(reader, Box::new(io::sink()));

        // 5 repeated timeouts in a row.
        for i in 0..5 {
            let res = tokio::time::timeout(
                Duration::from_millis(25),
                broker.request_approval(format!("Timeout offer {i}")),
            )
            .await;
            assert!(res.is_err());
            // Flush the single reader's blocked line from the timed-out prompt.
            input_tx.send(b"y\n".to_vec()).expect("flush line");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        // Simultaneous incoming offers (#6 and #7).
        let b6 = broker.clone();
        let b7 = broker.clone();
        let t6 = tokio::spawn(async move { b6.request_approval("Offer 6".to_string()).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let t7 = tokio::spawn(async move { b7.request_approval("Offer 7".to_string()).await });
        tokio::time::sleep(Duration::from_millis(15)).await;

        assert_eq!(broker.queue_snapshot(), (true, 1));

        input_tx.send(b"n\n".to_vec()).expect("reject #6");
        assert!(t6.await.expect("join 6").is_err());

        tokio::time::sleep(Duration::from_millis(15)).await;
        input_tx.send(b"y\n".to_vec()).expect("accept #7");
        assert!(t7.await.expect("join 7").is_ok());

        broker.shutdown();
    }

    #[tokio::test]
    async fn cancellation_and_shutdown_clean_up_queued_requests() {
        let (_input_tx, reader) = TestLineReader::pair();
        let broker = ApprovalBroker::with_io(reader, Box::new(io::sink()));

        let b1 = broker.clone();
        let b2 = broker.clone();
        let t1 = tokio::spawn(async move { b1.request_approval("Offer 1".to_string()).await });
        tokio::time::sleep(Duration::from_millis(15)).await;
        let t2 = tokio::spawn(async move { b2.request_approval("Offer 2".to_string()).await });
        tokio::time::sleep(Duration::from_millis(15)).await;

        broker.shutdown();
        assert!(t1.await.expect("join 1").is_err());
        assert!(t2.await.expect("join 2").is_err());
        assert_eq!(broker.queue_snapshot(), (false, 0));
    }
}
