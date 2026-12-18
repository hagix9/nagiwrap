//! The web's side of the cmd IPC (Phase 3-5, design `31` §7;
//! Phase 3-5-R1 P35-B01).
//!
//! The web connects to the cmd helper's socket **before its seccomp
//! filters** (it can never connect afterwards) and holds the
//! connections. Requests are serialized by the pool lock: the helper is
//! single-threaded.
//!
//! Retry rules (P35-B01): a read-only *check* may be retried on the
//! spare connection after a transport failure, because it changes no
//! state. A *commit* is sent on exactly one connection, exactly once:
//! once any byte of the request has been handed to that connection, no
//! outcome short of a complete, well-formed response with the matching
//! id is trusted, and the request is never resent on another connection
//! — the helper may already have written it to the FIFO and only the
//! response was lost. The outcomes are kept apart:
//!
//! - [`Outcome::Answer`]: a complete refusal or success answer (the
//!   connection is reused; the exchange was complete);
//! - [`Outcome::NotSent`]: nothing was handed to any helper (no
//!   connection, or the write failed before the first byte completed),
//!   so the helper cannot have acted;
//! - [`Outcome::Unknown`]: bytes were sent but no trustworthy answer
//!   came back (partial write, EOF, malformed or mismatched response,
//!   timeout, cancellation). The operation may have been committed;
//!   it is never resent automatically;
//! - [`Outcome::CheckFailed`]: a check exhausted every connection.

use crate::cmd;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration, Instant};

pub const EXCHANGE: Duration = Duration::from_secs(15);

/// The result of one cmd IPC call (see the module docs for the rules).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// A complete answer from the helper: (code, argument).
    Answer(String, String),
    /// Definitely nothing reached the helper.
    NotSent,
    /// The request was (partly) sent; the outcome is unknown.
    Unknown,
    /// A check failed on every connection; the reason is a fixed word.
    CheckFailed(&'static str),
}

pub struct Cmd {
    conns: Mutex<Vec<UnixStream>>,
    next_id: AtomicU64,
    exchange: Duration,
}

/// The connection before the runtime exists.
pub type StdConn = std::os::unix::net::UnixStream;

/// Connect to the cmd socket (called before the web's filters).
pub fn open(path: &str) -> std::io::Result<StdConn> {
    let s = std::os::unix::net::UnixStream::connect(path)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

pub fn into_tokio(conns: Vec<StdConn>) -> Vec<UnixStream> {
    conns
        .into_iter()
        .filter_map(|c| UnixStream::from_std(c).ok())
        .collect()
}

impl Cmd {
    pub fn new(conns: Vec<UnixStream>) -> Cmd {
        Cmd::with_timeout(conns, EXCHANGE)
    }

    /// Tests: the same pool with a short exchange deadline.
    pub fn with_timeout(conns: Vec<UnixStream>, exchange: Duration) -> Cmd {
        Cmd {
            conns: Mutex::new(conns),
            next_id: AtomicU64::new(1),
            exchange,
        }
    }

    pub async fn held(&self) -> usize {
        self.conns.lock().await.len()
    }

    pub async fn call(
        &self,
        commit: bool,
        corr: &str,
        user: &str,
        typ: u16,
        pairs: &str,
    ) -> Outcome {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let line = cmd::encode_ipc_request(id, commit, corr, user, typ, pairs);
        let mut g = self.conns.lock().await;
        if commit {
            self.call_commit(&mut g, &line, id).await
        } else {
            self.call_check(&mut g, &line, id).await
        }
    }

    /// A check changes no state: a failed connection is dropped and the
    /// spare connection may carry the same check.
    async fn call_check(&self, g: &mut Vec<UnixStream>, line: &str, id: u64) -> Outcome {
        let mut reason = "cmd_not_connected";
        while let Some(mut s) = g.pop() {
            match timeout(self.exchange, exchange(&mut s, line.as_bytes(), id)).await {
                Ok(Ok(a)) => {
                    g.push(s);
                    return Outcome::Answer(a.0, a.1);
                }
                Ok(Err(_)) => {
                    reason = "cmd_connection_broken";
                    // dropped: a check may use the spare connection
                }
                Err(_) => {
                    reason = "cmd_timeout";
                    // dropped: the exchange may be half-done on it
                }
            }
        }
        Outcome::CheckFailed(reason)
    }

    /// A commit is sent once, on one connection, and never resent:
    /// any failure after the first byte is `Unknown`, a failure before
    /// the first completed write (or no connection at all) is `NotSent`.
    /// The connection is reused only after a complete answer.
    async fn call_commit(&self, g: &mut Vec<UnixStream>, line: &str, id: u64) -> Outcome {
        let Some(mut s) = g.pop() else {
            return Outcome::NotSent;
        };
        let deadline = Instant::now() + self.exchange;
        // write_all with a byte count: `written` is exactly the number
        // of bytes the kernel accepted, so a failure with written == 0
        // means the helper cannot have received anything.
        let bytes = line.as_bytes();
        let mut written = 0usize;
        while written < bytes.len() {
            let room = deadline.saturating_duration_since(Instant::now());
            if room.is_zero() {
                return if written == 0 {
                    Outcome::NotSent
                } else {
                    Outcome::Unknown
                };
            }
            match timeout(room, s.write(&bytes[written..])).await {
                Ok(Ok(0)) => {
                    return if written == 0 {
                        Outcome::NotSent
                    } else {
                        Outcome::Unknown
                    }
                }
                Ok(Ok(n)) => written += n,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(_)) => {
                    return if written == 0 {
                        Outcome::NotSent
                    } else {
                        Outcome::Unknown
                    }
                }
                Err(_) => {
                    return if written == 0 {
                        Outcome::NotSent
                    } else {
                        Outcome::Unknown
                    }
                }
            }
        }
        // the full request is with the helper: from here on, anything
        // but a complete matching answer is Unknown (never resent)
        let room = deadline.saturating_duration_since(Instant::now());
        if room.is_zero() {
            return Outcome::Unknown;
        }
        match timeout(room, read_answer(&mut s, id)).await {
            Ok(Ok(a)) => {
                g.push(s);
                Outcome::Answer(a.0, a.1)
            }
            _ => Outcome::Unknown,
        }
    }
}

/// One whole request on a check connection (write_all + framed answer).
async fn exchange(s: &mut UnixStream, line: &[u8], id: u64) -> Result<(String, String), ()> {
    s.write_all(line).await.map_err(|_| ())?;
    read_answer(s, id).await
}

/// Read one framed answer line (`R <id> <code> <arg>`).
async fn read_answer(s: &mut UnixStream, id: u64) -> Result<(String, String), ()> {
    let mut lb = crate::cgi::Lines::with_max(cmd::MAX_IPC_LINE);
    let mut buf = [0u8; 4096];
    loop {
        match lb.take() {
            Some(Ok(l)) => return cmd::parse_ipc_response(&l, id).ok_or(()),
            Some(Err(_)) => return Err(()),
            None => {
                let n = s.read(&mut buf).await.map_err(|_| ())?;
                if n == 0 {
                    return Err(());
                }
                lb.push(&buf[..n]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::Arc as StdArc;
    use std::sync::Mutex as StdMutex;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn tokio_conn(s: std::os::unix::net::UnixStream) -> UnixStream {
        s.set_nonblocking(true).unwrap();
        UnixStream::from_std(s).unwrap()
    }

    type Log = StdArc<StdMutex<Vec<Vec<u8>>>>;

    fn read_line(c: &mut std::os::unix::net::UnixStream, log: &Log) -> Option<u64> {
        let mut v = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match c.read(&mut b) {
                Ok(0) | Err(_) => return None,
                Ok(_) => {
                    v.push(b[0]);
                    if b[0] == b'\n' {
                        break;
                    }
                }
            }
        }
        log.lock().unwrap().push(v.clone());
        String::from_utf8_lossy(&v)
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
    }

    /// A pool of two connections plus per-peer request logs. Peers are
    /// spawned in LIFO order: the pool pops the last connection first,
    /// so peer A (first in the vec) is the spare, peer B is used first.
    fn pair_with<F1, F2>(behaviours: (F1, F2)) -> (Cmd, Log, Log)
    where
        F1: Fn(&mut std::os::unix::net::UnixStream, &Log) + Send + 'static,
        F2: Fn(&mut std::os::unix::net::UnixStream, &Log) + Send + 'static,
    {
        let (b1, b2) = behaviours;
        let (ca, mut pa) = std::os::unix::net::UnixStream::pair().unwrap();
        let (cb, mut pb) = std::os::unix::net::UnixStream::pair().unwrap();
        let la: Log = StdArc::new(StdMutex::new(Vec::new()));
        let lb: Log = StdArc::new(StdMutex::new(Vec::new()));
        let (la2, lb2) = (la.clone(), lb.clone());
        std::thread::spawn(move || b1(&mut pa, &la2));
        std::thread::spawn(move || b2(&mut pb, &lb2));
        let cm = Cmd::with_timeout(
            vec![tokio_conn(ca), tokio_conn(cb)],
            Duration::from_millis(300),
        );
        (cm, la, lb)
    }

    fn answer(code: &'static str) -> impl Fn(&mut std::os::unix::net::UnixStream, &Log) + Clone {
        move |c: &mut std::os::unix::net::UnixStream, log: &Log| {
            while let Some(id) = read_line(c, log) {
                if c.write_all(cmd::encode_ipc_response(id, code, "").as_bytes())
                    .is_err()
                {
                    return;
                }
            }
        }
    }

    #[test]
    fn check_retries_on_the_spare_connection() {
        rt().block_on(async {
            // first-used peer (B) closes after reading; the spare (A) answers
            let close_after_read = |c: &mut std::os::unix::net::UnixStream, log: &Log| {
                let _ = read_line(c, log);
            };
            let (cm, la, lb) = pair_with((answer("ok"), close_after_read));
            let o = cm.call(false, "c1", "alice", 33, "cmd_typ=33").await;
            assert_eq!(o, Outcome::Answer("ok".into(), String::new()));
            assert_eq!(lb.lock().unwrap().len(), 1, "first peer saw the check");
            assert_eq!(la.lock().unwrap().len(), 1, "spare retried the check");
            // the broken connection is gone, the spare is kept
            assert_eq!(cm.held().await, 1);
        });
    }

    #[test]
    fn commit_is_never_resent_after_the_response_is_lost() {
        rt().block_on(async {
            // helper processed the request (it read the full line) and
            // the connection dies before any answer
            let close_after_read = |c: &mut std::os::unix::net::UnixStream, log: &Log| {
                let _ = read_line(c, log);
            };
            let (cm, la, lb) = pair_with((answer("ok"), close_after_read));
            let o = cm.call(true, "c1", "alice", 33, "cmd_typ=33").await;
            assert_eq!(o, Outcome::Unknown);
            assert_eq!(
                lb.lock().unwrap().len(),
                1,
                "the request reached the helper once"
            );
            assert_eq!(
                la.lock().unwrap().len(),
                0,
                "the spare connection must never see the commit"
            );
            assert_eq!(cm.held().await, 1, "the broken connection is dropped");
        });
    }

    #[test]
    fn commit_garbage_and_wrong_id_answers_are_unknown() {
        for mode in ["garbage", "wrongid"] {
            rt().block_on(async {
                let bad = move |c: &mut std::os::unix::net::UnixStream, log: &Log| {
                    if let Some(id) = read_line(c, log) {
                        let what = if mode == "garbage" {
                            b"garbage\n".to_vec()
                        } else {
                            cmd::encode_ipc_response(id + 999, "ok", "").into_bytes()
                        };
                        let _ = c.write_all(&what);
                    }
                };
                let (cm, la, lb) = pair_with((answer("ok"), bad));
                let o = cm.call(true, "c1", "alice", 33, "cmd_typ=33").await;
                assert_eq!(o, Outcome::Unknown, "mode {}", mode);
                assert_eq!(lb.lock().unwrap().len(), 1);
                assert_eq!(la.lock().unwrap().len(), 0, "no resend ({})", mode);
            });
        }
    }

    #[test]
    fn commit_timeout_after_send_is_unknown_and_not_resent() {
        rt().block_on(async {
            let silent = |c: &mut std::os::unix::net::UnixStream, log: &Log| {
                let _ = read_line(c, log);
                std::thread::sleep(Duration::from_secs(2));
            };
            let (cm, la, lb) = pair_with((answer("ok"), silent));
            let o = cm.call(true, "c1", "alice", 33, "cmd_typ=33").await;
            assert_eq!(o, Outcome::Unknown);
            assert_eq!(lb.lock().unwrap().len(), 1);
            assert_eq!(la.lock().unwrap().len(), 0);
        });
    }

    #[test]
    fn commit_without_a_connection_is_not_sent() {
        rt().block_on(async {
            let cm = Cmd::with_timeout(Vec::new(), Duration::from_millis(100));
            assert_eq!(
                cm.call(true, "c1", "alice", 33, "cmd_typ=33").await,
                Outcome::NotSent
            );
            assert_eq!(
                cm.call(false, "c1", "alice", 33, "cmd_typ=33").await,
                Outcome::CheckFailed("cmd_not_connected")
            );
        });
    }

    #[test]
    fn commit_to_a_dead_peer_is_not_resent() {
        rt().block_on(async {
            // the first-used peer closes on accept without reading
            let die = |_c: &mut std::os::unix::net::UnixStream, _log: &Log| {};
            let (cm, la, lb) = pair_with((answer("ok"), die));
            let o = cm.call(true, "c1", "alice", 33, "cmd_typ=33").await;
            assert!(
                matches!(o, Outcome::NotSent | Outcome::Unknown),
                "outcome {:?}",
                o
            );
            assert_eq!(lb.lock().unwrap().len(), 0, "nothing was read");
            assert_eq!(la.lock().unwrap().len(), 0, "no resend to the spare");
        });
    }

    #[test]
    fn aborted_commit_is_not_resent() {
        rt().block_on(async {
            let silent = |c: &mut std::os::unix::net::UnixStream, log: &Log| {
                let _ = read_line(c, log);
                std::thread::sleep(Duration::from_secs(2));
            };
            let (cm, la, lb) = pair_with((answer("ok"), silent));
            let task =
                tokio::spawn(async move { cm.call(true, "c1", "alice", 33, "cmd_typ=33").await });
            // wait until the helper side has the full request
            for _ in 0..100 {
                if lb.lock().unwrap().len() == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(lb.lock().unwrap().len(), 1);
            task.abort();
            let _ = task.await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                la.lock().unwrap().len(),
                0,
                "a cancelled commit is never resent"
            );
        });
    }

    #[test]
    fn normal_commit_and_refusal_regressions() {
        rt().block_on(async {
            let (cm, la, _lb) = pair_with((answer("ok"), answer("denied")));
            // first-used peer answers "denied": a complete refusal keeps
            // the connection and is not retried either
            let o = cm.call(true, "c1", "alice", 33, "cmd_typ=33").await;
            assert_eq!(o, Outcome::Answer("denied".into(), String::new()));
            assert_eq!(la.lock().unwrap().len(), 0);
            assert_eq!(cm.held().await, 2, "both connections are kept");
        });
    }
}
