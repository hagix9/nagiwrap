//! The web's side of the CGI IPC to the view role (Phase 3-4, design `18`;
//! Phase 3-4-R1: pool, partial writes, recovery).
//!
//! The web connects to the view's socket **once or twice, before its seccomp
//! filters** (design `10` §7: the web never connects after them), and holds
//! those connections. One CGI runs at a time: a caller takes one connection,
//! and unless the request and the answer are complete and match, that
//! connection is dropped and never reused with a half exchange on it. A
//! second connection is a spare: when one breaks, the next call uses the
//! other (a single broken exchange does not make every CGI unavailable).
//! When every connection is gone the answer is unavailable (fail closed)
//! until the web is restarted.
//!
//! Phase 4-4-B-R1: the life of a view connection is apart from the life of
//! the HTTP request. [`View::call_detached`] runs the exchange on a task of
//! its own that also holds the caller's CGI slot: when the browser goes away
//! (or its connection ends) the exchange still runs to its end within the
//! same limit, the answer is dropped, and the connection is kept when the
//! exchange was complete (never reused with a half exchange on it, so an
//! answer cannot reach another user). At most one such exchange exists at a
//! time (the slot), bounded by [`EXCHANGE`] for the whole call, a retry on
//! the spare included; a timed out call is not retried.
//!
//! Error classes are kept apart:
//!
//! - the view refused the request with a fixed code (`X <id> <code>`): the
//!   exchange was complete; the connection is kept;
//! - a timeout, a malformed answer or an end of file: the connection is
//!   dropped;
//! - no connection at all: `NoView`.
//!
//! Writes use `write_all` (partial writes, EINTR and a closed peer are
//! handled by Tokio) under one deadline for the whole exchange.

use crate::cgi::{self, Answer, Header};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::{timeout_at, Instant};
use zeroize::Zeroizing;

/// The longest one exchange may take: the CGI's own wall-clock limit plus
/// room for the framing and the answer.
pub const EXCHANGE: std::time::Duration =
    std::time::Duration::from_secs(crate::cgi::CGI_WALL.as_secs() + 10);

/// Why a CGI request has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavail {
    /// No view connection (never connected, or all were dropped).
    NoView,
    /// The exchange took too long.
    Timeout,
    /// The connection ended or the answer was malformed.
    Broken,
    /// The view refused the CGI with a fixed code.
    Refused(&'static str),
}

impl Unavail {
    pub fn code(self) -> &'static str {
        match self {
            Unavail::NoView => "view_not_connected",
            Unavail::Timeout => "cgi_timeout",
            Unavail::Broken => "cgi_connection_broken",
            Unavail::Refused(c) => c,
        }
    }
    /// Does this failure end the trust in the connection?
    fn drops_connection(self) -> bool {
        matches!(self, Unavail::Timeout | Unavail::Broken)
    }
}

pub struct View {
    conns: Mutex<Vec<UnixStream>>,
    next_id: AtomicU64,
}

/// The connection before the runtime exists.
pub type StdConn = std::os::unix::net::UnixStream;

/// Connect to the view socket (called before the web's filters). The Tokio
/// stream is made later, inside the runtime.
pub fn open(path: &str) -> std::io::Result<StdConn> {
    let s = std::os::unix::net::UnixStream::connect(path)?;
    s.set_nonblocking(true)?;
    Ok(s)
}

/// Make the Tokio streams of the connections (inside the runtime).
pub fn into_tokio(conns: Vec<StdConn>) -> Vec<UnixStream> {
    conns
        .into_iter()
        .filter_map(|c| UnixStream::from_std(c).ok())
        .collect()
}

impl View {
    pub fn new(conns: Vec<UnixStream>) -> View {
        View {
            conns: Mutex::new(conns),
            next_id: AtomicU64::new(1),
        }
    }

    /// How many connections are held (for the status and the tests).
    pub async fn held(&self) -> usize {
        self.conns.lock().await.len()
    }

    /// Run one CGI and return its answer. A connection is reused only after
    /// a complete answer or a complete refusal; anything else drops it. The
    /// whole call (a retry on the spare after a broken connection included)
    /// ends by [`EXCHANGE`]; a call that times out is not retried.
    pub async fn call(
        &self,
        cgi: usize,
        user: &str,
        query: &str,
        head: bool,
    ) -> Result<Answer, Unavail> {
        self.call_within(EXCHANGE, cgi, user, query, head).await
    }

    /// [`View::call`] with the limit of the whole call given.
    async fn call_within(
        &self,
        limit: std::time::Duration,
        cgi: usize,
        user: &str,
        query: &str,
        head: bool,
    ) -> Result<Answer, Unavail> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = cgi::Request {
            id,
            cgi,
            head,
            user: user.to_string(),
            query: query.to_string(),
        };
        let line = Zeroizing::new(cgi::encode_request(&req).into_bytes());
        let end = Instant::now() + limit;
        let mut g = self.conns.lock().await;
        while let Some(mut s) = g.pop() {
            let r = timeout_at(end, exchange(&mut s, &line, id)).await;
            match r {
                Ok(Ok(a)) => {
                    g.push(s);
                    return Ok(a);
                }
                Ok(Err(e)) => {
                    if !e.drops_connection() {
                        g.push(s);
                        return Err(e);
                    }
                    // the connection is dropped: the view ends its CGI and
                    // the instance ends (a spare may still serve)
                }
                Err(_) => {
                    // timed out: the connection holds a half exchange; the
                    // call's limit is spent (no retry on the spare)
                    drop(s);
                    return Err(Unavail::Timeout);
                }
            }
        }
        Err(Unavail::NoView)
    }

    /// Run one CGI on a task of its own (Phase 4-4-B-R1): the exchange and
    /// `guard` (the caller's CGI slot) live until the exchange ends, also
    /// when the caller stops waiting for the handle. The answer of a caller
    /// that went away is dropped.
    pub fn call_detached<G: Send + 'static>(
        self: &Arc<Self>,
        guard: G,
        cgi: usize,
        user: String,
        query: String,
        head: bool,
    ) -> tokio::task::JoinHandle<Result<Answer, Unavail>> {
        let v = Arc::clone(self);
        tokio::spawn(async move {
            let _guard = guard;
            v.call(cgi, &user, &query, head).await
        })
    }
}

/// One request and its framed answer on one connection.
async fn exchange(s: &mut UnixStream, line: &[u8], id: u64) -> Result<Answer, Unavail> {
    s.write_all(line).await.map_err(|_| Unavail::Broken)?;
    read_answer(s, id).await
}

/// Read one framed answer (`R`, headers, `B`, body, `E`).
async fn read_answer(s: &mut UnixStream, id: u64) -> Result<Answer, Unavail> {
    let mut lb = cgi::Lines::with_max(cgi::MAX_REQUEST_LINE);
    let mut buf = [0u8; 4096];
    let first = read_line_limited(s, &mut lb, &mut buf).await?;
    let f: Vec<&str> = first.trim_end().split(' ').collect();
    if let ["X", xid, code] = f.as_slice() {
        if xid.parse::<u64>().ok() != Some(id) {
            return Err(Unavail::Broken);
        }
        return Err(Unavail::Refused(match *code {
            "bad_request" => "cgi_bad_request",
            "query_unknown_parameter"
            | "query_repeated_parameter"
            | "query_too_long"
            | "query_value_too_long"
            | "query_bad_escape"
            | "query_control_character"
            | "query_empty_pair" => "cgi_query_refused",
            "timeout" => "cgi_timeout",
            "too_large" => "cgi_too_large",
            "cgi_signal" => "cgi_signal",
            "cgi_exit_status" => "cgi_exit_status",
            "client_gone" => "cgi_client_gone",
            "cgi_open" | "cgi_stat" | "cgi_dir_unexpected" | "cgi_unverified" => "cgi_open",
            "cgi_config_untrusted" => "cgi_config_untrusted",
            "cgi_orphan_unconfirmed" => "cgi_orphan_unconfirmed",
            "cgi_not_regular" | "cgi_not_executable" | "cgi_setuid" | "cgi_capability" => {
                "cgi_untrusted"
            }
            "no_header_end"
            | "header_malformed"
            | "header_name"
            | "header_value"
            | "header_continuation"
            | "too_many_headers"
            | "status_malformed" => "cgi_bad_output",
            "header_too_large" => "cgi_too_large",
            "content_type_refused" | "content_type_missing" => "cgi_content_type",
            "status_refused" => "cgi_status",
            "set_cookie" => "cgi_set_cookie",
            "location_refused" | "location_with_error" => "cgi_location",
            "refresh_refused" => "cgi_refresh",
            _ => "cgi_failed",
        }));
    }
    let ["R", rid, status, n] = f.as_slice() else {
        return Err(Unavail::Broken);
    };
    if rid.parse::<u64>().ok() != Some(id) {
        return Err(Unavail::Broken);
    }
    let status: u16 = status.parse().map_err(|_| Unavail::Broken)?;
    let n: usize = n.parse().map_err(|_| Unavail::Broken)?;
    if !cgi::status_ok(status) || n > cgi::MAX_HEADERS {
        return Err(Unavail::Broken);
    }
    let mut headers = Vec::new();
    let mut total = 0usize;
    for _ in 0..n {
        let l = read_line_limited(s, &mut lb, &mut buf).await?;
        total += l.len();
        if total > cgi::MAX_HEADER_BLOCK {
            return Err(Unavail::Broken);
        }
        let (k, v) = l.trim_end().split_once(": ").ok_or(Unavail::Broken)?;
        let k = k.to_ascii_lowercase();
        if !cgi::FORWARDED_HEADERS.contains(&k.as_str()) || v.bytes().any(|b| b < 0x20 || b == 0x7f)
        {
            return Err(Unavail::Broken);
        }
        headers.push(Header {
            name: k,
            value: v.to_string(),
        });
    }
    // the body length, exactly that many bytes, then the end marker
    let bl = read_line_limited(s, &mut lb, &mut buf).await?;
    let len: usize = match bl.trim_end().split(' ').collect::<Vec<_>>().as_slice() {
        ["B", n] => n.parse().map_err(|_| Unavail::Broken)?,
        _ => return Err(Unavail::Broken),
    };
    if len > cgi::MAX_BODY {
        return Err(Unavail::Broken);
    }
    let mut body = vec![0u8; len];
    let mut got = 0;
    while got < len {
        if !lb.is_empty() {
            let take = lb.take_raw(&mut body[got..]);
            got += take;
            continue;
        }
        let n = s
            .read(&mut body[got..])
            .await
            .map_err(|_| Unavail::Broken)?;
        if n == 0 {
            return Err(Unavail::Broken);
        }
        got += n;
    }
    let end = read_line_limited(s, &mut lb, &mut buf).await?;
    if end.trim_end() != format!("E {}", id) {
        return Err(Unavail::Broken);
    }
    match headers.iter().find(|h| h.name == "content-type") {
        Some(h) if cgi::content_type_ok(&h.value) => {}
        _ => return Err(Unavail::Broken),
    }
    Ok(Answer {
        id,
        status,
        headers,
        body,
    })
}

async fn read_line_limited(
    s: &mut UnixStream,
    lb: &mut cgi::Lines,
    buf: &mut [u8],
) -> Result<String, Unavail> {
    loop {
        match lb.take() {
            Some(Ok(l)) => return Ok(String::from_utf8_lossy(&l).into_owned()),
            Some(Err(())) => return Err(Unavail::Broken),
            None => {}
        }
        let n = s.read(buf).await.map_err(|_| Unavail::Broken)?;
        if n == 0 {
            return Err(Unavail::Broken);
        }
        lb.push(&buf[..n]);
    }
}

/// The Unix time after which an exchange started at `now` must end (for the
/// callers that want the same limit; the supervisor uses [`EXCHANGE`]).
pub fn deadline(now: Instant) -> Instant {
    now + EXCHANGE
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// The wire form of one answer, as the view writes it.
    fn answer(id: u64, body: &[u8]) -> Vec<u8> {
        let mut v = format!(
            "R {} 200 1\ncontent-type: text/html\nB {}\n",
            id,
            body.len()
        )
        .into_bytes();
        v.extend_from_slice(body);
        v.extend_from_slice(format!("E {}\n", id).as_bytes());
        v
    }

    /// Read one request line and return its id.
    fn read_request(s: &mut std::os::unix::net::UnixStream) -> Option<u64> {
        let mut v = Vec::new();
        let mut b = [0u8; 1];
        loop {
            match s.read(&mut b) {
                Ok(0) | Err(_) => return None,
                Ok(_) if b[0] == b'\n' => break,
                Ok(_) => v.push(b[0]),
            }
        }
        String::from_utf8_lossy(&v)
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse().ok())
    }

    fn tokio_conn(s: std::os::unix::net::UnixStream) -> UnixStream {
        s.set_nonblocking(true).unwrap();
        UnixStream::from_std(s).unwrap()
    }

    /// P3-4-NB02: one broken connection does not make every CGI
    /// unavailable: the next call uses the spare, and the broken one is
    /// gone for good.
    #[test]
    fn a_broken_connection_is_dropped_and_the_spare_serves() {
        rt().block_on(async {
            let (mut c1, p1) = std::os::unix::net::UnixStream::pair().unwrap();
            let (mut c2, p2) = std::os::unix::net::UnixStream::pair().unwrap();
            // the first peer writes a malformed first line (Broken)
            std::thread::spawn(move || {
                let _ = read_request(&mut c1);
                let _ = c1.write_all(b"garbage\n");
            });
            // the second peer answers every request
            std::thread::spawn(move || {
                while let Some(id) = read_request(&mut c2) {
                    if c2.write_all(&answer(id, b"<p>ok</p>")).is_err() {
                        return;
                    }
                }
            });
            // LIFO: the broken connection is tried first
            let v = View::new(vec![tokio_conn(p2), tokio_conn(p1)]);
            let a = v.call(0, "alice", "", false).await.unwrap();
            assert_eq!(a.body, b"<p>ok</p>");
            assert_eq!(v.held().await, 1, "the broken one is dropped");
            // the kept connection is reused
            let a = v.call(0, "alice", "", false).await.unwrap();
            assert_eq!(a.body, b"<p>ok</p>");
            assert_eq!(v.held().await, 1);
        });
    }

    /// P3-4-NB02: with every connection broken the answer is unavailable
    /// (fail closed), not a hang and not a stale answer.
    #[test]
    fn no_usable_connection_is_unavailable() {
        rt().block_on(async {
            let (mut c, p) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                let _ = read_request(&mut c);
                // end of file
            });
            let v = View::new(vec![tokio_conn(p)]);
            assert_eq!(v.call(0, "alice", "", false).await, Err(Unavail::NoView));
            assert_eq!(v.held().await, 0);
        });
    }

    /// P3-4-NB02: a refusal is a complete exchange: the connection stays.
    #[test]
    fn a_refusal_keeps_the_connection() {
        rt().block_on(async {
            let (mut c, p) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                while let Some(id) = read_request(&mut c) {
                    if c.write_all(format!("X {} query_unknown_parameter\n", id).as_bytes())
                        .is_err()
                    {
                        return;
                    }
                }
            });
            let v = View::new(vec![tokio_conn(p)]);
            assert_eq!(
                v.call(0, "alice", "evil=1", false).await,
                Err(Unavail::Refused("cgi_query_refused"))
            );
            assert_eq!(v.held().await, 1);
            assert_eq!(
                v.call(0, "alice", "", false).await,
                Err(Unavail::Refused("cgi_query_refused"))
            );
        });
    }

    /// A malformed answer never becomes a response: it breaks the
    /// connection.
    #[test]
    fn a_malformed_answer_is_broken() {
        rt().block_on(async {
            let (mut c, p) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                let Some(id) = read_request(&mut c) else {
                    return;
                };
                // an unknown header is not forwarded by the view: the web
                // fails closed instead of forwarding it
                let _ = c.write_all(
                    format!(
                        "R {} 200 2\ncontent-type: text/html\nx-other: 1\nB 1\nx\nE {}\n",
                        id, id
                    )
                    .as_bytes(),
                );
            });
            let v = View::new(vec![tokio_conn(p)]);
            assert_eq!(v.call(0, "alice", "", false).await, Err(Unavail::NoView));
            assert_eq!(v.held().await, 0);
        });
    }

    /// Phase 4-4-B-R1: a caller that goes away (the browser closed, its
    /// connection ended) does not cost a view connection: the exchange runs
    /// to its end on its own task, holding the caller's slot, the answer is
    /// dropped, and the next call (another user) gets its own answer.
    #[test]
    fn a_caller_that_goes_away_keeps_the_connection_and_its_slot_until_the_end() {
        rt().block_on(async {
            let (mut c, p) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                while let Some(id) = read_request(&mut c) {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    if c.write_all(&answer(id, format!("<p>{}</p>", id).as_bytes()))
                        .is_err()
                    {
                        return;
                    }
                }
            });
            let v = Arc::new(View::new(vec![tokio_conn(p)]));
            let slot = Arc::new(tokio::sync::Semaphore::new(1));
            let permit = Arc::clone(&slot).acquire_owned().await.unwrap();
            let h = v.call_detached(permit, 0, "alice".into(), "".into(), false);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            drop(h); // the caller went away while its CGI runs
            assert!(
                slot.try_acquire().is_err(),
                "the slot is held while the exchange runs"
            );
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            assert!(
                slot.try_acquire().is_ok(),
                "the slot is given back at the end"
            );
            assert_eq!(v.held().await, 1, "the connection is kept");
            let a = v.call(0, "bob", "", false).await.unwrap();
            assert_eq!(
                a.body,
                format!("<p>{}</p>", a.id).into_bytes(),
                "bob's own answer"
            );
            assert_eq!(a.id, 2, "a new request id, not alice's");
        });
    }

    /// Phase 4-4-B-R1: the whole call is bounded by EXCHANGE: a view that
    /// never answers times out once (no second wait on the spare), and the
    /// spare is kept.
    #[test]
    fn a_timed_out_call_is_not_retried_and_the_spare_is_kept() {
        rt().block_on(async {
            let (mut c1, p1) = std::os::unix::net::UnixStream::pair().unwrap();
            let (c2, p2) = std::os::unix::net::UnixStream::pair().unwrap();
            std::thread::spawn(move || {
                let _ = read_request(&mut c1);
                std::thread::sleep(std::time::Duration::from_secs(3));
                drop(c1);
            });
            let v = View::new(vec![tokio_conn(p2), tokio_conn(p1)]);
            let limit = std::time::Duration::from_millis(400);
            let t0 = Instant::now();
            assert_eq!(
                v.call_within(limit, 0, "alice", "", false).await,
                Err(Unavail::Timeout)
            );
            assert!(t0.elapsed() < limit * 2, "one limit for the whole call");
            assert_eq!(v.held().await, 1, "the spare is kept");
            drop(c2);
        });
    }

    /// The entries are bounded: at most the configured number of requests
    /// wait (P3-4-NB03 is enforced in the server; the pool itself keeps
    /// only its held connections).
    #[test]
    fn the_pool_holds_only_the_connections_it_was_given() {
        rt().block_on(async {
            let v = View::new(Vec::new());
            assert_eq!(v.held().await, 0);
            assert_eq!(v.call(0, "alice", "", false).await, Err(Unavail::NoView));
        });
    }
}
