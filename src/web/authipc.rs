//! The web role's side of the auth IPC (Phase 3-3, design `12` §6).
//!
//! The web never creates a socket or connects after its filters (Phase
//! 3-2-R2): it holds a listening UNIX socket made before them (by systemd
//! in production, by itself in test mode) and the auth role connects to
//! it. Each accepted connection must come from the auth uid (`SO_PEERCRED`,
//! Linux), at most [`MAX_CONNS`] are kept, and each must answer the key
//! line before it is used. A connection is used by one request at a time;
//! any timeout, protocol error, wrong id or end of file drops it (the auth
//! process then ends and is started again). With no usable connection the
//! answer is unavailable: nobody is logged in while auth is down (fail
//! closed).
//!
//! Descriptors cannot be passed on these connections: the filters of both
//! roles refuse `sendmsg` / `recvmsg` (P3-2-R2-A03), and the web reads and
//! writes with `read` / `write` only.

use crate::authproto::{self, LineBuf, Verdict, FP_LEN, INCARNATION_LEN, KEY_LEN};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use zeroize::Zeroizing;

/// Connections kept (the auth role makes this many).
pub const MAX_CONNS: usize = 2;
/// Requests waiting for a free connection; more are answered unavailable
/// at once.
pub const MAX_WAITING: usize = 8;
/// Waiting for a free connection.
pub const WAIT: Duration = Duration::from_secs(5);
/// Waiting for an answer (the slowest accepted check, bcrypt cost 14, takes
/// about a second on the test VMs).
pub const ANSWER: Duration = Duration::from_secs(10);
/// The key line answer at the start of a connection.
const HELLO: Duration = Duration::from_secs(5);

struct Conn {
    s: UnixStream,
    lb: LineBuf,
    /// The auth process this connection belongs to (from its hello).
    incarnation: [u8; INCARNATION_LEN],
}

/// Counters for the status and the tests.
#[derive(Default, Debug)]
pub struct Stats {
    pub accepted: AtomicU64,
    pub refused_peer: AtomicU64,
    pub refused_full: AtomicU64,
    pub dropped: AtomicU64,
}

pub struct Pool {
    key: Zeroizing<[u8; KEY_LEN]>,
    free: Mutex<Vec<Conn>>,
    live: AtomicUsize,
    waiting: AtomicUsize,
    next_id: AtomicU64,
    notify: tokio::sync::Notify,
    /// The uid the auth role must run as (`None`: no peer check, test mode
    /// on a development host without `SO_PEERCRED`).
    auth_uid: Option<u32>,
    /// The auth process last seen (its hello) and how many there were.
    /// Every admission of a new incarnation increments `generation`
    /// (P3-3-R1-B02): a session made under an earlier one never comes back.
    incarnation: Mutex<Option<[u8; INCARNATION_LEN]>>,
    generation: AtomicU64,
    pub stats: Stats,
}

/// Why a call has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    NoConnection,
    Busy,
    Timeout,
    Broken,
}

impl Unavailable {
    pub fn code(self) -> &'static str {
        match self {
            Unavailable::NoConnection => "auth_not_connected",
            Unavailable::Busy => "auth_busy",
            Unavailable::Timeout => "auth_timeout",
            Unavailable::Broken => "auth_connection_broken",
        }
    }
}

/// A connection taken from the pool for one request (P3-3-NB02). Unless
/// it is given back after a complete, matching answer, dropping the lease
/// drops the connection and its count, also when the future that holds it
/// is cancelled half-way (a client that went away, a timeout around the
/// call, the web stopping): a connection with a request or an answer half
/// sent is never used again, and the count of live connections never
/// keeps a slot that no connection fills.
struct Lease<'a> {
    pool: &'a Pool,
    conn: Option<Conn>,
}

impl Lease<'_> {
    fn conn(&mut self) -> &mut Conn {
        self.conn
            .as_mut()
            .expect("lease holds a connection until it ends")
    }
    fn give_back(mut self) {
        if let Some(c) = self.conn.take() {
            self.pool.give_back(c);
        }
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            self.pool.drop_conn(c);
        }
    }
}

struct Waiting<'a>(&'a AtomicUsize);
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// An idle connection is still usable when a non-blocking peek finds
/// nothing to read: end of file means the auth process ended, and data
/// nobody asked for is a protocol error.
fn idle_ok(c: &Conn) -> bool {
    let mut b = [0u8; 1];
    matches!(
        rustix::net::recv(
            c.s.as_fd(),
            &mut b[..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT
        ),
        Err(rustix::io::Errno::WOULDBLOCK)
    )
}

impl Pool {
    pub fn new(auth_uid: Option<u32>) -> Result<Pool, &'static str> {
        use ring::rand::SecureRandom;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        ring::rand::SystemRandom::new()
            .fill(&mut key[..])
            .map_err(|_| "random")?;
        Ok(Pool {
            key,
            free: Mutex::new(Vec::new()),
            live: AtomicUsize::new(0),
            waiting: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
            notify: tokio::sync::Notify::new(),
            auth_uid,
            incarnation: Mutex::new(None),
            generation: AtomicU64::new(0),
            stats: Stats::default(),
        })
    }

    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    /// Counts the auth processes admitted so far (P3-3-R1-B02): a session
    /// is valid only under the generation it was made with.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    /// The incarnation the pool currently trusts (the last hello).
    fn current(&self) -> Option<[u8; INCARNATION_LEN]> {
        self.incarnation.lock().ok().and_then(|g| *g)
    }

    /// A hello named an auth process: a new one ends the old generation.
    fn note_incarnation(&self, inc: [u8; INCARNATION_LEN]) {
        let Ok(mut g) = self.incarnation.lock() else {
            self.generation.fetch_add(1, Ordering::SeqCst);
            return;
        };
        if *g != Some(inc) {
            *g = Some(inc);
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Idle connections (for the tests and the status).
    pub fn idle(&self) -> usize {
        self.free.lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Requests waiting for a free connection now.
    pub fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    fn drop_conn(&self, c: Conn) {
        drop(c);
        self.live.fetch_sub(1, Ordering::SeqCst);
        self.stats.dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// Remove idle connections that ended.
    fn sweep(&self) {
        let dead: Vec<Conn> = match self.free.lock() {
            Ok(mut g) => {
                let (ok, dead): (Vec<Conn>, Vec<Conn>) = g.drain(..).partition(idle_ok);
                *g = ok;
                dead
            }
            Err(_) => return,
        };
        for c in dead {
            self.drop_conn(c);
        }
    }

    fn peer_ok(&self, s: &UnixStream) -> bool {
        let Some(want) = self.auth_uid else {
            return true;
        };
        peer_uid(s) == Some(want)
    }

    /// A connection accepted on the auth listener: check the peer, the
    /// number of connections and the key exchange, then make it usable.
    pub async fn admit(&self, s: UnixStream) -> Result<(), &'static str> {
        if !self.peer_ok(&s) {
            self.stats.refused_peer.fetch_add(1, Ordering::Relaxed);
            return Err("auth_peer_refused");
        }
        self.sweep();
        if self
            .live
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_CONNS).then_some(n + 1)
            })
            .is_err()
        {
            self.stats.refused_full.fetch_add(1, Ordering::Relaxed);
            return Err("auth_connections_full");
        }
        // counted from here: dropped with its count unless the hello
        // completes, even when this future is cancelled
        let mut lease = Lease {
            pool: self,
            conn: Some(Conn {
                s,
                lb: LineBuf::default(),
                incarnation: [0; INCARNATION_LEN],
            }),
        };
        let key = authproto::encode_key(&self.key);
        let hello = async {
            let c = lease.conn();
            c.s.write_all(key.as_bytes()).await.ok()?;
            let l = read_line(c).await?;
            authproto::parse_hello(&l)
        };
        match tokio::time::timeout(HELLO, hello).await {
            Ok(Some(inc)) => {
                if let Some(c) = lease.conn.as_mut() {
                    c.incarnation = inc;
                }
                self.note_incarnation(inc);
                self.stats.accepted.fetch_add(1, Ordering::Relaxed);
                lease.give_back();
                Ok(())
            }
            _ => Err("auth_hello_failed"),
        }
    }

    async fn take(&self) -> Result<Lease<'_>, Unavailable> {
        if self
            .waiting
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < MAX_WAITING).then_some(n + 1)
            })
            .is_err()
        {
            return Err(Unavailable::Busy);
        }
        let _w = Waiting(&self.waiting);
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let notified = self.notify.notified();
            let mut notified = std::pin::pin!(notified);
            notified.as_mut().enable();
            loop {
                let cur = self.current();
                let c = self.free.lock().ok().and_then(|mut g| g.pop());
                match c {
                    Some(c) if idle_ok(&c) && cur.is_none_or(|x| c.incarnation == x) => {
                        return Ok(Lease {
                            pool: self,
                            conn: Some(c),
                        })
                    }
                    Some(c) => self.drop_conn(c),
                    None => break,
                }
            }
            if self.live() == 0 {
                return Err(Unavailable::NoConnection);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return Err(Unavailable::Busy);
            }
        }
    }

    fn give_back(&self, c: Conn) {
        if let Ok(mut g) = self.free.lock() {
            g.push(c);
        }
        self.notify.notify_one();
    }

    async fn call(&self, line: &[u8], id: u64, verify: bool) -> Result<Verdict, Unavailable> {
        let mut lease = self.take().await?;
        // a hello of another incarnation may have arrived since `take`
        if self
            .current()
            .is_some_and(|x| lease.conn().incarnation != x)
        {
            return Err(Unavailable::Broken);
        }
        let r = tokio::time::timeout(ANSWER, async {
            let c = lease.conn();
            c.s.write_all(line).await.ok()?;
            let l = read_line(c).await?;
            authproto::parse_reply(&l, verify)
        })
        .await;
        // anything but the complete answer to this request drops the
        // connection (the lease's drop): a late answer to an earlier
        // request can never be read as the answer to a later one
        match r {
            Ok(Some((rid, v))) if rid == id && lease.conn().lb.is_empty() => {
                // the answer of a replaced auth process is not adopted
                if self
                    .current()
                    .is_some_and(|x| lease.conn().incarnation != x)
                {
                    return Err(Unavailable::Broken);
                }
                lease.give_back();
                Ok(v)
            }
            Ok(_) => Err(Unavailable::Broken),
            Err(_) => Err(Unavailable::Timeout),
        }
    }

    fn id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Verify a password: `Ok(Some(fp))` when it is right.
    pub async fn verify(&self, user: &str, password: &[u8]) -> Result<Verdict, Unavailable> {
        let id = self.id();
        let line = authproto::encode_verify(id, user, password);
        self.call(line.as_bytes(), id, true).await
    }

    /// Is the entry of `user` still the one the session was made with?
    pub async fn check(&self, user: &str, fp: &[u8; FP_LEN]) -> Result<Verdict, Unavailable> {
        let id = self.id();
        let line = authproto::encode_check(id, user, fp);
        self.call(line.as_bytes(), id, false).await
    }
}

async fn read_line(c: &mut Conn) -> Option<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new([0u8; 256]);
    loop {
        match c.lb.take_line() {
            Ok(Some(l)) => return Some(l),
            Ok(None) => {}
            Err(_) => return None,
        }
        match c.s.read(&mut buf[..]).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => c.lb.push(&buf[..n]),
        }
    }
}

#[cfg(target_os = "linux")]
fn peer_uid(s: &UnixStream) -> Option<u32> {
    rustix::net::sockopt::socket_peercred(s)
        .ok()
        .map(|c| c.uid.as_raw())
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_s: &UnixStream) -> Option<u32> {
    None
}

/// Accept auth connections until `stop`.
pub async fn accept_loop(
    l: tokio::net::UnixListener,
    pool: Arc<Pool>,
    log: super::server::Log,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    loop {
        let accepted = select_accept(&l, &mut stop).await;
        let s = match accepted {
            Some(Ok(s)) => s,
            Some(Err(())) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            None => return,
        };
        let (p, log) = (pool.clone(), log.clone());
        tokio::spawn(async move {
            match p.admit(s).await {
                Ok(()) => log(&format!(
                    "nagiwrap-web: event=auth_connected live={}",
                    p.live()
                )),
                Err(why) => log(&format!("nagiwrap-web: event=auth_refused reason={}", why)),
            }
        });
    }
}

/// The next connection, or `None` once `stop` is set (no `tokio::select!`:
/// the macros feature is off).
async fn select_accept(
    l: &tokio::net::UnixListener,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<Result<UnixStream, ()>> {
    use std::future::Future;
    use std::task::Poll;
    if *stop.borrow() {
        return None;
    }
    let a = l.accept();
    let s = stop.wait_for(|v| *v);
    let mut a = std::pin::pin!(a);
    let mut s = std::pin::pin!(s);
    std::future::poll_fn(|cx| {
        if s.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        if let Poll::Ready(r) = a.as_mut().poll(cx) {
            return Poll::Ready(Some(r.map(|(s, _)| s).map_err(|_| ())));
        }
        Poll::Pending
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// A fake auth end: answers the key line, then reads requests and
    /// answers them only when `answer` says so.
    async fn fake_auth(s: UnixStream, answer: bool, inc: [u8; INCARNATION_LEN]) {
        let mut c = Conn {
            s,
            lb: LineBuf::default(),
            incarnation: inc,
        };
        if read_line(&mut c).await.is_none() {
            return;
        }
        let h = authproto::encode_hello(&inc);
        if c.s.write_all(h.as_bytes()).await.is_err() {
            return;
        }
        while let Some(l) = read_line(&mut c).await {
            if !answer {
                continue;
            }
            let id: u64 = std::str::from_utf8(&l)
                .ok()
                .and_then(|t| t.split(' ').nth(1))
                .and_then(|x| x.parse().ok())
                .unwrap_or(0);
            let r = authproto::encode_reply(id, Verdict::Denied);
            if c.s.write_all(r.as_bytes()).await.is_err() {
                return;
            }
        }
    }

    async fn admit_fake(p: &Pool, answer: bool) {
        admit_fake_as(p, answer, [7; INCARNATION_LEN]).await;
    }

    async fn admit_fake_as(p: &Pool, answer: bool, inc: [u8; INCARNATION_LEN]) {
        let (a, b) = UnixStream::pair().unwrap();
        tokio::spawn(fake_auth(b, answer, inc));
        p.admit(a).await.unwrap();
    }

    /// P3-3-NB02: a call cancelled half-way (the future dropped while it
    /// waits for the answer) gives its connection and its count up; after
    /// many cancellations the pool still takes new connections and answers.
    #[test]
    fn cancelled_calls_free_their_connection() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            for round in 0..50 {
                admit_fake(&p, false).await;
                assert_eq!(p.live(), 1, "round {round}");
                let r = tokio::time::timeout(Duration::from_millis(20), p.verify("u", b"password"))
                    .await;
                assert!(r.is_err(), "the call was cancelled");
                assert_eq!(p.live(), 0, "round {round}: no slot kept");
                assert_eq!(p.idle(), 0, "round {round}: never reused");
                assert_eq!(p.waiting(), 0);
            }
            // full capacity is still there
            admit_fake(&p, true).await;
            admit_fake(&p, true).await;
            assert_eq!(p.live(), MAX_CONNS);
            assert_eq!(p.verify("u", b"pw").await, Ok(Verdict::Denied));
            assert_eq!(p.live(), MAX_CONNS);
        });
    }

    /// A cancelled wait for a free connection gives its waiting slot up.
    #[test]
    fn cancelled_waits_free_their_slot() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            admit_fake(&p, false).await;
            // hold the only connection in a call that never ends
            let held = p.take().await.unwrap();
            for _ in 0..(MAX_WAITING * 3) {
                let r =
                    tokio::time::timeout(Duration::from_millis(5), p.check("u", &[0; 16])).await;
                assert!(r.is_err());
                assert_eq!(p.waiting(), 0);
            }
            drop(held);
            assert_eq!(p.live(), 0);
        });
    }

    /// A hello that is cancelled or never answered does not keep a slot.
    #[test]
    fn a_cancelled_hello_frees_its_slot() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            for _ in 0..10 {
                let (a, _b) = UnixStream::pair().unwrap();
                let r = tokio::time::timeout(Duration::from_millis(10), p.admit(a)).await;
                assert!(r.is_err());
                assert_eq!(p.live(), 0);
            }
        });
    }

    /// An answer with another id, or more than one line, drops the
    /// connection (a late answer is never taken for the next request).
    #[test]
    fn a_stray_answer_drops_the_connection() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            let (a, b) = UnixStream::pair().unwrap();
            tokio::spawn(async move {
                let mut c = Conn {
                    s: b,
                    lb: LineBuf::default(),
                    incarnation: [7; INCARNATION_LEN],
                };
                read_line(&mut c).await;
                let h = authproto::encode_hello(&[7; INCARNATION_LEN]);
                let _ = c.s.write_all(h.as_bytes()).await;
                read_line(&mut c).await;
                let _ = c.s.write_all(b"R 999 denied\n").await;
                read_line(&mut c).await;
            });
            p.admit(a).await.unwrap();
            assert_eq!(p.verify("u", b"pw").await, Err(Unavailable::Broken));
            assert_eq!(p.live(), 0);
        });
    }

    /// P3-4-R1-B05: a connection belongs to the incarnation that named it
    /// in its hello. After a new hello, the old connection is dropped and
    /// never used for a request of the new generation.
    #[test]
    fn a_connection_of_an_older_incarnation_is_never_used() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            admit_fake_as(&p, true, [1; INCARNATION_LEN]).await;
            assert_eq!(p.live(), 1);
            // the auth process was replaced: no connection of the new one
            // has been admitted yet
            p.note_incarnation([2; INCARNATION_LEN]);
            assert!(p.generation() >= 2);
            assert_eq!(p.verify("u", b"pw").await, Err(Unavailable::NoConnection));
            assert_eq!(p.live(), 0, "the old connection is gone");
            assert_eq!(p.idle(), 0, "never reused");
            // the new incarnation is usable
            admit_fake_as(&p, true, [2; INCARNATION_LEN]).await;
            assert_eq!(p.verify("u", b"pw").await, Ok(Verdict::Denied));
        });
    }

    /// P3-3-R1-B02: a new auth process (another incarnation) starts a new
    /// generation; the second connection of the same one does not.
    #[test]
    fn a_new_auth_incarnation_starts_a_new_generation() {
        rt().block_on(async {
            let p = Pool::new(None).unwrap();
            assert_eq!(p.generation(), 0);
            admit_fake_as(&p, true, [1; INCARNATION_LEN]).await;
            let g1 = p.generation();
            assert!(g1 > 0);
            admit_fake_as(&p, true, [1; INCARNATION_LEN]).await;
            assert_eq!(p.generation(), g1, "the same process: same generation");
            // the old process is gone: its connections are dropped
            let dead: Vec<Conn> = std::mem::take(&mut *p.free.lock().unwrap());
            for c in dead {
                p.drop_conn(c);
            }
            admit_fake_as(&p, true, [2; INCARNATION_LEN]).await;
            assert!(p.generation() > g1, "a restarted auth");
        });
    }
}
