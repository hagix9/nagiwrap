//! The HTTP/1.1 server (Tokio + hyper 1 + tokio-rustls; design `01` §3).
//!
//! One current-thread runtime on its own thread. Every limit of the design
//! table (§3.3) is enforced here or in [`super::request`]:
//!
//! | limit | default | where |
//! |---|---|---|
//! | connections in all | 256 | a semaphore taken before `accept` (the rest waits in the listen backlog) |
//! | connections per client address | 32 | counted after `accept`; the connection is closed |
//! | TLS handshake | 10 s | `timeout` around the handshake |
//! | request head (line and headers) | 10 s | hyper `header_read_timeout` (slow clients) |
//! | no progress in either direction (keep-alive wait, slow reader) | 15 s | [`IdleIo`] |
//! | one CGI request (Phase 4-4-B-R1; stages corrected in Phase 4-6, P44BR1-N01) | separate limits by stage, no uniform total: the CGI slot wait 5 s (at most 8 waiting, else 503); the auth re-check (`pre_cgi_check`: the auth IPC wait 5 s and answer 10 s, below); the CGI's own 30 s inside the view exchange of 40 s in all (one deadline, no retry after a timeout); then the response is sent under the idle limit (15 s without progress) and the connection lifetime. One CGI at a time; the idle limit is held only during the slot wait, the auth re-check and the exchange; a browser that goes away leaves at most that one exchange running, which keeps its view connection | `cgi_request`, `pre_cgi_check`, [`super::authipc`], [`super::viewipc`], [`IdleIo`] |
//! | requests per connection | 1,000 | `Connection: close` on the last one |
//! | connection lifetime | 10 min | graceful close |
//! | request head size | 16 KiB / 64 headers (hyper hard cap 24 KiB / 100) | [`super::request`], hyper |
//! | request target | 8 KiB | [`super::request`] |
//! | request body | only the login / logout form posts: `Content-Length` at most 4 KiB, never chunked, read within 10 s; none elsewhere | [`super::request`]; the connection is closed |
//! | sessions / login rate tables | 10,000 sessions; 4,096 entries per rate table | [`super::session`] |
//! | auth IPC | 2 connections, 8 waiting, 5 s wait, 10 s answer | [`super::authipc`] |
//! | static file / static memory | 16 MiB / 64 MiB in all | [`super::statics`] |
//!
//! The memory of the process is bounded by these: per connection hyper's
//! buffer (at most 32 KiB) and the TLS buffers, at most 256 connections,
//! plus the static budget. Responses that hyper itself writes for a request
//! it cannot parse (400, 431 beyond its hard caps) have no body and close
//! the connection.

use super::authipc::{self, Unavailable};
use super::authz::{self, Action, Principal};
use super::cmdform;
use super::cmdipc;
use super::config::Config;
use super::login::{self, Notice};
use super::nagios;
use super::request::{self, Scheme};
use super::respond::{self, Route};
use super::session::{self, Limited};
use super::statics::{StaticError, StaticTree};
use super::tls;
use super::viewipc;
use crate::authproto::Verdict;
use crate::report::Lang;
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Clone, Debug)]
pub struct Limits {
    pub max_conns: usize,
    pub max_conns_per_ip: usize,
    pub handshake: Duration,
    pub header_read: Duration,
    pub idle: Duration,
    pub max_requests: u32,
    pub lifetime: Duration,
    pub shutdown_grace: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_conns: 256,
            max_conns_per_ip: 32,
            handshake: Duration::from_secs(10),
            header_read: Duration::from_secs(10),
            idle: Duration::from_secs(15),
            max_requests: 1000,
            lifetime: Duration::from_secs(600),
            shutdown_grace: Duration::from_secs(10),
        }
    }
}

pub type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// The TLS generation the server uses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InUse {
    pub generation: String,
    pub fingerprint: String,
}

struct Shared {
    cfg: Config,
    tls: RwLock<Arc<rustls::ServerConfig>>,
    in_use: Mutex<InUse>,
    statics: Option<StaticTree>,
    log: Log,
    limits: Limits,
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    tls_owner: Option<u32>,
    status: Option<StatusWriter>,
    /// Reload attempts of this process (in the status file).
    seq: AtomicU32,
    fault: Option<Fault>,
    /// Phase 3-3: the auth connections (`None`: no auth listener, so no
    /// login is possible).
    auth: Option<Arc<authipc::Pool>>,
    /// Phase 3-4: the CGI connection to the view role (`None`: no CGI).
    view: Option<Arc<viewipc::View>>,
    /// Phase 3-5: the cmd helper connections (`None`: cmd unavailable).
    cmd: Option<Arc<cmdipc::Cmd>>,
    /// The Nagios HTML assets (allowlist of the installed tree).
    nagios_statics: Option<StaticTree>,
    /// Phase 3-4: one CGI at a time; at most CGI_WAITING requests wait.
    cgi_slot: Arc<tokio::sync::Semaphore>,
    cgi_waiting: AtomicU32,
    sessions: Mutex<session::Store>,
    limiter: Mutex<session::Limiter>,
    csrf: session::Csrf,
}

/// Result of a reload request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reloaded {
    Loaded(InUse),
    Same(InUse),
    /// The new generation was refused; the old one stays in use.
    Failed {
        reason: &'static str,
        kept: InUse,
    },
}

enum Ctl {
    Reload(std::sync::mpsc::Sender<Reloaded>),
}

/// How the server thread ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// Stopped on request (signal or [`Handle::shutdown`]).
    Stopped,
    /// Ended without a request: a listener or the signal handling ended,
    /// or the thread panicked (P3-2-B04). The process must exit non-zero.
    Failed(&'static str),
}

/// Faults injected by tests into the start and the run (never set by the
/// product).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Registering the signal handlers fails.
    Signals,
    /// Turning a listener into a Tokio listener fails.
    Listener,
    /// The first status write fails.
    Status,
    /// The HTTPS accept loop panics after its first connection.
    AcceptPanic,
}

/// A running server: started means ready (listeners registered, signals
/// handled, status written).
pub struct Handle {
    stop: tokio::sync::watch::Sender<bool>,
    ctl: tokio::sync::mpsc::UnboundedSender<Ctl>,
    thread: Option<std::thread::JoinHandle<Ended>>,
    pub https_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
}

fn joined(t: std::thread::JoinHandle<Ended>) -> Ended {
    t.join().unwrap_or(Ended::Failed("panic"))
}

impl Handle {
    /// Reload the TLS generation from the store (like SIGHUP) and wait for
    /// the result.
    pub fn reload(&self) -> Option<Reloaded> {
        let (tx, rx) = std::sync::mpsc::channel();
        self.ctl.send(Ctl::Reload(tx)).ok()?;
        rx.recv_timeout(Duration::from_secs(30)).ok()
    }
    /// Stop accepting, let open connections finish (up to the grace
    /// period), and wait for the server thread.
    pub fn shutdown(mut self) -> Ended {
        let _ = self.stop.send(true);
        self.thread.take().map(joined).unwrap_or(Ended::Stopped)
    }
    /// Wait until the server ends (production: by a signal).
    pub fn wait(mut self) -> Ended {
        self.thread.take().map(joined).unwrap_or(Ended::Stopped)
    }
}

/// Everything the server needs, already validated.
pub struct Setup {
    pub cfg: Config,
    pub https: std::net::TcpListener,
    pub http: Option<std::net::TcpListener>,
    pub loaded: tls::Loaded,
    pub statics: Option<StaticTree>,
    pub limits: Limits,
    pub log: Log,
    /// Accepted owner of the TLS store besides root (tests).
    pub tls_owner: Option<u32>,
    /// React to SIGTERM / SIGINT (stop) and SIGHUP (reload).
    pub signals: bool,
    pub status_dir: Option<String>,
    /// Tests only; `None` in the product.
    pub fault: Option<Fault>,
    /// Phase 3-3: the listener the auth role connects to (made before the
    /// web's filters) and the uid it must run as.
    pub auth_listener: Option<std::os::unix::net::UnixListener>,
    pub auth_uid: Option<u32>,
    /// Phase 3-4: the held CGI connections (plain streams: Tokio is made
    /// inside the runtime) and the Nagios HTML tree.
    pub view: Vec<viewipc::StdConn>,
    /// Phase 3-5: the held cmd helper connections.
    pub cmd: Vec<cmdipc::StdConn>,
    pub nagios_statics: Option<StaticTree>,
}

/// Start the server and return when it is ready, or with the reason it
/// could not start (P3-2-B04). Ready means: both listeners registered with
/// the runtime, the signal handlers installed (SIGHUP no longer ends the
/// process), and the status file written. Nothing is published before
/// that; a failure leaves no thread running and no status file.
pub fn start(s: Setup) -> Result<Handle, String> {
    s.https
        .set_nonblocking(true)
        .map_err(|e| e.kind().to_string())?;
    if let Some(h) = &s.http {
        h.set_nonblocking(true).map_err(|e| e.kind().to_string())?;
    }
    let https_addr = s.https.local_addr().map_err(|e| e.kind().to_string())?;
    let http_addr = s.http.as_ref().and_then(|h| h.local_addr().ok());
    let status = match &s.status_dir {
        Some(d) => Some(StatusWriter::open(d)?),
        None => None,
    };
    if let Some(l) = &s.auth_listener {
        l.set_nonblocking(true).map_err(|e| e.kind().to_string())?;
    }
    let auth = match &s.auth_listener {
        Some(_) => Some(Arc::new(
            authipc::Pool::new(s.auth_uid).map_err(|_| "random".to_string())?,
        )),
        None => None,
    };
    let csrf = session::Csrf::new().ok_or_else(|| "random".to_string())?;
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let (ctl, ctl_rx) = tokio::sync::mpsc::unbounded_channel();
    let in_use = InUse {
        generation: s.loaded.current.generation.clone(),
        fingerprint: s.loaded.material.fingerprint.clone(),
    };
    // the view connection becomes a Tokio stream inside this runtime
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|e| e.kind().to_string())?;
    let view = {
        let _g = rt.enter();
        let conns = viewipc::into_tokio(s.view);
        if conns.is_empty() {
            None
        } else {
            Some(Arc::new(viewipc::View::new(conns)))
        }
    };
    let cmd = {
        let _g = rt.enter();
        let conns = cmdipc::into_tokio(s.cmd);
        if conns.is_empty() {
            None
        } else {
            Some(Arc::new(cmdipc::Cmd::new(conns)))
        }
    };
    let shared = Arc::new(Shared {
        cfg: s.cfg,
        tls: RwLock::new(s.loaded.config.clone()),
        in_use: Mutex::new(in_use),
        statics: s.statics,
        log: s.log,
        limits: s.limits,
        per_ip: Mutex::new(HashMap::new()),
        tls_owner: s.tls_owner,
        status,
        seq: AtomicU32::new(0),
        fault: s.fault,
        auth,
        view,
        cmd,
        nagios_statics: s.nagios_statics,
        cgi_slot: Arc::new(tokio::sync::Semaphore::new(1)),
        cgi_waiting: AtomicU32::new(0),
        sessions: Mutex::new(session::Store::default()),
        limiter: Mutex::new(session::Limiter::new(Instant::now())),
        csrf,
    });
    let (https, http, signals) = (s.https, s.http, s.signals);
    let auth_listener = s.auth_listener;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), &'static str>>();
    let thread = std::thread::Builder::new()
        .name("nagiwrap-web".into())
        .spawn(move || {
            rt.block_on(run(
                shared,
                https,
                http,
                auth_listener,
                stop_rx,
                ctl_rx,
                signals,
                ready_tx,
            ))
        })
        .map_err(|e| e.kind().to_string())?;
    match ready_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(Ok(())) => Ok(Handle {
            stop,
            ctl,
            thread: Some(thread),
            https_addr,
            http_addr,
        }),
        Ok(Err(why)) => {
            let _ = joined(thread);
            Err(why.to_string())
        }
        Err(_) => {
            // no answer: ask it to stop and wait for it
            let _ = stop.send(true);
            let _ = joined(thread);
            Err("start_timeout".into())
        }
    }
}

enum Either<A, B> {
    Left(A),
    Right(B),
}

/// The first of two futures to finish (no `tokio::select!`: the macros
/// feature is not enabled).
async fn race<A: Future, B: Future>(a: A, b: B) -> Either<A::Output, B::Output> {
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(x) = a.as_mut().poll(cx) {
            return Poll::Ready(Either::Left(x));
        }
        if let Poll::Ready(y) = b.as_mut().poll(cx) {
            return Poll::Ready(Either::Right(y));
        }
        Poll::Pending
    })
    .await
}

async fn stopped(mut rx: tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// Reports the end of an accept loop: dropped when the loop returns or
/// panics. An end that was not asked for is an internal failure.
struct LoopEnd(tokio::sync::mpsc::UnboundedSender<&'static str>);

impl Drop for LoopEnd {
    fn drop(&mut self) {
        let _ = self.0.send("accept_loop_ended");
    }
}

type Signals = (
    tokio::signal::unix::Signal,
    tokio::signal::unix::Signal,
    tokio::signal::unix::Signal,
);

fn install_signals(fault: Option<Fault>) -> Result<Signals, &'static str> {
    use tokio::signal::unix::{signal, SignalKind};
    if fault == Some(Fault::Signals) {
        return Err("signals");
    }
    match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
        signal(SignalKind::hangup()),
    ) {
        (Ok(t), Ok(i), Ok(h)) => Ok((t, i, h)),
        _ => Err("signals"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run(
    shared: Arc<Shared>,
    https: std::net::TcpListener,
    http: Option<std::net::TcpListener>,
    auth_listener: Option<std::os::unix::net::UnixListener>,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    mut ctl_rx: tokio::sync::mpsc::UnboundedReceiver<Ctl>,
    signals: bool,
    ready: std::sync::mpsc::Sender<Result<(), &'static str>>,
) -> Ended {
    // 1. everything that can fail at start, before anything is published
    let fail = |why: &'static str| {
        (shared.log)(&format!("nagiwrap-web: event=start_failed reason={}", why));
        let _ = ready.send(Err(why));
        Ended::Failed(why)
    };
    let listener = |l: std::net::TcpListener| {
        if shared.fault == Some(Fault::Listener) {
            return Err("listener");
        }
        tokio::net::TcpListener::from_std(l).map_err(|_| "listener")
    };
    let https = match listener(https) {
        Ok(l) => l,
        Err(w) => return fail(w),
    };
    let http = match http.map(listener).transpose() {
        Ok(l) => l,
        Err(w) => return fail(w),
    };
    let auth_listener = match auth_listener
        .map(tokio::net::UnixListener::from_std)
        .transpose()
    {
        Ok(l) => l,
        Err(_) => return fail("auth_listener"),
    };
    let mut sig = if signals {
        match install_signals(shared.fault) {
            Ok(s) => Some(s),
            Err(w) => return fail(w),
        }
    } else {
        None
    };
    if let Some(w) = &shared.status {
        let u = shared.in_use.lock().map(|g| g.clone()).ok();
        let written = shared.fault != Some(Fault::Status)
            && u.is_some_and(|u| w.write(&u, 0, "loaded", "-", "-").is_ok());
        if !written {
            return fail("status_write");
        }
    }
    // 2. ready: from here the listeners accept
    let sem = Arc::new(tokio::sync::Semaphore::new(shared.limits.max_conns));
    let (inner_stop, inner_rx) = tokio::sync::watch::channel(false);
    let (end_tx, mut end_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut tasks = vec![tokio::spawn(accept_loop(
        https,
        Scheme::Https,
        shared.clone(),
        sem.clone(),
        inner_rx.clone(),
        LoopEnd(end_tx.clone()),
    ))];
    if let Some(l) = http {
        tasks.push(tokio::spawn(accept_loop(
            l,
            Scheme::Http,
            shared.clone(),
            sem.clone(),
            inner_rx.clone(),
            LoopEnd(end_tx.clone()),
        )));
    }
    drop(end_tx);
    if let (Some(l), Some(pool)) = (auth_listener, shared.auth.clone()) {
        tasks.push(tokio::spawn(authipc::accept_loop(
            l,
            pool,
            shared.log.clone(),
            inner_rx.clone(),
        )));
    }
    let ctl_shared = shared.clone();
    let ctl_task = tokio::spawn(async move {
        while let Some(Ctl::Reload(reply)) = ctl_rx.recv().await {
            let r = reload(&ctl_shared).await;
            let _ = reply.send(r);
        }
    });
    let _ = ready.send(Ok(()));
    // 3. run until a stop request, a stop signal, or an internal failure
    let ended = loop {
        let stop_or_end = race(stopped(stop_rx.clone()), end_rx.recv());
        match &mut sig {
            Some((term, int, hup)) => {
                match race(race(term.recv(), int.recv()), race(hup.recv(), stop_or_end)).await {
                    Either::Left(_) => break Ended::Stopped,
                    Either::Right(Either::Left(_)) => {
                        let _ = reload(&shared).await;
                    }
                    Either::Right(Either::Right(Either::Left(_))) => break Ended::Stopped,
                    Either::Right(Either::Right(Either::Right(_))) => {
                        break Ended::Failed("accept_loop_ended")
                    }
                }
            }
            None => match stop_or_end.await {
                Either::Left(_) => break Ended::Stopped,
                Either::Right(_) => break Ended::Failed("accept_loop_ended"),
            },
        }
    };
    match ended {
        Ended::Stopped => (shared.log)("nagiwrap-web: event=stopping"),
        Ended::Failed(w) => (shared.log)(&format!("nagiwrap-web: event=failed reason={}", w)),
    }
    let _ = inner_stop.send(true);
    for t in tasks {
        let _ = t.await;
    }
    // wait for open connections (each holds a permit) up to the grace time
    let all = shared.limits.max_conns as u32;
    let _ = tokio::time::timeout(
        shared.limits.shutdown_grace + Duration::from_secs(1),
        sem.acquire_many(all),
    )
    .await;
    ctl_task.abort();
    // the status describes a running web only
    if let Some(w) = &shared.status {
        w.remove();
    }
    (shared.log)("nagiwrap-web: event=stopped");
    ended
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

async fn reload(shared: &Arc<Shared>) -> Reloaded {
    let dir = shared.cfg.tls_dir.clone();
    let owner = shared.tls_owner;
    let r = tokio::task::spawn_blocking(move || tls::load_current(&dir, owner, now_unix())).await;
    let kept = shared.in_use.lock().map(|g| g.clone()).unwrap_or(InUse {
        generation: "-".into(),
        fingerprint: "-".into(),
    });
    let result = match r {
        Ok(Ok(l)) => {
            let new = InUse {
                generation: l.current.generation.clone(),
                fingerprint: l.material.fingerprint.clone(),
            };
            if new == kept {
                Reloaded::Same(new)
            } else {
                if let Ok(mut g) = shared.tls.write() {
                    *g = l.config;
                }
                if let Ok(mut g) = shared.in_use.lock() {
                    *g = new.clone();
                }
                Reloaded::Loaded(new)
            }
        }
        Ok(Err(e)) => Reloaded::Failed {
            reason: e.code(),
            kept: kept.clone(),
        },
        Err(_) => Reloaded::Failed {
            reason: "task",
            kept: kept.clone(),
        },
    };
    let attempt = {
        let d = shared.cfg.tls_dir.clone();
        tls::read_current(&d, shared.tls_owner)
            .map(|c| c.generation)
            .unwrap_or_else(|_| "-".into())
    };
    // every attempt gets a new number, so `tls reload` can tell this
    // answer from an older one
    let seq = shared.seq.fetch_add(1, Ordering::SeqCst) + 1;
    let written = match &result {
        Reloaded::Loaded(u) | Reloaded::Same(u) => {
            (shared.log)(&format!(
                "nagiwrap-web: event=tls_reload state=loaded generation={} seq={}",
                u.generation, seq
            ));
            shared
                .status
                .as_ref()
                .map(|w| w.write(u, seq, "loaded", "-", &u.generation))
        }
        Reloaded::Failed { reason, kept } => {
            (shared.log)(&format!(
                "nagiwrap-web: event=tls_reload state=failed reason={} kept={} seq={}",
                reason, kept.generation, seq
            ));
            shared
                .status
                .as_ref()
                .map(|w| w.write(kept, seq, "failed", reason, &attempt))
        }
    };
    if let Some(Err(())) = written {
        (shared.log)("nagiwrap-web: event=status_write_failed");
    }
    result
}

struct IpGuard {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl Drop for IpGuard {
    fn drop(&mut self) {
        if let Ok(mut m) = self.shared.per_ip.lock() {
            if let Some(n) = m.get_mut(&self.ip) {
                *n -= 1;
                if *n == 0 {
                    m.remove(&self.ip);
                }
            }
        }
    }
}

async fn accept_loop(
    l: tokio::net::TcpListener,
    scheme: Scheme,
    shared: Arc<Shared>,
    sem: Arc<tokio::sync::Semaphore>,
    stop: tokio::sync::watch::Receiver<bool>,
    _end: LoopEnd,
) {
    let mut accepted = 0u64;
    loop {
        if accepted > 0 && scheme == Scheme::Https && shared.fault == Some(Fault::AcceptPanic) {
            panic!("injected accept loop failure");
        }
        let permit = match race(sem.clone().acquire_owned(), stopped(stop.clone())).await {
            Either::Left(Ok(p)) => p,
            _ => return,
        };
        let (stream, peer) = match race(l.accept(), stopped(stop.clone())).await {
            Either::Left(Ok(x)) => x,
            Either::Left(Err(_)) => {
                // EMFILE and similar: back off instead of spinning
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            Either::Right(_) => return,
        };
        accepted += 1;
        let ip = peer.ip();
        let over = {
            let mut m = match shared.per_ip.lock() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let n = m.entry(ip).or_insert(0);
            if *n >= shared.limits.max_conns_per_ip {
                true
            } else {
                *n += 1;
                false
            }
        };
        if over {
            (shared.log)(&format!(
                "nagiwrap-web: event=refused reason=per_ip_limit peer={}",
                ip
            ));
            drop(stream);
            continue;
        }
        let guard = IpGuard {
            shared: shared.clone(),
            ip,
        };
        let _ = stream.set_nodelay(true);
        let sh = shared.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _guard = guard;
            match scheme {
                Scheme::Https => {
                    let cfg = match sh.tls.read() {
                        Ok(g) => g.clone(),
                        Err(_) => return,
                    };
                    let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                    match tokio::time::timeout(sh.limits.handshake, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => serve(tls, scheme, peer, sh, stop).await,
                        Ok(Err(_)) => (sh.log)(&format!(
                            "nagiwrap-web: event=tls_handshake_failed peer={}",
                            ip
                        )),
                        Err(_) => (sh.log)(&format!(
                            "nagiwrap-web: event=tls_handshake_timeout peer={}",
                            ip
                        )),
                    }
                }
                Scheme::Http => serve(stream, scheme, peer, sh, stop).await,
            }
        });
    }
}

async fn serve<S>(
    io: S,
    scheme: Scheme,
    peer: SocketAddr,
    shared: Arc<Shared>,
    stop: tokio::sync::watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let hold = Arc::new(AtomicU32::new(0));
    let io =
        hyper_util::rt::TokioIo::new(IdleIo::with_hold(io, shared.limits.idle, Arc::clone(&hold)));
    let count = Arc::new(AtomicU32::new(0));
    let sh = shared.clone();
    let svc = hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
        let n = count.fetch_add(1, Ordering::Relaxed) + 1;
        req.extensions_mut().insert(CgiHold(Arc::clone(&hold)));
        handle(req, sh.clone(), scheme, peer, n)
    });
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(shared.limits.header_read)
        .keep_alive(true)
        .half_close(false)
        .max_buf_size(32 * 1024)
        .max_header_size(24 * 1024)
        .max_headers(100);
    let conn = b.serve_connection(io, svc);
    let mut conn = std::pin::pin!(conn);
    let end = race(
        conn.as_mut(),
        race(stopped(stop), tokio::time::sleep(shared.limits.lifetime)),
    )
    .await;
    if let Either::Right(_) = end {
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(shared.limits.shutdown_grace, conn).await;
    }
}

fn method_label(m: &hyper::Method) -> &'static str {
    match *m {
        hyper::Method::GET => "GET",
        hyper::Method::HEAD => "HEAD",
        hyper::Method::POST => "POST",
        _ => "other",
    }
}

struct Out {
    status: StatusCode,
    body: Bytes,
    /// Content-Length of a HEAD answer whose body was not read (static
    /// files); otherwise the length of `body`.
    head_len: Option<u64>,
    ctype: &'static str,
    csp: &'static str,
    location: Option<String>,
    cache: Option<&'static str>,
    close: bool,
    retry_after: bool,
    route: &'static str,
    reason: &'static str,
    /// `Set-Cookie` values (Phase 3-3; never logged).
    cookies: Vec<String>,
    /// Extra headers of a CGI answer (validated by the view and here).
    extra: Vec<(header::HeaderName, HeaderValue)>,
    /// The CGI's content type (checked); `ctype` is used when it is None.
    ctype_owned: Option<String>,
}

impl Out {
    fn page(status: StatusCode, route: &'static str, reason: &'static str) -> Out {
        Out {
            status,
            body: Bytes::from(respond::status_page(status)),
            head_len: None,
            ctype: "text/html; charset=utf-8",
            csp: respond::CSP_PAGE,
            location: None,
            cache: None,
            close: false,
            retry_after: false,
            route,
            reason,
            cookies: Vec::new(),
            extra: Vec::new(),
            ctype_owned: None,
        }
    }
    /// One of Nagiwrap's own HTML pages (with or without a form).
    fn html(
        status: StatusCode,
        body: String,
        csp: &'static str,
        route: &'static str,
        reason: &'static str,
    ) -> Out {
        let mut o = Out::page(status, route, reason);
        o.body = Bytes::from(body);
        o.csp = csp;
        o
    }
    fn see_other(location: &str, route: &'static str, reason: &'static str) -> Out {
        let mut o = Out::page(StatusCode::SEE_OTHER, route, reason);
        o.body = Bytes::new();
        o.ctype = "text/plain; charset=utf-8";
        o.location = Some(location.to_string());
        o
    }
}

/// Reading a form body (after the head was accepted).
const BODY_READ: Duration = Duration::from_secs(10);

/// The body of a form post: exactly the declared length, at most
/// [`login::MAX_FORM`] bytes, within [`BODY_READ`]. `None` otherwise (the
/// connection is closed).
async fn read_body(
    mut b: hyper::body::Incoming,
    declared: u64,
    max: u64,
) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    use hyper::body::Body;
    if declared > max {
        return None;
    }
    let read = async {
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(declared as usize));
        loop {
            match std::future::poll_fn(|cx| Pin::new(&mut b).poll_frame(cx)).await {
                None => break,
                Some(Ok(f)) => {
                    if let Ok(d) = f.into_data() {
                        if (out.len() + d.len()) as u64 > declared {
                            return None;
                        }
                        out.extend_from_slice(&d);
                    }
                }
                Some(Err(_)) => return None,
            }
        }
        (out.len() as u64 == declared).then_some(out)
    };
    tokio::time::timeout(BODY_READ, read).await.ok().flatten()
}

async fn handle(
    req: Request<hyper::body::Incoming>,
    shared: Arc<Shared>,
    scheme: Scheme,
    peer: SocketAddr,
    n: u32,
) -> Result<Response<WebBody>, Infallible> {
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let req = Request::from_parts(parts, ());
    let cfg = &shared.cfg;
    let mut head_only = req.method() == hyper::Method::HEAD;
    let out = match request::check(
        req.method(),
        req.version(),
        req.uri(),
        req.headers(),
        scheme,
        cfg,
    ) {
        Err(r) => {
            let mut o = Out::page(r.status(), "rejected", r.code());
            o.close = r.closes();
            if r == request::Reject::Method {
                head_only = false;
            }
            o
        }
        Ok(c) => {
            head_only = c.head;
            match scheme {
                Scheme::Http => Out {
                    status: StatusCode::PERMANENT_REDIRECT,
                    body: Bytes::new(),
                    head_len: None,
                    ctype: "text/plain; charset=utf-8",
                    csp: respond::CSP_PAGE,
                    location: Some(request::redirect_target(&c, cfg)),
                    cache: None,
                    close: false,
                    retry_after: false,
                    route: "redirect",
                    reason: "-",
                    cookies: Vec::new(),
                    extra: Vec::new(),
                    ctype_owned: None,
                },
                Scheme::Https if c.post => match read_body(body, c.body_len, c.body_max).await {
                    Some(b) => route(&c, &req, Some(&b), peer, &shared).await,
                    None => {
                        let mut o =
                            Out::page(StatusCode::BAD_REQUEST, "rejected", "body_incomplete");
                        o.close = true;
                        o
                    }
                },
                Scheme::Https => route(&c, &req, None, peer, &shared).await,
            }
        }
    };
    let close = out.close || n >= shared.limits.max_requests;
    let len = out.head_len.unwrap_or(out.body.len() as u64);
    let mut resp = Response::new(WebBody::new(if head_only {
        Bytes::new()
    } else {
        out.body
    }));
    *resp.status_mut() = out.status;
    let h = resp.headers_mut();
    match &out.ctype_owned {
        Some(t) => {
            if let Ok(v) = HeaderValue::from_str(t) {
                h.insert(header::CONTENT_TYPE, v);
            }
        }
        None => {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_static(out.ctype));
        }
    }
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    for (k, v) in out.extra {
        h.insert(k, v);
    }
    if let Some(c) = out.cache {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static(c));
    }
    if let Some(l) = &out.location {
        // built from validated, re-encoded parts only
        if let Ok(v) = HeaderValue::from_str(l) {
            h.insert(header::LOCATION, v);
        }
    }
    if out.retry_after {
        h.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    if close {
        h.insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    for c in &out.cookies {
        if let Ok(v) = HeaderValue::from_str(c) {
            h.append(header::SET_COOKIE, v);
        }
    }
    respond::security_headers(h, out.csp, cfg, scheme == Scheme::Https);
    (shared.log)(&format!(
        "nagiwrap-web: access listener={} peer={} method={} route={} status={} bytes={} ms={} reason={}",
        if scheme == Scheme::Https { "https" } else { "http" },
        peer.ip(),
        method_label(req.method()),
        out.route,
        out.status.as_u16(),
        if head_only { 0 } else { len },
        started.elapsed().as_millis(),
        out.reason
    ));
    Ok(resp)
}

async fn route(
    c: &request::Checked,
    req: &Request<()>,
    body: Option<&[u8]>,
    peer: SocketAddr,
    shared: &Arc<Shared>,
) -> Out {
    let headers = req.headers();
    let r = respond::route(&c.segments, shared.statics.is_some());
    let kind = r.kind();
    match r {
        Route::Root => Out {
            status: StatusCode::FOUND,
            body: Bytes::new(),
            head_len: None,
            ctype: "text/plain; charset=utf-8",
            csp: respond::CSP_PAGE,
            location: Some("/nagios/".into()),
            cache: None,
            close: false,
            retry_after: false,
            route: kind,
            reason: "-",
            cookies: Vec::new(),
            extra: Vec::new(),
            ctype_owned: None,
        },
        Route::OwnCss => Out {
            status: StatusCode::OK,
            body: Bytes::from_static(respond::OWN_CSS.as_bytes()),
            head_len: None,
            ctype: "text/css; charset=utf-8",
            csp: respond::CSP_ASSET,
            location: None,
            cache: Some("public, max-age=86400"),
            close: false,
            retry_after: false,
            route: kind,
            reason: "-",
            cookies: Vec::new(),
            extra: Vec::new(),
            ctype_owned: None,
        },
        Route::TestStatic(segs) => {
            let Some(t) = &shared.statics else {
                return Out::page(StatusCode::NOT_FOUND, kind, "not_listed");
            };
            // HEAD: the same checks, nothing read, no budget taken
            let got = if c.head {
                t.head(&segs)
                    .await
                    .map(|(n, ct, csp)| (Bytes::new(), Some(n), ct, csp))
            } else {
                t.get(&segs).await.map(|(b, ct, csp)| (b, None, ct, csp))
            };
            match got {
                Ok((body, head_len, ctype, csp)) => Out {
                    status: StatusCode::OK,
                    body,
                    head_len,
                    ctype,
                    csp,
                    location: None,
                    cache: None,
                    close: false,
                    retry_after: false,
                    route: kind,
                    reason: "-",
                    cookies: Vec::new(),
                    extra: Vec::new(),
                    ctype_owned: None,
                },
                Err(StaticError::NotServed(why)) => Out::page(StatusCode::NOT_FOUND, kind, why),
                Err(StaticError::Busy(why)) => {
                    let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, kind, why);
                    o.retry_after = true;
                    o
                }
            }
        }
        Route::Disabled(name) => {
            let mut o = Out::page(StatusCode::FORBIDDEN, kind, "disabled");
            o.body = Bytes::from(respond::disabled_page(name));
            o
        }
        Route::Cgi(i) => cgi_request(c, req, i, shared).await,
        Route::Cmd if c.post => cmd_post(c, req, body.unwrap_or(&[]), peer, shared).await,
        Route::Cmd => cmd_get(c, req, shared).await,
        Route::NagiosStatic(segs) => nagios_static(c, req, segs, shared).await,
        Route::NagiosPage(p) => nagios_page(req, p, shared),
        Route::NeedsLogin(k) => {
            // Refused whether logged in or not (the Nagios pages are Phase
            // 3-4): the authorization base refuses the action for everyone.
            // Nothing of Nagios is read or run. The log tells the two apart.
            let who = local_session(headers, shared);
            let reason = if who.is_some() {
                "not_implemented"
            } else {
                "no_authentication"
            };
            Out::page(StatusCode::FORBIDDEN, k, reason)
        }
        Route::Login if c.post => login_post(c, req, body.unwrap_or(&[]), peer, shared).await,
        Route::Login => login_get(req, shared, None, StatusCode::OK, "-"),
        Route::Logout if c.post => logout_post(c, req, body.unwrap_or(&[]), shared),
        // GET / HEAD of the logout route: nothing changes on GET
        Route::Logout => Out::page(StatusCode::METHOD_NOT_ALLOWED, kind, "logout_needs_post"),
        Route::Home => home(req, shared).await,
        Route::NotFound => Out::page(StatusCode::NOT_FOUND, kind, "no_route"),
    }
}

fn now_mono() -> Instant {
    Instant::now()
}

/// The session of the request's cookie, as the web holds it (no auth
/// check: only for refusing with the right log reason and for logout).
fn local_session(headers: &hyper::HeaderMap, shared: &Shared) -> Option<session::Session> {
    let v = session::cookie(headers, session::SESSION_COOKIE)?;
    shared.sessions.lock().ok()?.get(v, now_mono())
}

fn host_header(headers: &hyper::HeaderMap) -> Option<&str> {
    headers.get(header::HOST).and_then(|h| h.to_str().ok())
}

/// The login form with a new pre-session cookie and token.
fn login_get(
    req: &Request<()>,
    shared: &Shared,
    notice: Option<Notice>,
    status: StatusCode,
    reason: &'static str,
) -> Out {
    let l = login::query_lang(req.uri().query());
    login_form(l, shared, notice, status, reason)
}

fn login_form(
    l: Lang,
    shared: &Shared,
    notice: Option<Notice>,
    status: StatusCode,
    reason: &'static str,
) -> Out {
    let Some(pre) = session::Csrf::new_pre() else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "login", "random");
    };
    let Some(token) = shared.csrf.token(&pre, now_unix().max(0) as u64) else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "login", "random");
    };
    let mut o = Out::html(
        status,
        login::login_page(l, &token, notice),
        login::CSP_FORM,
        "login",
        reason,
    );
    o.cookies.push(login::pre_cookie(&pre));
    if notice == Some(Notice::Limited) || notice == Some(Notice::Unavailable) {
        o.retry_after = true;
    }
    o
}

async fn login_post(
    c: &request::Checked,
    req: &Request<()>,
    body: &[u8],
    peer: SocketAddr,
    shared: &Arc<Shared>,
) -> Out {
    let _ = c;
    let headers = req.headers();
    let form = if login::form_content_type(headers) {
        login::parse_form(body)
    } else {
        None
    };
    let l = login::lang_of(form.as_ref().and_then(|f| f.get("lang")));
    // CSRF: same origin, then the signed token bound to the pre-session
    // cookie (no state change and no auth query otherwise)
    if !login::same_origin(headers, host_header(headers)) {
        return login_form(
            l,
            shared,
            Some(Notice::Expired),
            StatusCode::FORBIDDEN,
            "origin",
        );
    }
    let Some(form) = form else {
        return login_form(
            l,
            shared,
            Some(Notice::Expired),
            StatusCode::BAD_REQUEST,
            "form",
        );
    };
    let token_ok = match (
        session::cookie(headers, session::PRE_COOKIE),
        form.get("csrf"),
    ) {
        (Some(pre), Some(t)) => shared.csrf.verify(pre, t, now_unix().max(0) as u64),
        _ => false,
    };
    if !token_ok {
        return login_form(
            l,
            shared,
            Some(Notice::Expired),
            StatusCode::FORBIDDEN,
            "csrf",
        );
    }
    let user = form.get("user").unwrap_or("");
    let password = form.get("password").unwrap_or("");
    let ip = peer.ip();
    let now = now_mono();
    // a malformed name is counted like any failure, under one key
    let valid = crate::authproto::valid_user(user)
        && !password.is_empty()
        && password.len() <= crate::authproto::MAX_PASSWORD;
    let key = if crate::authproto::valid_user(user) {
        user
    } else {
        ""
    };
    let admitted = match shared.limiter.lock() {
        Ok(mut lim) => lim.admit(key, ip, now),
        Err(_) => Err(Limited::Global),
    };
    if let Err(why) = admitted {
        return login_form(
            l,
            shared,
            Some(Notice::Limited),
            StatusCode::TOO_MANY_REQUESTS,
            why.code(),
        );
    }
    let failed = |reason: &'static str| {
        if let Ok(mut lim) = shared.limiter.lock() {
            lim.failed(key, ip, now);
        }
        login_form(l, shared, Some(Notice::Failed), StatusCode::OK, reason)
    };
    if !valid {
        return failed("login_malformed");
    }
    let Some(pool) = &shared.auth else {
        return login_form(
            l,
            shared,
            Some(Notice::Unavailable),
            StatusCode::SERVICE_UNAVAILABLE,
            "auth_not_configured",
        );
    };
    let epoch = shared.sessions.lock().map(|st| st.epoch()).ok();
    let generation = pool.generation();
    match pool.verify(user, password.as_bytes()).await {
        Ok(Verdict::Ok(Some(fp))) => {
            // the auth process was replaced while the verification ran: its
            // result cannot be carried into the new one (P3-3-R1-B02)
            if pool.generation() != generation {
                end_all_sessions(shared, "auth_replaced");
                return login_form(
                    l,
                    shared,
                    Some(Notice::Unavailable),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "auth_replaced",
                );
            }
            if let Ok(mut lim) = shared.limiter.lock() {
                lim.succeeded(user, ip, now);
            }
            let issued = match shared.sessions.lock() {
                // every session ended while this verification waited: the
                // passwd file it read may be the one no longer trusted
                Ok(st) if Some(st.epoch()) != epoch => Err(session::IssueErr::Random),
                Ok(mut st) => {
                    // a session id from before the login never survives it
                    if let Some(old) = session::cookie(headers, session::SESSION_COOKIE) {
                        st.remove(old);
                    }
                    st.issue(user, fp, generation, now_mono())
                }
                Err(_) => Err(session::IssueErr::Random),
            };
            match issued {
                Ok(i) => {
                    let mut o = Out::see_other(login::HOME, "login", "login_ok");
                    o.cookies.push(login::session_cookie(&i.cookie));
                    o.cookies.push(login::clear_pre_cookie());
                    o
                }
                Err(_) => login_form(
                    l,
                    shared,
                    Some(Notice::Unavailable),
                    StatusCode::SERVICE_UNAVAILABLE,
                    "sessions_full",
                ),
            }
        }
        Ok(Verdict::Denied) => failed("login_denied"),
        Ok(Verdict::Ok(None)) => {
            // a check's answer to a verification: the connection is not
            // trustworthy
            end_all_sessions(shared, "auth_protocol");
            login_form(
                l,
                shared,
                Some(Notice::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_protocol",
            )
        }
        Ok(Verdict::Unavailable) => {
            // the auth role cannot trust or verify the passwd file: every
            // session made from it ends (P3-3-B01)
            end_all_sessions(shared, "passwd_untrusted");
            login_form(
                l,
                shared,
                Some(Notice::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_unavailable",
            )
        }
        Err(e) => {
            // A busy auth (queue full, or no connection within the wait)
            // still holds the same trust: the sessions stay. A timeout, a
            // broken connection or no connection at all means the auth
            // process may have ended or the exchange may have been
            // corrupted: continuity cannot be proven, so every session
            // ends (P3-3-R1-B02).
            if e != Unavailable::Busy {
                end_all_sessions(shared, "auth_lost");
            }
            login_form(
                l,
                shared,
                Some(Notice::Unavailable),
                StatusCode::SERVICE_UNAVAILABLE,
                e.code(),
            )
        }
    }
}

fn logout_post(c: &request::Checked, req: &Request<()>, body: &[u8], shared: &Arc<Shared>) -> Out {
    let _ = c;
    let headers = req.headers();
    let form = if login::form_content_type(headers) {
        login::parse_form(body)
    } else {
        None
    };
    let l = login::lang_of(form.as_ref().and_then(|f| f.get("lang")));
    if !login::same_origin(headers, host_header(headers)) {
        return Out::page(StatusCode::FORBIDDEN, "logout", "origin");
    }
    let Some(form) = form else {
        return Out::page(StatusCode::BAD_REQUEST, "logout", "form");
    };
    let Some(cookie) = session::cookie(headers, session::SESSION_COOKIE) else {
        let mut o = Out::see_other("/nagiwrap/login", "logout", "no_session");
        o.cookies.push(login::clear_session_cookie());
        return o;
    };
    let Ok(mut st) = shared.sessions.lock() else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "logout", "internal");
    };
    let Some(s) = st.get(cookie, now_mono()) else {
        drop(st);
        let mut o = Out::see_other("/nagiwrap/login", "logout", "no_session");
        o.cookies.push(login::clear_session_cookie());
        return o;
    };
    let token = crate::authproto::hex_encode(&s.csrf);
    let given = form.get("csrf").unwrap_or("");
    if !authz::allowed(Some(Principal { user: &s.user }), Action::Logout)
        || !crate::authproto::same(token.as_bytes(), given.as_bytes())
    {
        return Out::page(StatusCode::FORBIDDEN, "logout", "csrf");
    }
    st.remove(cookie);
    drop(st);
    let mut o = Out::html(
        StatusCode::OK,
        login::message_page(l, "Nagiwrap", Notice::LoggedOut),
        respond::CSP_PAGE,
        "logout",
        "logout_ok",
    );
    o.cookies.push(login::clear_session_cookie());
    o
}

/// The limited page: needs a session whose passwd entry is unchanged (asked
/// of the auth role on every request; unavailable → not shown).
async fn home(req: &Request<()>, shared: &Arc<Shared>) -> Out {
    let headers = req.headers();
    let l = login::query_lang(req.uri().query());
    let to_login = match l {
        Lang::Ja => "/nagiwrap/login",
        Lang::En => "/nagiwrap/login?lang=en",
    };
    let Some(cookie) = session::cookie(headers, session::SESSION_COOKIE) else {
        return Out::see_other(to_login, "home", "no_session");
    };
    let Some(s) = shared
        .sessions
        .lock()
        .ok()
        .and_then(|mut st| st.get(cookie, now_mono()))
    else {
        let mut o = Out::see_other(to_login, "home", "session_unknown_or_expired");
        o.cookies.push(login::clear_session_cookie());
        return o;
    };
    if !authz::allowed(Some(Principal { user: &s.user }), Action::ViewHome) {
        return Out::page(StatusCode::FORBIDDEN, "home", "not_allowed");
    }
    let Some(pool) = &shared.auth else {
        return Out::html(
            StatusCode::SERVICE_UNAVAILABLE,
            login::message_page(l, "Nagiwrap", Notice::Unavailable),
            respond::CSP_PAGE,
            "home",
            "auth_not_configured",
        );
    };
    match pool.check(&s.user, &s.fp).await {
        Ok(Verdict::Ok(None)) => {
            // the auth process was replaced since the session was made: a
            // new connection alone never brings the session back
            // (P3-3-R1-B02)
            if pool.generation() != s.auth_gen {
                end_all_sessions(shared, "auth_replaced");
                let mut o = Out::html(
                    StatusCode::SERVICE_UNAVAILABLE,
                    login::message_page(l, "Nagiwrap", Notice::Unavailable),
                    respond::CSP_PAGE,
                    "home",
                    "auth_replaced_sessions_ended",
                );
                o.cookies.push(login::clear_session_cookie());
                return o;
            }
            // the session may have ended while the check waited (logout,
            // expiry, every session ended): confirm it right before the
            // protected answer (P3-3-NB01)
            let still = shared
                .sessions
                .lock()
                .map(|mut st| st.confirm(cookie, &s, now_mono()))
                .unwrap_or(false);
            if !still {
                let mut o = Out::see_other(to_login, "home", "session_ended_during_check");
                o.cookies.push(login::clear_session_cookie());
                return o;
            }
            Out::html(
                StatusCode::OK,
                login::home_page(l, &s.user, &crate::authproto::hex_encode(&s.csrf)),
                login::CSP_FORM,
                "home",
                "-",
            )
        }
        Ok(Verdict::Denied) => {
            // the entry changed (new password, user removed, refused
            // format): the session ends at once, on the server
            if let Ok(mut st) = shared.sessions.lock() {
                st.remove(cookie);
            }
            let mut o = Out::html(
                StatusCode::OK,
                login::message_page(l, "Nagiwrap", Notice::SessionEnded),
                respond::CSP_PAGE,
                "home",
                "session_invalidated",
            );
            o.cookies.push(login::clear_session_cookie());
            o
        }
        Ok(_) => {
            // the passwd file can no longer be trusted or verified: this
            // and every other session end and never come back, even when
            // the file is put right again (P3-3-B01)
            end_all_sessions(shared, "passwd_untrusted");
            let mut o = Out::html(
                StatusCode::SERVICE_UNAVAILABLE,
                login::message_page(l, "Nagiwrap", Notice::Unavailable),
                respond::CSP_PAGE,
                "home",
                "auth_unavailable_sessions_ended",
            );
            o.cookies.push(login::clear_session_cookie());
            o
        }
        // A busy auth (queue full, or no connection within the wait) still
        // holds the same trust: the session is kept. Anything else (a
        // timeout, a broken connection, no connection at all) means the
        // trust relation may be lost: every session ends (P3-3-R1-B02).
        Err(Unavailable::Busy) => {
            let mut o = Out::html(
                StatusCode::SERVICE_UNAVAILABLE,
                login::message_page(l, "Nagiwrap", Notice::Unavailable),
                respond::CSP_PAGE,
                "home",
                Unavailable::Busy.code(),
            );
            o.retry_after = true;
            o
        }
        Err(e) => {
            end_all_sessions(shared, "auth_lost");
            let mut o = Out::html(
                StatusCode::SERVICE_UNAVAILABLE,
                login::message_page(l, "Nagiwrap", Notice::Unavailable),
                respond::CSP_PAGE,
                "home",
                e.code(),
            );
            o.retry_after = true;
            o.cookies.push(login::clear_session_cookie());
            o
        }
    }
}

fn end_all_sessions(shared: &Arc<Shared>, reason: &'static str) {
    if let Ok(mut st) = shared.sessions.lock() {
        let n = st.end_all();
        if n > 0 {
            (shared.log)(&format!(
                "nagiwrap-web: event=sessions_ended reason={} count={}",
                reason, n
            ));
        }
    }
}

/// Phase 3-4: at most this many requests wait for the CGI slot. The
/// running request is not counted; the first eight wait up to [`CGI_WAIT`]
/// and the rest are answered 503 at once (a bounded queue).
const CGI_WAITING: u32 = 8;
/// A waiting request whose future ends gives its place back at once.
struct Waiting<'a>(&'a AtomicU32);
impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
/// How long a request waits for the CGI slot.
const CGI_WAIT: Duration = Duration::from_secs(5);

/// Size of the body chunks handed to hyper.
const CHUNK: usize = 64 * 1024;

/// A response body handed to hyper in chunks of at most 64 KiB. Each chunk
/// is a slice of the same bytes (no copy); hyper takes the next chunk only
/// when its write buffer has room, so at most a few chunks are queued per
/// connection. The bytes (and, for a static file, its budget permit) are
/// freed when the body and every chunk are dropped.
pub struct WebBody {
    data: Bytes,
}

impl WebBody {
    pub fn new(data: Bytes) -> WebBody {
        WebBody { data }
    }
}

impl hyper::body::Body for WebBody {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, Infallible>>> {
        if self.data.is_empty() {
            return Poll::Ready(None);
        }
        let n = self.data.len().min(CHUNK);
        let chunk = self.data.split_to(n);
        Poll::Ready(Some(Ok(hyper::body::Frame::data(chunk))))
    }
    fn is_end_stream(&self) -> bool {
        self.data.is_empty()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        hyper::body::SizeHint::with_exact(self.data.len() as u64)
    }
}

/// A connection that fails when no byte has moved in either direction for
/// `idle` (keep-alive wait, a client that stops reading the response, a
/// client that stops sending). Progress in either direction resets it.
///
/// Phase 4-4-B-R1: while a CGI answer is being produced for a request of
/// this connection (`hold` above 0, see [`CgiHold`]) the connection is not
/// idle: the request was read completely and the server is the one that is
/// working. That time is bounded by the CGI's own limits (the slot wait
/// `CGI_WAIT`, the auth re-check within the auth IPC limits and the view
/// exchange `viewipc::EXCHANGE`); reading a request and writing a response
/// keep the idle limit.
pub struct IdleIo<S> {
    inner: S,
    idle: Duration,
    deadline: Pin<Box<tokio::time::Sleep>>,
    hold: Arc<AtomicU32>,
}

impl<S> IdleIo<S> {
    pub fn new(inner: S, idle: Duration) -> Self {
        Self::with_hold(inner, idle, Arc::new(AtomicU32::new(0)))
    }
    pub fn with_hold(inner: S, idle: Duration, hold: Arc<AtomicU32>) -> Self {
        IdleIo {
            inner,
            idle,
            deadline: Box::pin(tokio::time::sleep(idle)),
            hold,
        }
    }
    fn progress(&mut self) {
        let d = tokio::time::Instant::now() + self.idle;
        self.deadline.as_mut().reset(d);
    }
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.deadline.as_mut().poll(cx).is_pending() {
            return false;
        }
        if self.hold.load(Ordering::SeqCst) > 0 {
            // a CGI answer is pending for this connection: wait again (the
            // new deadline is registered with this poll)
            self.progress();
            return self.deadline.as_mut().poll(cx).is_ready();
        }
        true
    }
}

/// The marker of a connection's pending CGI answers (Phase 4-4-B-R1), put in
/// each request's extensions by the connection that read it.
#[derive(Clone)]
struct CgiHold(Arc<AtomicU32>);

/// Holds the connection's idle limit while a CGI answer is pending.
struct CgiHoldGuard(Arc<AtomicU32>);

impl CgiHold {
    fn hold(&self) -> CgiHoldGuard {
        self.0.fetch_add(1, Ordering::SeqCst);
        CgiHoldGuard(Arc::clone(&self.0))
    }
}

impl Drop for CgiHoldGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn timed_out() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, "idle")
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(r) => {
                if buf.filled().len() > before {
                    self.progress();
                }
                Poll::Ready(r)
            }
            Poll::Pending => {
                if self.expired(cx) {
                    Poll::Ready(Err(timed_out()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.progress();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(e) => Poll::Ready(e),
            Poll::Pending => {
                if self.expired(cx) {
                    Poll::Ready(Err(timed_out()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        match Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    self.progress();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(e) => Poll::Ready(e),
            Poll::Pending => {
                if self.expired(cx) {
                    Poll::Ready(Err(timed_out()))
                } else {
                    Poll::Pending
                }
            }
        }
    }
    /// Passed through: with vectored writes hyper queues the body chunks
    /// instead of copying them into its own buffer (P3-2-B01).
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Pending if self.expired(cx) => Poll::Ready(Err(timed_out())),
            r => r,
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending if self.expired(cx) => Poll::Ready(Err(timed_out())),
            r => r,
        }
    }
}

/// Reports which TLS generation the web uses (`status_dir/tls-status`),
/// read by `nagiwrap tls reload` to confirm a reload: a signal that was
/// delivered is not a reload that succeeded.
pub struct StatusWriter {
    dir: std::os::fd::OwnedFd,
}

pub const STATUS_FILE: &str = "tls-status";
const STATUS_MAGIC: &str = "nagiwrap-web-status 2";

impl StatusWriter {
    pub fn open(path: &str) -> Result<StatusWriter, String> {
        let euid = rustix::process::geteuid().as_raw();
        let rule = crate::safefs::TreeRule {
            extra_owner: Some(euid),
            file_forbidden: 0o022,
            single_link: true,
        };
        let dir = crate::safefs::open_tree_root(path, &rule, false)
            .map_err(|e| format!("status_dir: {}", e.code()))?;
        Ok(StatusWriter { dir })
    }
    fn write(
        &self,
        u: &InUse,
        seq: u32,
        state: &str,
        reason: &str,
        attempt: &str,
    ) -> Result<(), ()> {
        use rustix::fs::{AtFlags, Mode, OFlags};
        use std::io::Write;
        let text = format!(
            "{}\npid {}\nseq {}\ngeneration {}\nfingerprint {}\nstate {}\nreason {}\nattempt {}\n",
            STATUS_MAGIC,
            std::process::id(),
            seq,
            u.generation,
            u.fingerprint,
            state,
            reason,
            attempt
        );
        let tmp = ".tls-status.tmp";
        let _ = rustix::fs::unlinkat(&self.dir, tmp, AtFlags::empty());
        let fd = rustix::fs::openat(
            &self.dir,
            tmp,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(|_| ())?;
        let mut f = std::fs::File::from(fd);
        f.write_all(text.as_bytes()).map_err(|_| ())?;
        rustix::fs::renameat(&self.dir, tmp, &self.dir, STATUS_FILE).map_err(|_| ())
    }
    /// Remove the status file when the web ends.
    fn remove(&self) {
        let _ = rustix::fs::unlinkat(&self.dir, STATUS_FILE, rustix::fs::AtFlags::empty());
    }
}

/// What the status file says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebStatus {
    pub pid: u32,
    /// Reload attempts of that process (0: none since it started).
    pub seq: u32,
    pub generation: String,
    pub fingerprint: String,
    pub state: String,
    pub reason: String,
    pub attempt: String,
}

pub fn parse_status(text: &str) -> Option<WebStatus> {
    let mut l = text.lines();
    if l.next()? != STATUS_MAGIC {
        return None;
    }
    let mut kv = HashMap::new();
    for line in l {
        let (k, v) = line.split_once(' ')?;
        kv.insert(k.to_string(), v.to_string());
    }
    let w = WebStatus {
        pid: kv.get("pid")?.parse().ok()?,
        seq: kv.get("seq")?.parse().ok()?,
        generation: kv.get("generation")?.clone(),
        fingerprint: kv.get("fingerprint")?.clone(),
        state: kv.get("state")?.clone(),
        reason: kv.get("reason")?.clone(),
        attempt: kv.get("attempt")?.clone(),
    };
    matches!(w.state.as_str(), "loaded" | "failed").then_some(w)
}

/// The Nagios pages Nagiwrap serves itself (the PHP replacements, design
/// `03` §3): the frame page, the side menu and the start page. Login is
/// required; nothing of the request is put into them.
fn nagios_page(req: &Request<()>, page: &'static str, shared: &Arc<Shared>) -> Out {
    let l = login::query_lang(req.uri().query());
    let to_login = match l {
        Lang::Ja => "/nagiwrap/login",
        Lang::En => "/nagiwrap/login?lang=en",
    };
    if local_session(req.headers(), shared).is_none() {
        return Out::see_other(to_login, "nagios_page", "no_session");
    }
    let (body, csp) = match page {
        "index" => (nagios::INDEX.to_string(), respond::CSP_INDEX),
        "side" => (nagios::side(), respond::CSP_SIDE),
        "main" => (nagios::main(None), respond::CSP_PAGE),
        _ => return Out::page(StatusCode::NOT_FOUND, "nagios_page", "unknown"),
    };
    Out::html(StatusCode::OK, body, csp, "nagios_page", "-")
}

/// A Nagios HTML asset from the positive list of the installed tree.
async fn nagios_static(
    c: &request::Checked,
    req: &Request<()>,
    segs: Vec<String>,
    shared: &Arc<Shared>,
) -> Out {
    if local_session(req.headers(), shared).is_none() {
        return Out::see_other("/nagiwrap/login", "nagios_static", "no_session");
    }
    let Some(t) = &shared.nagios_statics else {
        return Out::page(StatusCode::NOT_FOUND, "nagios_static", "not_listed");
    };
    let got = if c.head {
        t.head(&segs)
            .await
            .map(|(n, ct, csp)| (Bytes::new(), Some(n), ct, csp))
    } else {
        t.get(&segs).await.map(|(b, ct, csp)| (b, None, ct, csp))
    };
    match got {
        Ok((body, head_len, ctype, csp)) => {
            let mut o = Out::page(StatusCode::OK, "nagios_static", "-");
            o.body = body;
            o.head_len = head_len;
            o.ctype = ctype;
            o.csp = csp;
            o
        }
        Err(StaticError::NotServed(why)) => Out::page(StatusCode::NOT_FOUND, "nagios_static", why),
        Err(StaticError::Busy(why)) => {
            let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "nagios_static", why);
            o.retry_after = true;
            o
        }
    }
}

/// One CGI: a verified session, the auth generation right before the run,
/// and the view's framed answer.
async fn cgi_request(
    c: &request::Checked,
    req: &Request<()>,
    i: usize,
    shared: &Arc<Shared>,
) -> Out {
    let l = login::query_lang(req.uri().query());
    let to_login = match l {
        Lang::Ja => "/nagiwrap/login",
        Lang::En => "/nagiwrap/login?lang=en",
    };
    let headers = req.headers();
    let Some(cookie) = session::cookie(headers, session::SESSION_COOKIE) else {
        return Out::see_other(to_login, "cgi", "no_session");
    };
    let Some(s) = shared
        .sessions
        .lock()
        .ok()
        .and_then(|mut st| st.get(cookie, now_mono()))
    else {
        let mut o = Out::see_other(to_login, "cgi", "session_unknown_or_expired");
        o.cookies.push(login::clear_session_cookie());
        return o;
    };
    if !authz::allowed(Some(Principal { user: &s.user }), Action::Nagios) {
        return Out::page(StatusCode::FORBIDDEN, "cgi", "not_allowed");
    }
    let Some(pool) = &shared.auth else {
        return Out::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "cgi",
            "auth_not_configured",
        );
    };
    let query =
        match crate::cgi::normalize_query(&crate::cgi::ALLOWED[i], req.uri().query().unwrap_or(""))
        {
            Ok(q) => q,
            Err(e) => return Out::page(StatusCode::BAD_REQUEST, "cgi", e),
        };
    // the connection is not idle while its CGI answer is pending (bounded:
    // CGI_WAIT for the slot, the auth re-check of pre_cgi_check within the
    // auth IPC limits, then viewipc::EXCHANGE for the whole exchange)
    let _hold = req.extensions().get::<CgiHold>().map(CgiHold::hold);
    // one CGI at a time; at most CGI_WAITING requests wait a bounded time
    if shared
        .cgi_waiting
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < CGI_WAITING).then_some(n + 1)
        })
        .is_err()
    {
        let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", "cgi_busy");
        o.retry_after = true;
        return o;
    }
    // counted only while waiting: the guard gives the slot back even when
    // this future is cancelled (the browser went away)
    let waiting = Waiting(&shared.cgi_waiting);
    let slot = tokio::time::timeout(CGI_WAIT, Arc::clone(&shared.cgi_slot).acquire_owned()).await;
    drop(waiting);
    let permit = match slot {
        Ok(Ok(p)) => p,
        _ => {
            let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", "cgi_busy");
            o.retry_after = true;
            return o;
        }
    };
    // right before the CGI (A01): the session, the auth generation, the entry
    if let Err(o) = pre_cgi_check(shared, pool, cookie, &s).await {
        return *o;
    }
    let generation = pool.generation();
    let Some(view) = &shared.view else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", "view_not_connected");
    };
    // the exchange runs on its own task with the slot (Phase 4-4-B-R1): a
    // browser that goes away does not cut the view connection, and the CGIs
    // stay one at a time until the exchange ends
    let answer = match view
        .call_detached(permit, i, s.user.clone(), query.clone(), c.head)
        .await
    {
        Ok(a) => a,
        Err(_) => Err(viewipc::Unavail::Broken),
    };
    // a replaced auth process means the answer cannot be carried over
    if pool.generation() != generation {
        end_all_sessions(shared, "auth_replaced");
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", "auth_replaced");
    }
    match answer {
        Ok(a) => {
            // the session must still be the one that was checked (logout,
            // expiry or every session ended while the CGI ran): its body is
            // never returned then
            let still = shared
                .sessions
                .lock()
                .map(|mut st| st.confirm(cookie, &s, now_mono()))
                .unwrap_or(false);
            if !still {
                let mut o = Out::see_other(to_login, "cgi", "session_ended_during_cgi");
                o.cookies.push(login::clear_session_cookie());
                return o;
            }
            cgi_out(a)
        }
        Err(e) => {
            let status = match e {
                viewipc::Unavail::Timeout => StatusCode::GATEWAY_TIMEOUT,
                viewipc::Unavail::NoView => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_GATEWAY,
            };
            let mut o = Out::page(status, "cgi", e.code());
            o.retry_after = status == StatusCode::SERVICE_UNAVAILABLE;
            o
        }
    }
}

/// The checks right before a CGI runs: the auth generation matches, the entry
/// is unchanged, and the session is still there. On failure the refusal to
/// send is returned.
async fn pre_cgi_check(
    shared: &Arc<Shared>,
    pool: &Arc<authipc::Pool>,
    cookie: &str,
    s: &session::Session,
) -> Result<(), Box<Out>> {
    if pool.generation() != s.auth_gen {
        end_all_sessions(shared, "auth_replaced");
        return Err(Box::new(Out::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "cgi",
            "auth_replaced",
        )));
    }
    match pool.check(&s.user, &s.fp).await {
        Ok(Verdict::Ok(None)) => {}
        Ok(Verdict::Denied) => {
            if let Ok(mut st) = shared.sessions.lock() {
                st.remove(cookie);
            }
            let mut o = Out::html(
                StatusCode::OK,
                login::message_page(Lang::Ja, "Nagiwrap", Notice::SessionEnded),
                respond::CSP_PAGE,
                "cgi",
                "session_invalidated",
            );
            o.cookies.push(login::clear_session_cookie());
            return Err(Box::new(o));
        }
        Ok(_) => {
            end_all_sessions(shared, "passwd_untrusted");
            let mut o = Out::html(
                StatusCode::SERVICE_UNAVAILABLE,
                login::message_page(Lang::Ja, "Nagiwrap", Notice::Unavailable),
                respond::CSP_PAGE,
                "cgi",
                "auth_unavailable_sessions_ended",
            );
            o.cookies.push(login::clear_session_cookie());
            return Err(Box::new(o));
        }
        Err(Unavailable::Busy) => {
            let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", "auth_busy");
            o.retry_after = true;
            return Err(Box::new(o));
        }
        Err(e) => {
            end_all_sessions(shared, "auth_lost");
            let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cgi", e.code());
            o.retry_after = true;
            return Err(Box::new(o));
        }
    }
    // the generation or the session may have changed while the check waited
    if pool.generation() != s.auth_gen {
        end_all_sessions(shared, "auth_replaced");
        return Err(Box::new(Out::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "cgi",
            "auth_replaced",
        )));
    }
    if !shared
        .sessions
        .lock()
        .map(|mut st| st.confirm(cookie, s, now_mono()))
        .unwrap_or(false)
    {
        let mut o = Out::see_other("/nagiwrap/login", "cgi", "session_ended_during_check");
        o.cookies.push(login::clear_session_cookie());
        return Err(Box::new(o));
    }
    Ok(())
}

/// Phase 3-5: a correlation id for one cmd operation (from the OS
/// random source; it is an identifier, never a secret).
fn cmd_corr() -> Option<String> {
    let p = session::Csrf::new_pre()?;
    let s: String = p
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(32)
        .collect();
    (s.len() >= 8).then_some(s)
}

fn cmd_target_summary(r: &crate::cmd::CmdRequest, sp: &crate::cmd::Spec) -> String {
    let clean = |s: &str| crate::parse::sanitize(s);
    match sp.scope {
        crate::cmd::Scope::Host => clean(r.host.as_deref().unwrap_or("")),
        crate::cmd::Scope::Service => format!(
            "{}/{}",
            clean(r.host.as_deref().unwrap_or("")),
            clean(r.service.as_deref().unwrap_or(""))
        ),
        crate::cmd::Scope::HostGroup => clean(r.hostgroup.as_deref().unwrap_or("")),
        crate::cmd::Scope::ServiceGroup => clean(r.servicegroup.as_deref().unwrap_or("")),
        crate::cmd::Scope::DelComment => format!("com_id={}", r.com_id.unwrap_or(0)),
        crate::cmd::Scope::DelDowntime => format!("down_id={}", r.down_id.unwrap_or(0)),
        crate::cmd::Scope::System => "-".to_string(),
    }
}

/// Map a helper result word to (status, fixed log reason).
fn cmd_code_status(code: &str) -> (StatusCode, &'static str) {
    match code {
        "denied" => (StatusCode::FORBIDDEN, "cmd_denied"),
        "readonly" => (StatusCode::FORBIDDEN, "cmd_readonly"),
        "auth_disabled" => (StatusCode::FORBIDDEN, "cmd_auth_disabled"),
        "unknown_target" => (StatusCode::BAD_REQUEST, "cmd_unknown_target"),
        "conflicting_definition" => (StatusCode::BAD_REQUEST, "cmd_conflicting"),
        "bad_request" => (StatusCode::BAD_REQUEST, "cmd_bad_request"),
        "unsupported" => (StatusCode::BAD_REQUEST, "cmd_unsupported"),
        "external_disabled" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_external_disabled"),
        "fifo_missing" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_fifo_missing"),
        "fifo_refused" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_fifo_refused"),
        "fifo_no_reader" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_fifo_no_reader"),
        "fifo_timeout" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_fifo_timeout"),
        "config_unavailable" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_config_unavailable"),
        "config_untrusted" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_config_untrusted"),
        "not_sent" => (StatusCode::SERVICE_UNAVAILABLE, "cmd_not_sent"),
        _ => (StatusCode::BAD_GATEWAY, "cmd_helper_error"),
    }
}

fn cmd_session(
    req: &Request<()>,
    shared: &Shared,
    to_login: &str,
) -> Result<(String, session::Session), Box<Out>> {
    let headers = req.headers();
    let Some(cookie) = session::cookie(headers, session::SESSION_COOKIE) else {
        return Err(Box::new(Out::see_other(to_login, "cmd", "no_session")));
    };
    let Some(s) = shared
        .sessions
        .lock()
        .ok()
        .and_then(|mut st| st.get(cookie, now_mono()))
    else {
        let mut o = Out::see_other(to_login, "cmd", "session_unknown_or_expired");
        o.cookies.push(login::clear_session_cookie());
        return Err(Box::new(o));
    };
    if !authz::allowed(Some(Principal { user: &s.user }), Action::Nagios) {
        return Err(Box::new(Out::page(
            StatusCode::FORBIDDEN,
            "cmd",
            "not_allowed",
        )));
    }
    Ok((cookie.to_string(), s))
}

/// GET/HEAD of cmd.cgi: the confirm form only. Nothing changes state;
/// a `cmd_mod=2` here is refused (state changes need POST).
async fn cmd_get(c: &request::Checked, req: &Request<()>, shared: &Arc<Shared>) -> Out {
    let _ = c;
    let l = login::query_lang(req.uri().query());
    let to_login = match l {
        Lang::Ja => "/nagiwrap/login",
        Lang::En => "/nagiwrap/login?lang=en",
    };
    let (cookie, s) = match cmd_session(req, shared, to_login) {
        Ok(x) => x,
        Err(o) => return *o,
    };
    let pairs = match crate::cmd::parse_pairs(req.uri().query().unwrap_or("").as_bytes(), false) {
        Ok(p) => p,
        Err(e) => return Out::page(StatusCode::BAD_REQUEST, "cmd", e),
    };
    let cmd_mod = pairs
        .iter()
        .find(|(n, _)| n == "cmd_mod")
        .map(|(_, v)| v.as_str());
    match cmd_mod {
        None | Some("1") => {}
        Some("2") => {
            return Out::page(
                StatusCode::METHOD_NOT_ALLOWED,
                "cmd",
                "cmd_get_never_commits",
            )
        }
        _ => return Out::page(StatusCode::BAD_REQUEST, "cmd", "bad_cmd_mod"),
    }
    let r = match crate::cmd::request_from_pairs(&pairs, false) {
        Ok(r) => r,
        Err(e) => return Out::page(StatusCode::BAD_REQUEST, "cmd", e),
    };
    let Some(sp) = crate::cmd::spec_of(r.typ) else {
        return Out::page(StatusCode::BAD_REQUEST, "cmd", "unsupported_typ");
    };
    let Some(pool) = &shared.auth else {
        return Out::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "cmd",
            "auth_not_configured",
        );
    };
    if let Err(o) = pre_cgi_check(shared, pool, &cookie, &s).await {
        return *o;
    }
    let Some(helper) = &shared.cmd else {
        let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "cmd_not_connected");
        o.retry_after = true;
        return o;
    };
    let Some(corr) = cmd_corr() else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "random");
    };
    let normalized = cmdform::normalized_pairs(&pairs);
    match helper.call(false, &corr, &s.user, r.typ, &normalized).await {
        cmdipc::Outcome::Answer(code, arg) if code == "ok" => {
            let still = shared
                .sessions
                .lock()
                .map(|mut st| st.confirm(&cookie, &s, now_mono()))
                .unwrap_or(false);
            if !still {
                let mut o = Out::see_other(to_login, "cmd", "session_ended_during_check");
                o.cookies.push(login::clear_session_cookie());
                return o;
            }
            let info = cmdform::parse_check_arg(&arg);
            let token = crate::authproto::hex_encode(&s.csrf);
            Out::html(
                StatusCode::OK,
                cmdform::confirm_form(sp, &r, &token, &info),
                login::CSP_FORM,
                "cmd",
                "cmd_confirm",
            )
        }
        cmdipc::Outcome::Answer(code, _) => {
            let (status, reason) = cmd_code_status(&code);
            let mut o = Out::page(status, "cmd", reason);
            o.retry_after = status == StatusCode::SERVICE_UNAVAILABLE;
            (shared.log)(&format!(
                "nagiwrap-web: audit corr={} user={} typ={} target={} result={}",
                corr,
                crate::parse::sanitize(&s.user),
                r.typ,
                cmd_target_summary(&r, sp),
                reason
            ));
            o
        }
        cmdipc::Outcome::CheckFailed(reason) => {
            let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", reason);
            o.retry_after = true;
            o
        }
        // a check never commits, so these cannot carry an operation
        cmdipc::Outcome::NotSent | cmdipc::Outcome::Unknown => {
            Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "cmd_helper_error")
        }
    }
}

/// POST of cmd.cgi: the only state-changing path. Session, Origin and
/// CSRF are verified, the passwd entry is rechecked right before, and
/// the helper re-reads the Nagios authorization before writing.
async fn cmd_post(
    c: &request::Checked,
    req: &Request<()>,
    body: &[u8],
    _peer: SocketAddr,
    shared: &Arc<Shared>,
) -> Out {
    let _ = c;
    let headers = req.headers();
    let (cookie, s) = match cmd_session(req, shared, "/nagiwrap/login") {
        Ok(x) => x,
        Err(o) => return *o,
    };
    if !login::same_origin(headers, host_header(headers)) {
        return Out::page(StatusCode::FORBIDDEN, "cmd", "origin");
    }
    if !login::form_content_type(headers) {
        return Out::page(StatusCode::BAD_REQUEST, "cmd", "content_type");
    }
    let pairs = match crate::cmd::parse_pairs(body, true) {
        Ok(p) => p,
        Err(e) => return Out::page(StatusCode::BAD_REQUEST, "cmd", e),
    };
    let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let token = crate::authproto::hex_encode(&s.csrf);
    let given = get("csrf").unwrap_or_default();
    if !authz::allowed(Some(Principal { user: &s.user }), Action::Nagios)
        || !crate::authproto::same(token.as_bytes(), given.as_bytes())
    {
        return Out::page(StatusCode::FORBIDDEN, "cmd", "csrf");
    }
    if get("cmd_mod").as_deref() != Some("2") {
        return Out::page(StatusCode::BAD_REQUEST, "cmd", "bad_cmd_mod");
    }
    let r = match crate::cmd::request_from_pairs(&pairs, true) {
        Ok(r) => r,
        Err(e) => return Out::page(StatusCode::BAD_REQUEST, "cmd", e),
    };
    let Some(sp) = crate::cmd::spec_of(r.typ) else {
        return Out::page(StatusCode::BAD_REQUEST, "cmd", "unsupported_typ");
    };
    let target = cmd_target_summary(&r, sp);
    let Some(pool) = &shared.auth else {
        return Out::page(
            StatusCode::SERVICE_UNAVAILABLE,
            "cmd",
            "auth_not_configured",
        );
    };
    if let Err(o) = pre_cgi_check(shared, pool, &cookie, &s).await {
        return *o;
    }
    let Some(helper) = &shared.cmd else {
        (shared.log)(&format!(
            "nagiwrap-web: audit corr=- user={} typ={} target={} result=cmd_not_connected",
            crate::parse::sanitize(&s.user),
            r.typ,
            target
        ));
        let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "cmd_not_connected");
        o.retry_after = true;
        return o;
    };
    let Some(corr) = cmd_corr() else {
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "random");
    };
    let normalized = cmdform::normalized_pairs(&pairs);
    let generation = pool.generation();
    let answer = helper.call(true, &corr, &s.user, r.typ, &normalized).await;
    if pool.generation() != generation {
        end_all_sessions(shared, "auth_replaced");
        return Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", "auth_replaced");
    }
    // P35-B01: a commit is never resent. `NotSent` means nothing reached
    // the helper; `Unknown` means it may have been committed and only
    // the answer was lost (the sent_unknown page tells the user to
    // check the Nagios state instead of resubmitting).
    let (code, reason): (String, &'static str) = match &answer {
        cmdipc::Outcome::Answer(c, _) if c == "ok" => (c.clone(), "cmd_sent"),
        cmdipc::Outcome::Answer(c, _) if c == "sent_unknown" => (c.clone(), "cmd_sent_unknown"),
        cmdipc::Outcome::Answer(c, _) => {
            let (_, rc) = cmd_code_status(c);
            (c.clone(), rc)
        }
        cmdipc::Outcome::NotSent => ("not_sent".into(), "cmd_not_sent"),
        cmdipc::Outcome::Unknown => ("sent_unknown".into(), "cmd_sent_unknown"),
        cmdipc::Outcome::CheckFailed(rc) => (String::new(), rc),
    };
    if code.is_empty() {
        (shared.log)(&format!(
            "nagiwrap-web: audit corr={} user={} typ={} target={} result={}",
            corr,
            crate::parse::sanitize(&s.user),
            r.typ,
            target,
            reason
        ));
        let mut o = Out::page(StatusCode::SERVICE_UNAVAILABLE, "cmd", reason);
        o.retry_after = true;
        return o;
    }
    (shared.log)(&format!(
        "nagiwrap-web: audit corr={} user={} typ={} target={} result={}",
        corr,
        crate::parse::sanitize(&s.user),
        r.typ,
        target,
        if code == "ok" || code == "sent_unknown" || code == "not_sent" {
            code.as_str()
        } else {
            reason
        }
    ));
    let still = shared
        .sessions
        .lock()
        .map(|mut st| st.confirm(&cookie, &s, now_mono()))
        .unwrap_or(false);
    if !still {
        return Out::see_other("/nagiwrap/login", "cmd", "session_ended_during_cmd");
    }
    let (page_status, body) = cmdform::result_page(sp, &r, &code);
    let mut o = Out::html(
        StatusCode::from_u16(page_status).unwrap_or(StatusCode::BAD_GATEWAY),
        body,
        login::CSP_FORM,
        "cmd",
        reason,
    );
    if o.status == StatusCode::SERVICE_UNAVAILABLE {
        o.retry_after = true;
    }
    o
}

/// The CGI's answer as the web's response: only the headers the view
/// forwarded (checked twice) and a CSP the CGI cannot change.
fn cgi_out(a: crate::cgi::Answer) -> Out {
    let status = StatusCode::from_u16(a.status).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut o = Out::page(status, "cgi", "-");
    o.body = Bytes::from(a.body);
    let mut html = false;
    for h in a.headers {
        match h.name.as_str() {
            "content-type" => {
                html = h.value.to_ascii_lowercase().starts_with("text/html");
                o.ctype_owned = Some(h.value);
            }
            "location" => o.location = Some(h.value),
            "refresh" | "last-modified" | "expires" | "cache-control" => {
                if let (Ok(n), Ok(v)) = (
                    header::HeaderName::from_bytes(h.name.as_bytes()),
                    HeaderValue::from_str(&h.value),
                ) {
                    o.extra.push((n, v));
                }
            }
            _ => {}
        }
    }
    o.csp = if html {
        respond::CSP_CGI
    } else {
        respond::CSP_ASSET
    };
    o
}

#[cfg(test)]
mod idle_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    /// Phase 4-4-B-R1: the idle limit is held only while a CGI answer is
    /// pending for the connection; without it an idle connection still ends.
    #[test]
    fn the_idle_limit_waits_only_while_a_cgi_answer_is_pending() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let idle = Duration::from_millis(200);
                let (_peer, ours) = tokio::io::duplex(64);
                let hold = Arc::new(AtomicU32::new(0));
                let mut io = IdleIo::with_hold(ours, idle, Arc::clone(&hold));
                let g = CgiHold(Arc::clone(&hold)).hold();
                let mut b = [0u8; 1];
                // pending CGI answer: several idle periods pass, the read waits
                let r = tokio::time::timeout(Duration::from_millis(900), io.read(&mut b)).await;
                assert!(r.is_err(), "not ended while the CGI answer is pending");
                drop(g);
                // no pending answer: the idle limit ends the connection
                let r = tokio::time::timeout(Duration::from_millis(900), io.read(&mut b)).await;
                let e = r.expect("ended by the idle limit").unwrap_err();
                assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
            });
    }
}
