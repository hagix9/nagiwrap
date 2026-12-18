//! Phase 3-2-R1 (in process): the static memory budget held from the read
//! until the response bytes are freed (P3-2-B01), and the start that is
//! reported only when ready, with internal failures told apart from a stop
//! (P3-2-B04). Synthetic certificates only; listeners bind 127.0.0.1:0.

mod webcommon;
use nagiwrap::web::config::{self, Config};
use nagiwrap::web::server::{self, Ended, Fault, Limits, Setup};
use nagiwrap::web::statics::{Budget, StaticTree};
use nagiwrap::web::tls;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use webcommon::*;

fn me() -> Option<u32> {
    Some(rustix::process::geteuid().as_raw())
}

/// Each big file needs 16,384 KiB permits (size + 1 byte): four of them
/// fill the 64 MiB budget exactly.
const BIG: usize = 16 * 1024 * 1024 - 2;
const BIG_KIB: usize = 16 * 1024;

struct Built {
    d: String,
    cfg: Config,
    https: TcpListener,
    loaded: tls::Loaded,
}

fn build(tag: &str) -> Built {
    let d = dir(tag);
    let https = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = https.local_addr().unwrap().port();
    mkdir(&format!("{}/status", d), 0o700);
    let cfg = config::parse(&config(&d, port, "http_redirect = false\n"), false).unwrap();
    tls::stage(&cfg, now(), me(), &mut |_| Ok(())).unwrap();
    let loaded = tls::load_current(&cfg.tls_dir, me(), now()).ok().unwrap();
    Built {
        d,
        cfg,
        https,
        loaded,
    }
}

fn setup(b: Built, statics: Option<StaticTree>, limits: Limits, fault: Option<Fault>) -> Setup {
    let logs = Arc::new(Mutex::new(Vec::<String>::new()));
    Setup {
        status_dir: Some(format!("{}/status", b.d)),
        cfg: b.cfg,
        https: b.https,
        http: None,
        loaded: b.loaded,
        statics,
        limits,
        log: Arc::new(move |s: &str| logs.lock().unwrap().push(s.to_string())),
        tls_owner: me(),
        signals: false,
        fault,
        auth_listener: None,
        view: Vec::new(),
        cmd: Vec::new(),
        nagios_statics: None,
        auth_uid: None,
    }
}

fn req(method: &str, path: &str, port: u16) -> Vec<u8> {
    format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        method, path, NAME, port
    )
    .into_bytes()
}

/// A client that sends a request, reads the first bytes of the answer and
/// then stops reading (the server's writes block).
struct Slow {
    _tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
}

fn slow(addr: SocketAddr, path: &str) -> Slow {
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let conn = rustls::ClientConnection::new(default_client(), name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, s);
    tls.write_all(&req("GET", path, addr.port())).unwrap();
    let mut b = [0u8; 64];
    let n = tls.read(&mut b).unwrap();
    assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 200"));
    Slow { _tls: tls }
}

fn wait_budget(b: &Budget, want: usize, max: Duration) {
    let t = Instant::now();
    while b.available_kib() != want {
        assert!(
            t.elapsed() < max,
            "budget {} KiB, expected {} KiB",
            b.available_kib(),
            want
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn static_budget_is_held_until_the_bytes_are_freed() {
    let b = build("r1-budget");
    let st = format!("{}/static", b.d);
    mkdir(&st, 0o755);
    let mut list = Vec::new();
    for i in 1..=6 {
        write(&format!("{}/big{}.css", st, i), &vec![b'x'; BIG], 0o644);
        list.push(format!("big{}.css", i));
    }
    write(&format!("{}/small.css", st), &vec![b'y'; 70_000], 0o644);
    list.push("small.css".into());
    let tree = StaticTree::open(&st, &list, me(), false).unwrap();
    let budget = tree.budget();
    let full = budget.total_kib();
    assert_eq!(full, 64 * 1024);
    let limits = Limits {
        idle: Duration::from_secs(10),
        ..Limits::default()
    };
    let h = server::start(setup(b, Some(tree), limits, None)).unwrap();
    let addr = h.https_addr;
    let port = addr.port();

    // four slow readers hold the whole budget while their answers wait
    let mut slows: Vec<Slow> = (1..=4)
        .map(|i| slow(addr, &format!("/nagiwrap-test/static/big{}.css", i)))
        .collect();
    wait_budget(&budget, full - 4 * BIG_KIB, Duration::from_secs(10));
    assert_eq!(budget.available_kib(), 0);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        budget.available_kib(),
        0,
        "released while the answer was still queued"
    );

    // exhausted: the next GET waits up to 5 s for the budget, then 503
    let t = Instant::now();
    let (r, _) = https_raw(
        addr,
        default_client(),
        &req("GET", "/nagiwrap-test/static/big5.css", port),
    )
    .unwrap();
    assert_eq!(status_of(&r), 503, "{}", &r[..r.len().min(300)]);
    assert_eq!(header(&r, "retry-after"), Some("5"));
    assert!(t.elapsed() >= Duration::from_secs(4));
    // HEAD needs no budget: the size, no body
    let (r, _) = https_raw(
        addr,
        default_client(),
        &req("HEAD", "/nagiwrap-test/static/big5.css", port),
    )
    .unwrap();
    assert_eq!(status_of(&r), 200);
    assert_eq!(header(&r, "content-length"), Some(BIG.to_string().as_str()));
    assert_eq!(body(&r), "");
    assert_eq!(budget.available_kib(), 0);
    // a HEAD for a file that is not listed is still refused
    let (r, _) = https_raw(
        addr,
        default_client(),
        &req("HEAD", "/nagiwrap-test/static/none.css", port),
    )
    .unwrap();
    assert_eq!(status_of(&r), 404);

    // two clients disconnect: their share comes back
    slows.truncate(2);
    wait_budget(&budget, 2 * BIG_KIB, Duration::from_secs(10));
    // the other two stop making progress: the idle limit closes them
    wait_budget(&budget, full, Duration::from_secs(25));
    drop(slows);

    // complete answers, repeated: the budget returns to full each time
    for i in 0..30 {
        let (r, _) = https_raw(
            addr,
            default_client(),
            &req("GET", "/nagiwrap-test/static/small.css", port),
        )
        .unwrap();
        assert_eq!(status_of(&r), 200, "round {}", i);
        assert_eq!(body(&r).len(), 70_000);
    }
    for _ in 0..3 {
        let (r, _) = https_raw(
            addr,
            default_client(),
            &req("GET", "/nagiwrap-test/static/big6.css", port),
        )
        .unwrap();
        assert_eq!(status_of(&r), 200);
        assert_eq!(body(&r).len(), BIG);
    }
    wait_budget(&budget, full, Duration::from_secs(5));

    // shutdown while a slow reader holds budget: everything is returned
    let s = slow(addr, "/nagiwrap-test/static/big1.css");
    wait_budget(&budget, full - BIG_KIB, Duration::from_secs(10));
    assert_eq!(h.shutdown(), Ended::Stopped);
    drop(s);
    wait_budget(&budget, full, Duration::from_secs(5));
}

#[test]
fn file_replaced_after_the_size_check_is_never_served_beyond_the_reservation() {
    let b = build("r1-swap");
    let st = format!("{}/static", b.d);
    mkdir(&st, 0o755);
    write(&format!("{}/a.css", st), &vec![b'a'; 100_000], 0o644);
    let tree = StaticTree::open(&st, &["a.css".to_string()], me(), false).unwrap();
    let budget = tree.budget();
    let h = server::start(setup(b, Some(tree), Limits::default(), None)).unwrap();
    let addr = h.https_addr;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let st2 = st.clone();
    let stop2 = stop.clone();
    // keep growing and replacing the file while it is requested
    let w = std::thread::spawn(move || {
        let mut n = 0usize;
        while !stop2.load(std::sync::atomic::Ordering::Relaxed) {
            n += 1;
            let p = format!("{}/a.css", st2);
            if n.is_multiple_of(2) {
                let mut f = std::fs::OpenOptions::new().append(true).open(&p).unwrap();
                let _ = f.write_all(&[b'b'; 4096]);
            } else {
                let t = format!("{}/.a.tmp", st2);
                std::fs::write(&t, vec![b'c'; 100_000]).unwrap();
                std::fs::set_permissions(&t, std::os::unix::fs::PermissionsExt::from_mode(0o644))
                    .unwrap();
                std::fs::rename(&t, &p).unwrap();
            }
        }
    });
    let mut seen = std::collections::BTreeMap::new();
    for _ in 0..60 {
        let (r, _) = https_raw(
            addr,
            default_client(),
            &req("GET", "/nagiwrap-test/static/a.css", addr.port()),
        )
        .unwrap();
        let code = status_of(&r);
        if code == 200 {
            // never more than the size it had when checked
            let len: usize = header(&r, "content-length").unwrap().parse().unwrap();
            assert_eq!(body(&r).len(), len);
        }
        *seen.entry(code).or_insert(0) += 1;
        assert!(budget.available_kib() <= budget.total_kib());
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    w.join().unwrap();
    assert!(
        seen.keys().all(|c| [200, 404, 503].contains(c)),
        "{:?}",
        seen
    );
    wait_budget(&budget, budget.total_kib(), Duration::from_secs(5));
    assert_eq!(h.shutdown(), Ended::Stopped);
}

fn status_file(d: &str) -> bool {
    std::path::Path::new(&format!("{}/status/tls-status", d)).exists()
}

fn port_closed(port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("127.0.0.1:{}", port).parse().unwrap(),
        Duration::from_millis(500),
    )
    .is_err()
}

#[test]
fn start_is_reported_only_when_ready_and_failures_are_not_stops() {
    // a fault in each start step: no handle, no status file, no listener
    for (fault, why) in [
        (Fault::Listener, "listener"),
        (Fault::Signals, "signals"),
        (Fault::Status, "status_write"),
    ] {
        let b = build(&format!("r1-fault-{}", why));
        let d = b.d.clone();
        let port = b.https.local_addr().unwrap().port();
        let mut s = setup(b, None, Limits::default(), Some(fault));
        s.signals = fault == Fault::Signals;
        let r = server::start(s);
        assert_eq!(r.err().as_deref(), Some(why));
        assert!(!status_file(&d), "{}: status file left", why);
        assert!(port_closed(port), "{}: listener left open", why);
    }
    // the status directory cannot be opened: no start
    let b = build("r1-nostatus");
    let mut s = setup(b, None, Limits::default(), None);
    s.status_dir = Some("/nonexistent-nagiwrap-status".into());
    assert!(server::start(s).is_err());

    // ready: the status file exists as soon as start returns
    let b = build("r1-ready");
    let d = b.d.clone();
    let h = server::start(setup(b, None, Limits::default(), None)).unwrap();
    assert!(status_file(&d));
    let text = std::fs::read_to_string(format!("{}/status/tls-status", d)).unwrap();
    let st = server::parse_status(&text).unwrap();
    assert_eq!(
        (st.pid, st.seq, st.state.as_str()),
        (std::process::id(), 0, "loaded")
    );
    // a stop request: Stopped, status removed
    assert_eq!(h.shutdown(), Ended::Stopped);
    assert!(!status_file(&d));

    // the accept loop ends without a stop request: Failed, status removed
    let b = build("r1-panic");
    let d = b.d.clone();
    let h = server::start(setup(b, None, Limits::default(), Some(Fault::AcceptPanic))).unwrap();
    let addr = h.https_addr;
    let _ = https_raw(addr, default_client(), &req("GET", "/", addr.port()));
    let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(1));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(h.wait());
    });
    let ended = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("did not end");
    assert_eq!(ended, Ended::Failed("accept_loop_ended"));
    assert!(!status_file(&d));
    assert!(port_closed(addr.port()));
}
