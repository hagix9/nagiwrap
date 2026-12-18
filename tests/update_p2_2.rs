//! Phase 2-2: `nagiwrap db update` (Owner rulings P2-2-O01 / O02 / O06).
//! A test-only HTTPS server, CONNECT proxy and CA on loopback (127.0.0.1)
//! only; every server stops when its test ends. Synthetic test keys,
//! certificates and data only; no external network.

mod common;
use common::*;
use nagiwrap::dbsig::{self, TrustAnchors};
use nagiwrap::update::{self, Limits};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";
const CANARY_USER: &str = "canaryproxyuser";
const CANARY_PASS: &str = "Canary-Proxy-Secret-73";

fn bundle(serial: u64) -> String {
    let mut s = DbSpec::new(G, E);
    s.serial = serial;
    s.records.push(record(
        "TEST-0001",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.9-1.el9"),
        "test-src",
    ));
    s.bundle()
}

// ------------------------------------------------------------ test PKI

struct Pki {
    ca_pem: String,
    leaf_der: Vec<u8>,
    key_der: Vec<u8>,
}

/// A test CA and a server certificate for `names`, optionally expired.
fn pki(names: &[&str], expired: bool) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    cp.distinguished_name.push(
        rcgen::DnType::CommonName,
        "nagiwrap test CA (not trusted anywhere)",
    );
    let ca = rcgen::CertifiedIssuer::self_signed(cp, ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut lp =
        rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    if expired {
        lp.not_before = rcgen::date_time_ymd(2020, 1, 1);
        lp.not_after = rcgen::date_time_ymd(2021, 1, 1);
    }
    let leaf = lp.signed_by(&key, &ca).unwrap();
    Pki {
        ca_pem: ca.pem(),
        leaf_der: leaf.der().to_vec(),
        key_der: key.serialize_der(),
    }
}

/// Write a CA file the update accepts (0644, our own file).
fn ca_file(dir: &Path, name: &str, pem: &str, mode: u32) -> String {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    std::fs::write(&p, pem).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p.to_str().unwrap().to_string()
}

// ------------------------------------------------------- loopback servers

type Handler = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

/// A loopback TCP service run on its own thread; stopped on drop.
struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve(conn: impl Fn(TcpStream, &Mutex<Vec<String>>) + Send + Sync + 'static) -> Server {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let log = Arc::new(Mutex::new(Vec::new()));
    let (h, s, lg) = (hits.clone(), stop.clone(), log.clone());
    let conn = Arc::new(conn);
    std::thread::spawn(move || {
        for c in l.incoming() {
            if s.load(Ordering::SeqCst) {
                break;
            }
            let Ok(c) = c else { continue };
            h.fetch_add(1, Ordering::SeqCst);
            let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
            let (conn, lg) = (conn.clone(), lg.clone());
            std::thread::spawn(move || conn(c, &lg));
        }
    });
    Server {
        port,
        hits,
        stop,
        log,
    }
}

fn read_head(r: &mut impl Read) -> Option<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() > 16384 || r.read(&mut b).ok()? == 0 {
            return None;
        }
        buf.push(b[0]);
    }
    String::from_utf8(buf).ok()
}

/// An HTTPS server with the given certificate; `handler(path)` returns the
/// raw HTTP response.
fn https(p: &Pki, handler: Handler) -> Server {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls::pki_types::CertificateDer::from(p.leaf_der.clone())],
            rustls::pki_types::PrivatePkcs8KeyDer::from(p.key_der.clone()).into(),
        )
        .unwrap();
    let cfg = Arc::new(cfg);
    serve(move |tcp, log| {
        let Ok(conn) = rustls::ServerConnection::new(cfg.clone()) else {
            return;
        };
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        let Some(head) = read_head(&mut tls) else {
            return;
        };
        let target = head.split(' ').nth(1).unwrap_or("");
        let path = target.split('?').next().unwrap_or("").to_string();
        log.lock().unwrap().push(head);
        let resp = handler(&path);
        let _ = tls.write_all(&resp);
        let _ = tls.flush();
        tls.conn.send_close_notify();
        let _ = tls.flush();
    })
}

fn ok_body(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    )
    .into_bytes()
}

/// A CONNECT proxy; with `auth`, the Proxy-Authorization header must be
/// the Basic credentials of the canary user.
fn proxy(auth: bool) -> Server {
    serve(move |mut c, log| {
        let Some(head) = read_head(&mut c) else {
            return;
        };
        log.lock().unwrap().push(head.clone());
        let want = format!(
            "Proxy-Authorization: Basic {}",
            base64_std(&format!("{}:{}", CANARY_USER, CANARY_PASS))
        );
        if auth && !head.lines().any(|l| l.eq_ignore_ascii_case(&want)) {
            let _ = c.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
            );
            return;
        }
        let Some(target) = head
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("CONNECT "))
            .and_then(|l| l.split(' ').next())
        else {
            let _ = c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            return;
        };
        // Loopback targets only.
        if !target.starts_with("127.0.0.1:") {
            let _ = c.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
            return;
        }
        let Ok(up) = TcpStream::connect(target) else {
            let _ = c.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        };
        let _ = c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
        let (mut a, mut b) = (c.try_clone().unwrap(), up.try_clone().unwrap());
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut a, &mut b);
            let _ = b.shutdown(Shutdown::Write);
        });
        let (mut up, mut c) = (up, c);
        let _ = std::io::copy(&mut up, &mut c);
        let _ = c.shutdown(Shutdown::Write);
        let _ = t.join();
    })
}

fn base64_std(s: &str) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut o = String::new();
    for ch in b.chunks(3) {
        let n = (ch[0] as u32) << 16
            | (*ch.get(1).unwrap_or(&0) as u32) << 8
            | *ch.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= ch.len() {
                o.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

// ------------------------------------------------------------- the CLI

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn cli(args: &[&str], anchors: &TrustAnchors, env: &[(&str, &str)]) -> Run {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let vars: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let envf = move |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = nagiwrap::run(&args, &RealAt(t0()), anchors, &envf, &mut o, &mut e);
    Run {
        code,
        stdout: String::from_utf8(o).unwrap(),
        stderr: String::from_utf8(e).unwrap(),
    }
}

fn update(url: &str, dir: &Path, ca: &str, env: &[(&str, &str)]) -> (Run, serde_json::Value) {
    let r = cli(
        &[
            "db",
            "update",
            "--url",
            url,
            "--ca-file",
            ca,
            "--db-dir",
            dir.to_str().unwrap(),
            "--json",
        ],
        &anchors(true),
        env,
    );
    let v = serde_json::from_str(&r.stdout).unwrap_or(serde_json::Value::Null);
    (r, v)
}

fn store_bytes(dir: &Path) -> Option<Vec<u8>> {
    std::fs::read(dir.join(dbsig::STORE)).ok()
}

fn url(s: &Server, path: &str) -> String {
    format!("https://127.0.0.1:{}{}", s.port, path)
}

/// A DB directory with an explicit mode (independent of the umask: a
/// group-writable DB directory is refused by design).
fn mkdir_private(d: &Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(d).unwrap();
    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn db_dir(work: &Path) -> PathBuf {
    let d = work.join("db");
    mkdir_private(&d);
    d
}

// ----------------------------------------------------------------- tests

#[test]
fn update_imports_a_signed_bundle_over_https() {
    let work = tmpdir("upd-ok");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let b = bundle(10);
    let srv = https(
        &p,
        Arc::new(move |path| {
            if path == "/db/bundle.json" {
                ok_body(&b)
            } else {
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
        }),
    );
    let (r, v) = update(
        &url(&srv, "/db/bundle.json?token=QUERYCANARY"),
        &dir,
        &ca,
        &[],
    );
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(v["command"], "db update");
    assert_eq!(v["result"], "imported");
    assert_eq!(v["detail"]["serial"], 10);
    assert_eq!(v["source"]["proxy"], serde_json::Value::Null);
    // The query of the URL is never shown.
    assert!(!r.stdout.contains("QUERYCANARY"));
    // The request is a plain GET with our user agent, no credentials.
    let head = srv.log.lock().unwrap()[0].clone();
    assert!(head.starts_with("GET /db/bundle.json?token=QUERYCANARY HTTP/1.1\r\n"));
    assert!(head.contains("nagiwrap/"));
    // Same bundle again: unchanged; db status sees the imported DB.
    let (r, v) = update(&url(&srv, "/db/bundle.json"), &dir, &ca, &[]);
    assert_eq!((r.code, v["result"].as_str()), (0, Some("unchanged")));
    let s = cli(
        &["db", "status", "--db-dir", dir.to_str().unwrap(), "--json"],
        &anchors(true),
        &[],
    );
    let sv: serde_json::Value = serde_json::from_str(&s.stdout).unwrap();
    assert_eq!(sv["db"]["serial"], 10);
    // Text output in Japanese names the source and the proxy.
    let t = cli(
        &[
            "db",
            "update",
            "--url",
            &url(&srv, "/db/bundle.json"),
            "--ca-file",
            &ca,
            "--db-dir",
            dir.to_str().unwrap(),
        ],
        &anchors(true),
        &[],
    );
    assert!(t.stdout.contains("取得元"), "{}", t.stdout);
    assert!(t.stdout.contains("なし（直接接続）"));
}

#[test]
fn certificate_failures_are_refused_and_keep_the_db() {
    let work = tmpdir("upd-tls");
    let dir = db_dir(&work);
    let good = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &good.ca_pem, 0o644);
    // The DB in use, imported from a file.
    let f = work.join("b.json");
    std::fs::write(&f, bundle(5)).unwrap();
    let r = cli(
        &[
            "db",
            "import",
            f.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
        ],
        &anchors(true),
        &[],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    let before = store_bytes(&dir);
    let b = bundle(6);
    let serve_b = move |_: &str| ok_body(&b);
    // 1. a certificate of another CA (not in the CA file)
    let other = pki(&["127.0.0.1"], false);
    let s1 = https(&other, Arc::new(serve_b.clone()));
    // 2. another host name: wrong_host_name_is_refused
    // 3. an expired certificate of a trusted CA
    let expired = pki(&["127.0.0.1"], true);
    let ca_exp = ca_file(&work, "ca-exp.pem", &expired.ca_pem, 0o644);
    let s3 = https(&expired, Arc::new(serve_b));
    for (s, ca) in [(&s1, &ca), (&s3, &ca_exp)] {
        let (r, v) = update(&url(s, "/b.json"), &dir, ca, &[]);
        assert_eq!(r.code, 2, "{}", r.stdout);
        assert_eq!(v["result"], "failed");
        assert_eq!(v["detail"]["reason_code"], "tls_failed", "{}", r.stdout);
        assert_eq!(v["detail"]["db_in_use_unchanged"], true);
        assert_eq!(store_bytes(&dir), before);
    }
    // The text explains what to do, in Japanese, without a way to turn the
    // check off.
    let t = cli(
        &[
            "db",
            "update",
            "--url",
            &url(&s1, "/b.json"),
            "--ca-file",
            &ca,
            "--db-dir",
            dir.to_str().unwrap(),
        ],
        &anchors(true),
        &[],
    );
    assert!(t.stdout.contains("--ca-file"));
    assert!(t.stdout.contains("db import"));
    assert!(t.stdout.contains("無効にする方法はありません"));
}

#[test]
fn wrong_host_name_is_refused() {
    let work = tmpdir("upd-name");
    let dir = db_dir(&work);
    // The CA is trusted and the certificate valid, but for another name.
    let p = pki(&["db.example.invalid"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let b = bundle(1);
    let s = https(&p, Arc::new(move |_| ok_body(&b)));
    let (r, v) = update(&url(&s, "/b.json"), &dir, &ca, &[]);
    assert_eq!(r.code, 2);
    assert_eq!(v["detail"]["reason_code"], "tls_failed");
    assert_eq!(store_bytes(&dir), None);
    // The same server and CA with the right name works (control).
    let p2 = pki(&["127.0.0.1"], false);
    let ca2 = ca_file(&work, "ca2.pem", &p2.ca_pem, 0o644);
    let b = bundle(1);
    let s2 = https(&p2, Arc::new(move |_| ok_body(&b)));
    let (r, _) = update(&url(&s2, "/b.json"), &dir, &ca2, &[]);
    assert_eq!(r.code, 0, "{}", r.stdout);
}

#[test]
fn bad_partial_or_wrong_responses_keep_the_db() {
    let work = tmpdir("upd-bad");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let good = bundle(20);
    // One character of the signed DB bytes (base64 inside the bundle).
    let at = good.find("\"db\":{\"data\":\"").unwrap() + 40;
    let flip = if &good[at..at + 1] == "A" { "B" } else { "A" };
    let tampered = format!("{}{}{}", &good[..at], flip, &good[at + 1..]);
    assert_ne!(good, tampered);
    let g = good.clone();
    let port = Arc::new(AtomicUsize::new(0));
    let pp = port.clone();
    let s = https(
        &p,
        Arc::new(move |path| {
            match path {
            "/good" => ok_body(&g),
            "/tampered" => ok_body(&tampered),
            "/truncated" => {
                let mut r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    g.len()
                )
                .into_bytes();
                r.extend_from_slice(&g.as_bytes()[..g.len() / 2]);
                r
            }
            "/missing" => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            "/to-http" => format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/good\r\nContent-Length: 0\r\n\r\n",
                pp.load(Ordering::SeqCst)
            )
            .into_bytes(),
            "/loop" => b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n".to_vec(),
            "/binary" => {
                let mut r = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n".to_vec();
                r.extend_from_slice(&[0xff, 0xfe, 0x00, 0x01]);
                r
            }
            _ => b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        }
        }),
    );
    port.store(s.port as usize, Ordering::SeqCst);
    let (r, _) = update(&url(&s, "/good"), &dir, &ca, &[]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let before = store_bytes(&dir);
    for (path, code) in [
        ("/tampered", None),
        ("/truncated", None),
        ("/missing", Some("http_status")),
        ("/to-http", Some("not_https")),
        ("/loop", Some("too_many_redirects")),
        ("/binary", Some("not_utf8")),
        ("/error", Some("http_status")),
    ] {
        let (r, v) = update(&url(&s, path), &dir, &ca, &[]);
        assert_eq!(r.code, 2, "{} {}", path, r.stdout);
        assert_ne!(v["result"], "imported", "{}", path);
        assert_eq!(
            v["detail"]["db_in_use_unchanged"], true,
            "{} {}",
            path, r.stdout
        );
        match code {
            Some(c) => assert_eq!(v["detail"]["reason_code"], c, "{} {}", path, r.stdout),
            // A changed or cut body never verifies (or never arrives).
            None => assert!(
                [
                    "bad_signature",
                    "malformed_bundle",
                    "download_incomplete",
                    "download_failed"
                ]
                .contains(&v["detail"]["reason_code"].as_str().unwrap_or("")),
                "{} {}",
                path,
                r.stdout
            ),
        }
        assert_eq!(store_bytes(&dir), before, "{}", path);
    }
}

#[test]
fn size_and_time_limits() {
    let work = tmpdir("upd-limits");
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let roots = || {
        update::load_roots(&update::CaSource::File(ca.clone()), false)
            .unwrap()
            .0
    };
    let big = "x".repeat(5000);
    let s = https(
        &p,
        Arc::new(move |path| match path {
            "/big" => ok_body(&big),
            _ => {
                // Never answers within the response timeout.
                std::thread::sleep(Duration::from_secs(4));
                ok_body("late")
            }
        }),
    );
    let small = Limits {
        max_bytes: 1000,
        ..Limits::default()
    };
    let e = update::fetch(&url(&s, "/big"), roots(), &|_| Ok(None), &small).unwrap_err();
    assert_eq!(e.code, "too_large");
    let quick = Limits {
        connect: Duration::from_secs(2),
        response: Duration::from_secs(1),
        total: Duration::from_secs(2),
        max_bytes: 1000,
    };
    let t = std::time::Instant::now();
    let e = update::fetch(&url(&s, "/slow"), roots(), &|_| Ok(None), &quick).unwrap_err();
    assert_eq!(e.code, "timeout");
    assert!(t.elapsed() < Duration::from_secs(4));
    // Nothing listens on a closed port: a connection failure, quickly.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let e = update::fetch(
        &format!("https://127.0.0.1:{}/x", closed),
        roots(),
        &|_| Ok(None),
        &quick,
    )
    .unwrap_err();
    assert!(
        ["connect_failed", "download_failed"].contains(&e.code),
        "{:?}",
        e
    );
}

#[test]
fn proxy_with_credentials_no_proxy_and_hidden_secrets() {
    let work = tmpdir("upd-proxy");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let b = bundle(30);
    let s = https(&p, Arc::new(move |_| ok_body(&b)));
    let px = proxy(true);
    let with_creds = format!(
        "http://{}:{}@127.0.0.1:{}",
        CANARY_USER, CANARY_PASS, px.port
    );
    let (r, v) = update(
        &url(&s, "/b.json"),
        &dir,
        &ca,
        &[("HTTPS_PROXY", &with_creds)],
    );
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(px.hits.load(Ordering::SeqCst), 1);
    let head = px.log.lock().unwrap()[0].clone();
    assert!(
        head.starts_with(&format!("CONNECT 127.0.0.1:{} ", s.port)),
        "{}",
        head
    );
    let shown = v["source"]["proxy"].as_str().unwrap();
    assert!(
        shown.starts_with(&format!("http://127.0.0.1:{}", px.port)),
        "{}",
        shown
    );
    for out in [&r.stdout, &r.stderr] {
        assert!(!out.contains(CANARY_USER) && !out.contains(CANARY_PASS));
    }
    // Wrong credentials: the proxy refuses; the secret is still not shown.
    let wrong = format!(
        "http://{}:wrong-{}@127.0.0.1:{}",
        CANARY_USER, CANARY_PASS, px.port
    );
    let before = store_bytes(&dir);
    let (r, v) = update(&url(&s, "/b.json"), &dir, &ca, &[("https_proxy", &wrong)]);
    assert_eq!(r.code, 2);
    assert_eq!(v["detail"]["reason_code"], "proxy_failed", "{}", r.stdout);
    assert_eq!(store_bytes(&dir), before);
    for out in [&r.stdout, &r.stderr] {
        assert!(!out.contains(CANARY_USER) && !out.contains(CANARY_PASS));
    }
    // A proxy setting that is not supported is refused, not bypassed; the
    // value is not echoed.
    let socks = format!("socks5://{}:{}@127.0.0.1:1", CANARY_USER, CANARY_PASS);
    let (r, v) = update(&url(&s, "/b.json"), &dir, &ca, &[("HTTPS_PROXY", &socks)]);
    assert_eq!(
        (r.code, v["detail"]["reason_code"].as_str()),
        (2, Some("proxy_invalid"))
    );
    assert!(!r.stdout.contains(CANARY_PASS) && !r.stdout.contains(CANARY_USER));
    // NO_PROXY: the proxy (a closed port) is not used for 127.0.0.1.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let dead = format!("http://127.0.0.1:{}", closed);
    let dir2 = work.join("db2");
    mkdir_private(&dir2);
    let (r, v) = update(
        &url(&s, "/b.json"),
        &dir2,
        &ca,
        &[("HTTPS_PROXY", &dead), ("NO_PROXY", "localhost,127.0.0.1")],
    );
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert_eq!(v["source"]["proxy"], serde_json::Value::Null);
    // Without NO_PROXY the dead proxy is used and the update fails safely.
    let dir3 = work.join("db3");
    mkdir_private(&dir3);
    let (r, v) = update(&url(&s, "/b.json"), &dir3, &ca, &[("HTTPS_PROXY", &dead)]);
    assert_eq!(r.code, 2);
    assert!(
        ["proxy_failed", "connect_failed", "download_failed"]
            .contains(&v["detail"]["reason_code"].as_str().unwrap()),
        "{}",
        r.stdout
    );
    assert_eq!(store_bytes(&dir3), None);
}

/// NB02 (Phase 2-2-R1): a redirect to another host chooses its proxy again
/// for that host. Two names of the same loopback server: `localhost`
/// (exempted by NO_PROXY) and `127.0.0.1` (through the proxy).
#[test]
fn redirects_choose_the_proxy_again_for_each_host() {
    let work = tmpdir("upd-redir");
    let p = pki(&["127.0.0.1", "localhost"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let b = bundle(40);
    let port = Arc::new(AtomicUsize::new(0));
    let pp = port.clone();
    let s = https(
        &p,
        Arc::new(move |path| {
            let at = pp.load(Ordering::SeqCst);
            match path {
                "/to-ip" => format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{}/b.json\r\nContent-Length: 0\r\n\r\n",
                    at
                )
                .into_bytes(),
                "/to-name" => format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://localhost:{}/b.json\r\nContent-Length: 0\r\n\r\n",
                    at
                )
                .into_bytes(),
                "/relative" => b"HTTP/1.1 302 Found\r\nLocation: b.json\r\nContent-Length: 0\r\n\r\n".to_vec(),
                "/to-userinfo" => format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://u:p@127.0.0.1:{}/b.json\r\nContent-Length: 0\r\n\r\n",
                    at
                )
                .into_bytes(),
                "/b.json" => ok_body(&b),
                _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
            }
        }),
    );
    port.store(s.port as usize, Ordering::SeqCst);
    let px = proxy(true);
    let creds = format!(
        "http://{}:{}@127.0.0.1:{}",
        CANARY_USER, CANARY_PASS, px.port
    );
    let env = [("HTTPS_PROXY", creds.as_str()), ("NO_PROXY", "localhost")];
    // direct first (NO_PROXY), then 127.0.0.1: through the proxy. Formerly
    // the redirect target was reached directly, bypassing the proxy.
    let dir = work.join("db1");
    mkdir_private(&dir);
    let start = format!("https://localhost:{}/to-ip", s.port);
    let (r, v) = update(&start, &dir, &ca, &env);
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    assert_eq!(v["result"], "imported", "{}", r.stdout);
    let heads = px.log.lock().unwrap().clone();
    assert_eq!(heads.len(), 1, "{:?}", heads);
    assert!(heads[0].starts_with(&format!("CONNECT 127.0.0.1:{} ", s.port)));
    // through the proxy first, then localhost: directly. Formerly the
    // redirect target went through the proxy (which refuses it here).
    let dir = work.join("db2");
    mkdir_private(&dir);
    let start = format!("https://127.0.0.1:{}/to-name", s.port);
    let (r, _) = update(&start, &dir, &ca, &env);
    assert_eq!(r.code, 0, "{} {}", r.stdout, r.stderr);
    let heads = px.log.lock().unwrap().clone();
    assert_eq!(heads.len(), 2, "{:?}", heads);
    assert!(heads[1].starts_with(&format!("CONNECT 127.0.0.1:{} ", s.port)));
    // the server never sees the proxy's credentials or an authorization
    let srv = s.log.lock().unwrap().clone();
    assert!(srv.len() >= 4, "{:?}", srv);
    for h in &srv {
        let low = h.to_ascii_lowercase();
        assert!(!low.contains("authorization"), "{}", h);
        assert!(
            !h.contains(CANARY_USER) && !h.contains(CANARY_PASS),
            "{}",
            h
        );
    }
    // a relative Location and a Location with a user name are refused
    for (path, code) in [
        ("/relative", "too_many_redirects"),
        ("/to-userinfo", "too_many_redirects"),
    ] {
        let dir = work.join(format!("db-{}", &path[1..]));
        mkdir_private(&dir);
        let (r, v) = update(&url(&s, path), &dir, &ca, &[]);
        assert_eq!(r.code, 2, "{} {}", path, r.stdout);
        assert_eq!(v["detail"]["reason_code"], code, "{} {}", path, r.stdout);
        assert_eq!(store_bytes(&dir), None);
    }
}

#[test]
fn redirect_targets() {
    use nagiwrap::update::redirect_target as rt;
    let b = "https://db.example.invalid:8443/a/b.json?x=1";
    assert_eq!(
        rt(b, "/c.json").unwrap(),
        "https://db.example.invalid:8443/c.json"
    );
    assert_eq!(
        rt(b, "//cdn.example.invalid/c").unwrap(),
        "https://cdn.example.invalid/c"
    );
    assert_eq!(
        rt(b, "https://cdn.example.invalid/c").unwrap(),
        "https://cdn.example.invalid/c"
    );
    assert_eq!(
        rt(b, "http://cdn.example.invalid/c").unwrap_err().code,
        "not_https"
    );
    assert_eq!(
        rt(b, "ftp://cdn.example.invalid/c").unwrap_err().code,
        "not_https"
    );
    assert!(rt(b, "c.json").is_err());
    assert!(rt(b, "https://u:p@cdn.example.invalid/c").is_err());
    assert!(rt(b, "https:///c").is_err());
    assert!(rt(b, "/a b").is_err());
}

#[test]
fn nothing_connects_before_the_local_checks_pass() {
    let work = tmpdir("upd-local");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let b = bundle(1);
    let s = https(&p, Arc::new(move |_| ok_body(&b)));
    let u = url(&s, "/b.json");
    let d = dir.to_str().unwrap();
    // A CA file others can write (group-writable, as under umask 0002).
    let ca_gw = ca_file(&work, "ca-gw.pem", &p.ca_pem, 0o664);
    let (r, v) = update(&u, &dir, &ca_gw, &[]);
    assert_eq!(
        (r.code, v["detail"]["reason_code"].as_str()),
        (2, Some("ca_untrusted"))
    );
    // Not a certificate bundle.
    let ca_bad = ca_file(&work, "ca-bad.pem", "not a certificate\n", 0o644);
    let (r, v) = update(&u, &dir, &ca_bad, &[]);
    assert_eq!(
        (r.code, v["detail"]["reason_code"].as_str()),
        (2, Some("ca_invalid"))
    );
    // A symlink to the CA file is not followed (an ordinary user's path).
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let link = work.join("ca-link.pem");
    std::os::unix::fs::symlink(&ca, &link).unwrap();
    let (r, v) = update(&u, &dir, link.to_str().unwrap(), &[]);
    assert_eq!(r.code, 2, "{}", r.stdout);
    assert_eq!(v["detail"]["reason_code"], "ca_untrusted");
    // No URL, a non-https URL, a URL with credentials: usage errors.
    for args in [
        vec!["db", "update", "--db-dir", d],
        vec![
            "db",
            "update",
            "--url",
            "http://127.0.0.1/b.json",
            "--db-dir",
            d,
        ],
        vec![
            "db",
            "update",
            "--url",
            "https://u:p@127.0.0.1/b.json",
            "--db-dir",
            d,
        ],
    ] {
        let r = cli(&args, &anchors(true), &[]);
        assert_eq!(r.code, 64, "{:?}", args);
        assert!(r.stdout.is_empty());
    }
    let r = cli(&["db", "update", "--db-dir", d], &anchors(true), &[]);
    assert!(r.stderr.contains("既定の取得元がありません"));
    assert!(r.stderr.contains("db import"));
    // A build without a trust anchor never connects.
    let r = cli(
        &[
            "db",
            "update",
            "--url",
            &u,
            "--ca-file",
            &ca,
            "--db-dir",
            d,
            "--json",
        ],
        &TrustAnchors::default(),
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(
        (r.code, v["detail"]["reason_code"].as_str()),
        (2, Some("no_trust_anchor"))
    );
    // --url and --ca-file belong to db update only.
    for args in [
        vec!["db", "status", "--url", &u, "--db-dir", d],
        vec!["db", "import", "x", "--ca-file", &ca, "--db-dir", d],
        vec!["scan", "--url", &u],
    ] {
        assert_eq!(cli(&args, &anchors(true), &[]).code, 64, "{:?}", args);
    }
    assert_eq!(
        s.hits.load(Ordering::SeqCst),
        0,
        "a refused update connected"
    );
    assert_eq!(store_bytes(&dir), None);
}

#[test]
fn revocation_only_bundle_over_https() {
    let work = tmpdir("upd-rev");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let rv = rev_json(2, &[1], 0);
    let rb = dbsig::encode_revocation_bundle((rv.as_bytes(), &root().sign(rv.as_bytes())));
    let b = bundle(40);
    let s = https(
        &p,
        Arc::new(move |path| {
            if path == "/rev" {
                ok_body(&rb)
            } else {
                ok_body(&b)
            }
        }),
    );
    // The DB (signed with epoch 1), then the revocation of epoch 1.
    let (r, _) = update(&url(&s, "/db"), &dir, &ca, &[]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let (r, v) = update(&url(&s, "/rev"), &dir, &ca, &[]);
    assert_eq!(r.code, 2, "the DB in use is now revoked: {}", r.stdout);
    assert_eq!(v["result"], "imported");
    assert_eq!(v["detail"]["db_in_use_revoked"], true, "{}", r.stdout);
    // The revoked DB cannot come back through update either.
    let (r, v) = update(&url(&s, "/db"), &dir, &ca, &[]);
    assert_eq!(r.code, 2);
    assert_eq!(v["detail"]["reason_code"], "key_revoked", "{}", r.stdout);
}

#[test]
fn concurrent_update_is_refused_while_an_import_holds_the_lock() {
    let work = tmpdir("upd-lock");
    let dir = db_dir(&work);
    let p = pki(&["127.0.0.1"], false);
    let ca = ca_file(&work, "ca.pem", &p.ca_pem, 0o644);
    let b1 = bundle(50);
    let b2 = bundle(51);
    let s = https(
        &p,
        Arc::new(move |path| {
            if path == "/1" {
                ok_body(&b1)
            } else {
                ok_body(&b2)
            }
        }),
    );
    let (r, _) = update(&url(&s, "/1"), &dir, &ca, &[]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    let before = store_bytes(&dir);
    // Another import holds the lock.
    let lock = std::fs::File::open(dir.join("lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let (r, v) = update(&url(&s, "/2"), &dir, &ca, &[]);
    assert_ne!(r.code, 0);
    assert_eq!(v["detail"]["db_in_use_unchanged"], true, "{}", r.stdout);
    assert!(v["detail"]["reason"].as_str().unwrap().contains("another"));
    assert_eq!(store_bytes(&dir), before);
    drop(lock);
    let (r, v) = update(&url(&s, "/2"), &dir, &ca, &[]);
    assert_eq!((r.code, v["detail"]["serial"].as_u64()), (0, Some(51)));
}

#[test]
fn other_commands_never_connect_even_with_a_proxy_set() {
    let work = tmpdir("upd-quiet");
    let dir = db_dir(&work);
    let px = proxy(false);
    let pv = format!("http://127.0.0.1:{}", px.port);
    let env: &[(&str, &str)] = &[
        ("HTTPS_PROXY", &pv),
        ("HTTP_PROXY", &pv),
        ("ALL_PROXY", &pv),
    ];
    let f = work.join("b.json");
    std::fs::write(&f, bundle(60)).unwrap();
    let fs = f.to_str().unwrap();
    let d = dir.to_str().unwrap();
    for args in [
        vec!["db", "status", "--db-dir", d],
        vec!["db", "verify", fs, "--db-dir", d],
        vec!["db", "import", fs, "--db-dir", d],
        vec!["db", "status", "--db-dir", d, "--json"],
        vec!["--help"],
        vec!["--version"],
    ] {
        let _ = cli(&args, &anchors(true), env);
    }
    assert_eq!(px.hits.load(Ordering::SeqCst), 0);
}

// ------------------------------------------------ Phase 4-6: the fetch child

/// The executable started as the fetch child: `NAGIWRAP_TEST_BIN` when set
/// (the release binary of the same commit on a test VM), else this build's.
fn test_bin() -> String {
    std::env::var("NAGIWRAP_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_nagiwrap").into())
}

/// The UIDs of the running fetch children (`/proc/<pid>/cmdline` with the
/// hidden argument; root reads every process).
#[cfg(target_os = "linux")]
fn fetch_child_uids() -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let p = e.path();
        let Ok(cmd) = std::fs::read(p.join("cmdline")) else {
            continue;
        };
        if cmd
            .split(|b| *b == 0)
            .any(|a| a == nagiwrap::privsep::FETCH_ARG.as_bytes())
        {
            if let Ok(st) = std::fs::read_to_string(p.join("status")) {
                for k in [
                    "Uid:",
                    "Gid:",
                    "Groups:",
                    "CapEff:",
                    "CapPrm:",
                    "NoNewPrivs:",
                ] {
                    if let Some(l) = st.lines().find(|l| l.starts_with(k)) {
                        out.push(l.split_whitespace().collect::<Vec<_>>().join(" "));
                    }
                }
            }
        }
    }
    out
}

/// Phase 4-6 (O02): the fetch in the child process (the product binary
/// with the hidden argument): the body, a certificate failure, a too-large
/// answer, a proxy with credentials that never leave the pipe, and a
/// helper that cannot run. On Linux the child runs as the caller (an
/// ordinary user here); elsewhere it refuses and the fetch fails closed.
#[test]
fn fetch_runs_in_the_child_and_fails_closed() {
    let exe = &test_bin();
    let exe = exe.as_str();
    let p = pki(&["127.0.0.1"], false);
    let other = pki(&["127.0.0.1"], false);
    let body = bundle(7);
    let b2 = body.clone();
    let s = https(
        &p,
        Arc::new(move |path| match path {
            "/db" => ok_body(&b2),
            _ => ok_body(&"x".repeat(5000)),
        }),
    );
    let req = |u: &str, ca: &str, max: u64| {
        update::FetchRequest::new(
            u,
            ca.to_string(),
            &|_| None,
            Limits {
                max_bytes: max,
                ..Limits::default()
            },
        )
    };
    let r = update::fetch_in_child(exe, &req(&url(&s, "/db"), &p.ca_pem, dbsig::MAX_BUNDLE));
    if !cfg!(target_os = "linux") {
        assert_eq!(r.unwrap_err().code, update::ISOLATION_FAILED);
        return;
    }
    assert_eq!(r.unwrap(), body);
    let e = update::fetch_in_child(exe, &req(&url(&s, "/db"), &other.ca_pem, dbsig::MAX_BUNDLE))
        .unwrap_err();
    assert_eq!(e.code, "tls_failed");
    let e = update::fetch_in_child(exe, &req(&url(&s, "/big"), &p.ca_pem, 1000)).unwrap_err();
    assert_eq!(e.code, "too_large");
    // the proxy's credentials reach the proxy only (CONNECT), through the
    // child's stdin
    let px = proxy(true);
    let pv = format!(
        "http://{}:{}@127.0.0.1:{}",
        CANARY_USER, CANARY_PASS, px.port
    );
    let env = move |k: &str| (k == "HTTPS_PROXY").then(|| pv.clone());
    let r = update::fetch_in_child(
        exe,
        &update::FetchRequest::new(&url(&s, "/db"), p.ca_pem.clone(), &env, Limits::default()),
    );
    assert_eq!(r.unwrap(), body);
    assert!(px.hits.load(Ordering::SeqCst) >= 1);
    // a helper that is not the product (it answers nothing valid)
    let e =
        update::fetch_in_child("/bin/true", &req(&url(&s, "/db"), &p.ca_pem, 1000)).unwrap_err();
    assert_eq!(e.code, update::ISOLATION_FAILED);
    let e =
        update::fetch_in_child("/nonexistent", &req(&url(&s, "/db"), &p.ca_pem, 1000)).unwrap_err();
    assert_eq!(e.code, update::ISOLATION_FAILED);
}

/// Phase 4-6 (O02), as root on Linux: the fetch child has given up root
/// (uid and gid `UNPRIV_ID`, no groups, no capabilities, no_new_privs)
/// while it talks to the server; a child that cannot give up root (here:
/// the id is in use by another process) refuses and nothing is fetched as
/// root.
#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn root_fetch_child_drops_root() {
    use std::os::unix::process::CommandExt;
    assert!(rustix::process::geteuid().is_root(), "run as root");
    let exe = &test_bin();
    let exe = exe.as_str();
    let p = pki(&["127.0.0.1"], false);
    let body = bundle(9);
    let b2 = body.clone();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    let s = https(
        &p,
        Arc::new(move |_| {
            *s2.lock().unwrap() = fetch_child_uids();
            ok_body(&b2)
        }),
    );
    let req = update::FetchRequest::new(
        &url(&s, "/db"),
        p.ca_pem.clone(),
        &|_| None,
        Limits::default(),
    );
    assert_eq!(update::fetch_in_child(exe, &req).unwrap(), body);
    let seen = seen.lock().unwrap().clone();
    println!("NW46 fetch-child credentials: {:?}", seen);
    let id = nagiwrap::privsep::UNPRIV_ID;
    assert!(
        seen.contains(&format!("Uid: {id} {id} {id} {id}")),
        "{:?}",
        seen
    );
    assert!(
        seen.contains(&format!("Gid: {id} {id} {id} {id}")),
        "{:?}",
        seen
    );
    assert!(seen.contains(&"Groups:".to_string()), "{:?}", seen);
    assert!(
        seen.contains(&"CapEff: 0000000000000000".to_string()),
        "{:?}",
        seen
    );
    assert!(
        seen.contains(&"CapPrm: 0000000000000000".to_string()),
        "{:?}",
        seen
    );
    assert!(seen.contains(&"NoNewPrivs: 1".to_string()), "{:?}", seen);
    // a process that already uses the id: the child refuses (fail closed)
    let mut holder = std::process::Command::new("/bin/sleep")
        .arg("30")
        .uid(id)
        .gid(id)
        .spawn()
        .unwrap();
    let hits = s.hits.load(Ordering::SeqCst);
    let e = update::fetch_in_child(exe, &req).unwrap_err();
    let _ = holder.kill();
    let _ = holder.wait();
    println!("NW46 fetch-child with the id in use: {:?}", e.code);
    assert_eq!(e.code, update::ISOLATION_FAILED);
    assert_eq!(s.hits.load(Ordering::SeqCst), hits, "nothing was fetched");
}

/// Phase 4-6 (O02), as root on Linux, end to end through the CLI of the
/// acceptance binary (`NW46_ACC_BIN`, the product built with the TEST root
/// key) and the signed test bundles (`NW46_BUNDLES`) in a root area
/// (`NW46_AREA`): `db update` as root fetches in the child (its
/// credentials are recorded while it talks to the server), imports a
/// valid bundle, keeps the DB on a bad signature and on a rollback, and
/// never shows the proxy's password.
#[test]
#[ignore]
#[cfg(target_os = "linux")]
fn root_cli_db_update_through_the_child() {
    use std::os::unix::fs::PermissionsExt;
    assert!(rustix::process::geteuid().is_root(), "run as root");
    let bin = std::env::var("NW46_ACC_BIN").expect("NW46_ACC_BIN");
    let bundles = std::env::var("NW46_BUNDLES").expect("NW46_BUNDLES");
    let area = std::env::var("NW46_AREA").expect("NW46_AREA");
    let read = |n: &str| std::fs::read_to_string(format!("{}/{}", bundles, n)).unwrap();
    let (s1, s2, bad) = (
        read("s1.bundle"),
        read("s2.bundle"),
        read("tampered.bundle"),
    );
    let p = pki(&["127.0.0.1"], false);
    let ca = format!("{}/ca.pem", area);
    std::fs::write(&ca, &p.ca_pem).unwrap();
    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o644)).unwrap();
    let db = format!("{}/db", area);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2c = seen.clone();
    let s = https(
        &p,
        Arc::new(move |path| {
            s2c.lock().unwrap().push(fetch_child_uids());
            match path {
                "/s1" => ok_body(&s1),
                "/s2" => ok_body(&s2),
                _ => ok_body(&bad),
            }
        }),
    );
    let px = proxy(true);
    let pv = format!(
        "http://{}:{}@127.0.0.1:{}",
        CANARY_USER, CANARY_PASS, px.port
    );
    let run = |path: &str, with_proxy: bool| {
        let mut c = std::process::Command::new(&bin);
        c.args([
            "db",
            "update",
            "--url",
            &url(&s, path),
            "--ca-file",
            &ca,
            "--db-dir",
            &db,
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C");
        if with_proxy {
            c.env("HTTPS_PROXY", &pv);
        }
        let o = c.output().unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!text.contains(CANARY_PASS), "the proxy password is shown");
        let last = text
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("")
            .to_string();
        println!(
            "NW46 db-update path={} proxy={} rc={:?} last={:?}",
            path,
            with_proxy,
            o.status.code(),
            last.chars().take(160).collect::<String>()
        );
        o.status.code()
    };
    let snapshot = || {
        let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(&db)
            .map(|d| {
                d.flatten()
                    .map(|e| {
                        (
                            e.file_name().to_string_lossy().into_owned(),
                            std::fs::read(e.path()).unwrap_or_default(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    };
    assert_eq!(run("/s1", false), Some(0), "valid bundle");
    let after_s1 = snapshot();
    assert!(!after_s1.is_empty());
    assert_ne!(run("/tampered", false), Some(0), "bad signature");
    assert_eq!(snapshot(), after_s1, "the DB is kept on a bad signature");
    assert_eq!(run("/s2", true), Some(0), "newer bundle through the proxy");
    assert!(px.hits.load(Ordering::SeqCst) >= 1, "the proxy was used");
    let after_s2 = snapshot();
    assert_ne!(after_s2, after_s1);
    assert_ne!(run("/s1", false), Some(0), "rollback");
    assert_eq!(snapshot(), after_s2, "the DB is kept on a rollback");
    let id = nagiwrap::privsep::UNPRIV_ID;
    let seen = seen.lock().unwrap().clone();
    println!(
        "NW46 db-update fetch-child credentials per request: {:?}",
        seen
    );
    assert_eq!(seen.len(), 4);
    for c in &seen {
        assert!(c.contains(&format!("Uid: {id} {id} {id} {id}")), "{:?}", c);
        assert!(
            c.contains(&"CapEff: 0000000000000000".to_string()),
            "{:?}",
            c
        );
        assert!(c.contains(&"NoNewPrivs: 1".to_string()), "{:?}", c);
    }
}
