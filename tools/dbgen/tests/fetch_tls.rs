//! Phase 4-8 (Owner decision O-04): dbgen uses the OS trusted CA bundle,
//! not webpki-roots. These tests use only synthetic loopback TLS servers and
//! synthetic test certificates; no external network.
use nagiwrap::update;
use nagiwrap_dbgen::fetch::Fetcher;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

struct Pki {
    ca_pem: String,
    leaf_der: Vec<u8>,
    key_der: Vec<u8>,
}

fn pki(names: &[&str], expired: bool) -> Pki {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut cp = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    cp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    cp.distinguished_name.push(
        rcgen::DnType::CommonName,
        "dbgen test CA (not trusted anywhere)",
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

struct Server {
    port: u16,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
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

fn https(p: &Pki) -> Server {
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
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let s = stop.clone();
    let join = std::thread::spawn(move || {
        for c in l.incoming() {
            if s.load(Ordering::SeqCst) {
                break;
            }
            let Ok(c) = c else { continue };
            let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                let Ok(conn) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(conn, c);
                let Some(head) = read_head(&mut tls) else {
                    return;
                };
                if !head.starts_with("GET /ok ") {
                    return;
                }
                let body = b"{\"ok\":true}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(resp.as_bytes());
                let _ = tls.write_all(body);
                let _ = tls.flush();
                tls.conn.send_close_notify();
                let _ = tls.flush();
            });
        }
    });
    Server {
        port,
        stop,
        join: Some(join),
    }
}

fn url(s: &Server) -> String {
    format!("https://127.0.0.1:{}/ok", s.port)
}

fn fetcher(ca_pem: &str) -> Fetcher {
    let roots = update::parse_roots(ca_pem, "synthetic test CA").unwrap();
    Fetcher::with_roots("nagiwrap-dbgen-test/0.1", roots)
}

#[test]
fn os_ca_bundle_is_loaded_without_webpki_roots() {
    // The OS bundle is present on the supported development and build
    // environments. This checks that `new` does not need webpki-roots; a
    // host without a trusted bundle must return an error (fail closed).
    match Fetcher::new("nagiwrap-dbgen-test/0.1") {
        Ok(_) => {}
        Err(e) => assert!(
            e.contains("unavailable") || e.contains("untrusted") || e.contains("invalid"),
            "{e}"
        ),
    }
}

#[test]
fn trusted_valid_certificate_is_accepted() {
    let p = pki(&["127.0.0.1"], false);
    let s = https(&p);
    let f = fetcher(&p.ca_pem);
    assert_eq!(f.get(&url(&s), 1024).unwrap(), b"{\"ok\":true}");
}

#[test]
fn untrusted_ca_is_refused() {
    let good = pki(&["127.0.0.1"], false);
    let other = pki(&["127.0.0.1"], false);
    let s = https(&other);
    let f = fetcher(&good.ca_pem);
    let e = f.get(&url(&s), 1024).unwrap_err();
    assert!(!e.is_empty(), "failure must be reported");
}

#[test]
fn expired_certificate_is_refused() {
    let p = pki(&["127.0.0.1"], true);
    let s = https(&p);
    let f = fetcher(&p.ca_pem);
    let e = f.get(&url(&s), 1024).unwrap_err();
    assert!(!e.is_empty(), "failure must be reported");
}

#[test]
fn wrong_host_name_is_refused() {
    let p = pki(&["other-host.invalid"], false);
    let s = https(&p);
    let f = fetcher(&p.ca_pem);
    let e = f.get(&url(&s), 1024).unwrap_err();
    assert!(!e.is_empty(), "failure must be reported");
}

#[test]
fn empty_roots_and_invalid_ca_pem_fail_closed() {
    let p = pki(&["127.0.0.1"], false);
    let s = https(&p);
    let none = Fetcher::with_roots("nagiwrap-dbgen-test/0.1", Vec::new());
    let e = none.get(&url(&s), 1024).unwrap_err();
    assert!(!e.is_empty(), "failure must be reported");
    assert!(update::parse_roots("not a certificate", "synthetic").is_err());
    assert!(update::parse_roots("", "synthetic").is_err());
}

#[test]
fn plain_http_is_refused() {
    let p = pki(&["127.0.0.1"], false);
    let f = fetcher(&p.ca_pem);
    let e = f.get("http://127.0.0.1:1/ok", 1024).unwrap_err();
    assert!(e.contains("not an https URL"), "{e}");
}
