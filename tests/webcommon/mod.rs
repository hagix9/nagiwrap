//! Helpers of the Phase 3-2 web tests: private temporary directories,
//! test certificates (synthetic, made here), a TLS client that records the
//! server certificate, and a raw HTTP/1.1 client. Loopback only.
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const NAME: &str = "nagios.example.test";

/// A fresh private directory (0700) under the target's test tmp dir.
pub fn dir(tag: &str) -> String {
    let d = format!(
        "{}/nagiwrap-web/{}-{}",
        env!("CARGO_TARGET_TMPDIR"),
        tag,
        std::process::id()
    );
    if Path::new(&d).exists() {
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        std::fs::remove_dir_all(&d).unwrap();
    }
    std::fs::create_dir_all(&d).unwrap();
    let parent = Path::new(&d).parent().unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

pub fn mkdir(p: &str, mode: u32) {
    std::fs::create_dir(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub fn write(p: &str, data: &[u8], mode: u32) {
    let _ = std::fs::remove_file(p);
    std::fs::write(p, data).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A certificate and key for `names` (PEM). `validity`: (from, to) as
/// (y, m, d) dates, or None for the rcgen default.
/// A calendar date (year, month, day).
pub type Date = (i32, u8, u8);

pub fn cert(names: &[&str], validity: Option<(Date, Date)>) -> (String, String) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p =
        rcgen::CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap();
    if let Some(((a, b, c), (d, e, f))) = validity {
        p.not_before = rcgen::date_time_ymd(a, b, c);
        p.not_after = rcgen::date_time_ymd(d, e, f);
    } else {
        p.not_before = rcgen::date_time_ymd(2025, 1, 1);
        p.not_after = rcgen::date_time_ymd(2035, 1, 1);
    }
    let c = p.self_signed(&key).unwrap();
    (c.pem(), key.serialize_pem())
}

/// A configuration text for tests.
pub fn config(d: &str, https_port: u16, extra: &str) -> String {
    format!(
        "server_names = {}, 127.0.0.1\nhttps_port = {}\nhttp_port = 18080\ntls_dir = {}/tls\nstatus_dir = {}/status\ntest_mode = true\ntest_listen_https = 127.0.0.1:0\n{}",
        NAME, https_port, d, d, extra
    )
}

#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A test TLS client configuration that accepts any certificate (the test
/// compares fingerprints itself).
pub fn client(
    versions: &[&'static rustls::SupportedProtocolVersion],
    alpn: &[&[u8]],
) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let p = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCert(p)))
        .with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(c)
}

pub fn default_client() -> Arc<rustls::ClientConfig> {
    client(
        &[&rustls::version::TLS13, &rustls::version::TLS12],
        &[b"http/1.1"],
    )
}

fn read_all(r: &mut dyn Read) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
        if out.len() > 64 * 1024 * 1024 {
            break;
        }
    }
    out
}

/// Send raw bytes over TLS and read until the server closes. Returns the
/// response text and the SHA-256 of the server's leaf certificate.
pub fn https_raw(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    raw: &[u8],
) -> Result<(String, String), String> {
    let s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, s);
    tls.write_all(raw).map_err(|e| e.to_string())?;
    let _ = tls.flush();
    let fp = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| {
            use sha2::Digest;
            sha2::Sha256::digest(c.as_ref())
                .iter()
                .map(|b| format!("{:02x}", b))
                .collect::<String>()
        })
        .unwrap_or_default();
    let body = read_all(&mut tls);
    Ok((String::from_utf8_lossy(&body).into_owned(), fp))
}

pub fn get_req(path: &str, port: u16) -> Vec<u8> {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        path, NAME, port
    )
    .into_bytes()
}

/// GET over HTTPS with Connection: close.
pub fn https_get(addr: SocketAddr, path: &str) -> String {
    https_raw(addr, default_client(), &get_req(path, addr.port()))
        .unwrap()
        .0
}

/// Send raw bytes over plain TCP and read until the server closes.
pub fn http_raw(addr: SocketAddr, raw: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let _ = s.write_all(raw);
    String::from_utf8_lossy(&read_all(&mut s)).into_owned()
}

pub fn status_of(resp: &str) -> u16 {
    resp.split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

pub fn header<'a>(resp: &'a str, name: &str) -> Option<&'a str> {
    let head = resp.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

pub fn body(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("")
}
