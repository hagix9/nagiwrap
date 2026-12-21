//! Publication-path verification after the switch (Phase 4-2, design
//! `docs/phase4/07` §3 step 9): what a client of this host actually gets
//! on ports 443 and 80, checked over the loopback interface only.
//!
//! - the only connections are to `127.0.0.1` (a fixed address, never a
//!   name, never another host); nothing else in the product connects to
//!   TCP except `db update` (tests/db_export.rs);
//! - HTTPS: the TLS handshake must present exactly the certificate of the
//!   generation in use (`current` of the TLS store: its leaf fingerprint)
//!   and complete with a valid signature (the ring provider's own
//!   verification; nothing about the certificate is trusted beyond that
//!   pin). Then, over HTTP/1.1 with the canonical server name as `Host`:
//!   `/` redirects to `/nagios/`, the login page answers 200, and a CGI
//!   without a session is sent to the login page (303) — never served;
//! - HTTP: `/` answers only with a redirect to `https://`.
//!
//! A refused connection, a timeout, a different certificate, a plain-text
//! answer on 443 or any other answer is a failure: the caller records the
//! apply as not verified. Nothing is retried in a loop.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);
const MAX_HEAD: usize = 16 * 1024;

/// The pinned-certificate verifier: the leaf must have exactly the SHA-256
/// fingerprint of the generation in use; signatures are verified with the
/// provider's algorithms.
#[derive(Debug)]
struct Pinned {
    fingerprint: String,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let got = crate::authproto::hex_encode(&sha2::Sha256::digest(end_entity.as_ref()));
        if got == self.fingerprint {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("not the certificate in use".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// One HTTP answer: status and `Location`.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub location: Option<String>,
    /// A `WWW-Authenticate` header came with the answer (Phase 4-2-R1).
    pub challenge: bool,
}

fn connect(port: u16) -> Result<TcpStream, String> {
    connect_on(port, false)
}

/// Connect to `port` of a loopback address: `127.0.0.1`, or `::1` when
/// `v6` (Phase 4-2-R1, P42-B03: a restored Apache may listen on IPv6
/// only). Both addresses are constants; nothing else is ever connected.
fn connect_on(port: u16, v6: bool) -> Result<TcpStream, String> {
    let addr = if v6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))
    };
    let s = TcpStream::connect_timeout(&addr, TIMEOUT)
        .map_err(|e| format!("connect to loopback port {port}: {}", e.kind()))?;
    s.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.kind().to_string())?;
    s.set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.kind().to_string())?;
    Ok(s)
}

fn request(path: &str, host: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: nagiwrap-apply-check\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Read the response head (status line and headers) only.
fn read_head(r: &mut dyn Read) -> Result<Answer, String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > MAX_HEAD {
            return Err("response head too large".into());
        }
        let n = r.read(&mut b).map_err(|e| format!("read: {}", e.kind()))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&b[..n]);
    }
    parse_head(&buf)
}

/// Parse `HTTP/1.1 NNN …` and the `Location` header.
pub fn parse_head(buf: &[u8]) -> Result<Answer, String> {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete response head")?;
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| "response head is not text")?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut parts = status_line.splitn(3, ' ');
    if parts.next() != Some("HTTP/1.1") {
        return Err("not an HTTP/1.1 response".into());
    }
    let status = parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or("no status code")?;
    let mut location = None;
    let mut challenge = false;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("location") {
                location = Some(v.trim().to_string());
            }
            if k.trim().eq_ignore_ascii_case("www-authenticate") {
                challenge = true;
            }
        }
    }
    Ok(Answer {
        status,
        location,
        challenge,
    })
}

/// The HTTP `Host` authority for a configured port: non-default ports must
/// be explicit because Nagiwrap's Host check (web/request.rs) enforces it.
fn host_header(host: &str, port: u16, default: u16) -> String {
    if port == default {
        host.to_string()
    } else if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// One HTTPS request over loopback with the pinned certificate.
fn https_get(port: u16, host: &str, path: &str, fingerprint: &str) -> Result<Answer, String> {
    // ring provider, as for db update and the web (no aws-lc-rs; the
    // deprecation is about post-quantum key exchange, which ring lacks)
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls configuration: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned {
            fingerprint: fingerprint.to_string(),
            algs,
        }))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| "server name is not usable for TLS".to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name)
        .map_err(|e| format!("tls connection: {e}"))?;
    let mut sock = connect(port)?;
    let mut tls = rustls::StreamOwned::new(conn, &mut sock);
    let host_header = host_header(host, port, 443);
    tls.write_all(&request(path, &host_header))
        .map_err(|e| format!("tls handshake or write: {e}"))?;
    read_head(&mut tls)
}

/// One plain HTTP request over loopback.
fn http_get(port: u16, host: &str, path: &str) -> Result<Answer, String> {
    let mut sock = connect(port)?;
    let host_header = host_header(host, port, 80);
    sock.write_all(&request(path, &host_header))
        .map_err(|e| format!("write: {}", e.kind()))?;
    read_head(&mut sock)
}

/// The publication checks (module comment). `host` is the canonical
/// server name, `fingerprint` the leaf fingerprint of the TLS generation
/// in use. Returns the list of what failed (empty: verified).
pub fn verify(host: &str, fingerprint: &str) -> Vec<String> {
    verify_ports(host, fingerprint, 443, Some(80))
}

/// `verify` for the explicitly configured listeners (coexistence uses a
/// selected HTTPS port and an optional HTTP redirect port).
pub fn verify_ports(
    host: &str,
    fingerprint: &str,
    https_port: u16,
    http_port: Option<u16>,
) -> Vec<String> {
    let mut failed = Vec::new();
    let mut expect =
        |what: &str, got: Result<Answer, String>, ok: &dyn Fn(&Answer) -> bool| match got {
            Ok(a) if ok(&a) => {}
            Ok(a) => failed.push(format!("{what}: unexpected answer {}", a.status)),
            Err(e) => failed.push(format!("{what}: {e}")),
        };
    expect(
        "https /",
        https_get(https_port, host, "/", fingerprint),
        &|a| a.status == 302 && a.location.as_deref() == Some("/nagios/"),
    );
    expect(
        "https login page",
        https_get(https_port, host, "/nagiwrap/login", fingerprint),
        &|a| a.status == 200,
    );
    expect(
        "https cgi without a session",
        https_get(https_port, host, "/nagios/cgi-bin/status.cgi", fingerprint),
        &|a| {
            a.status == 303
                && a.location
                    .as_deref()
                    .is_some_and(|l| l.starts_with("/nagiwrap/login"))
        },
    );
    if let Some(port) = http_port {
        expect("http /", http_get(port, host, "/"), &|a| {
            matches!(a.status, 301 | 302 | 307 | 308)
                && a.location
                    .as_deref()
                    .is_some_and(|l| l.starts_with("https://"))
        });
    }
    failed
}

// ------------------------------------------------- Phase 4-2-R1 (P42-B03)

/// The recording verifier of [`auth_probe`]: any leaf is accepted (the
/// probe sends no credential and reads only the status line and headers)
/// and its fingerprint is kept, so the same certificate can be required
/// when the probe is repeated after a restoration. Signatures are still
/// verified.
#[derive(Debug)]
struct Recording {
    seen: std::sync::Mutex<Option<String>>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for Recording {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest as _;
        let fp = crate::authproto::hex_encode(&sha2::Sha256::digest(end_entity.as_ref()));
        if let Ok(mut g) = self.seen.lock() {
            *g = Some(fp);
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// The path whose unauthenticated answer is the authentication boundary
/// of the Nagios web interface.
pub const AUTH_PATH: &str = "/nagios/cgi-bin/status.cgi";

/// The unauthenticated answer of the Nagios CGI on `port` of the loopback
/// address (`::1` when `v6`), over TLS when `tls`, with `Host: localhost`
/// (Phase 4-2-R1, P42-B03): `status NNN`, ` challenge` when a
/// `WWW-Authenticate` header came with it, and ` cert <sha256>` over TLS
/// — or `error <class>`. Used before the introduction (recorded in the
/// baseline) and after a restoration (must be identical). No credential
/// is ever sent; only the status line and headers are read.
pub fn auth_probe(port: u16, tls: bool, v6: bool) -> String {
    probe_path(port, tls, v6, AUTH_PATH)
}

/// Phase 1 coexistence: the old Apache Nagios publication must be denied on
/// both the static UI path and the CGI path before apply records success.
pub fn legacy_route_disabled(port: u16, tls: bool, v6: bool) -> Result<(), String> {
    for path in ["/nagios/", AUTH_PATH] {
        let r = probe_path(port, tls, v6, path);
        if !(r.starts_with("status 404") || r.starts_with("status 403")) {
            return Err(format!(
                "{path} on port {port}: expected 404/403, got {}",
                r.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
            ));
        }
    }
    Ok(())
}

fn probe_path(port: u16, tls: bool, v6: bool, path: &str) -> String {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: nagiwrap-restore-check\r\nConnection: close\r\n\r\n"
    );
    let Ok(mut sock) = connect_on(port, v6) else {
        return "error connect".into();
    };
    let render = |a: Answer, cert: Option<String>| {
        let mut r = format!("status {}", a.status);
        if a.challenge {
            r += " challenge";
        }
        if let Some(c) = cert {
            r += &format!(" cert {c}");
        }
        r
    };
    if !tls {
        if sock.write_all(req.as_bytes()).is_err() {
            return "error write".into();
        }
        return match read_head(&mut sock) {
            Ok(a) => render(a, None),
            Err(_) => "error read".into(),
        };
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let rec = Arc::new(Recording {
        seen: std::sync::Mutex::new(None),
        algs,
    });
    let Ok(builder) =
        rustls::ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()
    else {
        return "error tls".into();
    };
    let cfg = builder
        .dangerous()
        .with_custom_certificate_verifier(rec.clone())
        .with_no_client_auth();
    let Ok(name) = rustls::pki_types::ServerName::try_from("localhost".to_string()) else {
        return "error tls".into();
    };
    let Ok(conn) = rustls::ClientConnection::new(Arc::new(cfg), name) else {
        return "error tls".into();
    };
    let mut s = rustls::StreamOwned::new(conn, &mut sock);
    if s.write_all(req.as_bytes()).is_err() {
        return "error tls".into();
    }
    let head = read_head(&mut s);
    let cert = rec.seen.lock().ok().and_then(|g| g.clone());
    match head {
        Ok(a) => render(a, cert),
        Err(_) => "error read".into(),
    }
}

// ------------------------------------------------- the CGI execution check
//
// Phase 4-2-EL7-R1 (P42-EL7-B04): a login page and the redirects show the
// web is published, not that a CGI page can be served. Apply's completion
// (and `status`) also asks the view helper itself, on its own socket, to run
// status.cgi once: the same path the web uses (a new view instance, its
// isolation, the verified CGI, Nagios's configuration and status data),
// read-only, with no password, no session and no change of Nagios's state.
// The answer is only judged (never shown or kept).

/// The user name the check runs status.cgi as: no account of this name is
/// needed (the CGI then shows no host, which is enough to prove it ran).
pub const VIEW_CHECK_USER: &str = "nagiwrap-apply-check";
const VIEW_CHECK_ID: u64 = 1;
const VIEW_CHECK_WALL: Duration = Duration::from_secs(40);
const VIEW_CHECK_MAX: usize = 8 * 1024 * 1024;

/// Run status.cgi once through the view socket `path` and judge the answer.
pub fn view_probe(path: &str) -> Result<(), String> {
    use std::os::unix::net::UnixStream;
    let mut s = UnixStream::connect(path)
        .map_err(|e| format!("the view helper cannot be reached: {}", e.kind()))?;
    s.set_write_timeout(Some(TIMEOUT))
        .map_err(|e| e.kind().to_string())?;
    let req = crate::cgi::Request {
        id: VIEW_CHECK_ID,
        cgi: 0,
        head: false,
        user: VIEW_CHECK_USER.into(),
        query: String::new(),
    };
    s.write_all(crate::cgi::encode_request(&req).as_bytes())
        .map_err(|e| format!("the view helper cannot be reached: {}", e.kind()))?;
    let start = std::time::Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    loop {
        if let Some(r) = judge_view_answer(&buf, VIEW_CHECK_ID) {
            return r;
        }
        let left = VIEW_CHECK_WALL
            .checked_sub(start.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or("the view helper did not answer in time")?;
        s.set_read_timeout(Some(left))
            .map_err(|e| e.kind().to_string())?;
        match s.read(&mut chunk) {
            Ok(0) => {
                return Err(
                    "the view helper closed the connection without an answer (it could not start or run the CGI)"
                        .into(),
                )
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("the view helper did not answer: {}", e.kind())),
        }
        if buf.len() > VIEW_CHECK_MAX {
            return Err("the view helper's answer is too large".into());
        }
    }
}

/// Judge a (possibly partial) framed view answer: `None` while incomplete.
/// Passes only for a complete 200 `text/html` answer to the request `id`
/// whose page is status.cgi's own ("Current Network Status") without one
/// of the CGI's error pages (it could not read its configuration or the
/// status data).
pub fn judge_view_answer(buf: &[u8], id: u64) -> Option<Result<(), String>> {
    let bad = |w: &str| Some(Err(format!("status.cgi through the view helper: {w}")));
    let line_end = |from: usize| {
        buf[from..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|i| from + i)
    };
    let first_end = line_end(0)?;
    let first = std::str::from_utf8(&buf[..first_end]).ok();
    let Some(first) = first else {
        return bad("a malformed answer");
    };
    let f: Vec<&str> = first.split(' ').collect();
    if let ["X", _, code] = f.as_slice() {
        return bad(&format!(
            "refused ({})",
            code.chars().take(40).collect::<String>()
        ));
    }
    let ["R", rid, status, n] = f.as_slice() else {
        return bad("a malformed answer");
    };
    if rid.parse::<u64>().ok() != Some(id) {
        return bad("an answer to another request");
    }
    let (Ok(status), Ok(n)) = (status.parse::<u16>(), n.parse::<usize>()) else {
        return bad("a malformed answer");
    };
    if n > crate::cgi::MAX_HEADERS {
        return bad("a malformed answer");
    }
    let mut pos = first_end + 1;
    let mut html = false;
    for _ in 0..n {
        let e = line_end(pos)?;
        let h = String::from_utf8_lossy(&buf[pos..e]).to_ascii_lowercase();
        if let Some(v) = h.strip_prefix("content-type:") {
            html = v.trim().starts_with("text/html");
        }
        pos = e + 1;
    }
    let e = line_end(pos)?;
    let Some(len) = std::str::from_utf8(&buf[pos..e])
        .ok()
        .and_then(|l| l.strip_prefix("B "))
        .and_then(|l| l.parse::<usize>().ok())
    else {
        return bad("a malformed answer");
    };
    pos = e + 1;
    // the length is the helper's word: bounded by the probe's own limit and
    // added without overflow, so a huge or hostile value is refused, never
    // a panic or a wait for bytes that cannot come
    let Some(body_end) = pos.checked_add(len).filter(|_| len <= VIEW_CHECK_MAX) else {
        return bad("an oversized answer");
    };
    if buf.len() < body_end {
        return None;
    }
    let body = &buf[pos..body_end];
    pos = body_end;
    let e = line_end(pos)?;
    if &buf[pos..e] != format!("E {id}").as_bytes() {
        return bad("a malformed answer");
    }
    if status != 200 || !html {
        return bad(&format!("status {status}"));
    }
    let text = String::from_utf8_lossy(body);
    if !text.contains("Current Network Status") {
        return bad("not the status page");
    }
    if text.contains("Whoops!")
        || text.contains("Could not read")
        || text.contains("Could not open")
    {
        return bad("the CGI could not read Nagios's configuration or status data");
    }
    Some(Ok(()))
}

#[cfg(test)]
mod view_check_tests {
    use super::*;

    fn ans(id: u64, status: u16, ct: &str, body: &str) -> Vec<u8> {
        crate::cgi::encode_answer(&crate::cgi::Answer {
            id,
            status,
            headers: vec![crate::cgi::Header {
                name: "Content-Type".into(),
                value: ct.into(),
            }],
            body: body.as_bytes().to_vec(),
        })
    }

    #[test]
    fn only_a_served_status_page_passes() {
        let ok = "<html><div class='infoBoxTitle'>Current Network Status</div></html>";
        let a = ans(1, 200, "text/html; charset=utf-8", ok);
        assert_eq!(judge_view_answer(&a, 1), Some(Ok(())));
        // incomplete at every cut: no verdict yet
        for i in 0..a.len() {
            assert_eq!(judge_view_answer(&a[..i], 1), None, "cut {i}");
        }
        let fails = |b: Vec<u8>| assert!(matches!(judge_view_answer(&b, 1), Some(Err(_))));
        fails(b"X 1 cgi_exit_status\n".to_vec());
        fails(ans(2, 200, "text/html", ok));
        fails(ans(1, 500, "text/html", ok));
        fails(ans(1, 200, "text/plain", ok));
        fails(ans(1, 200, "text/html", "<html>Login</html>"));
        fails(ans(
            1,
            200,
            "text/html",
            "Current Network Status Error: Could not read host and service status information!",
        ));
        fails(ans(
            1,
            200,
            "text/html",
            "Current Network Status <h1>Whoops!</h1>",
        ));
        let mut t = ans(1, 200, "text/html", ok);
        let l = t.len();
        t[l - 2] = b'9';
        fails(t);
        fails(b"garbage\n".to_vec());
    }

    #[test]
    fn a_hostile_body_length_is_refused_without_panic() {
        let head = |b: &str| format!("R 1 200 1\nContent-Type: text/html\nB {b}\n").into_bytes();
        let fails = |b: Vec<u8>| assert!(matches!(judge_view_answer(&b, 1), Some(Err(_))));
        // usize::MAX would overflow pos + len
        fails(head(&usize::MAX.to_string()));
        fails(head(&(usize::MAX - 3).to_string()));
        // past the probe's limit
        fails(head(&(VIEW_CHECK_MAX + 1).to_string()));
        // not a number, negative, beyond usize
        fails(head("-1"));
        fails(head("1x"));
        fails(head("184467440737095516160"));
        // at the limit and shorter: still incomplete, no verdict
        assert_eq!(
            judge_view_answer(&head(&VIEW_CHECK_MAX.to_string()), 1),
            None
        );
        assert_eq!(judge_view_answer(&head("5"), 1), None);
        // a body of the right length but a wrong end marker
        let mut b = head("3");
        b.extend_from_slice(b"abcE 2\n");
        fails(b);
    }
}
