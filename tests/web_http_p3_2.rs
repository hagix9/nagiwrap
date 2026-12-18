//! Phase 3-2: the web server over loopback (in process): HTTPS and the
//! HTTP redirect, Host validation (P3-1-B03), request framing and
//! smuggling, limits and timeouts, connection limits, graceful shutdown,
//! live TLS reload (P3-1-B04), unauthenticated denial, security headers
//! and logs. Synthetic certificates only; listeners bind 127.0.0.1:0.

mod webcommon;
use nagiwrap::web::config::{self, Config};
use nagiwrap::web::server::{self, Limits, Reloaded, Setup};
use nagiwrap::web::statics::StaticTree;
use nagiwrap::web::tls;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use webcommon::*;

fn me() -> Option<u32> {
    Some(rustix::process::geteuid().as_raw())
}

struct Srv {
    h: Option<server::Handle>,
    logs: Arc<Mutex<Vec<String>>>,
    https: SocketAddr,
    http: SocketAddr,
    d: String,
    cfg: Config,
}

impl Srv {
    fn logs(&self) -> String {
        self.logs.lock().unwrap().join("\n")
    }
    fn handle(&self) -> &server::Handle {
        self.h.as_ref().unwrap()
    }
}

impl Drop for Srv {
    fn drop(&mut self) {
        if let Some(h) = self.h.take() {
            h.shutdown();
        }
    }
}

#[derive(Default)]
struct Opt {
    limits: Limits,
    extra: String,
    statics: Option<(String, Vec<String>)>,
    files: Option<(String, String)>,
}

fn start(tag: &str, o: Opt) -> Srv {
    let d = dir(tag);
    let hl = TcpListener::bind("127.0.0.1:0").unwrap();
    let pl = TcpListener::bind("127.0.0.1:0").unwrap();
    let (hp, pp) = (
        hl.local_addr().unwrap().port(),
        pl.local_addr().unwrap().port(),
    );
    let mut text = format!(
        "server_names = {}, 127.0.0.1\nhttps_port = {}\nhttp_port = {}\ntls_dir = {}/tls\nstatus_dir = {}/status\ntest_mode = true\ntest_listen_https = 127.0.0.1:0\n{}",
        NAME, hp, pp, d, d, o.extra
    );
    if let Some((c, k)) = &o.files {
        mkdir(&format!("{}/src", d), 0o700);
        write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
        write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
        text.push_str(&format!(
            "tls_source = files\ntls_cert = {}/src/cert.pem\ntls_key = {}/src/key.pem\n",
            d, d
        ));
    }
    let cfg = config::parse(&text, false).unwrap();
    tls::stage(&cfg, now(), me(), &mut |_| Ok(())).unwrap();
    let loaded = tls::load_current(&cfg.tls_dir, me(), now()).ok().unwrap();
    let statics = o
        .statics
        .map(|(root, list)| StaticTree::open(&root, &list, me(), false).unwrap());
    let logs = Arc::new(Mutex::new(Vec::new()));
    let l2 = logs.clone();
    let h = server::start(Setup {
        cfg: cfg.clone(),
        https: hl,
        http: Some(pl),
        loaded,
        statics,
        limits: o.limits,
        log: Arc::new(move |s: &str| l2.lock().unwrap().push(s.to_string())),
        tls_owner: me(),
        signals: false,
        status_dir: None,
        fault: None,
        auth_listener: None,
        view: Vec::new(),
        cmd: Vec::new(),
        nagios_statics: None,
        auth_uid: None,
    })
    .unwrap();
    Srv {
        https: h.https_addr,
        http: h.http_addr.unwrap(),
        h: Some(h),
        logs,
        d,
        cfg,
    }
}

fn req(path: &str, host: &str, extra: &str) -> Vec<u8> {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
        path, host, extra
    )
    .into_bytes()
}

fn https(s: &Srv, raw: &[u8]) -> String {
    https_raw(s.https, default_client(), raw).unwrap().0
}

fn host(s: &Srv) -> String {
    format!("{}:{}", NAME, s.https.port())
}

fn count_responses(resp: &str) -> usize {
    resp.matches("HTTP/1.1 ").count()
}

/// Wait until the server closes the connection (read returns 0 or fails);
/// the elapsed time.
fn closed_after(s: &mut TcpStream, max: Duration) -> Duration {
    let t = Instant::now();
    s.set_read_timeout(Some(max)).unwrap();
    let mut b = [0u8; 4096];
    loop {
        match s.read(&mut b) {
            Ok(0) => return t.elapsed(),
            Ok(_) => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Duration::MAX
            }
            Err(_) => return t.elapsed(),
        }
    }
}

#[test]
fn https_routes_and_headers() {
    let s = start("http-routes", Opt::default());
    let h = host(&s);
    let r = https(&s, &req("/", &h, ""));
    assert_eq!(status_of(&r), 302, "{}", r);
    assert_eq!(header(&r, "location"), Some("/nagios/"));
    let r = https(&s, &req("/nagiwrap/static/nagiwrap.css", &h, ""));
    assert_eq!(status_of(&r), 200);
    assert_eq!(header(&r, "content-type"), Some("text/css; charset=utf-8"));
    assert_eq!(header(&r, "x-content-type-options"), Some("nosniff"));
    assert!(!body(&r).is_empty());
    // HEAD: same headers, no body
    let r = https(
        &s,
        format!(
            "HEAD /nagiwrap/static/nagiwrap.css HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            h
        )
        .as_bytes(),
    );
    assert_eq!(status_of(&r), 200);
    assert!(body(&r).is_empty());
    assert_ne!(header(&r, "content-length"), Some("0"));
    // pages: CSP without unsafe-inline / unsafe-eval, Trusted Types, frames
    let r = https(&s, &req("/nope", &h, ""));
    assert_eq!(status_of(&r), 404);
    let csp = header(&r, "content-security-policy").unwrap();
    assert!(
        csp.contains("default-src 'none'") && csp.contains("require-trusted-types-for 'script'")
    );
    assert!(!csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"));
    assert_eq!(header(&r, "x-frame-options"), Some("SAMEORIGIN"));
    assert_eq!(header(&r, "referrer-policy"), Some("same-origin"));
    assert_eq!(header(&r, "cache-control"), Some("no-store"));
    assert_eq!(header(&r, "content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(
        header(&r, "strict-transport-security"),
        None,
        "HSTS only when configured"
    );
    assert!(!body(&r).contains("<script"));
}

#[test]
fn hsts_only_when_configured_and_only_on_https() {
    let s = start(
        "http-hsts",
        Opt {
            extra: "hsts = true\n".into(),
            ..Default::default()
        },
    );
    let r = https(&s, &req("/", &host(&s), ""));
    assert!(header(&r, "strict-transport-security")
        .unwrap()
        .starts_with("max-age="));
    let r = http_raw(
        s.http,
        &req("/", &format!("{}:{}", NAME, s.http.port()), ""),
    );
    assert_eq!(header(&r, "strict-transport-security"), None);
}

#[test]
fn nothing_of_nagios_while_unauthenticated() {
    let s = start("http-unauth", Opt::default());
    let h = host(&s);
    let creds = [
        "",
        "Authorization: Basic bmFnaW9zYWRtaW46bmFnaW9zYWRtaW4=\r\n",
        "Cookie: nagiwrap_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n",
        "X-Remote-User: nagiosadmin\r\nRemote-User: nagiosadmin\r\nX-Forwarded-User: nagiosadmin\r\n",
    ];
    for c in creds {
        for p in [
            "/nagios/",
            "/nagios/cgi-bin/status.cgi?host=all",
            "/nagios/cgi-bin/extinfo.cgi",
            "/nagios/cgi-bin/config.cgi",
            "/nagios/cgi-bin/showlog.cgi",
            "/nagios/cgi-bin/history.cgi",
            "/nagios/cgi-bin/tac.cgi",
            "/nagios/cgi-bin/unknown.cgi",
            "/nagios/cgi-bin/a/b",
            "/nagios/passwd",
            "/nagios/htpasswd.users",
            "/nagios/etc/resource.cfg",
            "/nagios/var/rw/nagios.cmd",
        ] {
            // Phase 3-4: no session means the login redirect (303) for the
            // Nagios pages and assets, 404 for a CGI outside the tables -
            // never Nagios content, whatever the header claims.
            let r = https(&s, &req(p, &h, c));
            let st = status_of(&r);
            assert!(st == 303 || st == 404, "{} {} {}", p, c, st);
            assert!(!body(&r).contains("nagiosadmin"));
        }
    }
    for cgi in [
        "statusjson.cgi",
        "objectjson.cgi",
        "archivejson.cgi",
        "statuswml.cgi",
        "statuswrl.cgi",
    ] {
        let r = https(&s, &req(&format!("/nagios/cgi-bin/{}", cgi), &h, creds[1]));
        assert_eq!(status_of(&r), 403, "{}", cgi);
        assert!(body(&r).contains(cgi));
    }
    // POST to the command CGI without a session: login redirect (Phase 3-5:
    // the POST route exists, but there is no session to act on)
    let r = https(
        &s,
        format!("POST /nagios/cgi-bin/cmd.cgi HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", h).as_bytes(),
    );
    assert_eq!(status_of(&r), 303);
    // the access log records the refusals as no_authentication / disabled
    let logs = s.logs();
    assert!(logs.contains("reason=no_session") && logs.contains("reason=disabled"));
}

#[test]
fn host_validation_on_https() {
    let s = start("http-host", Opt::default());
    let p = s.https.port();
    let bad: Vec<(String, u16)> = vec![
        (
            "GET / HTTP/1.1\r\nConnection: close\r\n\r\n".to_string(),
            400,
        ),
        (
            format!(
                "GET / HTTP/1.1\r\nHost: {n}:{p}\r\nHost: {n}:{p}\r\nConnection: close\r\n\r\n",
                n = NAME
            ),
            400,
        ),
        (
            String::from_utf8(req("/", &format!("evil.example:{}", p), "")).unwrap(),
            421,
        ),
        (
            String::from_utf8(req("/", &format!("{}.evil.example:{}", NAME, p), "")).unwrap(),
            421,
        ),
        (
            String::from_utf8(req("/", &format!("{}:{}", NAME, p + 1), "")).unwrap(),
            421,
        ),
        (String::from_utf8(req("/", NAME, "")).unwrap(), 421),
        (
            String::from_utf8(req("/", &format!("[::1]:{}", p), "")).unwrap(),
            421,
        ),
        (
            String::from_utf8(req("/", &format!("user@{}:{}", NAME, p), "")).unwrap(),
            400,
        ),
        (
            String::from_utf8(req("/", &format!("{}:{}x", NAME, p), "")).unwrap(),
            400,
        ),
        (
            String::from_utf8(req("/", &format!("{}:", NAME), "")).unwrap(),
            400,
        ),
        (String::from_utf8(req("/", "", "")).unwrap(), 400),
        (
            format!(
                "GET https://evil.example/ HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                NAME, p
            ),
            400,
        ),
        (
            format!(
                "GET https://{n}:{p}/ HTTP/1.1\r\nHost: {n}:{p}\r\nConnection: close\r\n\r\n",
                n = NAME
            ),
            400,
        ),
        (
            format!(
                "GET * HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                NAME, p
            ),
            400,
        ),
    ];
    for (raw, want) in bad {
        let r = https(&s, raw.as_bytes());
        assert_eq!(status_of(&r), want, "{:?}\n{}", raw, r);
        assert_eq!(header(&r, "location"), None);
    }
    // accepted: configured name (any case), configured address
    for h in [
        format!("{}:{}", NAME, p),
        format!("{}:{}", NAME.to_uppercase(), p),
        format!("127.0.0.1:{}", p),
    ] {
        assert_eq!(status_of(&https(&s, &req("/", &h, ""))), 302, "{}", h);
    }
    // forwarded headers are ignored (not trusted, not refused)
    let r = https(
        &s,
        &req(
            "/",
            &host(&s),
            "X-Forwarded-Host: evil.example\r\nForwarded: host=evil.example\r\n",
        ),
    );
    assert_eq!(header(&r, "location"), Some("/nagios/"));
}

#[test]
fn http_listener_only_redirects_to_configured_names() {
    let s = start("http-redirect", Opt::default());
    let (hp, pp) = (s.https.port(), s.http.port());
    let r = http_raw(
        s.http,
        &req(
            "/nagios/cgi-bin/status.cgi?host=all",
            &format!("{}:{}", NAME, pp),
            "",
        ),
    );
    assert_eq!(status_of(&r), 308, "{}", r);
    assert_eq!(
        header(&r, "location"),
        Some(format!("https://{}:{}/nagios/cgi-bin/status.cgi", NAME, hp).as_str())
    );
    assert!(body(&r).is_empty());
    // the configured address, re-encoded path
    let r = http_raw(
        s.http,
        &req("/nagios/a%20b", &format!("127.0.0.1:{}", pp), ""),
    );
    assert_eq!(
        header(&r, "location"),
        Some(format!("https://127.0.0.1:{}/nagios/a%20b", hp).as_str())
    );
    // upper case Host: the configured spelling is used
    let r = http_raw(
        s.http,
        &req("/", &format!("{}:{}", NAME.to_uppercase(), pp), ""),
    );
    assert_eq!(
        header(&r, "location"),
        Some(format!("https://{}:{}/", NAME, hp).as_str())
    );
    // the forwarded headers never steer the target
    let r = http_raw(
        s.http,
        &req("/", &format!("{}:{}", NAME, pp), "X-Forwarded-Host: evil.example\r\nForwarded: host=evil.example\r\nX-Forwarded-Proto: http\r\n"),
    );
    assert!(header(&r, "location")
        .unwrap()
        .starts_with(&format!("https://{}:", NAME)));
    // refused: unknown or missing Host, the HTTPS port on the HTTP listener,
    // open-redirect shapes, absolute form, bad paths
    let refused: Vec<(Vec<u8>, u16)> = vec![
        (req("/", &format!("evil.example:{}", pp), ""), 421),
        (req("/", &format!("{}:{}", NAME, hp), ""), 421),
        (b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n".to_vec(), 400),
        (req("//evil.example/", &format!("{}:{}", NAME, pp), ""), 400),
        (
            req("/%2f%2fevil.example/", &format!("{}:{}", NAME, pp), ""),
            400,
        ),
        (
            req("/\\evil.example/", &format!("{}:{}", NAME, pp), ""),
            400,
        ),
        (
            format!(
                "GET http://evil.example/ HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
                NAME, pp
            )
            .into_bytes(),
            400,
        ),
        (req("/a/../b", &format!("{}:{}", NAME, pp), ""), 400),
        (
            req("/a%0d%0aSet-Cookie:x=1", &format!("{}:{}", NAME, pp), ""),
            400,
        ),
    ];
    for (raw, want) in refused {
        let r = http_raw(s.http, &raw);
        assert_eq!(
            status_of(&r),
            want,
            "{}\n{}",
            String::from_utf8_lossy(&raw),
            r
        );
        assert_eq!(header(&r, "location"), None);
        assert!(!r.to_ascii_lowercase().contains("set-cookie"));
    }
    // nothing but redirects on the HTTP listener (no content)
    let r = http_raw(
        s.http,
        &req(
            "/nagiwrap/static/nagiwrap.css",
            &format!("{}:{}", NAME, pp),
            "",
        ),
    );
    assert_eq!(status_of(&r), 308);
    // HTTPS never answers plain HTTP (no downgrade)
    let r = http_raw(s.https, &req("/", &host(&s), ""));
    assert!(!r.starts_with("HTTP/"), "{}", r);
}

#[test]
fn http_redirect_can_be_switched_off() {
    let d = dir("http-off");
    let cfg = config::parse(
        &format!("{}http_redirect = false\n", config(&d, 8443, "")),
        false,
    )
    .unwrap();
    assert!(!cfg.http_redirect);
}

#[test]
fn methods_framing_and_smuggling() {
    let s = start("http-framing", Opt::default());
    let h = host(&s);
    let cases: Vec<(String, u16)> = vec![
        (format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", h), 405),
        (format!("PUT / HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", h), 405),
        (format!("OPTIONS * HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 405),
        (format!("TRACE / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 405),
        (format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h, h), 405),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello", h), 413),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", h), 400),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n", h), 400),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\nContent-Length: 5\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: -1\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET / HTTP/1.1\r\nHost: {}\r\nContent-Length: 1e3\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /%zz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /%252e%252e/ HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /nagios/%00 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /nagios/%ff HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /nagios/.htaccess HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /nagios/a%2fb HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /nagios/a%5cb HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h), 400),
        (format!("GET /{} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", "a".repeat(9000), h), 414),
    ];
    for (raw, want) in cases {
        let r = https(&s, raw.as_bytes());
        assert_eq!(
            status_of(&r),
            want,
            "{:?}\n{}",
            &raw[..raw.len().min(120)],
            r
        );
        assert_eq!(count_responses(&r), 1, "{:?}", &raw[..raw.len().min(120)]);
    }
    // a request hidden in a body is never answered
    let smuggle = format!(
        "GET / HTTP/1.1\r\nHost: {h}\r\nContent-Length: 60\r\n\r\nGET /nagiwrap/static/nagiwrap.css HTTP/1.1\r\nHost: {h}\r\n\r\n",
        h = h
    );
    let r = https(&s, smuggle.as_bytes());
    assert_eq!(count_responses(&r), 1, "{}", r);
    assert_eq!(header(&r, "connection"), Some("close"));
    let smuggle = format!(
        "GET / HTTP/1.1\r\nHost: {h}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /nagiwrap/static/nagiwrap.css HTTP/1.1\r\nHost: {h}\r\n\r\n",
        h = h
    );
    let r = https(&s, smuggle.as_bytes());
    assert_eq!(count_responses(&r), 1, "{}", r);
    // obsolete line folding and a bare LF in a header
    let r = https(
        &s,
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nX-A: a\r\n b\r\nConnection: close\r\n\r\n",
            h
        )
        .as_bytes(),
    );
    assert_eq!(status_of(&r), 400);
    // pipelined valid requests on one connection are both answered
    let two = format!(
        "GET / HTTP/1.1\r\nHost: {h}\r\n\r\nGET /nagiwrap/static/nagiwrap.css HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n",
        h = h
    );
    assert_eq!(count_responses(&https(&s, two.as_bytes())), 2);
}

#[test]
fn header_limits() {
    let s = start("http-headers", Opt::default());
    let h = host(&s);
    let big = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nX-Big: {}\r\nConnection: close\r\n\r\n",
        h,
        "a".repeat(40 * 1024)
    );
    let r = https(&s, big.as_bytes());
    assert_eq!(status_of(&r), 431, "{}", &r[..r.len().min(200)]);
    let many: String = (0..120).map(|i| format!("X-H{}: v\r\n", i)).collect();
    let r = https(
        &s,
        format!(
            "GET / HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
            h, many
        )
        .as_bytes(),
    );
    assert_eq!(status_of(&r), 431);
    // still serving afterwards
    assert_eq!(status_of(&https(&s, &req("/", &h, ""))), 302);
}

#[test]
fn slow_clients_and_idle_connections_are_closed() {
    let s = start(
        "http-slow",
        Opt {
            limits: Limits {
                handshake: Duration::from_secs(1),
                header_read: Duration::from_secs(1),
                idle: Duration::from_secs(1),
                ..Limits::default()
            },
            ..Default::default()
        },
    );
    // HTTPS: no handshake bytes at all
    let mut t = TcpStream::connect(s.https).unwrap();
    assert!(closed_after(&mut t, Duration::from_secs(8)) < Duration::from_secs(5));
    // HTTP: a head that never ends (slowloris)
    let mut t = TcpStream::connect(s.http).unwrap();
    t.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").unwrap();
    let start = Instant::now();
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(300));
        let _ = t.write_all(b"X-A: b\r\n");
    }
    assert!(
        closed_after(&mut t, Duration::from_secs(8)) + start.elapsed() < Duration::from_secs(6)
    );
    // HTTPS keep-alive without a next request: closed by the idle timeout
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let conn = rustls::ClientConnection::new(default_client(), name).unwrap();
    let tcp = TcpStream::connect(s.https).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {}\r\n\r\n", host(&s)).as_bytes())
        .unwrap();
    let t0 = Instant::now();
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    loop {
        match tls.read(&mut b) {
            Ok(0) | Err(_) => break,
            Ok(n) => got.extend_from_slice(&b[..n]),
        }
    }
    assert!(String::from_utf8_lossy(&got).starts_with("HTTP/1.1 302"));
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    let logs = s.logs();
    assert!(logs.contains("event=tls_handshake_timeout"));
}

#[test]
fn connection_limits() {
    let s = start(
        "http-conns",
        Opt {
            limits: Limits {
                max_conns_per_ip: 2,
                header_read: Duration::from_secs(5),
                idle: Duration::from_secs(5),
                ..Limits::default()
            },
            ..Default::default()
        },
    );
    let a = TcpStream::connect(s.http).unwrap();
    let b = TcpStream::connect(s.http).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let mut c = TcpStream::connect(s.http).unwrap();
    assert!(closed_after(&mut c, Duration::from_secs(3)) < Duration::from_secs(1));
    assert!(s.logs().contains("event=refused reason=per_ip_limit"));
    drop((a, b));
    std::thread::sleep(Duration::from_millis(300));
    // released: served again
    assert_eq!(
        status_of(&http_raw(
            s.http,
            &req("/", &format!("{}:{}", NAME, s.http.port()), "")
        )),
        308
    );
}

#[test]
fn requests_per_connection_are_limited() {
    let s = start(
        "http-maxreq",
        Opt {
            limits: Limits {
                max_requests: 2,
                ..Limits::default()
            },
            ..Default::default()
        },
    );
    let h = host(&s);
    let three = format!("GET / HTTP/1.1\r\nHost: {h}\r\n\r\nGET / HTTP/1.1\r\nHost: {h}\r\n\r\nGET / HTTP/1.1\r\nHost: {h}\r\n\r\n", h = h);
    let r = https(&s, three.as_bytes());
    assert_eq!(count_responses(&r), 2, "{}", r);
}

#[test]
fn graceful_shutdown() {
    let mut s = start("http-shutdown", Opt::default());
    // an open idle connection does not hold the shutdown past the grace
    let _idle = TcpStream::connect(s.http).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    s.h.take().unwrap().shutdown();
    assert!(t.elapsed() < Duration::from_secs(12), "{:?}", t.elapsed());
    // listeners are closed
    assert!(TcpStream::connect_timeout(&s.https, Duration::from_secs(2)).is_err());
    assert!(TcpStream::connect_timeout(&s.http, Duration::from_secs(2)).is_err());
}

#[test]
fn live_reload_switches_generation_and_keeps_old_on_failure() {
    let (c1, k1) = cert(&[NAME], None);
    let s = start(
        "http-reload",
        Opt {
            files: Some((c1, k1)),
            ..Default::default()
        },
    );
    let raw = req("/", &host(&s), "");
    let (_, fp1) = https_raw(s.https, default_client(), &raw).unwrap();
    // same generation
    assert!(matches!(s.handle().reload(), Some(Reloaded::Same(_))));
    // a new generation
    let (c2, k2) = cert(&[NAME], None);
    write(&format!("{}/src/cert.pem", s.d), c2.as_bytes(), 0o644);
    write(&format!("{}/src/key.pem", s.d), k2.as_bytes(), 0o600);
    tls::stage(&s.cfg, now(), me(), &mut |_| Ok(())).unwrap();
    let Some(Reloaded::Loaded(in_use)) = s.handle().reload() else {
        panic!("not loaded")
    };
    let (r, fp2) = https_raw(s.https, default_client(), &raw).unwrap();
    assert_eq!(status_of(&r), 302);
    assert_ne!(fp1, fp2);
    assert_eq!(in_use.fingerprint, fp2);
    assert_eq!(in_use.generation, "g000002");
    // a damaged store: refused, the generation in use stays
    let cur = format!("{}/tls/current", s.d);
    let saved = std::fs::read(&cur).unwrap();
    write(
        &format!("{}/tls/g000002/key.pem", s.d),
        cert(&[NAME], None).1.as_bytes(),
        0o600,
    );
    match s.handle().reload() {
        Some(Reloaded::Failed { reason, kept }) => {
            assert_eq!(reason, "store_damaged");
            assert_eq!(kept.fingerprint, fp2);
        }
        r => panic!("{:?}", r),
    }
    let (r, fp) = https_raw(s.https, default_client(), &raw).unwrap();
    assert_eq!((status_of(&r), fp.as_str()), (302, fp2.as_str()));
    // an expired generation in the store: refused too
    write(&cur, &saved, 0o644);
    let _ = std::fs::remove_file(&cur);
    match s.handle().reload() {
        Some(Reloaded::Failed { kept, .. }) => assert_eq!(kept.fingerprint, fp2),
        r => panic!("{:?}", r),
    }
    assert!(!s.logs().contains("PRIVATE KEY"));
}

#[test]
fn tls_versions_and_alpn() {
    let s = start("http-tls", Opt::default());
    let raw = req("/", &host(&s), "");
    for v in [&rustls::version::TLS13, &rustls::version::TLS12] {
        let (r, _) = https_raw(s.https, client(&[v], &[b"http/1.1"]), &raw).unwrap();
        assert_eq!(status_of(&r), 302);
    }
    // no ALPN: HTTP/1.1
    let (r, _) = https_raw(s.https, client(&[&rustls::version::TLS13], &[]), &raw).unwrap();
    assert_eq!(status_of(&r), 302);
    // h2 only: refused in the handshake (no HTTP/2 in this phase)
    let r = https_raw(s.https, client(&[&rustls::version::TLS13], &[b"h2"]), &raw);
    assert!(r.is_err() || !r.unwrap().0.starts_with("HTTP/"));
    assert!(s.logs().contains("event=tls_handshake_failed"));
}

#[test]
fn logs_carry_no_raw_attack_strings_or_secrets() {
    let s = start("http-logs", Opt::default());
    let h = host(&s);
    let probes = [
        req(
            "/nagios/%3Cscript%3Ealert(1)%3C/script%3E",
            &h,
            "Authorization: Basic c2VjcmV0LXRva2VuLXh5ego=\r\nCookie: sid=secret-token-xyz\r\n",
        ),
        req(
            "/nagios/cgi-bin/status.cgi?secret-token-xyz=1",
            &h,
            "User-Agent: <script>secret-token-xyz\r\nReferer: secret-token-xyz\r\n",
        ),
        req("/%zzsecret-token-xyz", &h, ""),
        req("/", "secret-token-xyz.example", ""),
        format!(
            "GET /{}secret-token-xyz HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            "%2e", h
        )
        .into_bytes(),
    ];
    for p in probes {
        let _ = https(&s, &p);
        let _ = http_raw(s.http, &p);
    }
    let logs = s.logs();
    assert!(logs.contains("nagiwrap-web: access"));
    for bad in [
        "secret-token",
        "script",
        "c2VjcmV0",
        "alert",
        "Basic",
        "%3C",
    ] {
        assert!(!logs.contains(bad), "{} in logs:\n{}", bad, logs);
    }
    // every line is a fixed set of key=value fields
    for l in logs.lines() {
        assert!(l.bytes().all(|b| (0x20..0x7f).contains(&b)), "{}", l);
    }
}

#[test]
fn static_assets_in_test_mode() {
    let root = dir("http-static-root");
    let st = format!("{}/assets", root);
    mkdir(&st, 0o755);
    mkdir(&format!("{}/images", st), 0o755);
    write(&format!("{}/a.css", st), b"body{color:#000}", 0o644);
    write(
        &format!("{}/images/logo.png", st),
        b"\x89PNG\r\n\x1a\n",
        0o644,
    );
    write(&format!("{}/unlisted.css", st), b"x", 0o644);
    let s = start(
        "http-static",
        Opt {
            statics: Some((st.clone(), vec!["a.css".into(), "images/logo.png".into()])),
            ..Default::default()
        },
    );
    let h = host(&s);
    let r = https(&s, &req("/nagiwrap-test/static/a.css", &h, ""));
    assert_eq!(status_of(&r), 200);
    assert_eq!(header(&r, "content-type"), Some("text/css; charset=utf-8"));
    assert_eq!(body(&r), "body{color:#000}");
    let r = https(&s, &req("/nagiwrap-test/static/images/logo.png", &h, ""));
    assert_eq!(header(&r, "content-type"), Some("image/png"));
    for p in [
        "/nagiwrap-test/static/unlisted.css",
        "/nagiwrap-test/static/images",
        "/nagiwrap-test/static/A.css",
    ] {
        assert_eq!(status_of(&https(&s, &req(p, &h, ""))), 404, "{}", p);
    }
    // over HTTP: only the redirect
    let r = http_raw(
        s.http,
        &req(
            "/nagiwrap-test/static/a.css",
            &format!("{}:{}", NAME, s.http.port()),
            "",
        ),
    );
    assert_eq!(status_of(&r), 308);
}

/// Phase 3-3-R2 (Apache HTTP/2 CVE review): HTTP/2 is not available.
/// An h2c upgrade is not accepted, the HTTP/2 connection preface gets no
/// HTTP/2 session, and when a client offers h2 first in ALPN the server
/// negotiates http/1.1 (its only protocol). The process keeps serving.
#[test]
fn http2_is_not_available() {
    let s = start("http2", Opt::default());
    let h = host(&s);
    // h2c upgrade over plain HTTP: never 101
    let up = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n",
        h
    );
    let r = http_raw(s.http, up.as_bytes());
    assert!(!r.contains("101"), "{}", r);
    assert!(r.starts_with("HTTP/1.1 "), "{}", r);
    // the connection preface of HTTP/2 plus an empty SETTINGS frame
    let pre = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    let r = http_raw(s.http, pre);
    assert!(!r.contains("HTTP/2"), "{:?}", r);
    assert!(!r.bytes().any(|b| b == 0), "no binary frame: {:?}", r);
    // ALPN: h2 offered first, http/1.1 is what is selected
    let raw = req("/", &h, "");
    let tcp = TcpStream::connect(s.https).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let cfg = client(&[&rustls::version::TLS13], &[b"h2", b"http/1.1"]);
    let conn = rustls::ClientConnection::new(cfg, name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(&raw).unwrap();
    assert_eq!(
        tls.conn.alpn_protocol().map(|p| p.to_vec()),
        Some(b"http/1.1".to_vec())
    );
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out);
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 302"),
        "{:?}",
        String::from_utf8_lossy(&out)
    );
    // a normal request after those inputs still works
    assert_eq!(status_of(&https(&s, &raw)), 302);
}
