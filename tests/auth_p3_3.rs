//! Phase 3-3: login, sessions, CSRF, rate limits, session invalidation and
//! the auth IPC, with the built binary: the web (`__web`, test mode, which
//! binds the auth socket itself) and the auth role (`__auth`) as two
//! processes, a passwd file made here with synthetic accounts and
//! passwords (hashes made at run time), loopback only.
//!
//! The test plays systemd's part for the auth role: when it ends (to be
//! started again after a passwd replacement, or killed), the test starts
//! it again where systemd's `Restart=always` would.
//!
//! On a development host without seccomp (macOS) the auth role runs
//! without its filters (test mode only; production refuses) and the peer
//! uid of IPC connections cannot be read; the isolation itself is checked
//! on the Linux VMs.

mod webcommon;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use webcommon::*;

const BIN: &str = env!("CARGO_BIN_EXE_nagiwrap");
/// Synthetic test passwords (never real credentials).
const PW_ALICE: &str = "Synthetic-Test-Pass-1";
const PW_BOB: &str = "Synthetic-Test-Pass-2";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn bcrypt_hash(pw: &str) -> String {
    bcrypt::hash_with_salt(pw, 4, *b"synthetic-salt16")
        .unwrap()
        .to_string()
}

fn sha512_hash(pw: &str) -> String {
    use sha_crypt::password_hash::PasswordHasher;
    sha_crypt::ShaCrypt::default()
        .hash_password_with_salt(pw.as_bytes(), b"synthsalt")
        .unwrap()
        .to_string()
}

fn passwd_text() -> String {
    format!(
        "# synthetic test accounts\nalice:{}\nbob:{}\nnagiosadmin:{}\nsame:{}\nweak:$apr1$abcdefgh$0123456789abcdefghijkl\ndup:{}\ndup:{}\n",
        bcrypt_hash(PW_ALICE),
        sha512_hash(PW_BOB),
        bcrypt_hash("nagiosadmin"),
        bcrypt_hash("same"),
        bcrypt_hash(PW_ALICE),
        bcrypt_hash(PW_BOB),
    )
}

struct Proc {
    child: Option<Child>,
    log: String,
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Proc {
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }
    fn exited(&mut self) -> Option<i32> {
        let st = self.child.as_mut()?.try_wait().ok()??;
        self.child = None;
        Some(st.code().unwrap_or(-1))
    }
}

struct Env {
    d: String,
    /// The auth socket: in a short private directory (a UNIX socket path
    /// has at most 100 bytes in web.conf; the test directory under the
    /// target directory can be longer, as on the Linux test bundle).
    sock: String,
    cfg: String,
    port: u16,
    web: Proc,
    auth: Proc,
    auth_starts: u32,
    /// The watchdog environment of the auth role: (notify socket path,
    /// WATCHDOG_USEC), as systemd would set it.
    watchdog: Option<(String, u64)>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock);
        if let Some(d) = std::path::Path::new(&self.sock).parent() {
            let _ = std::fs::remove_dir(d);
        }
    }
}

fn short_socket(tag: &str) -> String {
    use std::os::unix::fs::DirBuilderExt;
    let d = format!("/tmp/nwa-{}-{}", std::process::id(), tag);
    let _ = std::fs::remove_file(format!("{}/ipc.sock", d));
    let _ = std::fs::remove_dir(&d);
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    format!("{}/ipc.sock", d)
}

fn logtext(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

impl Env {
    fn new(tag: &str) -> Env {
        Env::with_passwd(tag, &passwd_text())
    }

    fn with_passwd(tag: &str, passwd: &str) -> Env {
        Env::with_passwd_and_watchdog(tag, passwd, None)
    }

    /// With a notify socket and a watchdog timeout (as systemd sets them).
    fn with_watchdog(tag: &str, notify: &str, usec: u64) -> Env {
        Env::with_passwd_and_watchdog(tag, &passwd_text(), Some((notify.to_string(), usec)))
    }

    fn with_passwd_and_watchdog(tag: &str, passwd: &str, watchdog: Option<(String, u64)>) -> Env {
        let d = dir(tag);
        let sock = short_socket(tag);
        let port = free_port();
        mkdir(&format!("{}/status", d), 0o700);
        mkdir(&format!("{}/src", d), 0o700);
        mkdir(&format!("{}/etc", d), 0o700);
        let (c, k) = cert(&[NAME], None);
        write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
        write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
        write(&format!("{}/etc/passwd", d), passwd.as_bytes(), 0o640);
        let text = format!(
            "server_names = {n}\nhttps_port = {p}\nhttp_redirect = false\ntls_dir = {d}/tls\nstatus_dir = {d}/status\ntls_source = files\ntls_cert = {d}/src/cert.pem\ntls_key = {d}/src/key.pem\nauth_ipc = {s}\nauth_passwd = {d}/etc/passwd\ntest_mode = true\ntest_listen_https = 127.0.0.1:{p}\ntest_port_file = {d}/ports\ntest_auth_listen = true\n",
            n = NAME,
            p = port,
            d = d,
            s = sock
        );
        let cfg = format!("{}/web.conf", d);
        write(&cfg, text.as_bytes(), 0o600);
        // the TLS generation must be staged before the web starts
        let o = Command::new(BIN)
            .args(["__tls-stage", "--config", &cfg])
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let mut e = Env {
            web: Proc {
                child: None,
                log: format!("{}/web.stderr", d),
            },
            auth: Proc {
                child: None,
                log: format!("{}/auth.stderr", d),
            },
            d,
            sock,
            cfg,
            port,
            auth_starts: 0,
            watchdog,
        };
        e.start_web();
        e.start_auth();
        e
    }

    fn start_web(&mut self) {
        let _ = std::fs::remove_file(format!("{}/ports", self.d));
        let _ = std::fs::remove_file(&self.sock);
        let err = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.web.log)
            .unwrap();
        let child = Command::new(BIN)
            .args(["__web", "--config", &self.cfg])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(err)
            .spawn()
            .unwrap();
        self.web.child = Some(child);
        let t = Instant::now();
        while !std::path::Path::new(&format!("{}/ports", self.d)).exists() {
            if let Some(c) = self.web.exited() {
                panic!("web exited {}: {}", c, logtext(&self.web.log));
            }
            assert!(t.elapsed() < Duration::from_secs(20), "web did not start");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Start the auth role and wait until the web has both connections.
    fn start_auth(&mut self) {
        let before = logtext(&self.web.log)
            .matches("event=auth_connected live=2")
            .count();
        let err = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.auth.log)
            .unwrap();
        let child = Command::new(BIN)
            .args(["__auth", "--config", &self.cfg])
            .env_clear()
            .envs(self.watchdog.iter().flat_map(|(p, u)| {
                [
                    ("NOTIFY_SOCKET", p.clone()),
                    ("WATCHDOG_USEC", u.to_string()),
                ]
            }))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(err)
            .spawn()
            .unwrap();
        self.auth.child = Some(child);
        self.auth_starts += 1;
        let t = Instant::now();
        while logtext(&self.web.log)
            .matches("event=auth_connected live=2")
            .count()
            <= before
        {
            if let Some(c) = self.auth.exited() {
                panic!("auth exited {}: {}", c, logtext(&self.auth.log));
            }
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "auth did not connect: {}\n{}",
                logtext(&self.auth.log),
                logtext(&self.web.log)
            );
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// Like systemd's `Restart=always`: wait for the auth role to end,
    /// then start it again.
    fn restart_auth_after_exit(&mut self) -> i32 {
        let t = Instant::now();
        loop {
            if let Some(c) = self.auth.exited() {
                self.start_auth();
                return c;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "auth did not end");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn addr(&self) -> SocketAddr {
        format!("127.0.0.1:{}", self.port).parse().unwrap()
    }

    fn raw(&self, req: &str) -> String {
        https_raw(self.addr(), default_client(), req.as_bytes())
            .unwrap()
            .0
    }

    fn host(&self) -> String {
        format!("{}:{}", NAME, self.port)
    }

    fn get(&self, path: &str, cookie: Option<&str>) -> String {
        let c = cookie
            .map(|c| format!("Cookie: {}\r\n", c))
            .unwrap_or_default();
        self.raw(&format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
            path,
            self.host(),
            c
        ))
    }

    fn post(&self, path: &str, extra_headers: &str, body: &str) -> String {
        self.raw(&format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
            path,
            self.host(),
            body.len(),
            extra_headers,
            body
        ))
    }

    fn origin(&self) -> String {
        format!("Origin: https://{}\r\n", self.host())
    }

    /// A fresh login form: (pre-session cookie value, CSRF token).
    fn form(&self) -> (String, String) {
        let r = self.get("/nagiwrap/login", None);
        assert_eq!(status_of(&r), 200, "{}", r);
        let pre = set_cookie(&r, "__Host-nagiwrap_pre").expect("pre cookie");
        let b = body(&r);
        let i = b.find("name=\"csrf\" value=\"").unwrap() + 19;
        let tok = b[i..b[i..].find('"').unwrap() + i].to_string();
        (pre, tok)
    }

    /// Log in; the response.
    fn login(&self, user: &str, pw: &str) -> String {
        let (pre, tok) = self.form();
        self.post(
            "/nagiwrap/login",
            &format!("{}Cookie: __Host-nagiwrap_pre={}\r\n", self.origin(), pre),
            &format!("csrf={}&user={}&password={}", enc(&tok), enc(user), enc(pw)),
        )
    }

    /// Log in and return the session cookie value.
    fn session(&self, user: &str, pw: &str) -> String {
        let r = self.login(user, pw);
        assert_eq!(status_of(&r), 303, "{}", r);
        assert_eq!(header(&r, "location"), Some("/nagiwrap/"));
        set_cookie(&r, "__Host-nagiwrap_session").expect("session cookie")
    }

    fn home(&self, sid: &str) -> String {
        self.get(
            "/nagiwrap/",
            Some(&format!("__Host-nagiwrap_session={}", sid)),
        )
    }
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{:02X}", b));
        }
    }
    o
}

/// The value of a `Set-Cookie` for `name` (and its attributes checked).
fn set_cookie(resp: &str, name: &str) -> Option<String> {
    let head = resp.split("\r\n\r\n").next()?;
    for l in head.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let v = v.trim();
        if let Some(rest) = v.strip_prefix(&format!("{}=", name)) {
            let val = rest.split(';').next().unwrap().to_string();
            if val.is_empty() {
                continue;
            }
            assert!(
                v.contains("; Path=/; Secure; HttpOnly; SameSite=Strict"),
                "{}",
                v
            );
            assert!(!v.to_ascii_lowercase().contains("domain="), "{}", v);
            return Some(val);
        }
    }
    None
}

fn cleared(resp: &str, name: &str) -> bool {
    resp.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("set-cookie:")
            && l.contains(&format!("{}=;", name))
            && l.contains("Max-Age=0")
    })
}

const FAILED_JA: &str =
    "ユーザー名またはパスワードが正しくないか、このアカウントは使用できません。";

#[test]
fn login_home_logout() {
    let e = Env::new("auth-main");
    // the login page: Japanese first, the Nagios credentials, no script
    let r = e.get("/nagiwrap/login", None);
    assert_eq!(status_of(&r), 200);
    assert!(body(&r).contains("Nagios に設定されているユーザー名とパスワード"));
    assert!(!body(&r).contains("<script"));
    let csp = header(&r, "content-security-policy").unwrap();
    assert!(csp.contains("form-action 'self'") && !csp.contains("unsafe"));
    assert_eq!(header(&r, "cache-control"), Some("no-store"));
    assert_eq!(header(&r, "x-frame-options"), Some("SAMEORIGIN"));
    let r = e.get("/nagiwrap/login?lang=en", None);
    assert!(body(&r).contains("configured for Nagios"));

    // without a session the limited page sends to the login
    let r = e.get("/nagiwrap/", None);
    assert_eq!(status_of(&r), 303);
    assert_eq!(header(&r, "location"), Some("/nagiwrap/login"));

    // bcrypt and SHA-512 crypt accounts
    let sid = e.session("alice", PW_ALICE);
    assert_eq!(sid.len(), 43);
    let r = e.home(&sid);
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(body(&r).contains("<strong>alice</strong>"));
    assert!(body(&r).contains("外部コマンド"));
    assert_eq!(header(&r, "cache-control"), Some("no-store"));
    let sid_bob = e.session("bob", PW_BOB);
    assert!(body(&e.home(&sid_bob)).contains("<strong>bob</strong>"));

    // logged in, the Nagios routes are still refused, and cmd.cgi stays
    // disabled; no request header makes a user
    let c = format!("__Host-nagiwrap_session={}", sid);
    // Phase 3-4: the Nagios frame page and the side page are served (logged
    // in); the CGIs are unavailable without a view in this test environment
    // (503), never Nagios data; cmd.cgi stays disabled.
    assert_eq!(status_of(&e.get("/nagios/", Some(&c))), 200);
    assert_eq!(status_of(&e.get("/nagios/side.php", Some(&c))), 200);
    for p in ["/nagios/cgi-bin/status.cgi", "/nagios/cgi-bin/extinfo.cgi"] {
        assert_eq!(status_of(&e.get(p, Some(&c))), 503, "{}", p);
    }
    // Phase 3-5: cmd.cgi exists as the safe replacement; without a
    // cmd_typ the confirm request is a bad request (400), never a state change
    assert_eq!(status_of(&e.get("/nagios/cgi-bin/cmd.cgi", Some(&c))), 400);
    let r = e.raw(&format!(
        "GET /nagiwrap/ HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic YWxpY2U6eA==\r\nRemote-User: alice\r\nX-Remote-User: alice\r\nX-Forwarded-User: alice\r\nConnection: close\r\n\r\n",
        e.host()
    ));
    assert_eq!(status_of(&r), 303, "headers make no user");
    let logs = logtext(&e.web.log);
    assert!(
        logs.contains("reason=view_not_connected"),
        "CGI unavailable (no view here) logged"
    );
    // (reason=disabled no longer appears here: cmd.cgi is handled since
    // Phase 3-5 and the other disabled CGIs are covered in web_http_p3_2)

    // a session id from before the login is not kept (fixation)
    let sid2 = {
        let (pre, tok) = e.form();
        let r = e.post(
            "/nagiwrap/login",
            &format!(
                "{}Cookie: __Host-nagiwrap_pre={}; __Host-nagiwrap_session={}\r\n",
                e.origin(),
                pre,
                sid
            ),
            &format!("csrf={}&user=alice&password={}", enc(&tok), enc(PW_ALICE)),
        );
        assert_eq!(status_of(&r), 303);
        set_cookie(&r, "__Host-nagiwrap_session").unwrap()
    };
    assert_ne!(sid2, sid);
    assert_eq!(
        status_of(&e.home(&sid)),
        303,
        "the old id ended with the new login"
    );
    assert_eq!(status_of(&e.home(&sid2)), 200);

    // logout: POST with the session's token and Origin; server-side
    let page = body(&e.home(&sid2)).to_string();
    let i = page.find("name=\"csrf\" value=\"").unwrap() + 19;
    let tok = &page[i..page[i..].find('"').unwrap() + i];
    // GET does not log out
    assert_eq!(
        status_of(&e.get(
            "/nagiwrap/logout",
            Some(&format!("__Host-nagiwrap_session={}", sid2))
        )),
        405
    );
    assert_eq!(status_of(&e.home(&sid2)), 200);
    // wrong token, wrong Origin: nothing changes
    let ck = format!("Cookie: __Host-nagiwrap_session={}\r\n", sid2);
    assert_eq!(
        status_of(&e.post(
            "/nagiwrap/logout",
            &format!("{}{}", e.origin(), ck),
            "csrf=00"
        )),
        403
    );
    assert_eq!(
        status_of(&e.post(
            "/nagiwrap/logout",
            &format!("Origin: https://evil.example\r\n{}", ck),
            &format!("csrf={}", tok)
        )),
        403
    );
    assert_eq!(
        status_of(&e.post("/nagiwrap/logout", &ck, &format!("csrf={}", tok))),
        403,
        "no Origin"
    );
    assert_eq!(status_of(&e.home(&sid2)), 200);
    let r = e.post(
        "/nagiwrap/logout",
        &format!("{}{}", e.origin(), ck),
        &format!("csrf={}", tok),
    );
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(cleared(&r, "__Host-nagiwrap_session"));
    assert!(body(&r).contains("ログアウトしました"));
    // the old cookie does not come back
    let r = e.home(&sid2);
    assert_eq!(status_of(&r), 303);
    assert!(cleared(&r, "__Host-nagiwrap_session"));

    // no session id, password or hash in the logs
    for l in [logtext(&e.web.log), logtext(&e.auth.log)] {
        for secret in [sid.as_str(), sid2.as_str(), PW_ALICE, PW_BOB, "$2b$", "$6$"] {
            assert!(!l.contains(secret), "a secret in a log");
        }
    }
    assert!(logtext(&e.auth.log).contains("event=verify conn="));
}

#[test]
fn refused_logins_look_the_same() {
    let e = Env::new("auth-refuse");
    let mut bodies = Vec::new();
    for (u, p, why) in [
        ("alice", "wrong-password", "wrong_password"),
        ("nosuchuser", "whatever-1", "unknown_user"),
        ("nagiosadmin", "nagiosadmin", "default_password"),
        ("same", "same", "password_is_user_name"),
        ("weak", "anything-1", "weak_or_unknown_format"),
        ("dup", PW_ALICE, "duplicate_user"),
    ] {
        let r = e.login(u, p);
        assert_eq!(status_of(&r), 200, "{} {}", u, r);
        assert!(body(&r).contains(FAILED_JA), "{}", u);
        assert!(set_cookie(&r, "__Host-nagiwrap_session").is_none());
        assert!(
            logtext(&e.auth.log).contains(&format!("reason={}", why)),
            "{}",
            why
        );
        // the page differs only by its token
        let b = body(&r);
        let i = b.find("name=\"csrf\" value=\"").unwrap();
        let j = b[i + 19..].find('"').unwrap() + i + 19;
        bodies.push(format!("{}{}", &b[..i], &b[j..]));
    }
    assert!(
        bodies.windows(2).all(|w| w[0] == w[1]),
        "one text for every refusal"
    );
    // names the product never looks up, and oversized fields
    for (u, p) in [
        ("a b", "x"),
        ("a:b", "x"),
        (&"u".repeat(65) as &str, "x"),
        ("alice", ""),
        ("alice", &"p".repeat(257) as &str),
    ] {
        let r = e.login(u, p);
        assert_eq!(status_of(&r), 200);
        assert!(body(&r).contains(FAILED_JA));
    }
    assert!(logtext(&e.web.log).contains("reason=login_malformed"));
}

#[test]
fn csrf_origin_host_and_framing() {
    let e = Env::new("auth-csrf");
    let (pre, tok) = e.form();
    let body_ok = format!("csrf={}&user=alice&password={}", enc(&tok), enc(PW_ALICE));
    let ck = format!("Cookie: __Host-nagiwrap_pre={}\r\n", pre);
    // no token, wrong token, token of another pre-session cookie
    for (h, b) in [
        (
            format!("{}{}", e.origin(), ck),
            format!("user=alice&password={}", enc(PW_ALICE)),
        ),
        (
            format!("{}{}", e.origin(), ck),
            format!("csrf=1.AAAA&user=alice&password={}", enc(PW_ALICE)),
        ),
        (
            format!(
                "{}Cookie: __Host-nagiwrap_pre=AAAAAAAAAAAAAAAAAAAAAA\r\n",
                e.origin()
            ),
            body_ok.clone(),
        ),
        (e.origin(), body_ok.clone()),
    ] {
        let r = e.post("/nagiwrap/login", &h, &b);
        assert_eq!(status_of(&r), 403, "{}", r);
        assert!(set_cookie(&r, "__Host-nagiwrap_session").is_none());
    }
    // Origin of another site, http origin, no Origin and no Sec-Fetch-Site
    for o in [
        "Origin: https://evil.example\r\n".to_string(),
        format!("Origin: http://{}\r\n", e.host()),
        String::new(),
    ] {
        let r = e.post("/nagiwrap/login", &format!("{}{}", o, ck), &body_ok);
        assert_eq!(status_of(&r), 403, "{:?}", o);
    }
    // Sec-Fetch-Site: same-origin instead of Origin is accepted
    let r = e.post(
        "/nagiwrap/login",
        &format!("Sec-Fetch-Site: same-origin\r\n{}", ck),
        &body_ok,
    );
    assert_eq!(status_of(&r), 303);
    // a wrong Host is refused before anything
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: evil.example:{}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nOrigin: https://evil.example:{}\r\n{}Connection: close\r\n\r\n{}",
        e.port, body_ok.len(), e.port, ck, body_ok
    ));
    assert_eq!(status_of(&r), 421);
    // chunked, no length, too large, wrong content type, short body
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nuser=\r\n0\r\n\r\n",
        e.host()
    ));
    assert_eq!(status_of(&r), 400);
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        e.host()
    ));
    assert_eq!(status_of(&r), 411);
    let big = "a".repeat(5000);
    let r = e.post("/nagiwrap/login", &e.origin(), &big);
    assert_eq!(status_of(&r), 413);
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n{}{}Connection: close\r\n\r\n{}",
        e.host(), body_ok.len(), e.origin(), ck, body_ok
    ));
    assert_eq!(status_of(&r), 400);
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n{}{}Connection: close\r\n\r\nuser=x",
        e.host(), e.origin(), ck
    ));
    assert_eq!(status_of(&r), 400, "a body shorter than declared");
    // a second request smuggled after a form body is never read as one
    let smuggle = format!(
        "{}GET /nagiwrap/static/nagiwrap.css HTTP/1.1\r\nHost: {}\r\n\r\n",
        body_ok,
        e.host()
    );
    let r = e.raw(&format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{}{}\r\n{}",
        e.host(), body_ok.len(), e.origin(), ck, smuggle
    ));
    assert!(r.matches("HTTP/1.1 ").count() <= 2);
    // POST elsewhere is still refused
    // Phase 3-5: a cmd.cgi POST without a session goes to the login page
    // (303); it is never executed
    assert_eq!(
        status_of(&e.post("/nagios/cgi-bin/cmd.cgi", &e.origin(), "cmd_typ=1")),
        303
    );
    assert_eq!(status_of(&e.post("/", &e.origin(), "")), 405);
}

#[test]
fn rate_limits_and_concurrency() {
    let e = Env::new("auth-rate");
    for _ in 0..5 {
        let r = e.login("alice", "wrong-password");
        assert_eq!(status_of(&r), 200);
    }
    // the sixth from this address, even with the right password
    let r = e.login("alice", PW_ALICE);
    assert_eq!(status_of(&r), 429, "{}", r);
    assert!(body(&r).contains("試行が多すぎます"));
    assert!(header(&r, "retry-after").is_some());
    // the same limit for a name that does not exist
    for _ in 0..5 {
        e.login("ghost", "wrong-password");
    }
    assert_eq!(status_of(&e.login("ghost", "wrong-password")), 429);
    // another user from this address is not limited by alice's failures
    assert_eq!(status_of(&e.login("bob", PW_BOB)), 303);
    // many logins at once (30: below the 32 connections per address of
    // Phase 3-2): every one is answered, the web stays up
    let (pre, tok) = e.form();
    let addr = e.addr();
    let host = e.host();
    let handles: Vec<_> = (0..30)
        .map(|i| {
            let (pre, tok, host) = (pre.clone(), tok.clone(), host.clone());
            std::thread::spawn(move || {
                let b = format!("csrf={}&user=user{}&password=wrong-{}", enc(&tok), i, i);
                let req = format!(
                    "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nOrigin: https://{}\r\nCookie: __Host-nagiwrap_pre={}\r\nConnection: close\r\n\r\n{}",
                    host, b.len(), host, pre, b
                );
                status_of(&https_raw(addr, default_client(), req.as_bytes()).unwrap().0)
            })
        })
        .collect();
    let codes: Vec<u16> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        codes.iter().all(|c| [200, 429, 503].contains(c)),
        "{:?}",
        codes
    );
    assert!(
        codes.contains(&429) || codes.contains(&503),
        "the global limits act: {:?}",
        codes
    );
    std::thread::sleep(Duration::from_secs(3));
    assert_eq!(
        status_of(&e.login("bob", PW_BOB)),
        303,
        "still working after the burst"
    );
}

/// A login post from another thread (the form taken before).
fn raw_post(addr: SocketAddr, host: &str, origin: &str, pre: &str, body: &str) -> String {
    let req = format!(
        "POST /nagiwrap/login HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{}Cookie: __Host-nagiwrap_pre={}\r\nConnection: close\r\n\r\n{}",
        host,
        body.len(),
        origin,
        pre,
        body
    );
    https_raw(addr, default_client(), req.as_bytes()).unwrap().0
}

fn write_in_place(path: &str, text: &str) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// The session ended: the page says so and clears the cookie (the check
/// found the passwd file changed), or the session is already gone from
/// the server (every session ended when the file could not be trusted).
fn ended(r: &str) -> bool {
    (status_of(r) == 200 && body(r).contains("セッションが終了しました"))
        || status_of(r) == 303
        || (status_of(r) == 503 && cleared(r, "__Host-nagiwrap_session"))
}

/// Phase 3-3-R1 (P3-3-B01): any change of the passwd file ends every
/// session made before it, and a session that ended never comes back,
/// even when the file is put back exactly as it was. Phase 3-3 expected
/// the sessions to resume after the mode or content was restored; that
/// expectation contradicted the requirement and is replaced here.
#[test]
fn invalidation_when_the_passwd_entry_changes() {
    let mut e = Env::new("auth-inval");
    let pw_path = format!("{}/etc/passwd", e.d);
    let a = e.session("alice", PW_ALICE);
    let b = e.session("bob", PW_BOB);
    assert_eq!(status_of(&e.home(&a)), 200);

    // 1. in place: bob's password changes (same file, same inode): bob's
    // session ends, and alice's too (the file changed)
    let text = std::fs::read_to_string(&pw_path).unwrap();
    let bob_line = text
        .lines()
        .find(|l| l.starts_with("bob:"))
        .unwrap()
        .to_string();
    let new_text = text.replace(
        &bob_line,
        &format!("bob:{}", sha512_hash("Synthetic-New-Pass-3")),
    );
    write_in_place(&pw_path, &new_text);
    let r = e.home(&b);
    assert_eq!(status_of(&r), 200);
    assert!(body(&r).contains("セッションが終了しました"), "{}", r);
    assert!(cleared(&r, "__Host-nagiwrap_session"));
    assert_eq!(status_of(&e.home(&b)), 303, "ended on the server");
    assert!(ended(&e.home(&a)), "alice's session ends too");
    assert!(logtext(&e.auth.log).contains("reason=passwd_changed"));
    // the new password works, the old one not
    assert_eq!(status_of(&e.login("bob", PW_BOB)), 200);
    let b2 = e.session("bob", "Synthetic-New-Pass-3");
    let a2 = e.session("alice", PW_ALICE);
    assert_eq!(status_of(&e.home(&b2)), 200);

    // 2. atomic replacement (rename over the file): the path names another
    // file, the answer is unavailable (never the old content), every
    // session ends, auth ends and the new process reads the new file
    let tmp = format!("{}/etc/passwd.new", e.d);
    let replaced = std::fs::read_to_string(&pw_path).unwrap().replace(
        text.lines().find(|l| l.starts_with("alice:")).unwrap(),
        &format!("alice:{}", bcrypt_hash("Synthetic-New-Pass-4")),
    );
    write(&tmp, replaced.as_bytes(), 0o640);
    std::fs::rename(&tmp, &pw_path).unwrap();
    let r = e.home(&a2);
    assert_eq!(status_of(&r), 503, "unavailable, not the old answer: {}", r);
    let code = e.restart_auth_after_exit();
    assert_eq!(code, 3);
    assert!(logtext(&e.auth.log).contains("reason=passwd_replaced"));
    assert!(logtext(&e.web.log).contains("event=sessions_ended"));
    assert!(ended(&e.home(&a2)));
    assert!(
        ended(&e.home(&b2)),
        "bob's entry is the same, the file is not"
    );
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 200, "old password");

    // 3. the user is removed
    let b3 = e.session("bob", "Synthetic-New-Pass-3");
    let without_bob: String = std::fs::read_to_string(&pw_path)
        .unwrap()
        .lines()
        .filter(|l| !l.starts_with("bob:"))
        .map(|l| format!("{}\n", l))
        .collect();
    write_in_place(&pw_path, &without_bob);
    assert!(body(&e.home(&b3)).contains("セッションが終了しました"));
    assert!(logtext(&e.auth.log).contains("reason=user_removed"));

    // 4. the file becomes writable by others: nobody is logged in (fail
    // closed) and every session ends; putting the mode back does not bring
    // the session back, a new login works
    let c = e.session("alice", "Synthetic-New-Pass-4");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o666)).unwrap();
    assert_eq!(status_of(&e.home(&c)), 503);
    assert_eq!(status_of(&e.login("alice", "Synthetic-New-Pass-4")), 503);
    assert!(logtext(&e.auth.log).contains("reason=passwd_untrusted"));
    std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(
        ended(&e.home(&c)),
        "never revived after the mode is restored"
    );
    assert_eq!(status_of(&e.home(&c)), 303);
    // malformed content: unavailable, never a success; the session does
    // not come back when the good content is written again
    let d = e.session("alice", "Synthetic-New-Pass-4");
    let good = std::fs::read_to_string(&pw_path).unwrap();
    write_in_place(&pw_path, &format!("{}no colon line\n", good));
    assert_eq!(status_of(&e.home(&d)), 503);
    write_in_place(&pw_path, &good);
    assert!(
        ended(&e.home(&d)),
        "never revived after the content is restored"
    );
    // the same bytes written again: the file changed, the session ends
    let f = e.session("alice", "Synthetic-New-Pass-4");
    assert_eq!(status_of(&e.home(&f)), 200);
    std::thread::sleep(Duration::from_millis(20));
    write_in_place(&pw_path, &good);
    assert!(ended(&e.home(&f)), "same bytes, new change time");
    // deleted: unavailable, auth ends; without a file nobody logs in; the
    // file put back: a new login is needed
    let g = e.session("alice", "Synthetic-New-Pass-4");
    std::fs::remove_file(&pw_path).unwrap();
    assert_eq!(status_of(&e.home(&g)), 503);
    e.restart_auth_after_exit();
    assert!(logtext(&e.auth.log).contains("event=passwd_unusable"));
    assert_eq!(status_of(&e.home(&g)), 303);
    assert_eq!(status_of(&e.login("alice", "Synthetic-New-Pass-4")), 503);
}

/// P3-3-B02: the auth role never goes on using a passwd file the
/// configured path no longer names, even when the old file keeps its name
/// elsewhere (link count 1): a renamed or replaced directory above it, a
/// symlink in its place.
#[test]
fn a_file_the_path_no_longer_names_is_never_used() {
    let mut e = Env::new("auth-dirswap");
    let etc = format!("{}/etc", e.d);
    let old_etc = format!("{}/etc.old", e.d);
    let a = e.session("alice", PW_ALICE);
    // the directory above the file is renamed and a new one takes its
    // place, with another password for alice
    std::fs::rename(&etc, &old_etc).unwrap();
    mkdir(&etc, 0o700);
    let text = std::fs::read_to_string(format!("{}/passwd", old_etc)).unwrap();
    let alice = text
        .lines()
        .find(|l| l.starts_with("alice:"))
        .unwrap()
        .to_string();
    let new_text = text.replace(
        &alice,
        &format!("alice:{}", bcrypt_hash("Synthetic-New-Pass-5")),
    );
    write(&format!("{}/passwd", etc), new_text.as_bytes(), 0o640);
    // the old file still has one link (in etc.old): it is not used
    let r = e.login("alice", PW_ALICE);
    assert_eq!(status_of(&r), 503, "never the old file's answer: {}", r);
    assert_eq!(e.restart_auth_after_exit(), 3);
    assert!(logtext(&e.auth.log).contains("reason=passwd_replaced"));
    assert!(ended(&e.home(&a)));
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 200, "old password");
    assert_eq!(status_of(&e.login("alice", "Synthetic-New-Pass-5")), 303);

    // a symlink put in the file's place (to a copy): never followed
    let b = e.session("alice", "Synthetic-New-Pass-5");
    let copy = format!("{}/passwd.copy", old_etc);
    write(&copy, new_text.as_bytes(), 0o640);
    let p = format!("{}/passwd", etc);
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&copy, &p).unwrap();
    assert_eq!(status_of(&e.home(&b)), 503);
    e.restart_auth_after_exit();
    assert!(logtext(&e.auth.log).contains("event=passwd_unusable"));
    assert_eq!(status_of(&e.login("alice", "Synthetic-New-Pass-5")), 503);
    assert_eq!(status_of(&e.home(&b)), 303);
}

/// P3-3-B03: a verification that runs past the limit is ended with the
/// whole auth process, also when the process was stopped (SIGSTOP) and
/// continued later; no result is sent late, the connection slots come
/// back, and the next login works.
#[test]
fn a_verification_past_the_deadline_is_ended() {
    // cost 13: long enough (release binary on the VMs: about half a
    // second) that the stop below always falls inside the verification
    let slow = bcrypt::hash_with_salt(PW_ALICE, 13, *b"synthetic-salt16")
        .unwrap()
        .to_string();
    let text = passwd_text().replace(
        &format!("alice:{}", bcrypt_hash(PW_ALICE)),
        &format!("alice:{}", slow),
    );
    let mut e = Env::with_passwd("auth-deadline", &text);
    let pid = rustix::process::Pid::from_raw(e.auth.pid() as i32).unwrap();
    let (form_cookie, token) = e.form();
    let body_text = format!("csrf={}&user=alice&password={}", enc(&token), enc(PW_ALICE));
    let addr = e.addr();
    let host = e.host();
    let origin = e.origin();
    let req = std::thread::spawn(move || {
        let t = Instant::now();
        let r = raw_post(addr, &host, &origin, &form_cookie, &body_text);
        (t.elapsed(), r)
    });
    // stop the auth process while it verifies
    std::thread::sleep(Duration::from_millis(150));
    let stopped_at = Instant::now();
    rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
    let (waited, r) = req.join().unwrap();
    assert_eq!(status_of(&r), 503, "{}", r);
    assert!(
        waited >= Duration::from_secs(9),
        "the web waited {:?}",
        waited
    );
    std::thread::sleep(Duration::from_millis(500));
    rustix::process::kill_process(pid, rustix::process::Signal::CONT).unwrap();
    let continued = Instant::now();
    let code = loop {
        if let Some(c) = e.auth.exited() {
            break c;
        }
        assert!(
            continued.elapsed() < Duration::from_secs(3),
            "auth still running after the deadline"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(code, 3);
    let log = logtext(&e.auth.log);
    let reason = if log.contains("reason=deadline") || log.contains("event=deadline_exceeded") {
        "deadline"
    } else {
        assert!(log.contains("reason=connection_lost"), "{}", log);
        "connection_lost"
    };
    eprintln!(
        "B03: auth stopped for {:?}, web answered 503 after {:?}, auth ended {:?} after SIGCONT (reason {})",
        stopped_at.elapsed() - continued.elapsed(),
        waited,
        continued.elapsed(),
        reason
    );
    assert!(!log.contains("result=ok"), "no late success: {}", log);
    assert!(logtext(&e.web.log).contains("auth_timeout"));
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
}

/// P3-3-NB01: a session that ends while its check waits for the auth role
/// (logout, a passwd change) never gets the protected page, even when the
/// answer that comes afterwards is ok.
#[test]
fn a_session_ended_while_its_check_waits_gets_nothing() {
    let e = Env::new("auth-race");
    let pid = rustix::process::Pid::from_raw(e.auth.pid() as i32).unwrap();
    let pw_path = format!("{}/etc/passwd", e.d);
    let home_later = |sid: String| {
        let addr = e.addr();
        let req = format!(
            "GET /nagiwrap/ HTTP/1.1\r\nHost: {}\r\nCookie: __Host-nagiwrap_session={}\r\nConnection: close\r\n\r\n",
            e.host(),
            sid
        );
        std::thread::spawn(move || https_raw(addr, default_client(), req.as_bytes()).unwrap().0)
    };
    let stop = || rustix::process::kill_process(pid, rustix::process::Signal::STOP).unwrap();
    let cont = || rustix::process::kill_process(pid, rustix::process::Signal::CONT).unwrap();

    // 1. logout while the check waits: the auth answer is ok (the file did
    // not change), the session is gone, nothing protected is shown
    let a = e.session("alice", PW_ALICE);
    let r = e.home(&a);
    let b = body(&r);
    let i = b.find("name=\"csrf\" value=\"").unwrap() + 19;
    let tok = b[i..b[i..].find('"').unwrap() + i].to_string();
    stop();
    let pending = home_later(a.clone());
    std::thread::sleep(Duration::from_millis(300));
    let lo = e.post(
        "/nagiwrap/logout",
        &format!("{}Cookie: __Host-nagiwrap_session={}\r\n", e.origin(), a),
        &format!("csrf={}", enc(&tok)),
    );
    assert_eq!(status_of(&lo), 200, "{}", lo);
    cont();
    let r = pending.join().unwrap();
    assert_eq!(status_of(&r), 303, "{}", r);
    assert!(!body(&r).contains(PW_ALICE) && !r.contains("ログアウト</button>"));
    assert!(logtext(&e.web.log).contains("session_ended_during_check"));

    // 2. the passwd file changes while the check waits: the check reads
    // the current file, the session ends
    let a = e.session("alice", PW_ALICE);
    stop();
    let pending = home_later(a.clone());
    std::thread::sleep(Duration::from_millis(300));
    let text = std::fs::read_to_string(&pw_path).unwrap();
    write_in_place(&pw_path, &format!("{}# a comment added\n", text));
    cont();
    let r = pending.join().unwrap();
    assert!(ended(&r), "{}", r);
    assert_eq!(status_of(&e.home(&a)), 303);
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
}

#[test]
fn auth_down_crash_and_restarts() {
    let mut e = Env::new("auth-down");
    let a = e.session("alice", PW_ALICE);
    // auth killed: nobody is logged in meanwhile (fail closed), the
    // session is kept
    e.auth.kill();
    let t = Instant::now();
    loop {
        let r = e.home(&a);
        if status_of(&r) == 503 {
            assert!(body(&r).contains("認証を一時的に利用できません"));
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "{}", r);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 503);
    // auth back: the old session does NOT work again (P3-3-R1-B02): the
    // 503 above already ended it (auth_lost); a new login does work
    e.start_auth();
    assert!(logtext(&e.web.log).contains("reason=auth_lost"));
    assert_eq!(status_of(&e.home(&a)), 303);
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
    let a = e.session("alice", PW_ALICE);
    // TLS reload (SIGHUP) keeps the sessions
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(e.web.pid() as i32).unwrap(),
        rustix::process::Signal::HUP,
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(status_of(&e.home(&a)), 200);
    // a web restart forgets every session (no revival); the auth role
    // ends with the web's connections and connects to the new web
    e.web.kill();
    let t = Instant::now();
    let code = loop {
        if let Some(c) = e.auth.exited() {
            break c;
        }
        assert!(t.elapsed() < Duration::from_secs(10), "auth did not end");
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, 3);
    assert!(logtext(&e.auth.log).contains("reason=connection_lost"));
    e.start_web();
    e.start_auth();
    assert_eq!(status_of(&e.home(&a)), 303);
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
    let _ = e.auth_starts;
}

/// A peer that plays the auth role badly: the web drops it and answers
/// unavailable, never ok.
#[test]
fn ipc_misbehaving_peers() {
    use std::os::unix::net::UnixStream;
    let mut e = Env::new("auth-ipc");
    let sock = e.sock.clone();
    // a third connection while two are live is refused
    let mut extra = UnixStream::connect(&sock).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut b = [0u8; 256];
    assert_eq!(extra.read(&mut b).unwrap_or(0), 0, "closed without a key");
    // the web closes the connection, then logs the refusal: wait for the line
    let t = Instant::now();
    while !logtext(&e.web.log).contains("reason=auth_connections_full") {
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "refusal not logged: {}",
            logtext(&e.web.log)
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    // replace auth by fake peers
    e.auth.kill();
    std::thread::sleep(Duration::from_millis(300));
    let a = |mode: &'static str| {
        let sock = sock.clone();
        std::thread::spawn(move || {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let mut buf = vec![0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let first = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(first.starts_with("K ") && first.len() == 67, "{:?}", first);
            if mode == "no-hello" {
                let _ = s.write_all(b"X\n");
                return;
            }
            s.write_all(b"H 00112233445566778899aabbccddeeff\n")
                .unwrap();
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            if n == 0 {
                return;
            }
            assert!(req.starts_with("V "), "{:?}", req);
            // the password reaches auth only hex-encoded on this socket
            assert!(!req.contains(PW_ALICE));
            let reply: Vec<u8> = match mode {
                "wrong-id" => format!("R 999999 ok {}\n", "00".repeat(16)).into_bytes(),
                "garbage" => b"R 1 maybe\n".to_vec(),
                "huge" => vec![b'R'; 5000],
                "fd" => b"R 1 ok\n".to_vec(), // an ok without fingerprint
                "silent" => {
                    std::thread::sleep(Duration::from_secs(13));
                    return;
                }
                _ => unreachable!(),
            };
            let _ = s.write_all(&reply);
            std::thread::sleep(Duration::from_millis(500));
        })
    };
    for mode in ["no-hello", "wrong-id", "garbage", "huge", "fd", "silent"] {
        let h = a(mode);
        std::thread::sleep(Duration::from_millis(300));
        let r = e.login("alice", PW_ALICE);
        assert_eq!(status_of(&r), 503, "{}: {}", mode, r);
        assert!(
            set_cookie(&r, "__Host-nagiwrap_session").is_none(),
            "{}",
            mode
        );
        h.join().unwrap();
    }
    let logs = logtext(&e.web.log);
    assert!(logs.contains("reason=auth_hello_failed"));
    assert!(logs.contains("reason=auth_connection_broken"));
    assert!(logs.contains("reason=auth_timeout"));
    // the real auth again
    std::thread::sleep(Duration::from_millis(300));
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
}

/// The auth role refuses an unsafe passwd file: nobody can log in (and it
/// says why in Japanese), it never authenticates from it.
#[test]
fn unsafe_passwd_files_are_not_used() {
    use std::os::unix::fs::PermissionsExt;
    let mut e = Env::new("auth-unsafe");
    let pw_path = format!("{}/etc/passwd", e.d);
    let good = std::fs::read_to_string(&pw_path).unwrap();
    // writable by group: refused at start
    std::fs::set_permissions(&pw_path, std::fs::Permissions::from_mode(0o660)).unwrap();
    e.auth.kill();
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 503);
    assert!(logtext(&e.auth.log).contains("event=passwd_unusable"));
    assert!(logtext(&e.auth.log).contains("Nagios の passwd ファイルを安全に読めない"));
    // a symlink to a good file: refused
    std::fs::remove_file(&pw_path).unwrap();
    write(&format!("{}/etc/real", e.d), good.as_bytes(), 0o640);
    std::os::unix::fs::symlink(format!("{}/etc/real", e.d), &pw_path).unwrap();
    e.auth.kill();
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 503);
    // a FIFO in its place: refused without blocking
    std::fs::remove_file(&pw_path).unwrap();
    let st = Command::new("mkfifo").arg(&pw_path).status().unwrap();
    assert!(st.success());
    e.auth.kill();
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 503);
    // a hard link (two names): refused
    std::fs::remove_file(&pw_path).unwrap();
    std::fs::hard_link(format!("{}/etc/real", e.d), &pw_path).unwrap();
    e.auth.kill();
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 503);
    // safe again
    std::fs::remove_file(&pw_path).unwrap();
    write(&pw_path, good.as_bytes(), 0o640);
    e.auth.kill();
    e.start_auth();
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
}

/// The auth role refuses to start as root, and with arguments it does not
/// know. (Root is not available in this test; the check is the first one
/// and is covered by the Linux acceptance run with a unit as root.)
#[test]
fn auth_command_line() {
    for args in [
        vec!["__auth", "--config"],
        vec!["__auth", "--config", "/x", "y"],
        vec!["__auth", "--path", "/etc/shadow"],
    ] {
        let o = Command::new(BIN).args(&args).env_clear().output().unwrap();
        assert_ne!(o.status.code(), Some(0), "{:?}", args);
        assert!(String::from_utf8_lossy(&o.stderr).contains("start_failed"));
    }
}

/// P3-3-B01: the file state in the fingerprint changes with any change
/// of the file, also when the same bytes are written again.
#[test]
fn the_state_changes_with_any_change_of_the_file() {
    let dir = std::env::temp_dir().join(format!("nw-state-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f");
    std::fs::write(&p, b"a:x\n").unwrap();
    let st = |p: &std::path::Path| {
        nagiwrap::authd::state_of(
            &rustix::fs::statat(rustix::fs::CWD, p, rustix::fs::AtFlags::empty()).unwrap(),
        )
    };
    let a = st(&p);
    assert_eq!(a, st(&p));
    // the same bytes written again: the change time moves on
    std::thread::sleep(Duration::from_millis(20));
    std::fs::write(&p, b"a:x\n").unwrap();
    assert_ne!(a, st(&p));
    let b = st(&p);
    use std::os::unix::fs::PermissionsExt;
    std::thread::sleep(Duration::from_millis(20));
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_ne!(b, st(&p));
    let _ = std::fs::remove_file(&p);
    let _ = std::fs::remove_dir(&dir);
}

/// P3-3-R1-NB01: the passwd changes while the expensive bcrypt check runs:
/// no success is returned and no session is made. The file restored, a
/// login with the same stored hash works.
#[test]
fn a_passwd_change_during_the_verification_is_not_accepted() {
    let slow = format!(
        "alice:{}\n",
        bcrypt::hash_with_salt(PW_ALICE, 12, *b"synthetic-salt16").unwrap()
    );
    let e = Env::with_passwd("slow-verify", &slow);
    let addr = e.addr();
    let host = e.host();
    let origin = e.origin();
    let (pre, tok) = e.form();
    let body = format!("csrf={}&user=alice&password={}", enc(&tok), enc(PW_ALICE));
    let path = format!("{}/etc/passwd", e.d);
    let before = std::fs::read_to_string(&path).unwrap();
    let r = std::thread::scope(|s| {
        let t = s.spawn(|| raw_post(addr, &host, &origin, &pre, &body));
        std::thread::sleep(Duration::from_millis(50));
        write_in_place(&path, &format!("{}# changed during the check\n", before));
        t.join().unwrap()
    });
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(set_cookie(&r, "__Host-nagiwrap_session").is_none());
    assert!(
        logtext(&e.auth.log).contains("passwd_changed_during_verification"),
        "{}",
        logtext(&e.auth.log)
    );
    write_in_place(&path, &before);
    let r = e.login("alice", PW_ALICE);
    assert_eq!(status_of(&r), 303, "{}", r);
}

/// P3-3-R1-B02: an auth process replaced between two requests (no HTTP
/// request meanwhile) never brings a session back.
#[test]
fn a_restarted_auth_does_not_revive_a_session() {
    let mut e = Env::new("auth-restart");
    let a = e.session("alice", PW_ALICE);
    e.auth.kill();
    e.start_auth();
    let r = e.home(&a);
    assert_eq!(status_of(&r), 503, "{}", r);
    assert!(
        logtext(&e.web.log).contains("reason=auth_replaced"),
        "{}",
        logtext(&e.web.log)
    );
    assert_eq!(status_of(&e.home(&a)), 303);
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
}

/// P3-3-R1-B01: with systemd's watchdog environment the auth writes
/// `WATCHDOG=1` on the notify socket it connected before its filters, stops
/// writing while it is stopped, and writes again after SIGCONT. Its
/// isolation is unchanged: it starts (its own self-check requires that no
/// socket can be made afterwards).
#[test]
fn watchdog_notifications_follow_the_process() {
    use rustix::process::{kill_process, Pid, Signal};
    let path = format!("/tmp/nw-wd-{}.sock", std::process::id());
    let _ = std::fs::remove_file(&path);
    let sock = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let e = Env::with_watchdog("watchdog", &path, 2_000_000);
    let mut b = [0u8; 64];
    let n = sock.recv(&mut b).unwrap();
    assert_eq!(&b[..n], b"WATCHDOG=1");
    let pid = Pid::from_raw(e.auth.pid() as i32).unwrap();
    kill_process(pid, Signal::STOP).unwrap();
    sock.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    while sock.recv(&mut b).is_ok() {}
    sock.set_read_timeout(Some(Duration::from_millis(1200)))
        .unwrap();
    assert!(sock.recv(&mut b).is_err(), "nothing while stopped");
    kill_process(pid, Signal::CONT).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let n = sock.recv(&mut b).unwrap();
    assert_eq!(&b[..n], b"WATCHDOG=1");
    assert_eq!(status_of(&e.login("alice", PW_ALICE)), 303);
    let _ = std::fs::remove_file(&path);
}

/// P3-3-R1-B01: a watchdog meant for this process whose notify socket
/// cannot be reached is a start failure, not a run without the outer limit.
#[test]
fn an_unreachable_notify_socket_does_not_start() {
    let mut e = Env::new("watchdog-bad");
    e.auth.kill();
    let o = Command::new(BIN)
        .args(["__auth", "--config", &e.cfg])
        .env_clear()
        .env("NOTIFY_SOCKET", "/nonexistent/nw-notify.sock")
        .env("WATCHDOG_USEC", "1000000")
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("reason=watchdog_notify"), "{}", err);
}
