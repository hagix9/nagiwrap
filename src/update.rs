//! `db update` (Phase 2-2, Owner rulings P2-2-O01 / O02): fetch one signed
//! bundle over HTTPS and hand its text to the same verification and atomic
//! import as `db import FILE` (the caller, `lib.rs`, passes it to the store; this module writes nothing). This is the only
//! module of the product that uses the network, and only `db update`
//! calls it (static check in `tests/db_export.rs`).
//!
//! - HTTPS only (also after redirects), certificate and host name
//!   verification by rustls (ring provider). There is no switch to turn
//!   verification off and no HTTP fallback.
//! - Root certificates: the OS bundle, or a CA file the administrator names
//!   with `--ca-file`. Both are read with the safe reader and must be owned
//!   by root (an ordinary user: root or the user) and not writable by group
//!   or others; a privileged process also needs a root-owned path
//!   (`safefs::read_owned_text`). Environment variables such as
//!   `SSL_CERT_FILE` are never used. No built-in root set (webpki-roots).
//! - Proxy: `https_proxy` / `HTTPS_PROXY`, else `http_proxy` /
//!   `HTTP_PROXY` (an `http://` proxy reached with CONNECT; TLS is end to
//!   end, so the proxy cannot change the content without failing the
//!   certificate check, and the bundle is signed in any case), and
//!   `no_proxy` / `NO_PROXY`. Taken from the environment the caller passes
//!   in, never read here directly. A proxy's user name and password are
//!   never printed: messages show `http://host:port` only.
//! - Redirects (Phase 2-2-R1, NB02) are followed here, not by the client
//!   library: every hop is checked again (https only, no user name or
//!   password in the URL) and its proxy is chosen again from the
//!   environment for its own host, so a redirect never turns a proxied
//!   request into a direct connection or the reverse against `NO_PROXY`.
//!   The proxy's credentials go only to the proxy (CONNECT); no
//!   authorization header is sent to the redirect target.
//! - Bounded: connect and response timeouts, a total timeout, at most
//!   [`MAX_REDIRECTS`] redirects, at most `dbsig::MAX_BUNDLE` bytes. Errors
//!   are reported as fixed codes; the client library's own messages (which
//!   may contain URLs or proxy details) are never shown.
//! - No production URL is built in: the URL comes from `--url`.

use crate::safefs;
use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

pub const MAX_REDIRECTS: u32 = 3;
pub const MAX_URL: usize = 2048;
pub const MAX_CA_FILE: u64 = 4 * 1024 * 1024;

/// The OS CA bundles, in the order tried. EL7 to EL10 ship the first
/// (`update-ca-trust`); the second is the traditional EL name (a symlink to
/// the first on EL8 and later). The last two are the Debian and macOS names,
/// for development hosts only. A bundle that exists but is not trusted
/// stops the search (fail closed) instead of falling through.
pub const SYSTEM_CA_FILES: &[&str] = &[
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/cert.pem",
];

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub connect: Duration,
    pub response: Duration,
    pub total: Duration,
    pub max_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            connect: Duration::from_secs(20),
            response: Duration::from_secs(60),
            total: Duration::from_secs(300),
            max_bytes: crate::dbsig::MAX_BUNDLE,
        }
    }
}

/// A failure before the bundle reaches verification: a fixed code and a
/// short detail that never contains a URL query, a user name or password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetError {
    pub code: &'static str,
    pub detail: String,
}

fn err(code: &'static str, detail: impl Into<String>) -> NetError {
    NetError {
        code,
        detail: detail.into(),
    }
}

/// Where the root certificates come from.
#[derive(Clone, Debug)]
pub enum CaSource {
    System,
    File(String),
}

/// A checked `https://` URL: no user information, no whitespace or control
/// characters, a host, at most [`MAX_URL`] bytes.
pub fn check_url(u: &str) -> Result<(), &'static str> {
    if u.len() > MAX_URL {
        return Err("the URL is too long");
    }
    if u.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("the URL contains spaces or control characters");
    }
    let Some(rest) = u.strip_prefix("https://") else {
        return Err("only https:// URLs are accepted");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("the URL must not contain a user name or password");
    }
    if host_of(u).is_none_or(str::is_empty) {
        return Err("the URL has no host");
    }
    Ok(())
}

/// The host of an `https://` URL (lowercase, without brackets or port).
pub fn host_of(u: &str) -> Option<&str> {
    let rest = u.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    Some(strip_port(authority))
}

fn strip_port(hp: &str) -> &str {
    if let Some(r) = hp.strip_prefix('[') {
        return r.split(']').next().unwrap_or("");
    }
    match hp.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => hp,
    }
}

/// A URL for messages: scheme, host and path (no user information, no
/// query or fragment), sanitized.
pub fn display_url(u: &str) -> String {
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
    let auth = auth.rsplit_once('@').map_or(auth, |(_, a)| a);
    let s = if path.is_empty() {
        format!("{}://{}", scheme, auth)
    } else {
        format!("{}://{}/{}", scheme, auth, path)
    };
    crate::parse::sanitize(&s)
}

/// A proxy from the environment.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxySpec {
    pub host: String,
    pub port: u16,
    user: Option<String>,
    pass: Option<String>,
}

impl std::fmt::Debug for ProxySpec {
    // Never prints the user name or password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ProxySpec({})", self.display())
    }
}

impl ProxySpec {
    /// `http://host:port`, plus a note when credentials are set (their
    /// values are never shown).
    pub fn display(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let s = format!("http://{}:{}", h, self.port);
        let s = crate::parse::sanitize(&s);
        if self.user.is_some() {
            format!("{} (credentials set, not shown)", s)
        } else {
            s
        }
    }
}

fn pct_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Parse a proxy value: `http://[user[:pass]@]host[:port][/]` or the same
/// without a scheme. Other schemes (https, socks) are refused, not ignored.
/// The port defaults to 80.
pub fn parse_proxy(v: &str) -> Result<ProxySpec, NetError> {
    let bad = |why: &str| err("proxy_invalid", why.to_string());
    if v.len() > MAX_URL || v.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(bad("the proxy setting is too long or contains spaces"));
    }
    let rest = match v.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("http") => r,
        Some(_) => return Err(bad("only http:// proxies are supported")),
        None => v,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    if rest.contains(['/', '?', '#']) {
        return Err(bad("the proxy setting has a path"));
    }
    let (userinfo, hp) = match rest.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, rest),
    };
    let (user, pass) = match userinfo {
        None => (None, None),
        Some(u) => {
            let (a, b) = match u.split_once(':') {
                Some((a, b)) => (a, Some(b)),
                None => (u, None),
            };
            let a =
                pct_decode(a).ok_or_else(|| bad("bad percent-encoding in the proxy setting"))?;
            let b = b
                .map(|b| {
                    pct_decode(b).ok_or_else(|| bad("bad percent-encoding in the proxy setting"))
                })
                .transpose()?;
            (Some(a), b)
        }
    };
    let (host, port) = if let Some(r) = hp.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or_else(|| bad("bad proxy host"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| bad("bad proxy port"))?,
            None if after.is_empty() => 80,
            None => return Err(bad("bad proxy host")),
        };
        (h.to_string(), port)
    } else {
        match hp.rsplit_once(':') {
            Some((h, p)) => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| bad("bad proxy port"))?,
            ),
            None => (hp.to_string(), 80),
        }
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
        || port == 0
    {
        return Err(bad("bad proxy host or port"));
    }
    Ok(ProxySpec {
        host: host.to_ascii_lowercase(),
        port,
        user,
        pass,
    })
}

/// Does a `NO_PROXY` value exempt `host`? Entries are separated by commas;
/// `*` matches every host; `example.com`, `.example.com` and
/// `*.example.com` match the domain and its subdomains (as curl does); a
/// port on an entry is ignored; IP addresses match exactly. CIDR ranges are
/// not supported (such an entry matches nothing, so the proxy is used).
pub fn no_proxy_matches(no_proxy: &str, host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    no_proxy.split(',').any(|e| {
        let e = e.trim();
        if e == "*" {
            return true;
        }
        let e = strip_port(e)
            .trim_start_matches('*')
            .trim_start_matches('.');
        let e = e.trim_end_matches('.').to_ascii_lowercase();
        !e.is_empty()
            && !e.contains('/')
            && (host == e
                || (host.len() > e.len()
                    && host.ends_with(&e)
                    && host.as_bytes()[host.len() - e.len() - 1] == b'.'))
    })
}

/// The proxy for `url` from the environment `env` (the caller's; this
/// module reads no environment itself). `None`: connect directly.
pub fn proxy_for(
    url: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<ProxySpec>, NetError> {
    let get = |k: &str| env(k).filter(|v| !v.trim().is_empty());
    // httpoxy: in a CGI environment HTTP_PROXY can come from a request
    // header; nagiwrap has no CGI runner, but never trust it there.
    let cgi = env("REQUEST_METHOD").is_some() || env("GATEWAY_INTERFACE").is_some();
    let value = get("https_proxy")
        .or_else(|| get("HTTPS_PROXY"))
        .or_else(|| get("http_proxy"))
        .or_else(|| if cgi { None } else { get("HTTP_PROXY") });
    let Some(value) = value else {
        return Ok(None);
    };
    let host = host_of(url).unwrap_or("");
    if let Some(np) = get("no_proxy").or_else(|| get("NO_PROXY")) {
        if no_proxy_matches(&np, host) {
            return Ok(None);
        }
    }
    parse_proxy(value.trim()).map(Some)
}

/// Read the root certificates' text (the parent of the fetch, Phase 4-6:
/// the trust decision stays with the caller). `strict`: the rule of a
/// privileged process (root-owned path and file). Returns the text and the
/// path it came from.
pub fn read_ca(ca: &CaSource, strict: bool) -> Result<(String, String), NetError> {
    match ca {
        CaSource::File(p) => {
            let t = safefs::read_owned_text_opts(p, MAX_CA_FILE, strict).map_err(|e| {
                err(
                    "ca_untrusted",
                    format!("{}: {}", crate::parse::sanitize(p), e.code()),
                )
            })?;
            Ok((t, p.clone()))
        }
        CaSource::System => {
            for p in SYSTEM_CA_FILES {
                match safefs::read_owned_text_opts(p, MAX_CA_FILE, strict) {
                    Ok(t) => return Ok((t, p.to_string())),
                    Err(crate::host::Unavail::NotFound) => continue,
                    Err(e) => return Err(err("ca_untrusted", format!("{}: {}", p, e.code()))),
                }
            }
            Err(err("ca_unavailable", "no OS CA bundle was found"))
        }
    }
}

/// Parse root certificates read by [`read_ca`] (`path` only for messages).
pub fn parse_roots(
    text: &str,
    path: &str,
) -> Result<Vec<ureq::tls::Certificate<'static>>, NetError> {
    let mut certs = Vec::new();
    for item in ureq::tls::parse_pem(text.as_bytes()) {
        match item {
            Ok(ureq::tls::PemItem::Certificate(c)) => certs.push(c),
            Ok(_) => {}
            Err(_) => {
                return Err(err(
                    "ca_invalid",
                    format!(
                        "{}: not a PEM certificate bundle",
                        crate::parse::sanitize(path)
                    ),
                ))
            }
        }
    }
    if certs.is_empty() {
        return Err(err(
            "ca_invalid",
            format!("{}: no certificates", crate::parse::sanitize(path)),
        ));
    }
    Ok(certs)
}

/// Read and parse the root certificates. `strict`: the rule of a
/// privileged process (root-owned path and file).
pub fn load_roots(
    ca: &CaSource,
    strict: bool,
) -> Result<(Vec<ureq::tls::Certificate<'static>>, String), NetError> {
    let (text, path) = read_ca(ca, strict)?;
    Ok((parse_roots(&text, &path)?, path))
}

/// The library's proxy for a parsed setting (CONNECT over HTTP).
fn ureq_proxy(p: &ProxySpec) -> Result<ureq::Proxy, NetError> {
    // An IPv6 literal needs brackets in the proxy URI the library builds
    // from host and port.
    let host = if p.host.contains(':') {
        format!("[{}]", p.host)
    } else {
        p.host.clone()
    };
    let mut b = ureq::Proxy::builder(ureq::ProxyProtocol::Http)
        .host(&host)
        .port(p.port);
    if let Some(u) = &p.user {
        b = b.username(u);
    }
    if let Some(pw) = &p.pass {
        b = b.password(pw);
    }
    b.build()
        .map_err(|_| err("proxy_invalid", "bad proxy setting"))
}

fn error_code(e: &ureq::Error) -> NetError {
    match e {
        ureq::Error::StatusCode(c) => err("http_status", format!("HTTP {}", c)),
        ureq::Error::Timeout(_) => err("timeout", "timed out"),
        ureq::Error::HostNotFound => err("host_not_found", "host name not found"),
        ureq::Error::ConnectionFailed => err("connect_failed", "connection failed"),
        ureq::Error::Tls(_)
        | ureq::Error::Rustls(_)
        | ureq::Error::Pem(_)
        | ureq::Error::TlsRequired => err(
            "tls_failed",
            "the server certificate could not be verified or TLS failed",
        ),
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => {
            err("too_many_redirects", "too many or invalid redirects")
        }
        ureq::Error::RequireHttpsOnly(_) => err("not_https", "redirected to a non-https URL"),
        ureq::Error::ConnectProxyFailed(_) | ureq::Error::InvalidProxyUrl => {
            err("proxy_failed", "the proxy refused or failed the connection")
        }
        ureq::Error::BodyExceedsLimit(_) => err("too_large", "the response is too large"),
        ureq::Error::LargeResponseHeader(..) => err("download_failed", "response header too large"),
        // rustls reports certificate and handshake failures through
        // io::Error.
        ureq::Error::Io(io)
            if io
                .get_ref()
                .is_some_and(|i| i.downcast_ref::<rustls::Error>().is_some()) =>
        {
            err(
                "tls_failed",
                "the server certificate could not be verified or TLS failed",
            )
        }
        ureq::Error::Io(io) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => err("connect_failed", "connection refused"),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
                err("timeout", "timed out")
            }
            std::io::ErrorKind::UnexpectedEof => err(
                "download_incomplete",
                "the connection closed before the response was complete",
            ),
            _ => err("download_failed", "I/O error"),
        },
        _ => err("download_failed", "request failed"),
    }
}

/// The target of a redirect from `base`: an absolute `https://` URL, a
/// scheme-relative `//host/path` or an absolute path `/path` (same host).
/// Anything else (another scheme, a relative path) is refused.
pub fn redirect_target(base: &str, location: &str) -> Result<String, NetError> {
    let bad = || err("too_many_redirects", "too many or invalid redirects");
    let loc = location.trim();
    let next = if loc.starts_with("https://") {
        loc.to_string()
    } else if let Some(r) = loc.strip_prefix("//") {
        format!("https://{}", r)
    } else if loc.starts_with('/') {
        let rest = base.strip_prefix("https://").ok_or_else(bad)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        format!("https://{}{}", authority, loc)
    } else if loc.contains("://") {
        return Err(err("not_https", "redirected to a non-https URL"));
    } else {
        return Err(bad());
    };
    check_url(&next).map_err(|_| {
        if next.starts_with("https://") {
            bad()
        } else {
            err("not_https", "redirected to a non-https URL")
        }
    })?;
    Ok(next)
}

/// GET `url` and return its text (UTF-8), at most `limits.max_bytes`.
/// Only a 200 response is accepted; a body that ends early, is larger than
/// the limit or is not UTF-8 is refused. Nothing is written anywhere.
/// `proxy_of` gives the proxy for each URL requested (the first and every
/// redirect target).
pub fn fetch(
    url: &str,
    roots: Vec<ureq::tls::Certificate<'static>>,
    proxy_of: &dyn Fn(&str) -> Result<Option<ProxySpec>, NetError>,
    limits: &Limits,
) -> Result<String, NetError> {
    check_url(url).map_err(|e| err("url_invalid", e))?;
    let started = std::time::Instant::now();
    let mut cur = url.to_string();
    for hop in 0..=MAX_REDIRECTS {
        let left = limits
            .total
            .checked_sub(started.elapsed())
            .ok_or_else(|| err("timeout", "timed out"))?;
        let proxy = proxy_of(&cur)?;
        match fetch_one(&cur, roots.clone(), proxy.as_ref(), limits, left)? {
            Hop::Body(t) => return Ok(t),
            Hop::Redirect(loc) => {
                if hop == MAX_REDIRECTS {
                    break;
                }
                cur = redirect_target(&cur, &loc)?;
            }
        }
    }
    Err(err("too_many_redirects", "too many or invalid redirects"))
}

enum Hop {
    Body(String),
    Redirect(String),
}

/// One request, no redirect followed.
fn fetch_one(
    url: &str,
    roots: Vec<ureq::tls::Certificate<'static>>,
    proxy: Option<&ProxySpec>,
    limits: &Limits,
    total: Duration,
) -> Result<Hop, NetError> {
    // ring: marked deprecated in rustls 0.23.48 only because it has no
    // post-quantum key exchange; the classical TLS 1.2 / 1.3 suites stay
    // supported. aws-lc-rs would need a C/CMake build for the musl target.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider)
        .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
        .disable_verification(false)
        .build();
    let proxy = proxy.map(ureq_proxy).transpose()?;
    // `proxy` is always set explicitly: the library's default would read
    // the process environment itself.
    let agent = ureq::Agent::config_builder()
        .https_only(true)
        .http_status_as_error(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .timeout_connect(Some(limits.connect))
        .timeout_recv_response(Some(limits.response))
        .timeout_global(Some(total))
        .user_agent(format!("nagiwrap/{}", env!("CARGO_PKG_VERSION")))
        .accept("application/json")
        .max_idle_connections(0)
        .proxy(proxy)
        .tls_config(tls)
        .build()
        .new_agent();
    let mut resp = agent.get(url).call().map_err(|e| error_code(&e))?;
    let code = resp.status().as_u16();
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        let loc = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.len() <= MAX_URL)
            .ok_or_else(|| err("too_many_redirects", "too many or invalid redirects"))?;
        return Ok(Hop::Redirect(loc.to_string()));
    }
    if resp.status().as_u16() != 200 {
        return Err(err(
            "http_status",
            format!("HTTP {}", resp.status().as_u16()),
        ));
    }
    let mut buf = Vec::new();
    let r = resp
        .body_mut()
        .with_config()
        .limit(limits.max_bytes)
        .reader()
        .take(limits.max_bytes + 1)
        .read_to_end(&mut buf);
    if let Err(e) = r {
        // ureq reports its own errors through io::Error.
        let inner = e
            .get_ref()
            .and_then(|i| i.downcast_ref::<ureq::Error>())
            .map(error_code);
        return Err(inner.unwrap_or_else(|| error_code(&ureq::Error::Io(e))));
    }
    if buf.len() as u64 > limits.max_bytes {
        return Err(err("too_large", "the response is too large"));
    }
    String::from_utf8(buf)
        .map(Hop::Body)
        .map_err(|_| err("not_utf8", "the response is not UTF-8 text"))
}

// ------------------------------------------------------------------------
// Phase 4-6 (Owner ruling O02 of Phase 2-2, P2-2-U06 / NB01 / R-F3,
// O-P3-06): the fetch in an unprivileged child.
//
// A privileged `db update` does no TLS or HTTP itself. The parent (root)
// makes every local check and reads the CA bundle with the root rules
// ([`read_ca`]); it then starts this executable as a child
// ([`crate::privsep::FETCH_ARG`]), which gives up root itself before it
// reads anything (`privsep::enter_child`: uid and gid `UNPRIV_ID`, no
// supplementary groups, no capabilities, `no_new_privs`, non-dumpable,
// descriptors 0 to 2 only, a fixed environment, own session, killed with
// its parent) and sets resource limits. The request (URL, CA text, the
// proxy variables with their credentials, the limits) reaches the child
// only through its stdin pipe: never arguments, environment or files, and
// a non-dumpable process's memory and pipes cannot be read by another
// process with the same uid. The child answers on stdout with the bytes of
// the response or a fixed error code. The parent does not parse TLS or
// HTTP: it bounds the time and the size of the answer, accepts only a
// known error code (a sanitized, bounded detail), and passes the bytes to
// the same signature check, rollback rules and atomic import as
// `db import`, which keep the DB unchanged unless everything holds. When
// the child cannot be started, cannot give up root, times out or answers
// anything else, the update fails ("fetch_isolation_failed") and the DB is
// kept: there is no fallback to a fetch as root.

/// The answer's and the request's format tag.
const WIRE: &[u8] = b"NWFETCH1\n";
/// The longest request read by the child (URL, CA bundle, proxy variables).
const MAX_REQUEST: u64 = MAX_URL as u64 + MAX_CA_FILE + 64 * 1024;
/// The longest proxy variable passed.
const MAX_ENV_VALUE: usize = 4096;
/// Time on top of [`Limits::total`] for the child to start, give up root
/// and answer; then it is killed.
pub const FETCH_GRACE: Duration = Duration::from_secs(15);
/// Error code of a fetch that could not run in the unprivileged child.
pub const ISOLATION_FAILED: &str = "fetch_isolation_failed";
/// The only variables of the caller's environment passed to the child
/// (the proxy settings, and the CGI markers of [`proxy_for`]).
pub const PROXY_ENV: &[&str] = &[
    "https_proxy",
    "HTTPS_PROXY",
    "http_proxy",
    "HTTP_PROXY",
    "no_proxy",
    "NO_PROXY",
    "REQUEST_METHOD",
    "GATEWAY_INTERFACE",
];
/// Every error code the fetch can give; anything else from the child is
/// [`ISOLATION_FAILED`].
const FETCH_CODES: &[&str] = &[
    "url_invalid",
    "timeout",
    "http_status",
    "host_not_found",
    "connect_failed",
    "tls_failed",
    "too_many_redirects",
    "not_https",
    "proxy_failed",
    "proxy_invalid",
    "too_large",
    "download_failed",
    "download_incomplete",
    "not_utf8",
    "ca_invalid",
];

/// One fetch: what the child needs, nothing else.
#[derive(Clone)]
pub struct FetchRequest {
    pub url: String,
    pub ca_pem: String,
    pub env: Vec<(String, String)>,
    pub limits: Limits,
}

/// Never shows the proxy variables (they may hold credentials).
impl std::fmt::Debug for FetchRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FetchRequest")
            .field("url", &display_url(&self.url))
            .field("ca_bytes", &self.ca_pem.len())
            .field(
                "env_keys",
                &self.env.iter().map(|(k, _)| k).collect::<Vec<_>>(),
            )
            .field("limits", &self.limits)
            .finish()
    }
}

impl FetchRequest {
    /// The request, with the [`PROXY_ENV`] variables of `env`.
    pub fn new(
        url: &str,
        ca_pem: String,
        env: &dyn Fn(&str) -> Option<String>,
        limits: Limits,
    ) -> Self {
        let env = PROXY_ENV
            .iter()
            .filter_map(|k| env(k).map(|v| (k.to_string(), v)))
            .collect();
        FetchRequest {
            url: url.to_string(),
            ca_pem,
            env,
            limits,
        }
    }

    fn var(&self, k: &str) -> Option<String> {
        self.env
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    }
}

/// The fetch of `req` in this process (the child, and test hosts).
pub fn fetch_request(req: &FetchRequest) -> Result<String, NetError> {
    let roots = parse_roots(&req.ca_pem, "CA")?;
    let env = |k: &str| req.var(k);
    let proxy_of = |u: &str| proxy_for(u, &env);
    fetch(&req.url, roots, &proxy_of, &req.limits)
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(b.len().to_string().as_bytes());
    out.push(b'\n');
    out.extend_from_slice(b);
}

/// A reader of [`put`] fields with bounds.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, max: usize) -> Option<&'a [u8]> {
        let nl = self.0.iter().take(12).position(|b| *b == b'\n')?;
        let digits = &self.0[..nl];
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let n: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
        if n > max || self.0.len() < nl + 1 + n {
            return None;
        }
        let v = &self.0[nl + 1..nl + 1 + n];
        self.0 = &self.0[nl + 1 + n..];
        Some(v)
    }
    fn text(&mut self, max: usize) -> Option<String> {
        String::from_utf8(self.take(max)?.to_vec()).ok()
    }
    fn num(&mut self) -> Option<u64> {
        self.text(20)?.parse().ok()
    }
}

pub fn encode_request(req: &FetchRequest) -> Vec<u8> {
    let mut out = WIRE.to_vec();
    put(&mut out, req.url.as_bytes());
    put(&mut out, req.ca_pem.as_bytes());
    for d in [req.limits.connect, req.limits.response, req.limits.total] {
        put(&mut out, d.as_millis().to_string().as_bytes());
    }
    put(&mut out, req.limits.max_bytes.to_string().as_bytes());
    put(&mut out, req.env.len().to_string().as_bytes());
    for (k, v) in &req.env {
        put(&mut out, k.as_bytes());
        put(&mut out, v.as_bytes());
    }
    out
}

/// The request the child accepts: well formed, within every bound, only
/// [`PROXY_ENV`] names, limits no larger than the defaults.
pub fn decode_request(b: &[u8]) -> Option<FetchRequest> {
    let mut f = Fields(b.strip_prefix(WIRE)?);
    let url = f.text(MAX_URL)?;
    let ca_pem = f.text(MAX_CA_FILE as usize)?;
    let d = Limits::default();
    let ms =
        |v: u64, max: Duration| (v <= max.as_millis() as u64).then(|| Duration::from_millis(v));
    let connect = ms(f.num()?, d.connect)?;
    let response = ms(f.num()?, d.response)?;
    let total = ms(f.num()?, d.total)?;
    let max_bytes = f.num().filter(|n| *n <= d.max_bytes)?;
    let n = f.num().filter(|n| *n as usize <= PROXY_ENV.len())?;
    let mut env = Vec::new();
    for _ in 0..n {
        let k = f.text(64)?;
        let v = f.text(MAX_ENV_VALUE)?;
        if !PROXY_ENV.contains(&k.as_str()) || env.iter().any(|(e, _)| *e == k) {
            return None;
        }
        env.push((k, v));
    }
    if !f.0.is_empty() {
        return None;
    }
    Some(FetchRequest {
        url,
        ca_pem,
        env,
        limits: Limits {
            connect,
            response,
            total,
            max_bytes,
        },
    })
}

pub fn encode_reply(r: &Result<String, NetError>) -> Vec<u8> {
    let mut out = WIRE.to_vec();
    match r {
        Ok(t) => {
            put(&mut out, b"ok");
            put(&mut out, t.as_bytes());
        }
        Err(e) => {
            put(&mut out, b"err");
            put(&mut out, e.code.as_bytes());
            put(&mut out, e.detail.as_bytes());
        }
    }
    out
}

/// The child's answer as the parent accepts it: the body within
/// `max_bytes` and UTF-8, or a known code with a sanitized detail of at
/// most 200 characters. Anything else is [`ISOLATION_FAILED`].
pub fn decode_reply(b: &[u8], max_bytes: u64) -> Result<String, NetError> {
    let bad = || err(ISOLATION_FAILED, "the fetch helper gave no valid answer");
    let mut f = Fields(b.strip_prefix(WIRE).ok_or_else(bad)?);
    match f.take(3).ok_or_else(bad)? {
        b"ok" => {
            let body = f.text(max_bytes as usize).ok_or_else(bad)?;
            if !f.0.is_empty() {
                return Err(bad());
            }
            Ok(body)
        }
        b"err" => {
            let code = f.text(64).ok_or_else(bad)?;
            let detail = f.text(4096).ok_or_else(bad)?;
            if !f.0.is_empty() {
                return Err(bad());
            }
            let code = FETCH_CODES.iter().find(|c| **c == code).ok_or_else(bad)?;
            let detail: String = crate::parse::sanitize(&detail).chars().take(200).collect();
            Err(err(code, detail))
        }
        _ => Err(bad()),
    }
}

/// The fetch of `req` in the unprivileged child started from `exe` (this
/// executable; see the section comment). Bounded by `req.limits.total`
/// plus [`FETCH_GRACE`]; the child is killed and reaped at that point.
pub fn fetch_in_child(exe: &str, req: &FetchRequest) -> Result<String, NetError> {
    use std::io::Write as _;
    use std::process::Stdio;
    let failed = |d: &str| err(ISOLATION_FAILED, d.to_string());
    let mut cmd = crate::privsep::child_command(exe, crate::privsep::FETCH_ARG, &[])
        .map_err(|_| failed("the fetch helper cannot be started without privileges"))?;
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| failed("the fetch helper could not be started"))?;
    let end = std::time::Instant::now() + req.limits.total + FETCH_GRACE;
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        crate::privsep::kill_tree(&mut child);
        return Err(failed("the fetch helper could not be started"));
    };
    let input = encode_request(req);
    let (wtx, wrx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
        drop(stdin);
        let _ = wtx.send(());
    });
    let cap = req.limits.max_bytes + 64 * 1024;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(cap + 1).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    let status = crate::privsep::wait_until(&mut child, end);
    let grace = std::time::Instant::now() + Duration::from_secs(2);
    let _ = wrx.recv_timeout(grace.saturating_duration_since(std::time::Instant::now()));
    let out = rx
        .recv_timeout(grace.saturating_duration_since(std::time::Instant::now()))
        .unwrap_or_default();
    match status {
        None => Err(err("timeout", "timed out")),
        Some(s) if s.success() && out.len() as u64 <= cap => {
            decode_reply(&out, req.limits.max_bytes)
        }
        Some(_) => Err(failed(
            "the fetch helper did not finish (refused to run, or failed)",
        )),
    }
}

/// Entry point of the fetch child (`nagiwrap __nagiwrap-fetch PARENT`):
/// give up root, limit itself, read the request from stdin, fetch, answer
/// on stdout. Runs nothing when a check fails.
pub fn fetch_child_main(parent: &str) -> i32 {
    use std::io::Write as _;
    if crate::privsep::enter_child(parent, crate::privsep::Role::Fetch).is_err() {
        return crate::privsep::EXIT_REFUSED;
    }
    if limit_fetch_child().is_err() {
        return crate::privsep::EXIT_REFUSED;
    }
    let mut buf = Vec::new();
    if std::io::stdin()
        .lock()
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_REQUEST
    {
        return 2;
    }
    let Some(req) = decode_request(&buf) else {
        return 2;
    };
    drop(buf);
    let reply = encode_reply(&fetch_request(&req));
    let mut out = std::io::stdout().lock();
    if out.write_all(&reply).and_then(|_| out.flush()).is_err() {
        return 2;
    }
    0
}

/// Resource limits of the fetch child (Linux): no core, a zero file-size
/// limit (RLIMIT_FSIZE=0 prevents a regular file from growing; it is not a
/// sandbox that forbids file operations in general), few descriptors,
/// bounded memory and CPU time. Together with the privilege drop these are
/// resource limits for the purpose of keeping network processing out of
/// root; they are not described as a complete sandbox.
#[cfg(target_os = "linux")]
fn limit_fetch_child() -> Result<(), ()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    let set = |r: Resource, v: u64| {
        setrlimit(
            r,
            Rlimit {
                current: Some(v),
                maximum: Some(v),
            },
        )
        .map_err(|_| ())
    };
    set(Resource::Core, 0)?;
    set(Resource::Fsize, 0)?;
    set(Resource::Nofile, 64)?;
    set(Resource::As, 1024 * 1024 * 1024)?;
    set(Resource::Cpu, Limits::default().total.as_secs())?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn limit_fetch_child() -> Result<(), ()> {
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(check_url("https://db.example.invalid/nagiwrap/db.json").is_ok());
        assert!(check_url("http://db.example.invalid/x").is_err());
        assert!(check_url("https://user:pw@db.example.invalid/x").is_err());
        assert!(check_url("https:///x").is_err());
        assert!(check_url("https://a b/x").is_err());
        assert_eq!(host_of("https://[::1]:8443/x"), Some("::1"));
        assert_eq!(
            host_of("https://Example.invalid:443"),
            Some("Example.invalid")
        );
        assert_eq!(
            display_url("https://u:p@db.example.invalid/a?token=secret"),
            "https://db.example.invalid/a"
        );
    }

    #[test]
    fn proxies() {
        let p = parse_proxy("http://alice:s%40cret@proxy.example.invalid:3128/").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("proxy.example.invalid", 3128));
        assert_eq!(p.pass.as_deref(), Some("s@cret"));
        assert!(!format!("{:?} {}", p, p.display()).contains("alice"));
        assert!(!format!("{:?} {}", p, p.display()).contains("cret"));
        assert_eq!(parse_proxy("proxy:8080").unwrap().port, 8080);
        assert_eq!(parse_proxy("http://[::1]:8080").unwrap().host, "::1");
        assert_eq!(parse_proxy("proxy").unwrap().port, 80);
        // The library accepts every parsed form, IPv6 literals included.
        for ok in [
            "http://u:p@proxy.example.invalid:3128",
            "http://[::1]:8080",
            "proxy",
        ] {
            assert!(ureq_proxy(&parse_proxy(ok).unwrap()).is_ok(), "{}", ok);
        }
        for bad in [
            "https://p:1",
            "socks5://p:1",
            "http://p:x",
            "http://p:0",
            "http://p/a",
            "http://",
        ] {
            assert_eq!(
                parse_proxy(bad).unwrap_err().code,
                "proxy_invalid",
                "{}",
                bad
            );
        }
    }

    #[test]
    fn no_proxy_rules() {
        assert!(no_proxy_matches("*", "a.example"));
        assert!(no_proxy_matches("example.com", "example.com"));
        assert!(no_proxy_matches("example.com", "db.example.com"));
        assert!(no_proxy_matches(".example.com", "example.com"));
        assert!(no_proxy_matches("*.example.com:443", "db.example.com"));
        assert!(no_proxy_matches(" localhost , 127.0.0.1", "127.0.0.1"));
        assert!(!no_proxy_matches("example.com", "badexample.com"));
        assert!(!no_proxy_matches("10.0.0.0/8", "10.1.2.3"));
        assert!(!no_proxy_matches("", "example.com"));
    }

    #[test]
    fn proxy_selection_from_the_given_environment() {
        let env = |vars: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                vars.iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let u = "https://db.example.invalid/x";
        assert_eq!(proxy_for(u, &env(&[])).unwrap(), None);
        let e = env(&[("HTTPS_PROXY", "http://p.example.invalid:3128")]);
        assert_eq!(proxy_for(u, &e).unwrap().unwrap().port, 3128);
        let e = env(&[("HTTP_PROXY", "http://p.example.invalid:8080")]);
        assert_eq!(proxy_for(u, &e).unwrap().unwrap().port, 8080);
        let e = env(&[
            ("HTTP_PROXY", "http://p.example.invalid:8080"),
            ("REQUEST_METHOD", "GET"),
        ]);
        assert_eq!(proxy_for(u, &e).unwrap(), None);
        let e = env(&[
            ("https_proxy", "http://p.example.invalid:3128"),
            ("NO_PROXY", "example.invalid"),
        ]);
        assert_eq!(proxy_for(u, &e).unwrap(), None);
        let e = env(&[("HTTPS_PROXY", "socks5://p.example.invalid:1080")]);
        assert_eq!(proxy_for(u, &e).unwrap_err().code, "proxy_invalid");
    }
    #[test]
    fn fetch_wire_round_trip_and_bounds() {
        let env = |k: &str| match k {
            "HTTPS_PROXY" => Some("http://u:Canary-Secret@p.example.invalid:3128".to_string()),
            "PATH" => Some("/bin".to_string()),
            _ => None,
        };
        let req = FetchRequest::new(
            "https://db.example.invalid/x",
            "PEM".into(),
            &env,
            Limits::default(),
        );
        // only the proxy variables are taken; Debug never shows their values
        assert_eq!(req.env.len(), 1);
        assert!(!format!("{:?}", req).contains("Canary-Secret"));
        let b = encode_request(&req);
        let back = decode_request(&b).unwrap();
        assert_eq!(back.url, req.url);
        assert_eq!(back.env, req.env);
        assert_eq!(back.limits.max_bytes, req.limits.max_bytes);
        // trailing bytes, a foreign variable, larger limits: refused
        let mut t = b.clone();
        t.push(b'x');
        assert!(decode_request(&t).is_none());
        let mut r2 = req.clone();
        r2.env.push(("PATH".into(), "/x".into()));
        assert!(decode_request(&encode_request(&r2)).is_none());
        let mut r3 = req.clone();
        r3.limits.max_bytes += 1;
        assert!(decode_request(&encode_request(&r3)).is_none());
        assert!(decode_request(b"NWFETCH1\n99999999999\nx").is_none());
        // answers
        assert_eq!(
            decode_reply(&encode_reply(&Ok("body".into())), 10).unwrap(),
            "body"
        );
        assert_eq!(
            decode_reply(&encode_reply(&Ok("body".into())), 3)
                .unwrap_err()
                .code,
            ISOLATION_FAILED
        );
        let e = decode_reply(&encode_reply(&Err(err("tls_failed", "x\u{1b}[2J"))), 10).unwrap_err();
        assert_eq!(e.code, "tls_failed");
        assert!(!e.detail.contains('\u{1b}'));
        let e = decode_reply(&encode_reply(&Err(err("made_up", "x"))), 10).unwrap_err();
        assert_eq!(e.code, ISOLATION_FAILED);
        assert_eq!(
            decode_reply(b"garbage", 10).unwrap_err().code,
            ISOLATION_FAILED
        );
        assert_eq!(decode_reply(b"", 10).unwrap_err().code, ISOLATION_FAILED);
    }
}
