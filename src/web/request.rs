//! Validation of a request before routing: request target, path, Host
//! (P3-1-B03) and the request framing (design `01` §3.3, §7.4).
//!
//! Every function here is pure: it reads the request head and returns
//! either the validated value or a [`Reject`] with a fixed reason code.
//! Nothing from the request is copied into a response or a log line: a
//! reason is one of the codes below.

use super::config::{Config, ServerName};
use hyper::header::{HeaderMap, HeaderValue, CONTENT_LENGTH, HOST, TRANSFER_ENCODING};
use hyper::{Method, StatusCode, Uri, Version};

pub const MAX_TARGET: usize = 8 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_SEGMENTS: usize = 32;
/// The largest form body (login, logout; Phase 3-3).
pub const MAX_FORM_BODY: u64 = super::login::MAX_FORM;
/// The largest cmd.cgi form body (Phase 3-5: comments and passive results).
pub const MAX_CMD_BODY: u64 = 8192;

/// Why a request was refused. The code is what the access log records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    Method,
    Version,
    TargetForm,
    TargetTooLong,
    PathChars,
    PathEncoding,
    PathSegment,
    HostMissing,
    HostDuplicate,
    HostSyntax,
    HostPort,
    HostUnknown,
    TooManyHeaders,
    HeadersTooLarge,
    Body,
    Framing,
    /// A form post without `Content-Length` (Phase 3-3).
    LengthRequired,
}

impl Reject {
    pub fn code(self) -> &'static str {
        match self {
            Reject::Method => "method",
            Reject::Version => "version",
            Reject::TargetForm => "target_form",
            Reject::TargetTooLong => "target_too_long",
            Reject::PathChars => "path_chars",
            Reject::PathEncoding => "path_encoding",
            Reject::PathSegment => "path_segment",
            Reject::HostMissing => "host_missing",
            Reject::HostDuplicate => "host_duplicate",
            Reject::HostSyntax => "host_syntax",
            Reject::HostPort => "host_port",
            Reject::HostUnknown => "host_unknown",
            Reject::TooManyHeaders => "too_many_headers",
            Reject::HeadersTooLarge => "headers_too_large",
            Reject::Body => "body",
            Reject::Framing => "framing",
            Reject::LengthRequired => "length_required",
        }
    }
    pub fn status(self) -> StatusCode {
        match self {
            Reject::Method => StatusCode::METHOD_NOT_ALLOWED,
            Reject::Version => StatusCode::HTTP_VERSION_NOT_SUPPORTED,
            Reject::TargetTooLong => StatusCode::URI_TOO_LONG,
            Reject::HostUnknown | Reject::HostPort => StatusCode::MISDIRECTED_REQUEST,
            Reject::TooManyHeaders | Reject::HeadersTooLarge => {
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
            }
            Reject::Body => StatusCode::PAYLOAD_TOO_LARGE,
            Reject::LengthRequired => StatusCode::LENGTH_REQUIRED,
            _ => StatusCode::BAD_REQUEST,
        }
    }
    /// The connection is closed after the response: anything the client
    /// sent after this head (a body, a smuggled request) is never read as
    /// a new request.
    pub fn closes(self) -> bool {
        true
    }
}

/// Which listener received the request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Https,
    Http,
}

/// A validated request head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// The decoded path segments (validated; never `.`, `..` or empty).
    pub segments: Vec<String>,
    /// The path ended with `/` (only significant for directory routes).
    pub trailing_slash: bool,
    /// The configured name the Host header matched.
    pub host: ServerName,
    pub head: bool,
    /// A form post to the login or logout route (Phase 3-3); the only
    /// requests with a body.
    pub post: bool,
    /// The declared body length (0 unless `post`).
    pub body_len: u64,
    /// The largest body this route accepts.
    pub body_max: u64,
}

impl Checked {
    /// The normalized path, re-encoded (every byte outside the unreserved
    /// set is percent-encoded), safe to put into a `Location`.
    pub fn path(&self) -> String {
        let mut s = String::from("/");
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                s.push('/');
            }
            for b in seg.bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                    s.push(b as char);
                } else {
                    s.push_str(&format!("%{:02X}", b));
                }
            }
        }
        if self.trailing_slash && !self.segments.is_empty() {
            s.push('/');
        }
        s
    }
}

/// Validate the method, version, target, path, Host and framing headers.
pub fn check(
    method: &Method,
    version: Version,
    uri: &Uri,
    headers: &HeaderMap<HeaderValue>,
    scheme: Scheme,
    cfg: &Config,
) -> Result<Checked, Reject> {
    if version != Version::HTTP_11 && version != Version::HTTP_10 {
        return Err(Reject::Version);
    }
    if headers.len() > MAX_HEADERS {
        return Err(Reject::TooManyHeaders);
    }
    let total: usize = headers
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
        .sum();
    if total > MAX_HEADER_BYTES {
        return Err(Reject::HeadersTooLarge);
    }
    // Framing first: a request that may carry a body is never processed
    // further (only the login and logout form posts take one, Phase 3-3),
    // and the connection is closed, so an ambiguous body can never be read
    // as the next request. Transfer-Encoding (chunked or any other) is never
    // accepted: a body has exactly one declared length.
    if headers.contains_key(TRANSFER_ENCODING) {
        return Err(Reject::Framing);
    }
    let mut cl = headers.get_all(CONTENT_LENGTH).iter();
    let declared: Option<u64> = match cl.next() {
        None => None,
        Some(v) => {
            if cl.next().is_some() {
                return Err(Reject::Framing);
            }
            match v
                .to_str()
                .ok()
                .filter(|s| !s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
            {
                Some(n) => Some(n),
                None => return Err(Reject::Framing),
            }
        }
    };
    // the exact paths only (no encoded or normalised variant takes a body)
    let cmd_post = *method == Method::POST && uri.path() == "/nagios/cgi-bin/cmd.cgi";
    let form_post = *method == Method::POST
        && matches!(uri.path(), "/nagiwrap/login" | "/nagiwrap/logout")
        || cmd_post;
    let body_max = if cmd_post {
        MAX_CMD_BODY
    } else {
        MAX_FORM_BODY
    };
    if form_post {
        match declared {
            None => return Err(Reject::LengthRequired),
            Some(n) if n > body_max => return Err(Reject::Body),
            Some(_) => {}
        }
    } else if declared.unwrap_or(0) != 0 {
        return Err(Reject::Body);
    }
    let head = match *method {
        Method::GET => false,
        Method::HEAD => true,
        Method::POST if form_post => false,
        _ => return Err(Reject::Method),
    };
    // origin-form only: absolute-form (`GET http://other/ HTTP/1.1`) and
    // authority / asterisk forms are refused, so the authority can only
    // come from the Host header.
    if uri.scheme().is_some() || uri.authority().is_some() {
        return Err(Reject::TargetForm);
    }
    let pq = uri.path_and_query().map(|p| p.as_str()).unwrap_or("");
    if pq.len() > MAX_TARGET {
        return Err(Reject::TargetTooLong);
    }
    if !pq.starts_with('/') {
        return Err(Reject::TargetForm);
    }
    let (segments, trailing_slash) = normalize_path(uri.path())?;
    let host = check_host(headers, scheme, cfg)?;
    Ok(Checked {
        segments,
        trailing_slash,
        host,
        head,
        post: form_post,
        body_len: if form_post { declared.unwrap_or(0) } else { 0 },
        body_max,
    })
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Design `01` §7.4: printable ASCII only; `%XX` decoded once; a decoded
/// `/`, `\`, `%`, NUL or control character, or a non-UTF-8 result, is
/// refused (encoded slashes and double encoding); empty segments, `.`,
/// `..` and segments starting with `.` are refused, never resolved.
pub fn normalize_path(path: &str) -> Result<(Vec<String>, bool), Reject> {
    let b = path.as_bytes();
    if b.first() != Some(&b'/') {
        return Err(Reject::TargetForm);
    }
    if b.iter().any(|&c| !(0x21..0x7f).contains(&c) || c == b'\\') {
        return Err(Reject::PathChars);
    }
    if path == "/" {
        return Ok((Vec::new(), false));
    }
    let trailing = path.ends_with('/');
    let body = &path[1..path.len() - usize::from(trailing)];
    let mut out = Vec::new();
    for raw in body.split('/') {
        if out.len() >= MAX_SEGMENTS {
            return Err(Reject::PathSegment);
        }
        let rb = raw.as_bytes();
        let mut dec = Vec::with_capacity(rb.len());
        let mut i = 0;
        while i < rb.len() {
            if rb[i] == b'%' {
                let (Some(h), Some(l)) = (
                    rb.get(i + 1).copied().and_then(hex),
                    rb.get(i + 2).copied().and_then(hex),
                ) else {
                    return Err(Reject::PathEncoding);
                };
                let v = h * 16 + l;
                if v < 0x20 || v == 0x7f || matches!(v, b'/' | b'\\' | b'%') {
                    return Err(Reject::PathEncoding);
                }
                dec.push(v);
                i += 3;
            } else {
                dec.push(rb[i]);
                i += 1;
            }
        }
        let seg = String::from_utf8(dec).map_err(|_| Reject::PathEncoding)?;
        if seg.is_empty() || seg.starts_with('.') {
            return Err(Reject::PathSegment);
        }
        out.push(seg);
    }
    Ok((out, trailing))
}

/// The Host check (P3-1-B03): exactly one Host header; a DNS name, an IPv4
/// address or a bracketed IPv6 address, with an optional port that must be
/// the listener's public port; the name must be one of `server_names`.
/// Forwarded, X-Forwarded-Host and similar headers are never read.
pub fn check_host(
    headers: &HeaderMap<HeaderValue>,
    scheme: Scheme,
    cfg: &Config,
) -> Result<ServerName, Reject> {
    let mut all = headers.get_all(HOST).iter();
    let v = all.next().ok_or(Reject::HostMissing)?;
    if all.next().is_some() {
        return Err(Reject::HostDuplicate);
    }
    let s = v.to_str().map_err(|_| Reject::HostSyntax)?;
    if s.is_empty() || s.len() > 260 || s.bytes().any(|b| !(0x21..0x7f).contains(&b)) {
        return Err(Reject::HostSyntax);
    }
    let (name, port) = split_host(s)?;
    let want = match scheme {
        Scheme::Https => cfg.https_port,
        Scheme::Http => cfg.http_port,
    };
    let default = match scheme {
        Scheme::Https => 443,
        Scheme::Http => 80,
    };
    match port {
        None if want == default => {}
        Some(p) if p == want => {}
        _ => return Err(Reject::HostPort),
    }
    if cfg.server_names.contains(&name) {
        // the configured value, not the bytes of the request
        Ok(cfg
            .server_names
            .iter()
            .find(|n| **n == name)
            .cloned()
            .unwrap_or(name))
    } else {
        Err(Reject::HostUnknown)
    }
}

fn split_host(s: &str) -> Result<(ServerName, Option<u16>), Reject> {
    let port_of = |p: &str| -> Result<u16, Reject> {
        if p.is_empty()
            || p.len() > 5
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.starts_with('0')
        {
            return Err(Reject::HostSyntax);
        }
        p.parse::<u16>()
            .ok()
            .filter(|&n| n != 0)
            .ok_or(Reject::HostSyntax)
    };
    if let Some(rest) = s.strip_prefix('[') {
        let (addr, after) = rest.split_once(']').ok_or(Reject::HostSyntax)?;
        // no zone identifiers, nothing but an IPv6 address
        let ip: std::net::Ipv6Addr = addr.parse().map_err(|_| Reject::HostSyntax)?;
        let port = match after {
            "" => None,
            p => Some(port_of(p.strip_prefix(':').ok_or(Reject::HostSyntax)?)?),
        };
        return Ok((ServerName::Ip(std::net::IpAddr::V6(ip)), port));
    }
    let (h, port) = match s.split_once(':') {
        None => (s, None),
        Some((h, p)) => (h, Some(port_of(p)?)),
    };
    if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
        return Ok((ServerName::Ip(std::net::IpAddr::V4(ip)), port));
    }
    let lower = h.to_ascii_lowercase();
    if !super::config::dns_name_ok(&lower) {
        return Err(Reject::HostSyntax);
    }
    Ok((ServerName::Dns(lower), port))
}

/// The HTTPS URL a plain-HTTP request is redirected to (O-P3-07): built
/// only from the configured name the Host header matched, the configured
/// HTTPS port and the normalized path. The query is dropped.
pub fn redirect_target(c: &Checked, cfg: &Config) -> String {
    let port = if cfg.https_port == 443 {
        String::new()
    } else {
        format!(":{}", cfg.https_port)
    };
    format!("https://{}{}{}", c.host.authority(), port, c.path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderName;

    fn cfg() -> Config {
        super::super::config::parse(
            "server_names = nagios.example.test, 192.0.2.10, 2001:db8::1\nhttps_port = 8443\n",
            false,
        )
        .unwrap()
    }

    fn hdrs(list: &[(&str, &str)]) -> HeaderMap<HeaderValue> {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            );
        }
        h
    }

    fn run(
        method: &str,
        target: &str,
        list: &[(&str, &str)],
        s: Scheme,
    ) -> Result<Checked, Reject> {
        let m = Method::from_bytes(method.as_bytes()).unwrap();
        let u: Uri = target.parse().unwrap();
        check(&m, Version::HTTP_11, &u, &hdrs(list), s, &cfg())
    }

    #[test]
    fn host_rules() {
        let ok = |h: &str, s| run("GET", "/", &[("host", h)], s);
        assert!(ok("nagios.example.test:8443", Scheme::Https).is_ok());
        assert!(ok("NAGIOS.Example.Test:8443", Scheme::Https).is_ok());
        assert!(ok("192.0.2.10:8443", Scheme::Https).is_ok());
        assert!(ok("[2001:db8::1]:8443", Scheme::Https).is_ok());
        assert!(ok("nagios.example.test", Scheme::Http).is_ok());
        assert!(ok("nagios.example.test:80", Scheme::Http).is_ok());
        let e = |h: &str, s| ok(h, s).unwrap_err();
        assert_eq!(e("nagios.example.test", Scheme::Https), Reject::HostPort);
        assert_eq!(
            e("nagios.example.test:443", Scheme::Https),
            Reject::HostPort
        );
        assert_eq!(e("evil.example:8443", Scheme::Https), Reject::HostUnknown);
        assert_eq!(
            e("nagios.example.test:08443", Scheme::Https),
            Reject::HostSyntax
        );
        assert_eq!(
            e("nagios.example.test:99999", Scheme::Https),
            Reject::HostSyntax
        );
        assert_eq!(e("nagios.example.test:", Scheme::Https), Reject::HostSyntax);
        assert_eq!(
            e("nagios.example.test:8443:1", Scheme::Https),
            Reject::HostSyntax
        );
        assert_eq!(e("2001:db8::1", Scheme::Https), Reject::HostSyntax);
        assert_eq!(
            e("[2001:db8::1%eth0]:8443", Scheme::Https),
            Reject::HostSyntax
        );
        assert_eq!(e("[2001:db8::2]:8443", Scheme::Https), Reject::HostUnknown);
        assert_eq!(e("[2001:db8::1]x", Scheme::Https), Reject::HostSyntax);
        assert_eq!(
            e("user@nagios.example.test", Scheme::Https),
            Reject::HostSyntax
        );
        assert_eq!(e("nagios.example.test.", Scheme::Https), Reject::HostSyntax);
        assert_eq!(e("nagios_example", Scheme::Https), Reject::HostSyntax);
        assert_eq!(
            run("GET", "/", &[], Scheme::Https).unwrap_err(),
            Reject::HostMissing
        );
        assert_eq!(
            run(
                "GET",
                "/",
                &[
                    ("host", "nagios.example.test:8443"),
                    ("host", "nagios.example.test:8443")
                ],
                Scheme::Https
            )
            .unwrap_err(),
            Reject::HostDuplicate
        );
        // Forwarded headers are never read: the configured name wins.
        let c = run(
            "GET",
            "/a",
            &[
                ("host", "nagios.example.test"),
                ("x-forwarded-host", "evil.example"),
                ("forwarded", "host=evil.example"),
                ("x-original-url", "//evil.example/"),
            ],
            Scheme::Http,
        )
        .unwrap();
        assert_eq!(
            redirect_target(&c, &cfg()),
            "https://nagios.example.test:8443/a"
        );
    }

    #[test]
    fn target_and_path_rules() {
        let h = [("host", "nagios.example.test:8443")];
        let e = |t: &str| run("GET", t, &h, Scheme::Https).unwrap_err();
        assert_eq!(e("http://evil.example/"), Reject::TargetForm);
        assert_eq!(e("/a/../b"), Reject::PathSegment);
        assert_eq!(e("/a/./b"), Reject::PathSegment);
        assert_eq!(e("/a//b"), Reject::PathSegment);
        assert_eq!(e("/.hidden"), Reject::PathSegment);
        assert_eq!(e("/%2e%2e/etc"), Reject::PathSegment);
        assert_eq!(e("/a%2fb"), Reject::PathEncoding);
        assert_eq!(e("/a%5cb"), Reject::PathEncoding);
        assert_eq!(e("/a%252e"), Reject::PathEncoding);
        assert_eq!(e("/a%00"), Reject::PathEncoding);
        assert_eq!(e("/a%0d%0aSet-Cookie:x"), Reject::PathEncoding);
        assert_eq!(e("/a%zz"), Reject::PathEncoding);
        assert_eq!(e("/a%e3"), Reject::PathEncoding);
        let long = format!("/{}", "a".repeat(MAX_TARGET));
        assert_eq!(e(&long), Reject::TargetTooLong);
        let ok = run("GET", "/nagios/a%20b/c.css?x=1", &h, Scheme::Https).unwrap();
        assert_eq!(ok.segments, vec!["nagios", "a b", "c.css"]);
        assert_eq!(ok.path(), "/nagios/a%20b/c.css");
        let ok = run("HEAD", "/nagios/", &h, Scheme::Https).unwrap();
        assert!(ok.head && ok.trailing_slash);
        // normalize_path itself refuses what the URI parser would let pass
        assert_eq!(normalize_path("/a\\b").unwrap_err(), Reject::PathChars);
        assert_eq!(normalize_path("/a\u{7f}").unwrap_err(), Reject::PathChars);
        assert_eq!(normalize_path("/caf\u{e9}").unwrap_err(), Reject::PathChars);
    }

    #[test]
    fn method_and_framing_rules() {
        let h = |extra: &[(&'static str, &'static str)]| {
            let mut v = vec![("host", "nagios.example.test:8443")];
            v.extend_from_slice(extra);
            v
        };
        for m in ["POST", "PUT", "DELETE", "OPTIONS", "TRACE", "PATCH", "FOO"] {
            assert_eq!(
                run(m, "/", &h(&[]), Scheme::Https).unwrap_err(),
                Reject::Method
            );
        }
        let e =
            |x: &[(&'static str, &'static str)]| run("GET", "/", &h(x), Scheme::Https).unwrap_err();
        assert_eq!(e(&[("transfer-encoding", "chunked")]), Reject::Framing);
        assert_eq!(
            e(&[("transfer-encoding", "chunked"), ("content-length", "5")]),
            Reject::Framing
        );
        assert_eq!(e(&[("content-length", "5")]), Reject::Body);
        assert_eq!(
            e(&[("content-length", "0"), ("content-length", "0")]),
            Reject::Framing
        );
        assert_eq!(e(&[("content-length", "+0")]), Reject::Framing);
        assert_eq!(e(&[("content-length", "0x0")]), Reject::Framing);
        assert!(run("GET", "/", &h(&[("content-length", "0")]), Scheme::Https).is_ok());
        // Phase 3-3: a form post only to the exact login / logout paths,
        // with a declared length within the limit, never chunked
        let p = |path: &str, x: &[(&'static str, &'static str)]| {
            run("POST", path, &h(x), Scheme::Https)
        };
        let ok = p("/nagiwrap/login", &[("content-length", "40")]).unwrap();
        assert!(ok.post && ok.body_len == 40 && !ok.head);
        assert!(
            p("/nagiwrap/logout", &[("content-length", "0")])
                .unwrap()
                .post
        );
        assert_eq!(
            p("/nagiwrap/login", &[]).unwrap_err(),
            Reject::LengthRequired
        );
        assert_eq!(
            p("/nagiwrap/login", &[("content-length", "4097")]).unwrap_err(),
            Reject::Body
        );
        assert_eq!(
            p(
                "/nagiwrap/login",
                &[("content-length", "99999999999999999999")]
            )
            .unwrap_err(),
            Reject::Framing
        );
        assert_eq!(
            p("/nagiwrap/login", &[("transfer-encoding", "chunked")]).unwrap_err(),
            Reject::Framing
        );
        assert_eq!(
            p(
                "/nagiwrap/login",
                &[("content-length", "5"), ("content-length", "5")]
            )
            .unwrap_err(),
            Reject::Framing
        );
        for path in [
            "/nagiwrap/login/",
            "/nagiwrap/%6cogin",
            "/nagiwrap//login",
            "/nagiwrap/",
        ] {
            let r = p(path, &[("content-length", "0")]);
            assert!(r.is_err() || !r.unwrap().post, "{}", path);
        }
        assert_eq!(
            p("/", &[("content-length", "0")]).unwrap_err(),
            Reject::Method
        );
        // Phase 3-5: the cmd.cgi POST body (8 KiB) is the other form post
        let co = p("/nagios/cgi-bin/cmd.cgi", &[("content-length", "8192")]).unwrap();
        assert!(co.post && co.body_len == 8192 && co.body_max == MAX_CMD_BODY);
        assert_eq!(
            p("/nagios/cgi-bin/cmd.cgi", &[("content-length", "8193")]).unwrap_err(),
            Reject::Body
        );
        assert_eq!(
            p("/", &[("content-length", "5")]).unwrap_err(),
            Reject::Body
        );
        assert!(
            !run("GET", "/nagiwrap/login", &h(&[]), Scheme::Https)
                .unwrap()
                .post
        );
        assert_eq!(
            run(
                "PUT",
                "/nagiwrap/login",
                &h(&[("content-length", "0")]),
                Scheme::Https
            )
            .unwrap_err(),
            Reject::Method
        );
        let many: Vec<(String, String)> = (0..MAX_HEADERS)
            .map(|i| (format!("x-h{}", i), "v".into()))
            .collect();
        let mut list: Vec<(&str, &str)> =
            many.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        list.push(("host", "nagios.example.test:8443"));
        assert_eq!(
            run("GET", "/", &list, Scheme::Https).unwrap_err(),
            Reject::TooManyHeaders
        );
        let big = "v".repeat(MAX_HEADER_BYTES);
        assert_eq!(
            e(&[("x-big", Box::leak(big.into_boxed_str()))]),
            Reject::HeadersTooLarge
        );
        let u: Uri = "/".parse().unwrap();
        assert_eq!(
            check(
                &Method::GET,
                Version::HTTP_09,
                &u,
                &hdrs(&h(&[])),
                Scheme::Https,
                &cfg()
            )
            .unwrap_err(),
            Reject::Version
        );
    }
}
