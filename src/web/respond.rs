//! Responses: the fixed route table of this phase, the security headers
//! put on every response, and Nagiwrap's own pages (design `01` §3.4,
//! §7.2, §7.3).
//!
//! **Phase 3-3.** Login, logout and Nagiwrap's own limited page exist
//! (`/nagiwrap/login`, `/nagiwrap/logout`, `/nagiwrap/`). Every Nagios
//! route is still refused with 403, fail closed, whether the request is
//! logged in or not (the authorization base refuses it, `authz`): no
//! Nagios CGI is executed, no Nagios file (status, logs, configuration)
//! is read by the web, and nothing touches the external command FIFO: this
//! module has no code that could. The passwd file is read only by the auth
//! role.

use super::config::Config;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::StatusCode;

/// CSP of Nagiwrap's own pages and of every error response: no script at
/// all, styles and images only from this origin. Trusted Types are
/// enforced as an extra layer (no script is added for it).
pub const CSP_PAGE: &str = "default-src 'none'; style-src 'self'; img-src 'self'; \
form-action 'none'; frame-ancestors 'self'; base-uri 'none'; \
require-trusted-types-for 'script'; trusted-types 'none'";
/// Static files other than HTML and SVG (CSS, images, plain text).
pub const CSP_ASSET: &str = "default-src 'none'; frame-ancestors 'self'";
/// Static HTML (test assets now; RPM documentation pages in Phase 3-5).
/// No `unsafe-inline` (O-P3-08 is not approved).
pub const CSP_STATIC_HTML: &str = "default-src 'none'; style-src 'self'; img-src 'self'; \
form-action 'none'; frame-ancestors 'self'; base-uri 'none'";
/// SVG: sandboxed, nothing loaded.
pub const CSP_SVG: &str = "default-src 'none'; sandbox";
/// The CGI's HTML (Phase 3-4): no script at all (no `unsafe-inline`, no
/// `unsafe-eval`), inline styles (the CGI's tables and colours), images from
/// this origin and data: URLs, forms only to this origin.
pub const CSP_CGI: &str = "default-src 'none'; img-src 'self' data:; \
style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'self'; base-uri 'none'";
/// The side menu (a form to this origin, framed by the index).
pub const CSP_SIDE: &str = "default-src 'none'; style-src 'self'; img-src 'self'; \
form-action 'self'; frame-ancestors 'self'; base-uri 'none'; \
require-trusted-types-for 'script'; trusted-types 'none'";
/// The frame page (two frames of this origin).
pub const CSP_INDEX: &str = "default-src 'none'; style-src 'self'; frame-src 'self'; \
form-action 'none'; frame-ancestors 'self'; base-uri 'none'; \
require-trusted-types-for 'script'; trusted-types 'none'";

/// What a route resolves to in this phase.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    /// `/` → `/nagios/` (relative).
    Root,
    /// Nagiwrap's own stylesheet (embedded, no login needed).
    OwnCss,
    /// A static test asset (test mode only), path relative to the root.
    TestStatic(Vec<String>),
    /// Disabled features: CGIs that are never run (the JSON CGIs,
    /// `statuswml.cgi`, `statuswrl.cgi`; O-P3-03).
    Disabled(&'static str),
    /// `/nagios/cgi-bin/cmd.cgi` (Phase 3-5: the safe Rust replacement;
    /// the upstream binary is never run).
    Cmd,
    /// Any other `/nagios` route: refused even when logged in (kept for
    /// routes that are not served).
    NeedsLogin(&'static str),
    /// An allowed read-only CGI (index into `cgi::ALLOWED`).
    Cgi(usize),
    /// A Nagios HTML asset, relative to the Nagios HTML root.
    NagiosStatic(Vec<String>),
    /// Nagiwrap's replacement of a Nagios PHP page (`index`, `side`, `main`).
    NagiosPage(&'static str),
    /// `/nagiwrap/login` (GET: the form; POST: the login).
    Login,
    /// `/nagiwrap/logout` (POST only).
    Logout,
    /// `/nagiwrap/`: the limited page of a logged-in user.
    Home,
    NotFound,
}

impl Route {
    pub fn kind(&self) -> &'static str {
        match self {
            Route::Root => "root",
            Route::OwnCss => "own_css",
            Route::TestStatic(_) => "test_static",
            Route::Disabled(_) => "disabled",
            Route::Cmd => "cmd",
            Route::NeedsLogin(k) => k,
            Route::Cgi(_) => "cgi",
            Route::NagiosStatic(_) => "nagios_static",
            Route::NagiosPage(_) => "nagios_page",
            Route::Login => "login",
            Route::Logout => "logout",
            Route::Home => "home",
            Route::NotFound => "not_found",
        }
    }
}

const DISABLED_CGIS: &[&str] = &[
    "statusjson.cgi",
    "objectjson.cgi",
    "archivejson.cgi",
    "statuswml.cgi",
    "statuswrl.cgi",
];

/// The route table (anything not listed is 404).
pub fn route(segments: &[String], test_static: bool) -> Route {
    let s: Vec<&str> = segments.iter().map(String::as_str).collect();
    match s.as_slice() {
        [] => Route::Root,
        ["nagiwrap", "static", "nagiwrap.css"] => Route::OwnCss,
        ["nagiwrap", "login"] => Route::Login,
        ["nagiwrap", "logout"] => Route::Logout,
        ["nagiwrap"] => Route::Home,
        ["nagiwrap-test", "static", rest @ ..] if test_static && !rest.is_empty() => {
            Route::TestStatic(rest.iter().map(|x| x.to_string()).collect())
        }
        ["nagios", "cgi-bin", "cmd.cgi"] => Route::Cmd,
        ["nagios", "cgi-bin", cgi] => match crate::cgi::find(cgi) {
            Some((i, _)) => Route::Cgi(i),
            None => match DISABLED_CGIS.iter().find(|d| *d == cgi) {
                Some(d) => Route::Disabled(d),
                None => Route::NotFound,
            },
        },
        ["nagios", "cgi-bin", ..] => Route::NotFound,
        ["nagios"] | ["nagios", "index.php"] => Route::NagiosPage("index"),
        ["nagios", "side.php"] => Route::NagiosPage("side"),
        ["nagios", "main.php"] => Route::NagiosPage("main"),
        ["nagios", rest @ ..] => Route::NagiosStatic(rest.iter().map(|x| x.to_string()).collect()),
        _ => Route::NotFound,
    }
}

/// HTML escaping for text and attribute values.
pub fn escape_html(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

pub const OWN_CSS: &str = "body{font-family:sans-serif;margin:2em;color:#222;background:#fff}\
h1{font-size:1.4em}p{max-width:48em;line-height:1.5}";

/// Headers on every response (design `01` §7.3).
pub fn security_headers(
    h: &mut HeaderMap<HeaderValue>,
    csp: &'static str,
    cfg: &Config,
    https: bool,
) {
    let set = |h: &mut HeaderMap<HeaderValue>, k: header::HeaderName, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    set(h, header::CONTENT_SECURITY_POLICY, csp);
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::X_FRAME_OPTIONS, "SAMEORIGIN");
    set(h, header::REFERRER_POLICY, "same-origin");
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
        ),
    );
    set(h, header::SERVER, "nagiwrap");
    if !h.contains_key(header::CACHE_CONTROL) {
        set(h, header::CACHE_CONTROL, "no-store");
    }
    if https && cfg.hsts {
        set(h, header::STRICT_TRANSPORT_SECURITY, "max-age=31536000");
    }
}

fn message(status: StatusCode) -> (&'static str, &'static str) {
    match status.as_u16() {
        400 => ("要求が正しくありません。", "The request is not valid."),
        403 => (
            "この画面は利用できません。Nagiwrap はこの段階では Nagios の画面を提供していません（ログインしても同じです）。",
            "This page is not available. Nagiwrap does not provide the Nagios pages at this stage (also after login).",
        ),
        404 => ("ページが見つかりません。", "The page was not found."),
        405 => ("このメソッドは使えません。", "This method is not allowed."),
        408 => ("要求の受信が時間内に終わりませんでした。", "The request took too long."),
        411 | 413 => (
            "この要求の本文は受け付けません（長さが無いか、大きすぎます）。",
            "This request body is not accepted (no length, or too large).",
        ),
        414 => ("要求の URL が長すぎます。", "The request URL is too long."),
        421 => ("このサーバーの名前ではありません。", "This is not a name of this server."),
        431 => ("要求のヘッダーが大きすぎます。", "The request headers are too large."),
        503 => ("一時的に処理できません。", "The service is temporarily unavailable."),
        505 => ("この HTTP の版は使えません。", "This HTTP version is not supported."),
        _ => ("要求を処理できませんでした。", "The request could not be processed."),
    }
}

/// A fixed page for a status code: nothing from the request is shown.
pub fn status_page(status: StatusCode) -> String {
    let (ja, en) = message(status);
    page(
        &format!(
            "{} {}",
            status.as_u16(),
            status.canonical_reason().unwrap_or("")
        ),
        ja,
        en,
    )
}

/// The page shown for a disabled feature (O-P3-03). `name` comes from the
/// fixed route table; it is escaped anyway.
pub fn disabled_page(name: &str) -> String {
    page(
        "Disabled",
        &format!(
            "{} はこの構成では無効です。Nagiwrap は JSON・WML・VRML の画面を提供しません。",
            escape_html(name)
        ),
        &format!(
            "{} is disabled in this configuration. Nagiwrap does not offer the JSON, WML and VRML pages.",
            escape_html(name)
        ),
    )
}

fn page(title: &str, ja: &str, en: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"ja\"><head><meta charset=\"utf-8\">\
<title>{}</title><link rel=\"stylesheet\" href=\"/nagiwrap/static/nagiwrap.css\"></head>\
<body><h1>{}</h1><p>{}</p><p lang=\"en\">{}</p></body></html>\n",
        escape_html(title),
        escape_html(title),
        ja,
        en
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segs(p: &[&str]) -> Vec<String> {
        p.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn routes() {
        assert_eq!(route(&segs(&[]), false), Route::Root);
        assert_eq!(
            route(&segs(&["nagiwrap", "static", "nagiwrap.css"]), false),
            Route::OwnCss
        );
        assert_eq!(route(&segs(&["nagios"]), true), Route::NagiosPage("index"));
        assert_eq!(
            route(&segs(&["nagios", "index.php"]), true),
            Route::NagiosPage("index")
        );
        assert_eq!(
            route(&segs(&["nagios", "side.php"]), true),
            Route::NagiosPage("side")
        );
        assert_eq!(
            route(&segs(&["nagios", "main.php"]), true),
            Route::NagiosPage("main")
        );
        assert_eq!(
            route(&segs(&["nagios", "images", "logo.png"]), true),
            Route::NagiosStatic(segs(&["images", "logo.png"]))
        );
        assert_eq!(
            route(&segs(&["nagios", "cgi-bin", "status.cgi"]), true),
            Route::Cgi(0)
        );
        assert_eq!(
            route(&segs(&["nagios", "cgi-bin", "extinfo.cgi"]), true),
            Route::Cgi(1)
        );
        assert_eq!(
            route(&segs(&["nagios", "cgi-bin", "x", "y"]), true),
            Route::NotFound
        );
        assert_eq!(
            route(&segs(&["nagios", "cgi-bin", "nosuch.cgi"]), true),
            Route::NotFound
        );
        for c in DISABLED_CGIS {
            assert_eq!(
                route(&segs(&["nagios", "cgi-bin", c]), true),
                Route::Disabled(c)
            );
        }
        assert_eq!(
            route(&segs(&["nagios", "cgi-bin", "cmd.cgi"]), true),
            Route::Cmd
        );
        assert_eq!(
            route(&segs(&["nagiwrap-test", "static", "a.css"]), false),
            Route::NotFound
        );
        // Phase 3-3: the login routes exist (the request content that
        // used to be checked here, cookies and `REMOTE_USER`-like headers,
        // is checked against the session store in `session` and in the
        // process tests: no header can make a user)
        assert_eq!(route(&segs(&["nagiwrap", "login"]), true), Route::Login);
        assert_eq!(route(&segs(&["nagiwrap", "logout"]), true), Route::Logout);
        assert_eq!(route(&segs(&["nagiwrap"]), true), Route::Home);
        assert_eq!(
            route(&segs(&["nagiwrap", "login", "x"]), true),
            Route::NotFound
        );
        assert_eq!(route(&segs(&["etc", "passwd"]), true), Route::NotFound);
    }

    #[test]
    fn escaping_and_pages() {
        assert_eq!(
            escape_html("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
        let p = disabled_page("<script>alert(1)</script>");
        assert!(!p.contains("<script>"));
        assert!(!status_page(StatusCode::NOT_FOUND).contains("<script"));
        assert!(!CSP_PAGE.contains("unsafe"));
        assert!(!CSP_STATIC_HTML.contains("unsafe"));
        assert!(!CSP_SVG.contains("unsafe"));
    }
}
