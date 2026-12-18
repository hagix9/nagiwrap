//! The login, logout and limited pages (Phase 3-3, design `12` §13–§15):
//! form parsing, the `Origin` check, the return address and the HTML. Pure
//! functions; the server glue is in [`super::server`].
//!
//! The pages have no script at all; the CSP allows forms to this origin
//! only (`form-action 'self'`), nothing else is loaded but the own
//! stylesheet. Japanese is the default; `?lang=en` (and a hidden field in
//! the forms) switches to English.

use super::respond::escape_html;
use crate::report::Lang;
use zeroize::Zeroizing;

/// CSP of the pages that carry a form (login, the limited page with its
/// logout button): as [`super::respond::CSP_PAGE`] but forms may post to
/// this origin.
pub const CSP_FORM: &str = "default-src 'none'; style-src 'self'; img-src 'self'; \
form-action 'self'; frame-ancestors 'self'; base-uri 'none'; \
require-trusted-types-for 'script'; trusted-types 'none'";

/// The largest form body accepted.
pub const MAX_FORM: u64 = 4096;
const MAX_FIELDS: usize = 8;
const MAX_VALUE: usize = 1024;

/// The only address a successful login returns to: the limited page (the
/// only page that needs a login in this phase). Anything else given as
/// `next` is replaced by it, so there is no open redirect.
pub const HOME: &str = "/nagiwrap/";

/// A parsed `application/x-www-form-urlencoded` body. Values are cleared
/// from memory when dropped (the password is one of them).
pub struct Form {
    fields: Vec<(String, Zeroizing<String>)>,
}

impl Form {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
}

fn unhex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode(s: &[u8]) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                let h = unhex(*s.get(i + 1)?)?;
                let l = unhex(*s.get(i + 2)?)?;
                out.push(h << 4 | l);
                i += 3;
            }
            c if (0x21..0x7f).contains(&c) => {
                out.push(c);
                i += 1;
            }
            _ => return None,
        }
    }
    if out.len() > MAX_VALUE {
        return None;
    }
    let v = std::str::from_utf8(&out).ok()?;
    if v.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(Zeroizing::new(v.to_string()))
}

/// Strict form parsing: at most 8 fields with names of `a-z_` (1 to 16),
/// each name once, values at most 1 KiB after decoding, valid UTF-8 without
/// control characters. Anything else refuses the whole body.
pub fn parse_form(body: &[u8]) -> Option<Form> {
    if body.len() as u64 > MAX_FORM {
        return None;
    }
    let mut fields: Vec<(String, Zeroizing<String>)> = Vec::new();
    if body.is_empty() {
        return Some(Form { fields });
    }
    for part in body.split(|b| *b == b'&') {
        if fields.len() >= MAX_FIELDS {
            return None;
        }
        let i = part.iter().position(|b| *b == b'=')?;
        let (k, v) = (&part[..i], &part[i + 1..]);
        if k.is_empty() || k.len() > 16 || !k.iter().all(|b| b.is_ascii_lowercase() || *b == b'_') {
            return None;
        }
        let k = String::from_utf8(k.to_vec()).ok()?;
        if fields.iter().any(|(n, _)| *n == k) {
            return None;
        }
        fields.push((k, decode(v)?));
    }
    Some(Form { fields })
}

/// The language from a query string or form field: `en` or Japanese.
pub fn lang_of(v: Option<&str>) -> Lang {
    match v {
        Some("en") => Lang::En,
        _ => Lang::Ja,
    }
}

/// The `lang` value of a query string (`lang=en` only; everything else in
/// the query is ignored).
pub fn query_lang(query: Option<&str>) -> Lang {
    let q = query.unwrap_or("");
    lang_of(
        q.split('&')
            .find_map(|p| p.strip_prefix("lang="))
            .filter(|v| *v == "en"),
    )
}

/// Same-origin check of a state-changing request (design `01` §5): the
/// `Origin` header, when present, must be exactly `https://` and the Host
/// the request was addressed to (already validated against
/// `server_names`). Without `Origin`, `Sec-Fetch-Site: same-origin` is
/// required. Without either, the request is refused.
pub fn same_origin(headers: &hyper::HeaderMap, host_header: Option<&str>) -> bool {
    let mut origins = headers.get_all(hyper::header::ORIGIN).iter();
    match (origins.next(), origins.next()) {
        (Some(o), None) => {
            let Some(h) = host_header else {
                return false;
            };
            o.to_str().ok().is_some_and(|o| {
                o.len() == 8 + h.len()
                    && o.starts_with("https://")
                    && o[8..].eq_ignore_ascii_case(h)
            })
        }
        (Some(_), Some(_)) => false,
        (None, _) => {
            let mut s = headers.get_all("sec-fetch-site").iter();
            matches!((s.next(), s.next()), (Some(v), None) if v.as_bytes() == b"same-origin")
        }
    }
}

/// The form body must be `application/x-www-form-urlencoded` (optionally
/// with a charset parameter of UTF-8).
pub fn form_content_type(headers: &hyper::HeaderMap) -> bool {
    let mut it = headers.get_all(hyper::header::CONTENT_TYPE).iter();
    let (Some(v), None) = (it.next(), it.next()) else {
        return false;
    };
    let Ok(v) = v.to_str() else {
        return false;
    };
    let mut parts = v.split(';').map(str::trim);
    if !parts
        .next()
        .is_some_and(|t| t.eq_ignore_ascii_case("application/x-www-form-urlencoded"))
    {
        return false;
    }
    parts.all(|p| p.eq_ignore_ascii_case("charset=utf-8"))
}

/// Messages shown on the login page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// Wrong name or password, unknown user, refused entry: one text for
    /// all (nothing tells whether the account exists).
    Failed,
    /// Too many attempts.
    Limited,
    /// The auth role cannot decide (down, busy, passwd unusable).
    Unavailable,
    /// The form expired or did not come from this site.
    Expired,
    /// Logged out.
    LoggedOut,
    /// The session ended (expired, or the password changed).
    SessionEnded,
}

fn t(l: Lang, ja: &'static str, en: &'static str) -> &'static str {
    match l {
        Lang::Ja => ja,
        Lang::En => en,
    }
}

fn notice_text(l: Lang, n: Notice) -> &'static str {
    match n {
        Notice::Failed => t(
            l,
            "ユーザー名またはパスワードが正しくないか、このアカウントは使用できません。",
            "The user name or password is not correct, or this account cannot be used.",
        ),
        Notice::Limited => t(
            l,
            "試行が多すぎます。しばらく待ってからもう一度お試しください。",
            "Too many attempts. Wait a while and try again.",
        ),
        Notice::Unavailable => t(
            l,
            "認証を一時的に利用できません。しばらくしてからもう一度お試しください。",
            "Authentication is temporarily unavailable. Try again later.",
        ),
        Notice::Expired => t(
            l,
            "フォームの有効期限が切れたか、このサイトのフォームではありません。もう一度入力してください。",
            "The form expired or did not come from this site. Please enter your details again.",
        ),
        Notice::LoggedOut => t(l, "ログアウトしました。", "You have logged out."),
        Notice::SessionEnded => t(
            l,
            "セッションが終了しました。もう一度ログインしてください。",
            "Your session has ended. Please log in again.",
        ),
    }
}

fn lang_attr(l: Lang) -> &'static str {
    match l {
        Lang::Ja => "ja",
        Lang::En => "en",
    }
}

fn lang_value(l: Lang) -> &'static str {
    match l {
        Lang::Ja => "ja",
        Lang::En => "en",
    }
}

fn frame(l: Lang, title: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
<meta name=\"referrer\" content=\"same-origin\">\
<title>{}</title><link rel=\"stylesheet\" href=\"/nagiwrap/static/nagiwrap.css\"></head>\
<body>{}</body></html>\n",
        lang_attr(l),
        escape_html(title),
        body
    )
}

/// The login page. `csrf` is the signed token bound to the pre-session
/// cookie set with this response.
pub fn login_page(l: Lang, csrf: &str, notice: Option<Notice>) -> String {
    let other = match l {
        Lang::Ja => "<a href=\"/nagiwrap/login?lang=en\" lang=\"en\">English</a>",
        Lang::En => "<a href=\"/nagiwrap/login\" lang=\"ja\">日本語</a>",
    };
    let msg = notice
        .map(|n| {
            format!(
                "<p class=\"notice\" role=\"alert\">{}</p>",
                notice_text(l, n)
            )
        })
        .unwrap_or_default();
    let body = format!(
        "<p class=\"lang\">{other}</p><h1>{h}</h1>{msg}<p>{intro}</p>\
<form method=\"post\" action=\"/nagiwrap/login\" autocomplete=\"on\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"lang\" value=\"{lv}\">\
<p><label for=\"user\">{u}</label><br><input id=\"user\" name=\"user\" type=\"text\" \
autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" maxlength=\"64\" required></p>\
<p><label for=\"password\">{p}</label><br><input id=\"password\" name=\"password\" type=\"password\" \
autocomplete=\"current-password\" maxlength=\"256\" required></p>\
<p><button type=\"submit\">{b}</button></p></form><p class=\"note\">{note}</p>",
        other = other,
        h = t(l, "Nagiwrap ログイン", "Nagiwrap login"),
        msg = msg,
        intro = t(
            l,
            "Nagios に設定されているユーザー名とパスワード（htpasswd）でログインします。Nagiwrap は独自のアカウントを持たず、パスワードを変更しません。",
            "Log in with the user name and password configured for Nagios (htpasswd). Nagiwrap has no accounts of its own and never changes passwords.",
        ),
        csrf = escape_html(csrf),
        lv = lang_value(l),
        u = t(l, "ユーザー名", "User name"),
        p = t(l, "パスワード", "Password"),
        b = t(l, "ログイン", "Log in"),
        note = t(
            l,
            "ログイン後、Nagios の画面と外部コマンドの操作（確認画面→POST）を利用できます。操作できる範囲は Nagios の設定で決まります。",
            "After login, the Nagios pages and external-command operations (confirm page, then POST) are available. What you may operate is decided by the Nagios configuration.",
        ),
    );
    frame(l, t(l, "Nagiwrap ログイン", "Nagiwrap login"), &body)
}

/// The limited page of a logged-in user: who is logged in, that nothing of
/// Nagios is offered yet, and the logout button. `csrf` is the session's
/// logout token.
pub fn home_page(l: Lang, user: &str, csrf: &str) -> String {
    let body = format!(
        "<h1>{h}</h1><p>{who} <strong>{user}</strong></p><p>{none}</p>\
<form method=\"post\" action=\"/nagiwrap/logout\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<input type=\"hidden\" name=\"lang\" value=\"{lv}\">\
<p><button type=\"submit\">{b}</button></p></form>",
        h = t(l, "Nagiwrap", "Nagiwrap"),
        who = t(l, "ログイン中のユーザー:", "Logged in as:"),
        user = escape_html(user),
        none = t(
            l,
            "Nagios の監視画面、読み取り専用の CGI、外部コマンドの操作が利用できます。操作の範囲は Nagios の設定（contact と cgi.cfg）で決まり、この画面は権限を与えません。",
            "The Nagios monitoring pages, the read-only CGIs and external-command operations are available. What you may operate is decided by the Nagios configuration (contacts and cgi.cfg); this page grants no rights.",
        ),
        csrf = escape_html(csrf),
        lv = lang_value(l),
        b = t(l, "ログアウト", "Log out"),
    );
    frame(l, "Nagiwrap", &body)
}

/// A short page with one message and a link to the login page.
pub fn message_page(l: Lang, title: &str, n: Notice) -> String {
    let link = match l {
        Lang::Ja => "<a href=\"/nagiwrap/login\">ログイン</a>",
        Lang::En => "<a href=\"/nagiwrap/login?lang=en\">Log in</a>",
    };
    frame(
        l,
        title,
        &format!(
            "<h1>{}</h1><p>{}</p><p>{}</p>",
            escape_html(title),
            notice_text(l, n),
            link
        ),
    )
}

/// The cookie header values.
pub fn session_cookie(value: &str) -> String {
    format!(
        "{}={}; Path=/; Secure; HttpOnly; SameSite=Strict",
        super::session::SESSION_COOKIE,
        value
    )
}

pub fn clear_session_cookie() -> String {
    format!(
        "{}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        super::session::SESSION_COOKIE
    )
}

pub fn pre_cookie(value: &str) -> String {
    format!(
        "{}={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
        super::session::PRE_COOKIE,
        value,
        super::session::CSRF_LIFETIME.as_secs()
    )
}

pub fn clear_pre_cookie() -> String {
    format!(
        "{}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
        super::session::PRE_COOKIE
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::{HeaderMap, HeaderValue};

    #[test]
    fn forms() {
        let f = parse_form(b"user=alice&password=p%40ss+word&csrf=1.abc&lang=en").unwrap();
        assert_eq!(f.get("user"), Some("alice"));
        assert_eq!(f.get("password"), Some("p@ss word"));
        assert_eq!(f.get("lang"), Some("en"));
        assert_eq!(f.get("x"), None);
        assert_eq!(parse_form(b"").unwrap().get("user"), None);
        assert_eq!(parse_form(b"user=").unwrap().get("user"), Some(""));
        assert_eq!(
            parse_form("password=%E3%81%82".as_bytes())
                .unwrap()
                .get("password"),
            Some("あ")
        );
        for bad in [
            &b"user=a&user=b"[..], // duplicate
            b"user",               // no '='
            b"User=a",             // name case
            b"us-er=a",
            b"user=%4", // truncated escape
            b"user=%zz",
            b"user=%00", // control after decoding
            b"user=a\nb",
            b"user=a b", // raw space
            b"user=%FF", // not UTF-8
            b"a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8&i=9",
            b"=x",
            b"user=a&&password=b",
        ] {
            assert!(
                parse_form(bad).is_none(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let long = format!("password={}", "x".repeat(MAX_VALUE + 1));
        assert!(parse_form(long.as_bytes()).is_none());
        let huge = vec![b'a'; MAX_FORM as usize + 1];
        assert!(parse_form(&huge).is_none());
    }

    fn hm(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn origin_check() {
        let host = Some("nagios.example.test:8443");
        assert!(same_origin(
            &hm(&[("origin", "https://nagios.example.test:8443")]),
            host
        ));
        assert!(same_origin(
            &hm(&[("origin", "https://NAGIOS.example.test:8443")]),
            host
        ));
        for bad in [
            "http://nagios.example.test:8443",
            "https://nagios.example.test",
            "https://evil.example:8443",
            "https://nagios.example.test:8443.evil",
            "https://nagios.example.test:8443/",
            "null",
            "",
        ] {
            let mut h = HeaderMap::new();
            h.insert("origin", HeaderValue::from_str(bad).unwrap());
            assert!(!same_origin(&h, host), "{}", bad);
        }
        // two Origin headers
        assert!(!same_origin(
            &hm(&[
                ("origin", "https://nagios.example.test:8443"),
                ("origin", "https://nagios.example.test:8443")
            ]),
            host
        ));
        assert!(same_origin(&hm(&[("sec-fetch-site", "same-origin")]), host));
        assert!(!same_origin(&hm(&[("sec-fetch-site", "cross-site")]), host));
        assert!(!same_origin(&hm(&[("sec-fetch-site", "same-site")]), host));
        assert!(!same_origin(&hm(&[("sec-fetch-site", "none")]), host));
        assert!(!same_origin(&HeaderMap::new(), host), "neither header");
        // Origin wins over Sec-Fetch-Site
        assert!(!same_origin(
            &hm(&[
                ("origin", "https://evil.example"),
                ("sec-fetch-site", "same-origin")
            ]),
            host
        ));
    }

    #[test]
    fn content_types() {
        assert!(form_content_type(&hm(&[(
            "content-type",
            "application/x-www-form-urlencoded"
        )])));
        assert!(form_content_type(&hm(&[(
            "content-type",
            "application/x-www-form-urlencoded; charset=UTF-8"
        )])));
        for bad in [
            "text/plain",
            "multipart/form-data; boundary=x",
            "application/x-www-form-urlencoded; charset=latin1",
            "application/json",
        ] {
            let mut h = HeaderMap::new();
            h.insert("content-type", HeaderValue::from_str(bad).unwrap());
            assert!(!form_content_type(&h), "{}", bad);
        }
        assert!(!form_content_type(&HeaderMap::new()));
    }

    #[test]
    fn pages_escape_and_have_no_script() {
        let p = login_page(Lang::Ja, "1.\"><script>", Some(Notice::Failed));
        assert!(!p.contains("<script"));
        assert!(p.contains("Nagios に設定されている"));
        assert!(p.contains("ユーザー名またはパスワードが正しくないか"));
        assert!(p.contains("lang=en"));
        let p = login_page(Lang::En, "x", None);
        assert!(p.contains("Log in with the user name and password configured for Nagios"));
        let h = home_page(Lang::Ja, "<b>x</b>", "tok");
        assert!(h.contains("&lt;b&gt;x&lt;/b&gt;") && !h.contains("<b>x"));
        assert!(h.contains("action=\"/nagiwrap/logout\""));
        assert!(!CSP_FORM.contains("unsafe"));
        assert!(CSP_FORM.contains("form-action 'self'"));
        for c in [session_cookie("v"), pre_cookie("v")] {
            assert!(c.starts_with("__Host-"));
            assert!(c.contains("; Path=/; Secure; HttpOnly; SameSite=Strict"));
            assert!(!c.to_ascii_lowercase().contains("domain"));
        }
    }

    #[test]
    fn languages() {
        assert_eq!(query_lang(Some("lang=en")), Lang::En);
        assert_eq!(query_lang(Some("next=/x&lang=en")), Lang::En);
        assert_eq!(query_lang(Some("lang=fr")), Lang::Ja);
        assert_eq!(query_lang(None), Lang::Ja);
        assert_eq!(lang_of(Some("en")), Lang::En);
        assert_eq!(lang_of(Some("EN")), Lang::Ja);
    }
}
