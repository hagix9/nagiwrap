//! The CGI side of the web (Phase 3-4, design `18`): the fixed allowlist of
//! the read-only Nagios CGIs, their accepted query parameters, the
//! normalisation of the query string, the environment the view role gives a
//! CGI, and the framing of the requests and answers between the web and the
//! view role.
//!
//! Nothing here takes a path or a program name from a request: a CGI is an
//! index into [`ALLOWED`], and the parameter names are the fixed list of
//! that CGI. The values are validated and re-encoded with one rule, so the
//! CGI's own parser sees exactly what was checked.

use zeroize::Zeroizing;

/// The read-only CGIs the product runs (design `02` §5.3; O-P3-03).
/// `params` are the accepted query parameter names, `multi` the ones the
/// upstream CGI accepts several times.
pub struct Cgi {
    pub name: &'static str,
    pub params: &'static [&'static str],
    pub multi: &'static [&'static str],
}

macro_rules! cgi {
    ($name:literal, $params:expr, $multi:expr) => {
        Cgi {
            name: $name,
            params: $params,
            multi: $multi,
        }
    };
}

/// The 13 read-only CGIs (in the fixed order of the protocol; the index is
/// the only thing a request carries).
pub const ALLOWED: &[Cgi] = &[
    cgi!(
        "status.cgi",
        &[
            "host",
            "service",
            "style",
            "hostgroup",
            "servicegroup",
            "sorttype",
            "sortoption",
            "navbarsearch",
            "embed",
            "limit",
            "start",
            "noheader",
            "allunhandled",
            "allproblems",
            "hoststatustypes",
            "servicestatustypes",
            "serviceprops",
            "hostprops",
            "displaytype",
            "notdowntime",
            "details",
            "showscheduleddowntime",
            "type"
        ],
        &["host", "service", "hostgroup", "servicegroup"]
    ),
    cgi!("extinfo.cgi", &["type", "host", "service"], &[]),
    cgi!("tac.cgi", &["noheader", "embed"], &[]),
    cgi!(
        "statusmap.cgi",
        &[
            "host",
            "style",
            "embedded",
            "noheader",
            "layout",
            "createimage",
            "hostgroup",
            "time",
            "canvas_x",
            "canvas_y",
            "canvas_width",
            "canvas_height",
            "max_width",
            "max_height",
            "layermode",
            "layer",
            "scaling_factor",
            "proximity_width",
            "proximity_height",
            "nopopups",
            "nohighlights",
            "nolinks",
            "notext"
        ],
        &["host", "layer"]
    ),
    cgi!("outages.cgi", &["noheader", "embed"], &[]),
    cgi!(
        "avail.cgi",
        &[
            "host",
            "service",
            "t1",
            "t2",
            "cgis",
            "start",
            "end",
            "backup",
            "archive",
            "limit",
            "displaytype",
            "timeperiod",
            "assettimeperiod",
            "show_log_entries",
            "includesoftstates",
            "assumestateretention",
            "assumeinitialstates",
            "assumestatesduringnotrunning",
            "initialassumedhoststate",
            "initialassumedservicestate",
            "backtrack",
            "showscheduleddowntime",
            "full_log_entries",
            "report_type",
            "rpttimeperiod",
            "get_date_parts",
            "hostgroup",
            "servicegroup",
            "sday",
            "smon",
            "syear",
            "shour",
            "smin",
            "ssec",
            "eday",
            "emon",
            "eyear",
            "ehour",
            "emin",
            "esec"
        ],
        &["host", "service", "cgis"]
    ),
    cgi!(
        "trends.cgi",
        &[
            "host",
            "service",
            "t1",
            "t2",
            "cgis",
            "archive",
            "start",
            "end",
            "assumed_state",
            "backup",
            "timeperiod",
            "assettimeperiod",
            "createimage",
            "smallimage",
            "includesoftstates",
            "assumestateretention",
            "assumeinitialstates",
            "assumestatesduringnotrunning",
            "initialassumedhoststate",
            "initialassumedservicestate",
            "backtrack",
            "zoom",
            "input",
            "nomap",
            "nopopups",
            "sday",
            "smon",
            "syear",
            "shour",
            "smin",
            "ssec",
            "eday",
            "emon",
            "eyear",
            "ehour",
            "emin",
            "esec"
        ],
        &["host", "service", "cgis"]
    ),
    cgi!(
        "histogram.cgi",
        &[
            "host",
            "service",
            "t1",
            "t2",
            "cgis",
            "archive",
            "start",
            "end",
            "timeperiod",
            "assettimeperiod",
            "createimage",
            "breakdown",
            "assumestateretention",
            "initialstateslogged",
            "newstatesonly",
            "graphevents",
            "graphstatetypes",
            "input",
            "sday",
            "smon",
            "syear",
            "shour",
            "smin",
            "ssec",
            "eday",
            "emon",
            "eyear",
            "ehour",
            "emin",
            "esec"
        ],
        &["host", "service", "cgis"]
    ),
    cgi!(
        "history.cgi",
        &[
            "host",
            "service",
            "history",
            "limit",
            "start",
            "timeperiod",
            "assettimeperiod",
            "type",
            "noheader",
            "embed",
            "statetype",
            "archive",
            "noflapping",
            "nodowntime",
            "nosystem",
            "oldestfirst"
        ],
        &["host", "service"]
    ),
    cgi!(
        "summary.cgi",
        &[
            "hostgroup",
            "servicegroup",
            "host",
            "service",
            "hg",
            "sg",
            "noheader",
            "embed",
            "limit",
            "start",
            "report",
            "standardreport",
            "displaytype",
            "timeperiod",
            "alerttypes",
            "statetypes",
            "hoststates",
            "servicestates",
            "sday",
            "smon",
            "syear",
            "shour",
            "smin",
            "ssec",
            "eday",
            "emon",
            "eyear",
            "ehour",
            "emin",
            "esec"
        ],
        &["hostgroup", "servicegroup"]
    ),
    cgi!(
        "notifications.cgi",
        &[
            "contact",
            "start",
            "end",
            "limit",
            "type",
            "timeperiod",
            "assettimeperiod",
            "noheader",
            "embed",
            "contactgroup",
            "archive",
            "oldestfirst"
        ],
        &["contact", "contactgroup"]
    ),
    cgi!(
        "showlog.cgi",
        &["noheader", "embed", "archive", "oldestfirst"],
        &[]
    ),
    cgi!("config.cgi", &["type", "expand"], &[]),
];

/// The CGIs that are refused with a notice (never run): `cmd.cgi` (a write
/// path, O-P3-03), the JSON CGIs, and the two the design dropped.
pub const DISABLED: &[&str] = &[
    "cmd.cgi",
    "statusjson.cgi",
    "objectjson.cgi",
    "archivejson.cgi",
    "statuswml.cgi",
    "statuswrl.cgi",
];

/// A CGI by its file name.
pub fn find(name: &str) -> Option<(usize, &'static Cgi)> {
    ALLOWED.iter().enumerate().find(|(_, c)| c.name == name)
}

/// The longest accepted value and query (design `02` §5.3).
pub const MAX_VALUE: usize = 1024;
pub const MAX_QUERY: usize = 4096;

/// Is this parameter accepted several times by the CGI?
fn is_multi(c: &Cgi, name: &str) -> bool {
    c.multi.contains(&name)
}

/// Percent-encode everything but RFC 3986 unreserved characters. The CGI
/// gets this form: one rule for every value, so what Nagiwrap checked and
/// what the CGI decodes are the same.
pub fn encode_value(v: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(v.len());
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            s.push(b as char);
        } else {
            s.push('%');
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 15) as usize] as char);
        }
    }
    s
}

/// Decode `%XX` once; `+` is not a space (the CGI's own parser treats it, but
/// Nagiwrap's normal form never contains it as a space).
pub(crate) fn decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = |c: u8| match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                };
                let (x, y) = (*b.get(i + 1)?, *b.get(i + 2)?);
                out.push(h(x)? << 4 | h(y)?);
                i += 3;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// The flags the upstream CGIs put in their own links and images without a
/// value (Phase 4-4-B-R1, the real browser; the format strings of the 13
/// CGIs). Only these may appear without '=', and only where the CGI's own
/// list has them.
pub const BARE: &[&str] = &[
    "createimage",
    "smallimage",
    "show_log_entries",
    "full_log_entries",
    "noheader",
    "nopopups",
    "nohighlights",
    "nolinks",
    "notext",
];

/// The validated, normalised query for `c` (pairs joined with `&`), or why
/// it is refused. Unknown names, repeated names that are not multi-valued,
/// empty names, control characters and values over the limits are refused:
/// nothing is silently dropped.
pub fn normalize_query(c: &Cgi, raw: &str) -> Result<String, &'static str> {
    if raw.len() > MAX_QUERY {
        return Err("query_too_long");
    }
    if raw.is_empty() {
        return Ok(String::new());
    }
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::with_capacity(raw.len());
    for pair in raw.split('&') {
        if pair.is_empty() {
            return Err("query_empty_pair");
        }
        // upstream links carry bare flags (`trends.cgi?createimage&...`,
        // `avail.cgi?...&show_log_entries`): a name without '=' is accepted
        // only for the fixed flag names of BARE, and is passed on bare
        let Some((k, v)) = pair.split_once('=') else {
            if !BARE.contains(&pair) || !c.params.contains(&pair) {
                return Err("query_unknown_parameter");
            }
            if seen.contains(&pair) {
                return Err("query_repeated_parameter");
            }
            seen.push(pair);
            if !out.is_empty() {
                out.push('&');
            }
            out.push_str(pair);
            continue;
        };
        if k.is_empty() || !c.params.contains(&k) {
            return Err("query_unknown_parameter");
        }
        if v.len() > MAX_VALUE {
            return Err("query_value_too_long");
        }
        if seen.contains(&k) && !is_multi(c, k) {
            return Err("query_repeated_parameter");
        }
        seen.push(k);
        let val = decode(v).ok_or("query_bad_escape")?;
        if val.iter().any(|b| *b < 0x20 || *b == 0x7f) {
            return Err("query_control_character");
        }
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&encode_value(&val));
    }
    Ok(out)
}

/// Limits of a CGI run (design `02` §5.5).
pub const CGI_WALL: std::time::Duration = std::time::Duration::from_secs(30);
pub const MAX_HEADER_BLOCK: usize = 64 * 1024;
pub const MAX_HEADERS: usize = 32;
pub const MAX_BODY: usize = 32 * 1024 * 1024;
/// The request line web → view (a 4 KiB query plus the fields).
pub const MAX_REQUEST_LINE: usize = 8192;

/// One CGI request from the web.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    /// Index into [`ALLOWED`].
    pub cgi: usize,
    pub head: bool,
    pub user: String,
    pub query: String,
}

pub fn encode_request(r: &Request) -> String {
    format!(
        "C {} {} {} {} {} {}\n",
        r.id,
        r.cgi,
        if r.head { "H" } else { "G" },
        hex(r.user.as_bytes()),
        if r.query.is_empty() { "-" } else { &r.query },
        ""
    )
    .replace(" \n", "\n")
}

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    (0..b.len() / 2)
        .map(|i| Some(v(b[2 * i])? << 4 | v(b[2 * i + 1])?))
        .collect()
}

/// Parse a request line (view side). `None` is a protocol error.
pub fn parse_request(line: &[u8]) -> Option<Request> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() > MAX_REQUEST_LINE || line.iter().any(|b| !(0x20..0x7f).contains(b)) {
        return None;
    }
    let s = std::str::from_utf8(line).ok()?;
    let f: Vec<&str> = s.split(' ').collect();
    let (id, cgi, m, u, q) = match f.as_slice() {
        ["C", id, cgi, m, u, q] => (*id, *cgi, *m, *u, *q),
        _ => return None,
    };
    let id: u64 = id.parse().ok().filter(|v| *v > 0)?;
    let cgi: usize = cgi.parse().ok().filter(|v| *v < ALLOWED.len())?;
    let head = match m {
        "G" => false,
        "H" => true,
        _ => return None,
    };
    let user = String::from_utf8(unhex(u)?).ok()?;
    if !crate::authproto::valid_user(&user) {
        return None;
    }
    let query = if q == "-" {
        String::new()
    } else {
        if q.len() > MAX_QUERY {
            return None;
        }
        q.to_string()
    };
    Some(Request {
        id,
        cgi,
        head,
        user,
        query,
    })
}

/// One header line of the CGI's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub name: String,
    pub value: String,
}

/// A CGI answer, framed from the view to the web.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub id: u64,
    pub status: u16,
    pub headers: Vec<Header>,
    pub body: Vec<u8>,
}

/// The header names the web forwards (each with its own value checks).
pub const FORWARDED_HEADERS: &[&str] = &[
    "content-type",
    "location",
    "refresh",
    "last-modified",
    "expires",
    "cache-control",
];

/// The content types a CGI may return (design `03` #18).
pub fn content_type_ok(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    let base = v.split(';').next().unwrap_or("").trim();
    matches!(
        base,
        "text/html" | "text/plain" | "image/png" | "image/gif" | "image/jpeg"
    )
}

/// A CGI status the web forwards.
pub fn status_ok(s: u16) -> bool {
    matches!(s, 200 | 302 | 303 | 304 | 400 | 403 | 404 | 405 | 500 | 503)
}

/// Encode an answer for the connection (view side).
pub fn encode_answer(a: &Answer) -> Vec<u8> {
    let mut o = Vec::with_capacity(a.body.len() + 256);
    o.extend_from_slice(format!("R {} {} {}\n", a.id, a.status, a.headers.len()).as_bytes());
    for h in &a.headers {
        o.extend_from_slice(format!("{}: {}\n", h.name, h.value).as_bytes());
    }
    o.extend_from_slice(format!("B {}\n", a.body.len()).as_bytes());
    o.extend_from_slice(&a.body);
    o.extend_from_slice(format!("E {}\n", a.id).as_bytes());
    o
}

/// The CGI could not be run or its output was refused: a fixed code, never
/// text from the CGI.
pub fn encode_error(id: u64, code: &'static str) -> Vec<u8> {
    format!("X {} {}\n", id, code).into_bytes()
}

/// A failure the web reports as 502 (the reasons are fixed words).
pub fn error_code(line: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(line.strip_suffix(b"\n")?).ok()?;
    let f: Vec<&str> = s.split(' ').collect();
    match f.as_slice() {
        ["X", id, code]
            if id.parse::<u64>().is_ok()
                && !code.is_empty()
                && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            Some(code)
        }
        _ => None,
    }
}

/// A line reader over a connection with a maximum line length.
pub struct Lines {
    buf: Zeroizing<Vec<u8>>,
    max: usize,
}

impl Default for Lines {
    fn default() -> Self {
        Lines {
            buf: Zeroizing::new(Vec::new()),
            max: MAX_REQUEST_LINE,
        }
    }
}

impl Lines {
    pub fn with_max(max: usize) -> Lines {
        Lines {
            buf: Zeroizing::new(Vec::new()),
            max,
        }
    }
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    /// Move buffered bytes into `out` (the start of a body whose length line
    /// has just been read). Returns how many were copied.
    pub fn take_raw(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.buf.len());
        out[..n].copy_from_slice(&self.buf[..n]);
        self.buf.drain(..n);
        n
    }
    /// Take one line (with `\n`), or `None`; `Some(Err(()))` when a line is
    /// over the limit.
    pub fn take(&mut self) -> Option<Result<Zeroizing<Vec<u8>>, ()>> {
        match self.buf.iter().position(|b| *b == b'\n') {
            Some(i) if i < self.max => {
                let rest = self.buf[i + 1..].to_vec();
                let mut line = Zeroizing::new(std::mem::take(&mut *self.buf));
                line.truncate(i + 1);
                self.buf = Zeroizing::new(rest);
                Some(Ok(line))
            }
            Some(_) => Some(Err(())),
            None if self.buf.len() >= self.max => Some(Err(())),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(name: &str) -> &'static Cgi {
        find(name).unwrap().1
    }

    #[test]
    fn the_allowlist_is_fixed_and_disjoint() {
        assert_eq!(ALLOWED.len(), 13);
        for (i, a) in ALLOWED.iter().enumerate() {
            assert!(a.name.ends_with(".cgi"));
            assert!(!DISABLED.contains(&a.name), "{}", a.name);
            assert_eq!(find(a.name).unwrap().0, i);
            for m in a.multi {
                assert!(a.params.contains(m), "{} {}", a.name, m);
            }
            assert!(!a.params.contains(&"REMOTE_USER"));
        }
        assert!(find("cmd.cgi").is_none());
        assert!(find("status.json").is_none());
        assert!(find("../status.cgi").is_none());
        assert!(find("").is_none());
    }

    #[test]
    fn queries_are_validated_and_normalized() {
        let s = c("status.cgi");
        assert_eq!(normalize_query(s, "").unwrap(), "");
        assert_eq!(
            normalize_query(s, "host=all&style=detail").unwrap(),
            "host=all&style=detail"
        );
        // decode once and re-encode with one rule
        assert_eq!(
            normalize_query(s, "host=a%20b&service=x%2Fy").unwrap(),
            "host=a%20b&service=x%2Fy"
        );
        assert_eq!(normalize_query(s, "host=%41").unwrap(), "host=A");
        // host may repeat, style may not
        assert!(normalize_query(s, "host=a&host=b").is_ok());
        assert_eq!(
            normalize_query(s, "style=a&style=b"),
            Err("query_repeated_parameter")
        );
        for (bad, why) in [
            ("unknown=1", "query_unknown_parameter"),
            ("host", "query_unknown_parameter"),
            ("createimage", "query_unknown_parameter"), // a flag, but not of status.cgi
            ("=x", "query_unknown_parameter"),
            ("host=%zz", "query_bad_escape"),
            ("host=%0a", "query_control_character"),
            ("host=a%00", "query_control_character"),
            ("&&", "query_empty_pair"),
            ("host=a&", "query_empty_pair"),
        ] {
            assert_eq!(normalize_query(s, bad), Err(why), "{}", bad);
        }
        let long = format!("host={}", "a".repeat(MAX_VALUE + 1));
        assert_eq!(normalize_query(s, &long), Err("query_value_too_long"));
        let big = format!("host={}", "a".repeat(MAX_QUERY));
        assert_eq!(normalize_query(s, &big), Err("query_too_long"));
        // a name of another CGI's list is unknown here
        assert_eq!(
            normalize_query(c("tac.cgi"), "host=all"),
            Err("query_unknown_parameter")
        );
    }

    #[test]
    fn requests_round_trip() {
        let r = Request {
            id: 42,
            cgi: 0,
            head: false,
            user: "alice".into(),
            query: "host=all&style=detail".into(),
        };
        assert_eq!(
            parse_request(encode_request(&r).as_bytes()),
            Some(r.clone())
        );
        let h = Request {
            head: true,
            query: String::new(),
            ..r
        };
        assert_eq!(parse_request(encode_request(&h).as_bytes()), Some(h));
        for bad in [
            &b"C 1 0 G 616c696365\n"[..],
            b"C 0 0 G 616c696365 -\n",
            b"C 1 13 G 616c696365 -\n",
            b"C 1 0 X 616c696365 -\n",
            b"C 1 0 G 6zz -\n",
            b"C 1 0 G 616c696365\n",
            b"C 1 0 G 616c696365 - extra\n",
            b"C 1 0 G 616c696365 -\r\n",
        ] {
            assert_eq!(
                parse_request(bad),
                None,
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // the user must be one the product accepts
        let r = Request {
            user: "a b".into(),
            ..Request {
                id: 1,
                cgi: 0,
                head: false,
                user: String::new(),
                query: String::new(),
            }
        };
        assert_eq!(parse_request(encode_request(&r).as_bytes()), None);
    }

    #[test]
    fn answers_are_framed_and_bounded() {
        let a = Answer {
            id: 7,
            status: 200,
            headers: vec![Header {
                name: "content-type".into(),
                value: "text/html".into(),
            }],
            body: b"<html>x</html>".to_vec(),
        };
        let e = encode_answer(&a);
        assert!(e.starts_with(b"R 7 200 1\ncontent-type: text/html\nB 14\n"));
        assert!(e.ends_with(b"E 7\n"));
        assert_eq!(error_code(&encode_error(7, "too_large")), Some("too_large"));
        assert_eq!(error_code(b"X 7 \n"), None);
        assert!(content_type_ok("text/html"));
        assert!(content_type_ok("text/html; charset=utf-8"));
        assert!(content_type_ok("image/png"));
        assert!(!content_type_ok("application/json"));
        assert!(!content_type_ok("text/html\r\nSet-Cookie: x"));
        assert!(status_ok(200) && status_ok(302) && status_ok(403));
        assert!(!status_ok(101) && !status_ok(204) && !status_ok(307));
    }

    #[test]
    fn line_buffer() {
        let mut l = Lines::with_max(8);
        l.push(b"abc");
        assert!(l.take().is_none());
        l.push(b"def\ngh");
        assert_eq!(&l.take().unwrap().unwrap()[..], b"abcdef\n");
        l.push(b"ijklmno\n");
        assert_eq!(l.take(), Some(Err(())));
        let mut l = Lines::with_max(4);
        l.push(b"abcd");
        assert_eq!(l.take(), Some(Err(())));
    }

    /// Phase 4-4-B-R1 (the real browser): what the upstream CGIs put in their
    /// own images, links and forms (the names of the Apache run on CentOS 7,
    /// values synthetic) is accepted for the CGI it targets.
    #[test]
    fn the_upstream_images_links_and_forms_are_accepted() {
        for (cgi, q) in [
            ("statusmap.cgi", "host=all&createimage&time=1&canvas_x=0&canvas_y=0&canvas_width=100&canvas_height=100&max_width=0&max_height=0&layout=5&layermode=exclude"),
            ("statusmap.cgi", "host=all&layout=5&scaling_factor=0.0&max_width=0&max_height=0&proximity_width=1000&proximity_height=800&layer=a&layer=b&layermode=include&nopopups=on"),
            ("statusmap.cgi", "host=all&noheader&nopopups&nohighlights&nolinks&notext"),
            ("trends.cgi", "createimage&t1=1&t2=2&assumeinitialstates=yes&assumestatesduringnotrunning=yes&initialassumedhoststate=0&initialassumedservicestate=0&assumestateretention=yes&includesoftstates=no&host=h&service=s&backtrack=4&zoom=4"),
            ("trends.cgi", "createimage&smallimage&host=h&service=s&t1=1&t2=2&includesoftstates=no&assumestateretention=yes&assumeinitialstates=yes&assumestatesduringnotrunning=yes&initialassumedservicestate=0&backtrack=4"),
            ("trends.cgi", "host=h&timeperiod=custom&smon=1&sday=1&syear=2026&shour=0&smin=0&ssec=0&emon=1&eday=2&eyear=2026&ehour=0&emin=0&esec=0&input=x&nomap=on&nopopups=on"),
            ("histogram.cgi", "createimage&t1=1&t2=2&host=h&service=s&breakdown=dayofmonth&assumestateretention=yes&initialstateslogged=no&newstatesonly=no&graphevents=120&graphstatetypes=3"),
            ("avail.cgi", "host=h&service=s&t1=1&t2=2&backtrack=4&assumestateretention=yes&assumeinitialstates=yes&assumestatesduringnotrunning=yes&initialassumedhoststate=0&initialassumedservicestate=0&show_log_entries&full_log_entries&showscheduleddowntime=yes"),
            ("avail.cgi", "report_type=hostgroups&get_date_parts=&rpttimeperiod=x&hostgroup=all&servicegroup=sg&timeperiod=custom&smon=1&sday=1&syear=2026&shour=0&smin=0&ssec=0&emon=1&eday=2&eyear=2026&ehour=0&emin=0&esec=0"),
            ("history.cgi", "host=h&service=s&type=0&statetype=0&archive=1&noflapping=on&nodowntime=on&nosystem=on&oldestfirst=on"),
            ("notifications.cgi", "contact=all&type=0&archive=1&oldestfirst=on"),
            ("showlog.cgi", "archive=1&oldestfirst=on"),
            ("summary.cgi", "report=1&displaytype=1&timeperiod=last7days&smon=1&sday=1&syear=2026&shour=0&smin=0&ssec=0&emon=1&eday=2&eyear=2026&ehour=0&emin=0&esec=0&hostgroup=all&servicegroup=all&host=all&alerttypes=3&statetypes=3&hoststates=7&servicestates=120&limit=25"),
            ("summary.cgi", "report=1&standardreport=1"),
            ("status.cgi", "host=all&type=detail&servicestatustypes=28&hoststatustypes=15&serviceprops=0"),
            ("config.cgi", "type=hosts&expand=h"),
        ] {
            let n = normalize_query(c(cgi), q).unwrap_or_else(|e| panic!("{cgi}?{q}: {e}"));
            // flags stay bare; everything else is name=value
            for p in n.split('&') {
                assert!(p.contains('=') || BARE.contains(&p), "{cgi}: {p}");
            }
        }
        // a bare flag cannot repeat, and other names still need '='
        assert_eq!(
            normalize_query(c("trends.cgi"), "createimage&createimage"),
            Err("query_repeated_parameter")
        );
        assert_eq!(
            normalize_query(c("trends.cgi"), "host"),
            Err("query_unknown_parameter")
        );
        assert_eq!(
            normalize_query(c("trends.cgi"), "zoom"),
            Err("query_unknown_parameter")
        );
        assert_eq!(
            normalize_query(c("tac.cgi"), "createimage"),
            Err("query_unknown_parameter")
        );
        assert_eq!(
            normalize_query(c("trends.cgi"), "createimage=%0a"),
            Err("query_control_character")
        );
        for b in BARE {
            assert!(ALLOWED.iter().any(|a| a.params.contains(b)), "{b}");
        }
    }
}
