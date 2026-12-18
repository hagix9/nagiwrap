//! Small, bounded parsers for the text the diagnostics read. None of them
//! evaluates anything: values are only compared or reported.

use crate::host::Unavail;
use std::collections::BTreeMap;

/// Lines longer than this are ignored rather than parsed.
const MAX_LINE: usize = 16 * 1024;

/// `/etc/os-release` (KEY=VALUE with optional quotes).
pub fn os_release(text: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for line in text.lines().take(1000) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.len() > MAX_LINE {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            m.insert(k.trim().to_string(), v.to_string());
        }
    }
    m
}

/// Nagios `key=value` files (nagios.cfg, cgi.cfg). Later keys win, as in
/// Nagios, except for keys that Nagios accepts several times; those are kept
/// in order in the returned vector.
pub fn nagios_kv(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut v = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i > 200_000 {
            return Err("too many lines".into());
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.len() > MAX_LINE {
            return Err(format!("line {} too long", i + 1));
        }
        match line.split_once('=') {
            Some((k, val)) => v.push((k.trim().to_string(), val.trim().to_string())),
            None => return Err(format!("line {}: no '='", i + 1)),
        }
    }
    Ok(v)
}

pub fn last<'a>(kv: &'a [(String, String)], key: &str) -> Option<&'a str> {
    kv.iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// `systemctl show` output for several units: blocks separated by blank lines.
pub fn systemctl_show(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut out = Vec::new();
    let mut cur = BTreeMap::new();
    for line in text.lines().take(100_000) {
        if line.trim().is_empty() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            cur.insert(k.to_string(), v.to_string());
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// First line of `systemctl --version`: "systemd 252 (252-51.el9...)".
pub fn systemd_version(text: &str) -> Option<u32> {
    let first = text.lines().next()?;
    let mut it = first.split_whitespace();
    if it.next()? != "systemd" {
        return None;
    }
    let num: String = it
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    num.parse().ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pkg {
    pub name: String,
    pub epoch: Option<String>,
    pub version: String,
    pub release: String,
    pub arch: String,
    /// RPM `VENDOR` tag (the origin of the build, Phase 2-2 ruling
    /// P2-2-O08). `None`: not set (`(none)`), not printable as allowed, or
    /// not collected (an older export file). Never guessed.
    pub vendor: Option<String>,
    /// Module stream of the build (Phase 2-2-R1, P2-2-B02): `Some("")` the
    /// build is not modular, `Some("php:8.2")` it belongs to that module
    /// stream (RPM `MODULARITYLABEL`, `name:stream:version:context`), `None`
    /// not known (not collected, the query failed or an older export file).
    /// Never guessed from the release string.
    pub module: Option<String>,
}

/// A module stream as stored: `name:stream`, both parts from a fixed
/// character set (the same rule as the DB's record `stream`).
pub fn module_ok(s: &str) -> bool {
    let ok = |x: &str| {
        !x.is_empty()
            && x.len() <= 64
            && x.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
    };
    match s.split_once(':') {
        Some((n, st)) => ok(n) && ok(st),
        None => false,
    }
}

/// An RPM vendor string as collected: printable ASCII letters, digits,
/// spaces and `.,()&'+_-`, at most 128 characters. Anything else is
/// treated as unknown (never a match).
pub fn vendor_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " .,()&'+_-".contains(c))
        && s != "(none)"
}

fn rpm_field_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+~^-".contains(c))
}

/// One `rpm -q --qf "%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{VENDOR}\n"`
/// line (`host::RPM_QF`), or `None` if it is not a well-formed package
/// line. A vendor that is not set or not printable as allowed is unknown.
pub fn rpm_q_line(line: &str) -> Option<Pkg> {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() != 6 {
        return None;
    }
    let epoch = match f[1] {
        "(none)" | "" => None,
        e if e.len() <= 10 && e.chars().all(|c| c.is_ascii_digit()) => Some(e.to_string()),
        _ => return None,
    };
    // RPM forbids '-' in version, release and arch.
    let no_dash = |s: &str| !s.contains('-');
    if !(rpm_field_ok(f[0])
        && rpm_field_ok(f[2])
        && rpm_field_ok(f[3])
        && rpm_field_ok(f[4])
        && no_dash(f[2])
        && no_dash(f[3])
        && no_dash(f[4]))
    {
        return None;
    }
    Some(Pkg {
        name: f[0].to_string(),
        epoch,
        version: f[2].to_string(),
        release: f[3].to_string(),
        arch: f[4].to_string(),
        vendor: vendor_ok(f[5]).then(|| f[5].to_string()),
        module: None,
    })
}

/// One line of the module query (`host::RPM_QF_MODULE`):
/// `NAME\tEPOCH\tVERSION\tRELEASE\tARCH\tMODULARITYLABEL`. The label
/// `(none)` is a build that is not modular; otherwise it must be
/// `name:stream:version:context` and `name:stream` is kept. Anything else
/// is not a well-formed line (the whole module query is then unusable).
pub fn rpm_qm_line(line: &str) -> Option<Pkg> {
    let (head, label) = line.rsplit_once('\t')?;
    let mut p = rpm_q_line(&format!("{}\t(none)", head))?;
    p.vendor = None;
    p.module = if label == "(none)" {
        Some(String::new())
    } else {
        let parts: Vec<&str> = label.split(':').collect();
        if parts.len() != 4 || parts[2].is_empty() || parts[3].is_empty() || label.len() > 256 {
            return None;
        }
        let ms = format!("{}:{}", parts[0], parts[1]);
        if !module_ok(&ms)
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "._+-:".contains(c))
        {
            return None;
        }
        Some(ms)
    };
    Some(p)
}

/// Attach the module streams of the module query to the packages of the
/// main query. Every package must match exactly one module line (same
/// name, epoch, version, release, arch) and the counts must agree;
/// otherwise nothing is attached (all stay `None`, "not known").
pub fn attach_modules(pkgs: &mut [Pkg], mods: &[Pkg]) -> bool {
    if pkgs.len() != mods.len() {
        return false;
    }
    let key = |p: &Pkg| {
        (
            p.name.clone(),
            p.epoch.clone(),
            p.version.clone(),
            p.release.clone(),
            p.arch.clone(),
        )
    };
    let mut found = Vec::with_capacity(pkgs.len());
    for p in pkgs.iter() {
        let m: Vec<&Pkg> = mods.iter().filter(|m| key(m) == key(p)).collect();
        let n = pkgs.iter().filter(|q| key(q) == key(p)).count();
        // duplicates (the same NEVRA twice) must agree on the stream
        if m.len() != n || m.iter().any(|x| x.module != m[0].module) {
            return false;
        }
        found.push(m[0].module.clone());
    }
    for (p, m) in pkgs.iter_mut().zip(found) {
        p.module = m;
    }
    true
}

/// Lenient reading: the well-formed package lines only. Not used for
/// judgments (see [`rpm_q_strict`]).
pub fn rpm_q(text: &str) -> Vec<Pkg> {
    text.lines().take(10_000).filter_map(rpm_q_line).collect()
}

/// `rpm -q` output for exactly the names in `queried` (P1a-B01/NB02).
///
/// Every line must be either a well-formed package line for a queried name
/// or `package NAME is not installed` for a queried name; every queried
/// name must be accounted for exactly one way. Anything else (a malformed
/// or unexpected line, a missing or contradictory name) fails the whole
/// collection, so a broken output never reads as "not installed". More
/// than `max_instances` package lines is `TooLarge`, never a truncation.
pub fn rpm_q_strict(
    text: &str,
    queried: &[&str],
    max_instances: usize,
) -> Result<Vec<Pkg>, Unavail> {
    rpm_q_strict_with(text, queried, max_instances, rpm_q_line)
}

/// [`rpm_q_strict`] for the module query (`rpm_qm_line`).
pub fn rpm_qm_strict(
    text: &str,
    queried: &[&str],
    max_instances: usize,
) -> Result<Vec<Pkg>, Unavail> {
    rpm_q_strict_with(text, queried, max_instances, rpm_qm_line)
}

fn rpm_q_strict_with(
    text: &str,
    queried: &[&str],
    max_instances: usize,
    line_fn: fn(&str) -> Option<Pkg>,
) -> Result<Vec<Pkg>, Unavail> {
    let mut pkgs: Vec<Pkg> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i >= 10_000 || line.len() > MAX_LINE {
            return Err(Unavail::TooLarge);
        }
        if let Some(n) = line
            .strip_prefix("package ")
            .and_then(|r| r.strip_suffix(" is not installed"))
        {
            let Some(q) = queried.iter().find(|q| **q == n) else {
                return Err(Unavail::Parse("rpm -q: unexpected name".into()));
            };
            if missing.contains(q) {
                return Err(Unavail::Parse("rpm -q: duplicate line".into()));
            }
            missing.push(q);
            continue;
        }
        let Some(p) = line_fn(line) else {
            return Err(Unavail::Parse("rpm -q: unparseable line".into()));
        };
        if !queried.contains(&p.name.as_str()) {
            return Err(Unavail::Parse("rpm -q: unexpected name".into()));
        }
        pkgs.push(p);
        if pkgs.len() > max_instances {
            return Err(Unavail::TooLarge);
        }
    }
    for q in queried {
        let installed = pkgs.iter().any(|p| p.name == *q);
        if installed == missing.contains(q) {
            return Err(Unavail::Parse(if installed {
                "rpm -q: contradictory lines".into()
            } else {
                "rpm -q: output incomplete".into()
            }));
        }
    }
    Ok(pkgs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpmVerifyLine {
    pub flags: String,
    pub config: bool,
    pub path: String,
    /// rpm could not read the file (`missing ... (Permission denied)`, or
    /// `?` in a test column): the line says nothing about a change
    /// (Phase 1b real-host finding P1B-F05, normal user).
    pub unreadable: bool,
}

/// `rpm -V` lines: "S.5....T.  c /etc/nagios/nagios.cfg" or "missing   c /path".
pub fn rpm_v(text: &str) -> Vec<RpmVerifyLine> {
    text.lines().take(100_000).filter_map(rpm_v_line).collect()
}

fn rpm_v_line(line: &str) -> Option<RpmVerifyLine> {
    {
        if line.len() > MAX_LINE {
            return None;
        }
        let slash = line.find(" /")?;
        let head = &line[..slash];
        let mut path = line[slash + 1..].trim().to_string();
        let mut parts = head.split_whitespace();
        let flags = parts.next()?;
        // only "." and "?": nothing could be compared (a line that also
        // has a change mark is a change)
        let mut unreadable = flags.contains('?') && flags.chars().all(|c| c == '.' || c == '?');
        if flags == "missing" {
            if let Some(p) = path.strip_suffix(" (Permission denied)") {
                path = p.to_string();
                unreadable = true;
            }
        }
        let config = parts.next() == Some("c");
        if flags != "missing"
            && !(flags.len() >= 8 && flags.chars().all(|c| "SM5DLUGTP.?".contains(c)))
        {
            return None;
        }
        Some(RpmVerifyLine {
            flags: flags.to_string(),
            config,
            path,
            unreadable,
        })
    }
}

/// The output of an `rpm` query that got `end` as its last name, without
/// that name's final "not installed" line. Fails unless that line is the
/// last one: output cut short (for example `rpm` ended by a signal, which
/// makes it exit 1 with what it printed so far) is never read as complete.
/// A second such line elsewhere is left for the caller's parser, which
/// refuses it as an unexpected name.
pub fn strip_end_marker<'a>(text: &'a str, end: &str, what: &str) -> Result<&'a str, Unavail> {
    let end_line = format!("package {} is not installed", end);
    let body = text.strip_suffix('\n').unwrap_or(text);
    let (rest, last) = match body.rsplit_once('\n') {
        Some((r, l)) => (&text[..r.len() + 1], l),
        None => ("", body),
    };
    if last != end_line {
        return Err(Unavail::Parse(format!("{}: output incomplete", what)));
    }
    Ok(rest)
}

/// Strict `rpm -V` reading (P1a-B02): every line must be a verify line or
/// `package NAME is not installed` for a verified name. Anything else
/// makes the verification result unusable rather than silently shorter.
pub fn rpm_v_strict(
    text: &str,
    verified: &[&str],
    end: &str,
) -> Result<Vec<RpmVerifyLine>, Unavail> {
    // Complete output only (FINAL-B01): the last line must be the
    // "not installed" line of the end marker passed last, and it must
    // appear nowhere else.
    let end_line = format!("package {} is not installed", end);
    let mut lines: Vec<&str> = text.lines().collect();
    if lines.last() != Some(&end_line.as_str()) {
        return Err(Unavail::Parse("rpm -V: output incomplete".into()));
    }
    lines.pop();
    let mut v = Vec::new();
    for (i, line) in lines.into_iter().enumerate() {
        if i >= 100_000 || line.len() > MAX_LINE {
            return Err(Unavail::TooLarge);
        }
        if let Some(n) = line
            .strip_prefix("package ")
            .and_then(|r| r.strip_suffix(" is not installed"))
        {
            if verified.contains(&n) {
                continue;
            }
            return Err(Unavail::Parse("rpm -V: unexpected name".into()));
        }
        match rpm_v_line(line) {
            Some(l) => v.push(l),
            None => return Err(Unavail::Parse("rpm -V: unparseable line".into())),
        }
    }
    Ok(v)
}

/// Strict `rpm -ql` reading (P1a-R1 re-review N-1): every line must be an
/// absolute path, `(contains no files)`, or `package NAME is not installed`
/// for a listed name. Anything else makes the list unusable.
pub fn rpm_ql_strict(
    text: &str,
    listed: &[&str],
) -> Result<std::collections::BTreeSet<String>, Unavail> {
    let mut v = std::collections::BTreeSet::new();
    for (i, line) in text.lines().enumerate() {
        if i >= 200_000 || line.len() > MAX_LINE {
            return Err(Unavail::TooLarge);
        }
        if let Some(n) = line
            .strip_prefix("package ")
            .and_then(|r| r.strip_suffix(" is not installed"))
        {
            if listed.contains(&n) {
                continue;
            }
            return Err(Unavail::Parse("rpm -ql: unexpected name".into()));
        }
        if line == "(contains no files)" {
            continue;
        }
        if line.starts_with('/') && !line.contains('\0') {
            v.insert(line.to_string());
            continue;
        }
        return Err(Unavail::Parse("rpm -ql: unparseable line".into()));
    }
    Ok(v)
}

/// LISTEN sockets in /proc/net/tcp or tcp6: (local address hex, port).
pub fn proc_net_listen(text: &str) -> Vec<(String, u16)> {
    let mut v = Vec::new();
    for line in text.lines().skip(1).take(100_000) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 || f[3] != "0A" {
            continue;
        }
        if let Some((addr, port)) = f[1].rsplit_once(':') {
            if let Ok(p) = u16::from_str_radix(port, 16) {
                v.push((addr.to_string(), p));
            }
        }
    }
    v
}

/// Paths of listening UNIX sockets in /proc/net/unix (state 01 = listening is
/// reported as flags 00010000).
pub fn proc_net_unix_paths(text: &str) -> Vec<String> {
    let mut v = Vec::new();
    for line in text.lines().skip(1).take(200_000) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 8 && f[7].starts_with('/') && f[3] == "00010000" {
            v.push(f[7].to_string());
        }
    }
    v
}

/// `ss -ltnp`: map port -> process names (empty when not visible).
pub fn ss_listen(text: &str) -> BTreeMap<u16, Vec<String>> {
    let mut m: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    for line in text.lines().skip(1).take(100_000) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let Some((_, port)) = f[3].rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        let entry = m.entry(port).or_default();
        if let Some(users) = line.find("users:((") {
            for chunk in line[users..]
                .split("((\"")
                .skip(1)
                .chain(line[users..].split("),(\"").skip(1))
            {
                if let Some(end) = chunk.find('"') {
                    let name = chunk[..end].to_string();
                    if !entry.contains(&name) {
                        entry.push(name);
                    }
                }
            }
        }
    }
    m
}

/// One listening TCP socket of `ss -ltnp` (Phase 4-2-R1, P42-NB01): the
/// local address as printed (`*`, `0.0.0.0`, `[::]`, `192.0.2.5`), the
/// port and every process holding it (name, pid).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listen {
    pub addr: String,
    pub port: u16,
    pub procs: Vec<(String, u32)>,
}

/// Every listening socket of `ss -ltnp` with its holders. A line whose
/// address or holders cannot be read makes the whole listing `None`
/// (never a partial answer).
pub fn ss_listen_detail(text: &str) -> Option<Vec<Listen>> {
    let mut out = Vec::new();
    for line in text.lines().skip(1).take(100_000) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.is_empty() {
            continue;
        }
        if f.len() < 4 {
            return None;
        }
        let (addr, port) = f[3].rsplit_once(':')?;
        let port = port.parse::<u16>().ok()?;
        let mut procs = Vec::new();
        if let Some(u) = line.find("users:((") {
            let body = line[u + "users:((".len()..].trim_end().strip_suffix("))")?;
            for item in body.split("),(") {
                let mut it = item.split(',');
                let name = it.next()?.strip_prefix('"')?.strip_suffix('"')?;
                let pid = it
                    .find_map(|kv| kv.strip_prefix("pid="))
                    .and_then(|p| p.parse::<u32>().ok())?;
                procs.push((name.to_string(), pid));
            }
        }
        out.push(Listen {
            addr: addr.to_string(),
            port,
            procs,
        });
    }
    Some(out)
}

/// One Apache directive: lower-cased name and its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Directive {
    pub file: String,
    pub name: String,
    pub args: Vec<String>,
}

fn split_args(s: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut cur = String::new();
    let mut quote = false;
    for c in s.chars() {
        match c {
            '"' => quote = !quote,
            c if c.is_whitespace() && !quote => {
                if !cur.is_empty() {
                    v.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        v.push(cur);
    }
    v
}

/// Directive name recorded for a line too long to parse, so that it is
/// never silently skipped.
pub const APACHE_OVERLONG: &str = "!overlong";

/// Apache configuration: directives and section openers (`<VirtualHost`),
/// with line continuations and comments handled. Nothing is evaluated.
/// Lines beyond the bounds are recorded as [`APACHE_OVERLONG`].
pub fn apache(file: &str, text: &str) -> Vec<Directive> {
    let mut v = Vec::new();
    let mut acc = String::new();
    for (i, line) in text.lines().enumerate() {
        if i >= 200_000 || line.len() > MAX_LINE || acc.len() > MAX_LINE {
            v.push(Directive {
                file: file.to_string(),
                name: APACHE_OVERLONG.into(),
                args: Vec::new(),
            });
            break;
        }
        let t = line.trim_end();
        if let Some(stripped) = t.strip_suffix('\\') {
            acc.push_str(stripped);
            acc.push(' ');
            continue;
        }
        acc.push_str(t);
        let full = std::mem::take(&mut acc);
        let full = full.trim();
        if full.is_empty() || full.starts_with('#') {
            continue;
        }
        let (name, rest) = if let Some(sec) = full.strip_prefix('<') {
            let sec = sec.trim_end_matches('>');
            match sec.split_once(char::is_whitespace) {
                Some((n, r)) => (format!("<{}", n), r.to_string()),
                None => (format!("<{}", sec), String::new()),
            }
        } else {
            match full.split_once(char::is_whitespace) {
                Some((n, r)) => (n.to_string(), r.to_string()),
                None => (full.to_string(), String::new()),
            }
        };
        v.push(Directive {
            file: file.to_string(),
            name: name.to_ascii_lowercase(),
            args: split_args(&rest),
        });
    }
    v
}

/// /etc/passwd or /etc/group: id -> name, and for groups the member list.
pub fn id_names(text: &str) -> BTreeMap<u32, (String, Vec<String>)> {
    let mut m = BTreeMap::new();
    for line in text.lines().take(100_000) {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 3 || f[0].is_empty() {
            continue;
        }
        if let Ok(id) = f[2].parse::<u32>() {
            let members = if f.len() >= 4 {
                f[3].split(',')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            } else {
                Vec::new()
            };
            m.entry(id).or_insert((f[0].to_string(), members));
        }
    }
    m
}

// ---------------------------------------------------------------- time

/// Days since 1970-01-01 for a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Parse `YYYY-MM-DDTHH:MM:SSZ` (UTC only). Anything else is rejected.
pub fn parse_utc(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    // ASCII only: the byte ranges below are then character boundaries
    if b.len() != 20
        || !s.is_ascii()
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = &s[r];
        if t.chars().all(|c| c.is_ascii_digit()) {
            t.parse().ok()
        } else {
            None
        }
    };
    let (y, mo, d, h, mi, se) = (
        num(0..4)?,
        num(5..7)?,
        num(8..10)?,
        num(11..13)?,
        num(14..16)?,
        num(17..19)?,
    );
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    if civil_from_days(days_from_civil(y, mo, d)) != (y, mo, d) {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se)
}

pub fn fmt_utc(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// `YYYY-MM-DD` -> start of that day (UTC).
pub fn parse_date(s: &str) -> Option<i64> {
    parse_utc(&format!("{}T00:00:00Z", s))
}

/// Replace control characters so that host-provided strings cannot inject
/// terminal escape sequences into the text report.
pub fn sanitize(s: &str) -> String {
    // Control characters and invisible format/bidi characters.
    let bad = |c: char| {
        c.is_control()
            || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}')
    };
    s.chars()
        .map(|c| if bad(c) { '?' } else { c })
        .take(512)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_roundtrip() {
        for s in [
            "1970-01-01T00:00:00Z",
            "2026-12-06T01:02:03Z",
            "2000-02-29T23:59:59Z",
        ] {
            assert_eq!(fmt_utc(parse_utc(s).unwrap()), s);
        }
        assert!(parse_utc("2026-02-30T00:00:00Z").is_none());
        assert!(parse_utc("2026-12-06T01:02:03+09:00").is_none());
        assert!(parse_utc("2026-12-06 01:02:03Z").is_none());
    }

    #[test]
    fn rpm_q_lines() {
        let t = "nagios\t(none)\t4.4.14\t4.el9\tx86_64\tFedora Project\npackage httpd-core is not installed\nphp-fpm\t0\t8.0.30\t8.el9_9.2\tx86_64\t(none)\nbad\tx\t;rm\t1\tx86_64\tX\nhttpd\t(none)\t2.4.62\t4.el9\tx86_64\tRed Hat, Inc.\x07\nphp\t(none)\t8.0.30\t1.el9\tx86_64\n";
        let p = rpm_q(t);
        assert_eq!(
            p.len(),
            3,
            "the 5-field line (no vendor) is not a package line"
        );
        assert_eq!(p[0].epoch, None);
        assert_eq!(p[0].vendor.as_deref(), Some("Fedora Project"));
        assert_eq!(p[1].epoch.as_deref(), Some("0"));
        assert_eq!(p[1].vendor, None, "(none) is an unknown vendor");
        assert_eq!(
            p[2].vendor, None,
            "a control character makes the vendor unknown"
        );
    }

    #[test]
    fn rpm_ql_strict_lines() {
        let names = ["httpd", "php"];
        let t = "/etc/httpd/conf/httpd.conf\n(contains no files)\npackage php is not installed\n";
        let v = rpm_ql_strict(t, &names).unwrap();
        assert!(v.contains("/etc/httpd/conf/httpd.conf"));
        assert_eq!(v.len(), 1);
        for bad in [
            "relative/path\n",
            "package nginx is not installed\n",
            "error: rpmdb open failed\n",
            "\n",
        ] {
            assert!(rpm_ql_strict(bad, &names).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn rpm_v_lines() {
        let t = "S.5....T.  c /etc/nagios/nagios.cfg\nmissing     /usr/share/nagios/html/x.php\n.M.......    /usr/lib64/nagios/cgi-bin\n";
        let v = rpm_v(t);
        assert_eq!(v.len(), 3);
        assert!(v[0].config);
        assert_eq!(v[1].flags, "missing");
    }

    #[test]
    fn strip_end_marker_cases() {
        fn ok(t: &str) -> Result<&str, Unavail> {
            strip_end_marker(t, "end-marker", "x")
        }
        assert_eq!(ok("package end-marker is not installed\n"), Ok(""));
        assert_eq!(ok("package end-marker is not installed"), Ok(""));
        assert_eq!(
            ok("a\nb\npackage end-marker is not installed\n"),
            Ok("a\nb\n")
        );
        for bad in [
            "",
            "\n",
            "a\n",
            "package end-marker is not installed\n\n",
            "package end-marker is not installed\r\n",
            "a\npackage end-marker is not instal",
            "package end-marker is not installed\na\n",
            "package other is not installed\n",
        ] {
            assert!(ok(bad).is_err(), "{:?}", bad);
        }
        // a second marker line stays in the body, for the caller to refuse
        assert_eq!(
            ok("package end-marker is not installed\npackage end-marker is not installed\n"),
            Ok("package end-marker is not installed\n")
        );
    }

    #[test]
    fn rpm_v_requires_the_end_marker_last() {
        let names = ["nagios", "httpd"];
        let end = "end-marker";
        let last = "package end-marker is not installed\n";
        // only the marker: nothing reported
        assert_eq!(rpm_v_strict(last, &names, end).unwrap().len(), 0);
        let full = format!("S.5....T.  c /etc/nagios/nagios.cfg\n{}", last);
        assert_eq!(rpm_v_strict(&full, &names, end).unwrap().len(), 1);
        // truncated (rpm killed part way): never a shorter result
        for bad in [
            "",
            "S.5....T.  c /etc/nagios/nagios.cfg\n",
            "S.5....T.  c /etc/nagios/nagios.cfg\npackage end-marker is not installed\n.M.......    /x\n",
            "package end-marker is not installed\npackage end-marker is not installed\n",
            "package end-marker is not instal",
        ] {
            let r = rpm_v_strict(bad, &names, end);
            // a missing final line is "incomplete"; a second marker line
            // is an unexpected name
            assert!(r.is_err(), "{:?}: {:?}", bad, r);
        }
    }

    #[test]
    fn apache_directives() {
        let t = "# c\nAlias /nagios \"/usr/share/nagios/html\"\n<VirtualHost *:80>\n ProxyPass /app \\\n  http://127.0.0.1:8080/\n</VirtualHost>\n";
        let d = apache("x.conf", t);
        assert_eq!(d[0].name, "alias");
        assert_eq!(d[0].args, vec!["/nagios", "/usr/share/nagios/html"]);
        assert_eq!(d[1].name, "<virtualhost");
        assert_eq!(d[2].name, "proxypass");
        assert_eq!(d[2].args.len(), 2);
    }

    #[test]
    fn ss_parse() {
        let t = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1,fd=4),(\"httpd\",pid=2,fd=4))\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=9,fd=3))\n";
        let m = ss_listen(t);
        assert_eq!(m[&80], vec!["httpd".to_string()]);
        assert_eq!(m[&22], vec!["sshd".to_string()]);
    }

    #[test]
    fn sanitize_controls() {
        assert_eq!(sanitize("a\x1b[31mb\n"), "a?[31mb?");
    }

    #[test]
    fn module_query_lines() {
        let l = |s: &str| rpm_qm_line(s).map(|p| p.module);
        assert_eq!(
            l("httpd\t(none)\t2.4.62\t4.el9\tx86_64\t(none)"),
            Some(Some(String::new()))
        );
        assert_eq!(
            l("php\t(none)\t8.2.13\t1.module+el8.10.0+1+bbbb\tx86_64\tphp:8.2:8100020240101:abcd1234"),
            Some(Some("php:8.2".into()))
        );
        // anything but "(none)" or name:stream:version:context is malformed
        for bad in [
            "php",
            "php:8.2",
            "php:8.2:1",
            "php:8.2::x",
            "php:8.2:1:x:y",
            "php;x:8.2:1:x",
            "",
        ] {
            assert_eq!(
                l(&format!("php\t(none)\t8.2.13\t1.el8\tx86_64\t{}", bad)),
                None,
                "{}",
                bad
            );
        }
        assert!(module_ok("php:8.2") && module_ok("httpd:2.4"));
        assert!(
            !module_ok("php") && !module_ok("php:") && !module_ok(":8.2") && !module_ok("a:b:c")
        );
    }

    #[test]
    fn modules_attach_only_on_an_exact_match() {
        let p = |n: &str, r: &str, m: Option<&str>| Pkg {
            name: n.into(),
            epoch: None,
            version: "1".into(),
            release: r.into(),
            arch: "x86_64".into(),
            vendor: None,
            module: m.map(String::from),
        };
        let mut pk = vec![p("php", "1.el8", None), p("httpd", "1.el8", None)];
        assert!(attach_modules(
            &mut pk,
            &[
                p("httpd", "1.el8", Some("")),
                p("php", "1.el8", Some("php:8.2"))
            ]
        ));
        assert_eq!(pk[0].module.as_deref(), Some("php:8.2"));
        assert_eq!(pk[1].module.as_deref(), Some(""));
        // a different release, a missing or an extra line: nothing attached
        for mods in [
            vec![
                p("php", "2.el8", Some("php:8.2")),
                p("httpd", "1.el8", Some("")),
            ],
            vec![p("php", "1.el8", Some("php:8.2"))],
            vec![
                p("php", "1.el8", Some("php:8.2")),
                p("httpd", "1.el8", Some("")),
                p("httpd", "1.el8", Some("")),
            ],
        ] {
            let mut pk = vec![p("php", "1.el8", None), p("httpd", "1.el8", None)];
            assert!(!attach_modules(&mut pk, &mods));
            assert!(pk.iter().all(|x| x.module.is_none()));
        }
        // the same NEVRA twice with different streams: contradictory
        let mut pk = vec![p("php", "1.el8", None), p("php", "1.el8", None)];
        assert!(!attach_modules(
            &mut pk,
            &[
                p("php", "1.el8", Some("php:8.1")),
                p("php", "1.el8", Some("php:8.2"))
            ]
        ));
        assert!(pk.iter().all(|x| x.module.is_none()));
    }
}
