//! Phase 1 coexistence: read-only inspection of Apache's configuration for
//! the supported, conservative subset.
//!
//! This is intentionally not a general Apache configuration parser. It
//! follows the trusted Include graph under /etc/httpd, checks the standard
//! published Nagios configuration against the signed RPM metadata, and
//! rejects anything it cannot positively establish: unknown directives in
//! non-RPM files, conditional/macro constructs in non-RPM files, additional
//! Listen ports outside 80/443, Nagios path mappings outside the stock
//! `conf.d/nagios.conf`, `.htaccess` overrides, untrusted paths, or a
//! missing graceful-reload capability.
//!
//! The result carries an explicit three-way state and reason codes. It never
//! stops, reloads or changes Apache.

use crate::deploy::{self};
use crate::host::{Cmd, Host, Kind, PathTrust, Unavail};
use crate::parse::{self, Directive};
use std::collections::{BTreeMap, BTreeSet};

const HTTPD_CONF: &str = "/etc/httpd/conf/httpd.conf";
const SERVER_ROOT: &str = "/etc/httpd";
const MAX_FILES: usize = 256;
const MAX_DEPTH: usize = 8;
const MAX_LINE: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoexistStatus {
    Ready,
    Unsupported,
    Unknown,
}

impl CoexistStatus {
    pub fn code(self) -> &'static str {
        match self {
            CoexistStatus::Ready => "ready",
            CoexistStatus::Unsupported => "unsupported",
            CoexistStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoexistFacts {
    pub status: CoexistStatus,
    pub reasons: Vec<String>,
    /// Non-blocking observations (for example a `.rpmnew` after a package
    /// update, or a newer signed stock nagios.conf than the recorded one).
    pub notices: Vec<String>,
    /// Listen ports declared by the loaded Apache configuration.
    pub listen_ports: Vec<u16>,
    /// Non-RPM configuration files that passed the conservative checks.
    pub other_configs: usize,
    /// The current nagios.conf is Nagiwrap's recorded placeholder text.
    pub placeholder_present: bool,
}

impl CoexistFacts {
    pub fn unknown(reason: &str) -> Self {
        CoexistFacts {
            status: CoexistStatus::Unknown,
            reasons: vec![reason.to_string()],
            notices: Vec::new(),
            listen_ports: Vec::new(),
            other_configs: 0,
            placeholder_present: false,
        }
    }
}

/// What the ledger recorded for an applied coexistence cycle, passed to
/// the post-apply inspection so that the exact managed placeholder can be
/// recognized as Nagiwrap's own (never any other comment-only file).
#[derive(Clone, Copy, Debug)]
pub struct AppliedExpectation<'a> {
    pub placeholder_sha256: &'a str,
    pub placeholder_mode: u32,
    pub original_sha256: &'a str,
    pub original_mode: u32,
}

#[derive(Clone)]
struct Loaded {
    path: String,
    stock: bool,
}

struct Inspection {
    files: Vec<Loaded>,
    listen_ports: BTreeSet<u16>,
    document_roots: BTreeSet<String>,
    nagios_conf_loaded: bool,
    placeholder_present: bool,
    reasons: Vec<String>,
    notices: Vec<String>,
    unknown: bool,
}

fn reason(out: &mut Vec<String>, s: impl Into<String>) {
    let s = s.into();
    if !out.contains(&s) {
        out.push(s);
    }
}

fn valid_cfg_path(p: &str) -> bool {
    p.starts_with("/etc/httpd/") && !p.split('/').any(|c| c == ".." || c == ".") && p.len() <= 512
}

/// Read a configuration file under the strict trust rules. Any untrusted
/// path, non-regular file, ACL, or unreadable file is "unknown", never safe.
fn read_cfg(host: &dyn Host, path: &str) -> Result<String, String> {
    if !valid_cfg_path(path) {
        return Err("config_path_unsupported".into());
    }
    match host.lstat_diag(path) {
        Ok((m, trust)) => {
            if trust != PathTrust::Verified {
                return Err(format!("config_path_untrusted: {}", parse::sanitize(path)));
            }
            if m.kind != Kind::File || m.uid != 0 || m.mode & 0o022 != 0 {
                return Err(format!("config_file_untrusted: {}", parse::sanitize(path)));
            }
        }
        Err(Unavail::NotFound) => return Err(format!("config_missing: {}", parse::sanitize(path))),
        Err(_) => return Err(format!("config_unreadable: {}", parse::sanitize(path))),
    }
    match host.observe_entry(path, 1024 * 1024) {
        Ok(Some(e)) => {
            if e.meta.kind != Kind::File
                || e.nlink != 1
                || e.meta.uid != 0
                || e.meta.mode & 0o022 != 0
            {
                return Err(format!("config_file_untrusted: {}", parse::sanitize(path)));
            }
        }
        Ok(None) => return Err(format!("config_missing: {}", parse::sanitize(path))),
        Err(_) => return Err(format!("config_unreadable: {}", parse::sanitize(path))),
    }
    match host.access_acl(path) {
        Ok(false) => {}
        Ok(true) => return Err(format!("config_acl_present: {}", parse::sanitize(path))),
        Err(_) => return Err(format!("config_acl_unconfirmed: {}", parse::sanitize(path))),
    }
    match host.read_text_diag(path, 1024 * 1024) {
        Ok((t, PathTrust::Verified)) => {
            if t.lines().any(|l| l.len() > MAX_LINE) {
                Err(format!("config_line_too_long: {}", parse::sanitize(path)))
            } else {
                Ok(t)
            }
        }
        Ok(_) => Err(format!("config_path_untrusted: {}", parse::sanitize(path))),
        Err(Unavail::NotFound) => Err(format!("config_missing: {}", parse::sanitize(path))),
        Err(_) => Err(format!("config_unreadable: {}", parse::sanitize(path))),
    }
}

/// Resolve an Include argument under ServerRoot. Only relative paths and a
/// final `*.conf` / exact `.conf` are supported; absolute paths, `..` and
/// other globs are unsupported (never silently ignored).
fn resolve_include(host: &dyn Host, arg: &str) -> Result<Vec<String>, String> {
    if arg.is_empty()
        || arg.starts_with('/')
        || arg.contains("..")
        || arg.contains('\\')
        || arg.contains('?')
        || arg.contains('[')
    {
        return Err(format!("include_unsupported: {}", parse::sanitize(arg)));
    }
    let full = format!("{}/{}", SERVER_ROOT, arg);
    let (dir, name) = full
        .rsplit_once('/')
        .ok_or_else(|| format!("include_unsupported: {}", parse::sanitize(arg)))?;
    if let Some(prefix) = name.strip_suffix("*.conf") {
        if prefix.is_empty() {
            let mut v = match host.list_dir(dir) {
                Ok(v) => v
                    .into_iter()
                    .filter(|n| n.ends_with(".conf") && !n.starts_with('.'))
                    .map(|n| format!("{}/{}", dir, n))
                    .collect::<Vec<_>>(),
                Err(Unavail::NotFound) => Vec::new(),
                Err(_) => return Err(format!("include_dir_unreadable: {}", parse::sanitize(dir))),
            };
            v.sort();
            Ok(v)
        } else {
            Err(format!(
                "include_glob_unsupported: {}",
                parse::sanitize(arg)
            ))
        }
    } else if name.contains('*') {
        Err(format!(
            "include_glob_unsupported: {}",
            parse::sanitize(arg)
        ))
    } else {
        match host.lstat(&full) {
            Ok(_) => Ok(vec![full]),
            Err(Unavail::NotFound) => Ok(Vec::new()),
            Err(_) => Err(format!("include_unreadable: {}", parse::sanitize(arg))),
        }
    }
}

fn load_graph(
    host: &dyn Host,
    path: &str,
    depth: usize,
    seen: &mut BTreeSet<String>,
    loaded: &mut Vec<(String, Vec<Directive>)>,
    optional: bool,
) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err("include_depth_exceeded".into());
    }
    if loaded.len() >= MAX_FILES {
        return Err("apache_config_file_limit".into());
    }
    if !seen.insert(path.to_string()) {
        return Err(format!("include_loaded_twice: {}", parse::sanitize(path)));
    }
    let text = match read_cfg(host, path) {
        Ok(t) => t,
        Err(e) if optional && e.starts_with("config_missing:") => {
            seen.remove(path);
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    let directives = parse::apache(path, &text);
    loaded.push((path.to_string(), directives.clone()));
    for d in &directives {
        if d.name == "include" || d.name == "includeoptional" {
            if d.args.len() != 1 {
                return Err(format!(
                    "include_unsupported: {} ({})",
                    parse::sanitize(&d.args.join(" ")),
                    parse::sanitize(&d.file)
                ));
            }
            let opt = d.name == "includeoptional";
            for target in resolve_include(host, &d.args[0])? {
                load_graph(host, &target, depth + 1, seen, loaded, opt)?;
            }
        }
    }
    Ok(())
}

fn normalize_path(p: &str) -> Option<String> {
    if !p.starts_with('/') || p.contains('\0') {
        return None;
    }
    let mut out = Vec::new();
    for c in p.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            x => out.push(x),
        }
    }
    Some(format!("/{}", out.join("/")))
}

fn overlaps(a: &str, b: &str) -> bool {
    a == b || a.starts_with(&format!("{b}/")) || b.starts_with(&format!("{a}/"))
}

fn mentions_nagios(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.contains("/nagios")
        || l.starts_with("nagios")
        || l.contains(" nagios")
        || l.contains("/usr/share/nagios")
        || l.contains("/usr/lib64/nagios")
        || l.contains("/etc/nagios")
}

fn overlaps_nagios(p: &str) -> bool {
    let Some(n) = normalize_path(p) else {
        return false;
    };
    overlaps(&n, "/usr/share/nagios/html")
        || overlaps(&n, "/usr/lib64/nagios/cgi-bin")
        || overlaps(&n, "/usr/share/nagios")
        || overlaps(&n, "/usr/lib64/nagios")
        || overlaps(&n, "/etc/nagios")
}

fn parse_listen_port(args: &[String]) -> Option<u16> {
    if args.is_empty() || args.len() > 2 {
        return None;
    }
    if args.len() == 2 && !matches!(args[1].as_str(), "http" | "https") {
        return None;
    }
    let a = &args[0];
    if a.chars().all(|c| c.is_ascii_digit()) {
        return a.parse::<u16>().ok().filter(|p| *p != 0);
    }
    let port = a.rsplit_once(':')?.1;
    if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

fn safe_custom_directive(name: &str) -> bool {
    matches!(
        name,
        "<virtualhost"
            | "</virtualhost>"
            | "<directory"
            | "</directory>"
            | "<directorymatch"
            | "</directorymatch>"
            | "<location"
            | "</location>"
            | "<locationmatch"
            | "</locationmatch>"
            | "<files"
            | "</files>"
            | "<filesmatch"
            | "</filesmatch>"
            | "<requireall"
            | "</requireall>"
            | "<requireany"
            | "</requireany>"
            | "servername"
            | "serveralias"
            | "serveradmin"
            | "documentroot"
            | "directoryindex"
            | "options"
            | "allowoverride"
            | "require"
            | "authtype"
            | "authname"
            | "authuserfile"
            | "authbasicprovider"
            | "errordocument"
            | "errorlog"
            | "customlog"
            | "loglevel"
            | "logformat"
            | "sethandler"
            | "addhandler"
            | "addtype"
            | "addcharset"
            | "adddefaultcharset"
            | "addoutputfilter"
            | "indexoptions"
            | "header"
            | "requestheader"
            | "proxypass"
            | "proxypassmatch"
            | "proxypassreverse"
            | "proxypassreversematch"
            | "rewriteengine"
            | "rewritecond"
            | "rewriterule"
            | "rewritebase"
            | "sslengine"
            | "sslcertificatefile"
            | "sslcertificatekeyfile"
            | "sslcertificatechainfile"
            | "sslprotocol"
            | "sslciphersuite"
            | "sslhonorcipherorder"
            | "sslsessioncache"
            | "sslsessiontickets"
            | "sslsessioncachetimeout"
            | "sslusestapling"
            | "sslverifyclient"
            | "sslverifydepth"
            | "ssloptions"
            | "sslrequiressl"
            | "php_value"
            | "php_flag"
            | "php_admin_value"
            | "php_admin_flag"
            | "setenvif"
            | "setenvifnocase"
            | "browsermatch"
            | "order"
            | "allow"
            | "deny"
            | "satisfy"
            | "redirect"
            | "redirectmatch"
            | "alias"
            | "scriptalias"
            | "aliasmatch"
            | "scriptaliasmatch"
            | "userdir"
            | "expiresactive"
            | "expiresdefault"
            | "expiresbytype"
            | "addoutputfilterbytype"
            | "keepalive"
            | "timeout"
            | "protocols"
            | "hostnamelookups"
            | "traceenable"
            | "serverroot"
            | "user"
            | "group"
            | "include"
            | "includeoptional"
            | "accessfilename"
            | "multiviews"
    )
}

fn check_directive(d: &Directive, stock: bool, is_stock_nagios: bool, ins: &mut Inspection) {
    let arg = |i: usize| d.args.get(i).map(String::as_str).unwrap_or("");
    // Every directive outside the exact stock Nagios configuration must not
    // reference Nagios paths or Nagios configuration. This runs even on
    // RPM-owned files: a stock file with such a reference would otherwise
    // create a second publication path.
    if !is_stock_nagios {
        let mentions = mentions_nagios(&d.name)
            || d.args.iter().any(|a| mentions_nagios(a))
            || (d.name == "documentroot" && overlaps_nagios(arg(0)))
            || ((d.name == "directory"
                || d.name == "directorymatch"
                || d.name == "location"
                || d.name == "locationmatch"
                || d.name == "alias"
                || d.name == "scriptalias"
                || d.name == "aliasmatch"
                || d.name == "scriptaliasmatch")
                && d.args.iter().any(|a| overlaps_nagios(a)));
        if mentions {
            reason(
                &mut ins.reasons,
                format!(
                    "nagios_route_outside_stock: {} ({})",
                    parse::sanitize(&d.name),
                    parse::sanitize(&d.file)
                ),
            );
        }
    }
    match d.name.as_str() {
        "include" | "includeoptional" => {}
        "listen" => match parse_listen_port(&d.args) {
            Some(p) => {
                ins.listen_ports.insert(p);
            }
            None => reason(
                &mut ins.reasons,
                format!(
                    "apache_listen_unparsed: {}",
                    parse::sanitize(&d.args.join(" "))
                ),
            ),
        },
        "documentroot" => {
            if d.args.len() != 1 {
                reason(&mut ins.reasons, "apache_documentroot_unparsed");
            } else if let Some(p) = normalize_path(arg(0)) {
                ins.document_roots.insert(p);
            } else {
                reason(&mut ins.reasons, "apache_documentroot_unparsed");
            }
        }
        "allowoverride" => {
            // Stock userdir.conf permits per-user overrides, but UserDir is
            // disabled in the stock file and the scanner refuses any enabled
            // UserDir below. Other overrides are refused because .htaccess
            // files are not interpreted by Nagiwrap.
            let stock_userdir = stock && d.file == "/etc/httpd/conf.d/userdir.conf";
            if !(d.args.len() == 1 && d.args[0].eq_ignore_ascii_case("none")) && !stock_userdir {
                reason(
                    &mut ins.reasons,
                    format!(
                        "htaccess_override_unsupported: {} ({})",
                        parse::sanitize(&d.args.join(" ")),
                        parse::sanitize(&d.file)
                    ),
                );
            }
        }
        "userdir" => {
            if !(d.args.len() == 1 && d.args[0].eq_ignore_ascii_case("disabled")) {
                reason(
                    &mut ins.reasons,
                    format!(
                        "apache_userdir_unsupported: {} ({})",
                        parse::sanitize(&d.args.join(" ")),
                        parse::sanitize(&d.file)
                    ),
                );
            }
        }
        "accessfilename" => {
            if !(d.args.len() == 1 && d.args[0] == ".htaccess") {
                reason(
                    &mut ins.reasons,
                    format!(
                        "accessfilename_unsupported: {}",
                        parse::sanitize(&d.args.join(" "))
                    ),
                );
            }
        }
        "loadmodule" if !stock => {
            reason(
                &mut ins.reasons,
                format!(
                    "custom_loadmodule_unsupported: {}",
                    parse::sanitize(&d.file)
                ),
            );
        }
        "define" | "undefine" if !stock => {
            reason(
                &mut ins.reasons,
                format!(
                    "apache_macro_unsupported: {} ({})",
                    d.name,
                    parse::sanitize(&d.file)
                ),
            );
        }
        n if !stock && (n.starts_with("<if") || n == "<else" || n == "<elseif") => {
            reason(
                &mut ins.reasons,
                format!(
                    "apache_conditional_unsupported: {} ({})",
                    parse::sanitize(n),
                    parse::sanitize(&d.file)
                ),
            );
        }
        n if !stock && !n.starts_with("</") && !safe_custom_directive(n) => {
            reason(
                &mut ins.reasons,
                format!(
                    "apache_directive_unsupported: {} ({})",
                    parse::sanitize(n),
                    parse::sanitize(&d.file)
                ),
            );
        }
        _ => {}
    }
}

fn check_dot_htaccess(host: &dyn Host, root: &str, ins: &mut Inspection) {
    // The DocumentRoot itself must not be a symlink (one into the Nagios
    // directories is a publication route; any other is outside the
    // conservative subset).
    if let Ok(m) = host.lstat(root) {
        if m.kind == Kind::Symlink {
            if let Ok(Some(e)) = host.observe_entry(root, 1024 * 1024) {
                if e.link_target
                    .as_deref()
                    .and_then(|t| resolve_docroot_link(root, t))
                    .is_some_and(|t| overlaps_nagios(&t))
                {
                    reason(
                        &mut ins.reasons,
                        format!("nagios_route_outside_stock: symlink {root}"),
                    );
                }
            }
            reason(
                &mut ins.reasons,
                format!(
                    "documentroot_symlink_unsupported: {}",
                    parse::sanitize(root)
                ),
            );
        }
    }
    let mut stack = vec![(root.to_string(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let names = match host.list_dir(&dir) {
            Ok(v) => v,
            Err(Unavail::NotFound) => continue,
            Err(_) => {
                reason(
                    &mut ins.reasons,
                    format!("documentroot_unreadable: {}", parse::sanitize(&dir)),
                );
                continue;
            }
        };
        visited += names.len();
        if visited > 256 {
            reason(
                &mut ins.reasons,
                format!(
                    "documentroot_too_large_to_inspect: {}",
                    parse::sanitize(root)
                ),
            );
            return;
        }
        for n in names {
            if n == ".htaccess" {
                reason(
                    &mut ins.reasons,
                    format!("htaccess_present: {}", parse::sanitize(&dir)),
                );
                continue;
            }
            let p = format!("{}/{}", dir, n);
            let meta = match host.lstat(&p) {
                Ok(m) => m,
                Err(Unavail::NotFound) => continue,
                Err(_) => {
                    reason(
                        &mut ins.reasons,
                        format!("documentroot_entry_unconfirmed: {}", parse::sanitize(&p)),
                    );
                    continue;
                }
            };
            if meta.kind == Kind::Symlink {
                // A symlink inside a DocumentRoot could publish the Nagios
                // HTML/CGI directories (or anything else outside the
                // inspected tree): resolve its immediate target; anything
                // that overlaps Nagios is a route, and any other symlink is
                // outside the conservative subset.
                let target = host
                    .observe_entry(&p, 1024 * 1024)
                    .ok()
                    .flatten()
                    .and_then(|e| e.link_target);
                if target
                    .as_deref()
                    .and_then(|t| resolve_docroot_link(&p, t))
                    .is_some_and(|t| overlaps_nagios(&t))
                {
                    reason(
                        &mut ins.reasons,
                        format!(
                            "nagios_route_outside_stock: symlink {}",
                            parse::sanitize(&p)
                        ),
                    );
                }
                reason(
                    &mut ins.reasons,
                    format!("documentroot_symlink_unsupported: {}", parse::sanitize(&p)),
                );
                continue;
            }
            if depth < 2 && meta.kind == Kind::Dir {
                stack.push((p, depth + 1));
            }
        }
    }
}

/// Resolve a symlink target seen under a DocumentRoot (absolute, or
/// relative to the link's own directory).
fn resolve_docroot_link(link: &str, target: &str) -> Option<String> {
    if target.starts_with('/') {
        normalize_path(target)
    } else {
        let dir = link.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        normalize_path(&format!("{dir}/{target}"))
    }
}

fn stock_set(host: &dyn Host) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
    let o = host
        .run(Cmd::RpmQueryList)
        .map_err(|_| "rpm_file_list_unavailable".to_string())?;
    let owned = if o.code.is_none() || (o.code != Some(0) && o.stdout.trim().is_empty()) {
        return Err("rpm_file_list_unavailable".into());
    } else {
        parse::rpm_ql_strict(&o.stdout, crate::host::VERIFY_PACKAGES)
            .map_err(|e| format!("rpm_file_list_{}", e.code()))?
    };
    let o = host
        .run(Cmd::RpmVerify)
        .map_err(|_| "rpm_verify_unavailable".to_string())?;
    if o.code.is_none() {
        return Err("rpm_verify_unavailable".into());
    }
    let lines = parse::rpm_v_strict(
        &o.stdout,
        crate::host::VERIFY_PACKAGES,
        crate::host::RPM_END_SENTINEL,
    )
    .map_err(|e| format!("rpm_verify_{}", e.code()))?;
    let mut bad = BTreeSet::new();
    for l in lines {
        if l.unreadable {
            // The verification helper runs unprivileged: files outside
            // Apache's configuration (for example root:nagios 0640 Nagios
            // objects) may be unreadable to it. Only Apache configuration
            // under /etc/httpd is needed for the stock decision.
            if l.path.starts_with("/etc/httpd/") {
                return Err(format!(
                    "rpm_verify_unreadable: {}",
                    parse::sanitize(&l.path)
                ));
            }
            continue;
        }
        if l.flags == "missing" || l.flags.chars().any(|c| "S5?L".contains(c)) {
            bad.insert(l.path);
        }
    }
    Ok((owned, bad))
}

/// Runtime reload preconditions, queried only by plan/apply (not by
/// read-only scan facts): the running Apache unit, MainPID and CanReload,
/// and the absence of httpd@*.service instances. Any failure is an explicit
/// refusal reason, never "reloadable".
pub fn reload_ready(host: &dyn Host) -> Result<(), String> {
    match host.run(Cmd::HttpdCoexistState) {
        Ok(o) if o.code == Some(0) => {
            let mut kv = BTreeMap::new();
            for l in o.stdout.lines() {
                if let Some((k, v)) = l.split_once('=') {
                    kv.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            let get = |k: &str| kv.get(k).map(String::as_str).unwrap_or("");
            if get("Id") != "httpd.service" || get("LoadState") != "loaded" {
                return Err("Apache service state cannot be confirmed".into());
            }
            if get("UnitFileState") == "masked" {
                return Err("Apache is masked; coexistence leaves Apache running".into());
            }
            if get("ActiveState") != "active" {
                return Err(format!(
                    "Apache is not active ({}); coexistence needs a running Apache",
                    parse::sanitize(get("ActiveState"))
                ));
            }
            if get("MainPID") == "0" || get("MainPID").is_empty() {
                return Err("Apache MainPID cannot be confirmed".into());
            }
            if get("CanReload") != "yes" {
                return Err("Apache graceful reload is not available".into());
            }
        }
        Ok(o) => {
            return Err(format!(
                "Apache service state cannot be confirmed (exit {:?})",
                o.code
            ))
        }
        Err(_) => return Err("Apache service state cannot be checked".into()),
    }
    match host.run(Cmd::ApacheInstancesList) {
        Ok(o) if o.code == Some(0) => match crate::install::loaded_instances(&o.stdout) {
            Ok(v) if v.is_empty() => Ok(()),
            Ok(v) => Err(format!(
                "Apache template instances are not supported ({})",
                parse::sanitize(&v.join(", "))
            )),
            Err(_) => Err("Apache template instances cannot be confirmed".into()),
        },
        _ => Err("Apache template instances cannot be confirmed".into()),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    crate::authproto::hex_encode(&sha2::Sha256::digest(bytes))
}

fn notice(out: &mut Vec<String>, s: impl Into<String>) {
    let s = s.into();
    if !out.contains(&s) {
        out.push(s);
    }
}

/// The signed RPM metadata of the standard Nagios Apache configuration:
/// the path must be listed by the authenticated `nagios` package with the
/// `%config(noreplace)` flags, owner root and a safe mode. Its digest is
/// the stock content's SHA-256 of the installed package.
pub fn signed_nagios_file(host: &dyn Host) -> Result<crate::el7::PkgFile, String> {
    let pkg = match crate::el7::os_major(host).as_deref() {
        Some("7") => crate::el7::authentic_package(host),
        Some("8") | Some("9") | Some("10") => crate::el7::authentic_package_el8plus(host),
        _ => Err("OS version unknown for RPM verification".into()),
    }
    .map_err(|_| "nagios_package_authentication_failed".to_string())?;
    let path = deploy::NAGIOS_APACHE_CONF;
    let Some(f) = pkg.files.iter().find(|f| f.path == path) else {
        return Err("nagios_conf_not_in_signed_package".into());
    };
    // RPMFILE_CONFIG (1) and RPMFILE_NOREPLACE (16) are part of the signed
    // file metadata. The exact mode/owner are compared with the signed
    // metadata, never with a hard-coded mode alone.
    if f.flags & 0x11 != 0x11 {
        return Err("nagios_conf_not_config_noreplace".into());
    }
    if f.user != "root" || f.group != "root" {
        return Err("nagios_conf_signed_owner_unsupported".into());
    }
    if (f.mode & 0o7777) & 0o022 != 0 {
        return Err("nagios_conf_signed_mode_unsafe".into());
    }
    Ok(f.clone())
}

/// Read the current `nagios.conf` through the strict trust rules.
fn read_nagios_conf_state(
    host: &dyn Host,
    path: &str,
) -> Result<(crate::safefs::Entry, String), String> {
    let entry = match host.observe_entry(path, 1024 * 1024) {
        Ok(Some(e)) => e,
        Ok(None) => return Err("nagios_conf_missing".into()),
        Err(_) => return Err("nagios_conf_unconfirmed".into()),
    };
    let meta = &entry.meta;
    if meta.kind != Kind::File
        || meta.uid != 0
        || meta.gid != 0
        || meta.mode & 0o022 != 0
        || entry.nlink != 1
    {
        return Err("nagios_conf_untrusted_attributes".into());
    }
    if host.access_acl(path) != Ok(false) {
        return Err("nagios_conf_acl_unconfirmed".into());
    }
    let text = match host.read_text_diag(path, 1024 * 1024) {
        Ok((t, PathTrust::Verified)) => t,
        _ => return Err("nagios_conf_unconfirmed".into()),
    };
    let sha = sha256_hex(text.as_bytes());
    if entry.sha256.as_deref() != Some(sha.as_str()) {
        return Err("nagios_conf_unconfirmed".into());
    }
    Ok((entry, text))
}

fn check_nagios_conf(host: &dyn Host, path: &str, ins: &mut Inspection) -> Result<(), String> {
    let (entry, text) = read_nagios_conf_state(host, path)?;
    if text == deploy::NAGIOS_APACHE_PLACEHOLDER {
        ins.placeholder_present = true;
        return Err("nagios_conf_placeholder_present".into());
    }
    let f = signed_nagios_file(host)?;
    let expected_mode = f.mode & 0o7777;
    if entry.meta.mode & 0o7777 != expected_mode {
        return Err("nagios_conf_mode_not_stock".into());
    }
    if entry.sha256.as_deref() != Some(f.digest.as_str()) {
        return Err("nagios_conf_content_not_stock".into());
    }
    Ok(())
}

/// Post-apply inspection of the stock Nagios configuration: the file must
/// be exactly the ledger-recorded Nagiwrap placeholder (hash and mode),
/// while the signed package metadata must still describe the recorded
/// original stock file. A newer package (`%config(noreplace)` update
/// leaving a newer stock digest or `.rpmnew`) is reported as a notice.
fn check_nagios_conf_applied(
    host: &dyn Host,
    path: &str,
    exp: AppliedExpectation<'_>,
    ins: &mut Inspection,
) -> Result<(), String> {
    let (entry, text) = read_nagios_conf_state(host, path)?;
    if entry.meta.mode & 0o7777 != exp.placeholder_mode
        || entry.sha256.as_deref() != Some(exp.placeholder_sha256)
        || sha256_hex(text.as_bytes()) != exp.placeholder_sha256
    {
        return Err("nagios_conf_placeholder_missing".into());
    }
    ins.placeholder_present = true;
    let f = signed_nagios_file(host)?;
    if f.digest != exp.original_sha256 || (f.mode & 0o7777) != exp.original_mode {
        notice(&mut ins.notices, "nagios_package_updated_newer_stock");
    }
    let rpmnew = format!("{}.rpmnew", deploy::NAGIOS_APACHE_CONF);
    match host.lstat(&rpmnew) {
        Ok(_) => notice(&mut ins.notices, "nagios_conf_rpmnew_present"),
        Err(Unavail::NotFound) => {}
        Err(_) => notice(&mut ins.notices, "nagios_conf_rpmnew_unconfirmed"),
    }
    Ok(())
}

pub fn inspect(host: &dyn Host) -> CoexistFacts {
    inspect_inner(host, None)
}

/// Read-only inspection after coexistence was applied: the exact managed
/// placeholder is accepted, and the rest of Apache's configuration is
/// still checked for unsupported directives, other Nagios paths, extra
/// listeners and `.htaccess` overrides.
pub fn inspect_applied(host: &dyn Host, exp: AppliedExpectation<'_>) -> CoexistFacts {
    inspect_inner(host, Some(exp))
}

fn inspect_inner(host: &dyn Host, applied: Option<AppliedExpectation<'_>>) -> CoexistFacts {
    // Cheap early checks keep the common dedicated fixtures unchanged and
    // return an explicit unknown reason rather than a false safe result.
    if host.lstat(HTTPD_CONF).is_err() {
        return CoexistFacts::unknown("httpd_conf_missing_or_unreadable");
    }
    let (owned, bad) = match stock_set(host) {
        Ok(v) => v,
        Err(e) => return CoexistFacts::unknown(&e),
    };
    let mut loaded = Vec::new();
    let mut seen = BTreeSet::new();
    let mut ins = Inspection {
        files: Vec::new(),
        listen_ports: BTreeSet::new(),
        document_roots: BTreeSet::new(),
        nagios_conf_loaded: false,
        placeholder_present: false,
        reasons: Vec::new(),
        notices: Vec::new(),
        unknown: false,
    };
    if let Err(e) = load_graph(host, HTTPD_CONF, 0, &mut seen, &mut loaded, false) {
        return CoexistFacts::unknown(&e);
    }
    for (path, directives) in loaded {
        let stock = owned.contains(&path) && !bad.contains(&path);
        if path == HTTPD_CONF {
            // ServerRoot must be the stock location for relative Includes.
            let root_ok = directives.iter().any(|d| {
                d.name == "serverroot"
                    && d.args.len() == 1
                    && d.args[0].trim_end_matches('/') == SERVER_ROOT
            });
            if !root_ok {
                reason(&mut ins.reasons, "apache_serverroot_unsupported");
            }
        }
        let mut applied_ok = false;
        if path == deploy::NAGIOS_APACHE_CONF {
            if ins.nagios_conf_loaded {
                reason(&mut ins.reasons, "nagios_conf_loaded_twice");
            }
            ins.nagios_conf_loaded = true;
            if let Some(exp) = applied {
                match check_nagios_conf_applied(host, &path, exp, &mut ins) {
                    Ok(()) => applied_ok = true,
                    Err(e) => {
                        reason(&mut ins.reasons, &e);
                        ins.unknown |=
                            e.ends_with("unconfirmed") || e.contains("authentication_failed");
                    }
                }
            } else {
                match check_nagios_conf(host, &path, &mut ins) {
                    Ok(()) => {}
                    Err(e) => {
                        if ins.placeholder_present {
                            reason(&mut ins.reasons, "nagios_conf_placeholder_present");
                        } else {
                            reason(&mut ins.reasons, &e);
                            ins.unknown |=
                                e.ends_with("unconfirmed") || e.contains("authentication_failed");
                        }
                    }
                }
            }
        }
        let is_stock_nagios = path == deploy::NAGIOS_APACHE_CONF && (stock || applied_ok);
        for d in &directives {
            check_directive(d, stock, is_stock_nagios, &mut ins);
        }
        if !stock {
            // A custom file's Include is traversed by load_graph; all other
            // conditional/macro forms were refused above.
            ins.files.push(Loaded { path, stock });
        }
    }
    if !ins.nagios_conf_loaded {
        reason(&mut ins.reasons, "nagios_conf_not_loaded");
    }
    let roots: Vec<String> = ins.document_roots.iter().cloned().collect();
    for root in roots {
        if overlaps_nagios(&root) {
            reason(
                &mut ins.reasons,
                format!("documentroot_overlaps_nagios: {}", parse::sanitize(&root)),
            );
        } else {
            check_dot_htaccess(host, &root, &mut ins);
        }
    }
    if ins.listen_ports.is_empty() {
        reason(&mut ins.reasons, "apache_no_listen_declared");
        ins.unknown = true;
    }
    for p in &ins.listen_ports {
        if *p != 80 && *p != 443 {
            reason(
                &mut ins.reasons,
                format!("apache_listen_port_unsupported: {}", p),
            );
        }
    }
    let other_configs = ins
        .files
        .iter()
        .filter(|f| !f.stock && f.path != HTTPD_CONF)
        .count();
    let status = if !ins.reasons.is_empty() {
        if ins.unknown
            || ins.reasons.iter().any(|r| {
                r.contains("unconfirmed") || r.contains("unavailable") || r.contains("unreadable")
            })
        {
            CoexistStatus::Unknown
        } else {
            CoexistStatus::Unsupported
        }
    } else {
        CoexistStatus::Ready
    };
    CoexistFacts {
        status,
        reasons: ins.reasons,
        notices: ins.notices,
        listen_ports: ins.listen_ports.into_iter().collect(),
        other_configs,
        placeholder_present: ins.placeholder_present,
    }
}
