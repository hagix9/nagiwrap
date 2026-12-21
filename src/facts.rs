//! Collection of host facts. Read-only: everything goes through [`Host`].
//! This module only observes; judgments are made in `report` and `vuln`.

use crate::auth::{self, Entry, Tri};
use crate::host::{Cmd, Host, Kind, Meta, PathTrust, Unavail};
use crate::parse::{self, Directive, Pkg};
use crate::vuln::VulnInput;
use std::collections::BTreeMap;

pub type Obs<T> = Result<T, Unavail>;

const MAX_CFG: u64 = 4 * 1024 * 1024;
const MAX_SMALL: u64 = 256 * 1024;
const MAX_APACHE_FILES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    /// CentOS 7, Rocky 8/9/10 on x86_64.
    Supported,
    /// RHEL 7: planned, not verified on a real host.
    Planned,
    Unsupported,
    Unknown,
}

impl Support {
    pub fn code(self) -> &'static str {
        match self {
            Support::Supported => "supported",
            Support::Planned => "planned_unverified",
            Support::Unsupported => "unsupported",
            Support::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OsFacts {
    pub release: Obs<BTreeMap<String, String>>,
    pub arch: Obs<String>,
    pub kernel: Obs<String>,
    pub systemd: Obs<u32>,
    pub support: Support,
    /// End of support (YYYY-MM-DD) from design `03` §4.
    pub eol: Option<&'static str>,
    pub eol_passed: Option<bool>,
    /// RHEL 7 only: ELS subscription evidence.
    pub els: Option<Tri>,
}

impl OsFacts {
    pub fn id(&self) -> Option<&str> {
        self.release.as_ref().ok()?.get("ID").map(String::as_str)
    }
    pub fn version_id(&self) -> Option<&str> {
        self.release
            .as_ref()
            .ok()?
            .get("VERSION_ID")
            .map(String::as_str)
    }
    pub fn major(&self) -> Option<u32> {
        self.version_id()?.split('.').next()?.parse().ok()
    }
}

#[derive(Clone, Debug)]
pub struct PathFact {
    pub label: &'static str,
    pub path: String,
    pub meta: Obs<Meta>,
    /// Trust of the path when `meta` is known (AT-B01).
    pub trust: PathTrust,
}

#[derive(Clone, Debug)]
pub struct NagiosFacts {
    pub rpm: Option<Pkg>,
    /// A source (non-RPM) install found: `Err` when it could not be
    /// determined (for example an untrusted path as root), never "no".
    pub source_install: Obs<bool>,
    pub service: Option<BTreeMap<String, String>>,
    pub cfg_path: String,
    pub cfg: Obs<Vec<(String, String)>>,
    /// Trust of the path nagios.cfg was read through (when `cfg` is `Ok`;
    /// AT-B01). `Unverified` content is shown, never used for a safe
    /// judgment.
    pub cfg_trust: PathTrust,
    pub cgi_cfg_path: String,
    pub cgi_cfg: Obs<Vec<(String, String)>>,
    /// Trust of the path cgi.cfg was read through (when `cgi_cfg` is `Ok`).
    pub cgi_cfg_trust: PathTrust,
    /// Phase 4-6-R1 (P46-B01): the runtime trust issue of cgi.cfg (its
    /// metadata and parent path), or `None` when the runtime rule passes.
    pub cgi_cfg_issue: crate::el7::CgiCfgIssue,
    pub cgi_dir: String,
    pub command_file: Option<String>,
    pub query_socket: Option<String>,
    /// Listening UNIX sockets that look like the query handler (/proc/net/unix).
    pub query_socket_observed: Vec<String>,
    pub paths: Vec<PathFact>,
    pub rpm_verify: Obs<Vec<parse::RpmVerifyLine>>,
    pub apache_in_nagios_group: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct ApacheFacts {
    pub httpd_rpm: Option<Pkg>,
    pub php_rpm: Option<Pkg>,
    pub php_fpm_rpm: Option<Pkg>,
    pub mod_php: bool,
    pub conf_files: Obs<Vec<String>>,
    pub directives: Vec<Directive>,
    pub unreadable_conf: Vec<(String, Unavail)>,
    pub nagios_conf_present: bool,
    pub listen_ports: Obs<Vec<u16>>,
    pub port_owners: Obs<BTreeMap<u16, Vec<String>>>,
    pub processes: Obs<BTreeMap<String, usize>>,
    pub docroot_entries: Obs<usize>,
    pub cgibin_entries: Obs<usize>,
    pub fpm_pools: Obs<Vec<String>>,
    pub dedicated: Tri,
    pub dedicated_reasons: Vec<String>,
    /// Phase 1 coexistence: conservative read-only inspection for the
    /// explicit coexist mode. It does not change the dedicated judgment.
    pub coexist: crate::apachecfg::CoexistFacts,
    pub custom_auth: Vec<String>,
    /// Every distinct AuthUserFile in nagios.conf (absolute).
    pub auth_user_files: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct AuthFacts {
    pub passwd_path: String,
    pub passwd_meta: Obs<Meta>,
    pub entries: Obs<Vec<Entry>>,
    /// Trust of the path the htpasswd file was read through (when
    /// `entries` is `Ok`; AT-B01).
    pub passwd_trust: PathTrust,
    pub use_authentication: Option<String>,
    pub default_user_name: Option<String>,
    pub all_hosts: Vec<String>,
    pub all_services: Vec<String>,
    pub admin_available: Tri,
    pub admins: Vec<String>,
}

/// Presence of a namespace link from its `lstat` result: found, not found,
/// or unknown with the reason (NB02: a refused or failed check is not "no").
pub fn ns_present<T>(r: Result<T, Unavail>) -> Obs<bool> {
    match r {
        Ok(_) => Ok(true),
        Err(Unavail::NotFound) => Ok(false),
        Err(e) => Err(e),
    }
}

#[derive(Clone, Debug)]
pub struct IsolationFacts {
    pub selinux_mode: Obs<String>,
    pub selinux_config: Obs<String>,
    pub semodule_present: Tri,
    pub auditd_installed: Tri,
    pub auditd_state: Option<String>,
    pub seccomp: Obs<String>,
    /// Does `/proc/self/ns/mnt` exist: `Ok(true)` yes, `Ok(false)` no (not
    /// found), `Err` when it cannot be told (permission denied, untrusted
    /// path, other errors), never "no" then (Phase 1b-R1 NB02).
    pub mnt_ns: Obs<bool>,
    /// The same for `/proc/self/ns/net`.
    pub net_ns: Obs<bool>,
    pub user_ns_max: Obs<u64>,
    pub directives: Vec<&'static str>,
}

#[derive(Clone, Debug)]
pub struct Facts {
    pub collected_at: i64,
    pub running_as_root: Option<bool>,
    pub os: OsFacts,
    pub packages: Obs<Vec<Pkg>>,
    pub units: Obs<Vec<BTreeMap<String, String>>>,
    pub nagios: NagiosFacts,
    pub apache: ApacheFacts,
    pub auth: AuthFacts,
    pub isolation: IsolationFacts,
}

impl Facts {
    pub fn unit(&self, id: &str) -> Option<&BTreeMap<String, String>> {
        self.units
            .as_ref()
            .ok()?
            .iter()
            .find(|u| u.get("Id").map(String::as_str) == Some(id))
    }

    /// The vulnerability-judgment input, normalized exactly as `--export`
    /// writes it (`export::normalize`).
    pub fn vuln_input(&self) -> VulnInput {
        crate::export::normalize(&VulnInput {
            collected_at: self.collected_at,
            os_id: self.os.id().map(str::to_string),
            os_version_id: self.os.version_id().map(str::to_string),
            arch: self.os.arch.as_ref().ok().cloned(),
            packages_ok: self.packages.is_ok(),
            packages: self.packages.clone().unwrap_or_default(),
            queried: crate::host::PACKAGES
                .iter()
                .map(|s| s.to_string())
                .collect(),
            nagios_non_rpm: self.nagios.source_install.as_ref().ok().copied(),
        })
    }
}

fn pkg<'a>(pkgs: &'a Obs<Vec<Pkg>>, name: &str) -> Option<&'a Pkg> {
    pkgs.as_ref().ok()?.iter().find(|p| p.name == name)
}

fn eol_for(id: Option<&str>, major: Option<u32>) -> Option<&'static str> {
    match (id?, major?) {
        ("centos", 7) => Some("2024-06-30"),
        // RHEL 7: Maintenance ended 2024-06-30; ELS until 2029-05-31.
        ("rhel", 7) => Some("2024-06-30"),
        ("rocky", 8) => Some("2029-05-31"),
        ("rocky", 9) => Some("2032-05-31"),
        ("rocky", 10) => Some("2035-05-31"),
        _ => None,
    }
}

fn collect_os(host: &dyn Host, now: i64) -> OsFacts {
    let release = host
        .read_text("/etc/os-release", MAX_SMALL)
        .map(|t| parse::os_release(&t));
    let arch = host.run(Cmd::UnameM).and_then(|o| {
        let a = o.stdout.trim().to_string();
        if o.code == Some(0)
            && !a.is_empty()
            && a.len() < 32
            && a.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            Ok(a)
        } else {
            Err(Unavail::Parse("uname".into()))
        }
    });
    let kernel = host
        .read_text("/proc/sys/kernel/osrelease", 4096)
        .map(|t| parse::sanitize(t.trim()));
    let systemd = host.run(Cmd::SystemctlVersion).and_then(|o| {
        parse::systemd_version(&o.stdout).ok_or(Unavail::Parse("systemctl --version".into()))
    });
    let mut f = OsFacts {
        release,
        arch,
        kernel,
        systemd,
        support: Support::Unknown,
        eol: None,
        eol_passed: None,
        els: None,
    };
    let x86 = f.arch.as_deref().ok() == Some("x86_64");
    f.support = match (f.id(), f.major()) {
        (None, _) | (_, None) => Support::Unknown,
        (Some("centos"), Some(7)) | (Some("rocky"), Some(8..=10)) if x86 => Support::Supported,
        (Some("rhel"), Some(7)) if x86 => Support::Planned,
        (Some("centos"), Some(7)) | (Some("rocky"), Some(8..=10)) | (Some("rhel"), Some(7))
            if f.arch.is_err() =>
        {
            Support::Unknown
        }
        _ => Support::Unsupported,
    };
    f.eol = eol_for(f.id(), f.major());
    f.eol_passed = f.eol.and_then(parse::parse_date).map(|d| now >= d + 86_400);
    if f.id() == Some("rhel") && f.major() == Some(7) {
        f.els = Some(rhel7_els(host));
    }
    f
}

/// RHEL 7 ELS: "yes" only with evidence of an enabled ELS repository;
/// "no" when the subscription repo file is readable and has none; otherwise
/// "unknown" (treated as "no" for judgments, design `03` §4).
fn rhel7_els(host: &dyn Host) -> Tri {
    let Ok(names) = host.list_dir("/etc/yum.repos.d") else {
        return Tri::Unknown;
    };
    let mut saw_redhat_repo = false;
    for n in names.iter().filter(|n| n.ends_with(".repo")).take(256) {
        let Ok(t) = host.read_text(&format!("/etc/yum.repos.d/{}", n), MAX_SMALL) else {
            continue;
        };
        if n == "redhat.repo" {
            saw_redhat_repo = true;
        }
        let mut in_els = false;
        for line in t.lines() {
            let l = line.trim();
            if l.starts_with('[') {
                // a token "els" in the repo id, not any substring ("channels")
                in_els = l
                    .trim_matches(|c| c == '[' || c == ']')
                    .to_ascii_lowercase()
                    .split(['-', '_', '.'])
                    .any(|t| t == "els");
            } else if in_els && l.replace(' ', "") == "enabled=1" {
                return Tri::Yes;
            }
        }
    }
    if saw_redhat_repo {
        Tri::No
    } else {
        Tri::Unknown
    }
}

fn path_fact(host: &dyn Host, label: &'static str, path: &str) -> PathFact {
    let (meta, trust) = match host.lstat_diag(path) {
        Ok((m, t)) => (Ok(m), t),
        Err(e) => (Err(e), PathTrust::Unverified),
    };
    PathFact {
        label,
        path: path.to_string(),
        meta,
        trust,
    }
}

/// Read a Nagios diagnostic file (AT-B01): the content and the trust of
/// its path. Used only for nagios.cfg, cgi.cfg and the htpasswd file.
fn read_diag<T>(
    host: &dyn Host,
    path: &str,
    max: u64,
    parse: impl FnOnce(&str) -> Result<T, Unavail>,
) -> (Obs<T>, PathTrust) {
    match host.read_text_diag(path, max) {
        Ok((t, trust)) => (parse(&t), trust),
        Err(e) => (Err(e), PathTrust::Unverified),
    }
}

/// Does any of `paths` exist? `Ok(false)` only when every lookup answered
/// "not found"; any other failure makes the answer unknown (`Err`), never
/// "no" (Phase 1b-R1 review B1).
fn exists_any(host: &dyn Host, paths: &[&str]) -> Obs<bool> {
    let mut err = None;
    for p in paths {
        match host.lstat(p) {
            Ok(_) => return Ok(true),
            Err(Unavail::NotFound) => {}
            Err(e) => err = Some(e),
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(false),
    }
}

/// Paths that show a Nagios installed without RPM (from source).
const NON_RPM_NAGIOS_PATHS: &[&str] = &[
    "/usr/local/nagios/bin/nagios",
    "/usr/local/nagios/etc/nagios.cfg",
];

fn collect_nagios(
    host: &dyn Host,
    pkgs: &Obs<Vec<Pkg>>,
    service: Option<BTreeMap<String, String>>,
) -> NagiosFacts {
    let rpm = pkg(pkgs, "nagios").cloned();
    let source_install = exists_any(host, NON_RPM_NAGIOS_PATHS);
    // nagios.cfg: from the unit's ExecStart ("-d <path>") when present.
    let mut cfg_path = "/etc/nagios/nagios.cfg".to_string();
    if let Some(es) = service.as_ref().and_then(|s| s.get("ExecStart")) {
        if let Some(p) = es
            .split_whitespace()
            .find(|w| w.starts_with('/') && w.ends_with(".cfg"))
        {
            cfg_path = p.trim_end_matches(';').to_string();
        }
    }
    let (cfg, cfg_trust) = read_diag(host, &cfg_path, MAX_CFG, |t| {
        parse::nagios_kv(t).map_err(Unavail::Parse)
    });
    let cfg_dir = cfg_path
        .rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_else(|| "/etc/nagios".into());
    let cgi_cfg_path = format!("{}/cgi.cfg", cfg_dir);
    let (cgi_cfg, mut cgi_cfg_trust) = read_diag(host, &cgi_cfg_path, MAX_CFG, |t| {
        parse::nagios_kv(t).map_err(Unavail::Parse)
    });
    // Phase 4-6-R1 (P46-B01): the runtime authorization trust rule also
    // refuses a file ACL, a wrong owner or extra links; a diagnostic read
    // of such a file never supports a safe judgment.
    let cgi_cfg_issue = crate::el7::cgi_cfg_issue_at(host, &cgi_cfg_path);
    if cgi_cfg.is_ok() && !cgi_cfg_issue.is_ok() {
        cgi_cfg_trust = PathTrust::Unverified;
    }
    let abs = |v: &str| -> String {
        if v.starts_with('/') {
            v.to_string()
        } else {
            format!("{}/{}", cfg_dir, v)
        }
    };
    let get = |k: &str| cfg.as_ref().ok().and_then(|kv| parse::last(kv, k)).map(abs);
    let command_file = get("command_file");
    let query_socket = get("query_socket");
    let query_socket_observed = host
        .read_text("/proc/net/unix", MAX_CFG)
        .map(|t| {
            parse::proc_net_unix_paths(&t)
                .into_iter()
                .filter(|p| p.ends_with("nagios.qh"))
                .map(|p| parse::sanitize(&p))
                .collect()
        })
        .unwrap_or_default();

    let mut paths = vec![
        path_fact(host, "config_dir", &cfg_dir),
        path_fact(host, "nagios_cfg", &cfg_path),
        path_fact(host, "cgi_cfg", &cgi_cfg_path),
        path_fact(host, "private_dir", &format!("{}/private", cfg_dir)),
        path_fact(
            host,
            "resource_cfg",
            &format!("{}/private/resource.cfg", cfg_dir),
        ),
        path_fact(host, "objects_dir", &format!("{}/objects", cfg_dir)),
    ];
    // Paths named in a nagios.cfg read through an unverified path are not
    // looked up: their metadata (existence, size) would be an oracle on
    // paths chosen by whoever can change that file (AT-R1 review N2).
    let cfg_path_fact = |label: &'static str, p: &str| -> PathFact {
        if cfg_trust.verified() {
            path_fact(host, label, p)
        } else {
            PathFact {
                label,
                path: p.to_string(),
                meta: Err(Unavail::Untrusted),
                trust: PathTrust::Unverified,
            }
        }
    };
    for (label, key) in [
        ("log_file", "log_file"),
        ("log_archive_path", "log_archive_path"),
        ("status_file", "status_file"),
        ("object_cache_file", "object_cache_file"),
        ("state_retention_file", "state_retention_file"),
        ("check_result_path", "check_result_path"),
    ] {
        if let Some(p) = get(key) {
            paths.push(cfg_path_fact(label, &p));
        }
    }
    if let Some(cf) = &command_file {
        if let Some((dir, _)) = cf.rsplit_once('/') {
            paths.push(cfg_path_fact("command_file_dir", dir));
        }
        // lstat only: the FIFO is never opened.
        paths.push(cfg_path_fact("command_file", cf));
    }
    if let Some(qs) = &query_socket {
        paths.push(cfg_path_fact("query_socket", qs));
    }
    let cgi_dir = "/usr/lib64/nagios/cgi-bin".to_string();
    paths.push(path_fact(host, "cgi_dir", &cgi_dir));

    let rpm_verify = if rpm.is_some() {
        host.run(Cmd::RpmVerify).and_then(|o| {
            match o.code {
                None => return Err(Unavail::CommandFailed(-1)),
                // rpm -V exits non-zero when it reports something; a
                // non-zero exit with nothing reported is a failure.
                Some(c) if c != 0 && o.stdout.trim().is_empty() => {
                    return Err(Unavail::CommandFailed(c))
                }
                _ => {}
            }
            parse::rpm_v_strict(
                &o.stdout,
                crate::host::VERIFY_PACKAGES,
                crate::host::RPM_END_SENTINEL,
            )
        })
    } else if let Err(e) = pkgs {
        // The package list itself is unknown (for example the rpm helper
        // refused): so is the verification, with the same reason, never
        // "not applicable" (FINAL-B01).
        Err(e.clone())
    } else {
        Err(Unavail::NotApplicable)
    };

    NagiosFacts {
        rpm,
        source_install,
        service,
        cfg_path,
        cfg,
        cfg_trust,
        cgi_cfg_path,
        cgi_cfg,
        cgi_cfg_trust,
        cgi_cfg_issue,
        cgi_dir,
        command_file,
        query_socket,
        query_socket_observed,
        paths,
        rpm_verify,
        apache_in_nagios_group: None,
    }
}

/// Files RPMs place in /etc/httpd/conf.d (EL7–EL10, evidence/phase0).
const KNOWN_CONF_D: &[&str] = &[
    "README",
    "autoindex.conf",
    "userdir.conf",
    "welcome.conf",
    "nagios.conf",
    "php.conf",
    "ssl.conf",
    // Rocky Linux 8/9 mod_ssl vendor default (SSLVHostSNIPolicy authonly;
    // Phase 1b real-host finding P1B-F02).
    "rocky-snipolicy.conf",
];

fn collect_apache(
    host: &dyn Host,
    pkgs: &Obs<Vec<Pkg>>,
    f_units: &Obs<Vec<BTreeMap<String, String>>>,
    verify: &Obs<Vec<parse::RpmVerifyLine>>,
) -> ApacheFacts {
    let httpd_rpm = pkg(pkgs, "httpd").cloned();
    let mut a = ApacheFacts {
        httpd_rpm,
        php_rpm: pkg(pkgs, "php").cloned(),
        php_fpm_rpm: pkg(pkgs, "php-fpm").cloned(),
        mod_php: false,
        conf_files: Err(Unavail::NotApplicable),
        directives: Vec::new(),
        unreadable_conf: Vec::new(),
        nagios_conf_present: false,
        listen_ports: Err(Unavail::NotApplicable),
        port_owners: Err(Unavail::NotApplicable),
        processes: Err(Unavail::NotApplicable),
        docroot_entries: Err(Unavail::NotApplicable),
        cgibin_entries: Err(Unavail::NotApplicable),
        fpm_pools: Err(Unavail::NotApplicable),
        dedicated: Tri::Unknown,
        dedicated_reasons: Vec::new(),
        coexist: crate::apachecfg::CoexistFacts::unknown("httpd_not_checked"),
        custom_auth: Vec::new(),
        auth_user_files: Vec::new(),
    };

    // Listening TCP ports (no command needed) and their owners (ss; needs root).
    let mut ports = Vec::new();
    let mut port_err = None;
    for p in ["/proc/net/tcp", "/proc/net/tcp6"] {
        match host.read_text(p, MAX_CFG) {
            Ok(t) => ports.extend(parse::proc_net_listen(&t).into_iter().map(|(_, port)| port)),
            Err(e) => port_err = Some(e),
        }
    }
    ports.sort();
    ports.dedup();
    a.listen_ports = match (ports.is_empty(), port_err) {
        (true, Some(e)) => Err(e),
        _ => Ok(ports),
    };
    a.port_owners = host.run(Cmd::SsListen).map(|o| parse::ss_listen(&o.stdout));

    // Processes by name (/proc/<pid>/comm is world-readable).
    let mut httpd_pids: Vec<String> = Vec::new();
    a.processes = host.list_dir("/proc").map(|names| {
        let mut m: BTreeMap<String, usize> = BTreeMap::new();
        for n in names
            .iter()
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
            .take(65_536)
        {
            if let Ok(c) = host.read_text(&format!("/proc/{}/comm", n), 256) {
                let c = c.trim();
                if ["httpd", "php-fpm", "nginx", "lighttpd", "nagios", "auditd"].contains(&c) {
                    *m.entry(c.to_string()).or_default() += 1;
                }
                if c == "httpd" && httpd_pids.len() < 1024 {
                    httpd_pids.push(n.clone());
                }
            }
        }
        m
    });

    // Only "not found" means not installed; any other error (permission,
    // untrusted path as root) is not an answer (Phase 1b-R1 review B1).
    if a.httpd_rpm.is_none() && matches!(host.lstat("/etc/httpd"), Err(Unavail::NotFound)) {
        a.dedicated_reasons.push("httpd_not_installed".into());
        a.coexist = crate::apachecfg::CoexistFacts::unknown("httpd_not_installed");
        return a;
    }

    let mut other_use: Vec<String> = Vec::new();
    let mut unknown: Vec<String> = Vec::new();

    // Apache configuration files (read only, never executed).
    let mut files = vec!["/etc/httpd/conf/httpd.conf".to_string()];
    let mut conf_d = Vec::new();
    for dir in ["/etc/httpd/conf.d", "/etc/httpd/conf.modules.d"] {
        match host.list_dir(dir) {
            Ok(names) => {
                for n in names {
                    if dir.ends_with("conf.d") {
                        conf_d.push(n.clone());
                    }
                    if n.ends_with(".conf") {
                        files.push(format!("{}/{}", dir, n));
                    }
                }
            }
            Err(e) => a.unreadable_conf.push((dir.to_string(), e)),
        }
    }
    if files.len() > MAX_APACHE_FILES {
        // Never a silent truncation: the files beyond the bound are not
        // analysed, so the result cannot be "yes".
        unknown.push(format!(
            "too many Apache configuration files ({} > {})",
            files.len(),
            MAX_APACHE_FILES
        ));
        files.truncate(MAX_APACHE_FILES);
    }
    for f in &files {
        match host.read_text(f, MAX_CFG) {
            Ok(t) => a.directives.extend(parse::apache(f, &t)),
            Err(e) => a.unreadable_conf.push((f.clone(), e)),
        }
    }
    a.conf_files = Ok(conf_d.clone());
    a.nagios_conf_present = conf_d.iter().any(|n| n == "nagios.conf");
    a.mod_php = a
        .directives
        .iter()
        .any(|d| d.name == "loadmodule" && d.args.first().is_some_and(|m| m.starts_with("php")));

    // Authentication configuration for Nagios and custom providers.
    for d in &a.directives {
        let arg0 = d
            .args
            .first()
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        match d.name.as_str() {
            "authuserfile" if d.file.ends_with("/nagios.conf") => {
                if let Some(p) = d.args.first() {
                    // Apache resolves relative paths against ServerRoot.
                    let p = if p.starts_with('/') {
                        p.clone()
                    } else {
                        format!("/etc/httpd/{}", p)
                    };
                    if !a.auth_user_files.contains(&p) {
                        a.auth_user_files.push(p);
                    }
                }
            }
            "authbasicprovider" if d.args.iter().any(|x| x.eq_ignore_ascii_case("ldap")) => {
                a.custom_auth.push("ldap".into());
            }
            "authldapurl" => a.custom_auth.push("ldap".into()),
            "authtype" if arg0 == "kerberos" || arg0 == "gssapi" => a.custom_auth.push(arg0),
            "loadmodule"
                if arg0.contains("auth_kerb")
                    || arg0.contains("auth_gssapi")
                    || arg0.contains("authnz_ldap") =>
            {
                a.custom_auth.push(parse::sanitize(&arg0));
            }
            _ => {}
        }
    }
    a.custom_auth.sort();
    a.custom_auth.dedup();

    // Dedicated-host determination (design 04 §8.1, P1a-B02). Conservative:
    // "yes" only when every check positively passes; a clear sign of other
    // use is "no"; anything that cannot be confirmed is "unknown". File
    // names alone are never the basis: every directive in every included
    // file is checked against the stock values.
    for n in &conf_d {
        if !KNOWN_CONF_D.contains(&n.as_str()) {
            other_use.push(format!("conf.d/{}", parse::sanitize(n)));
        }
    }
    match pkgs {
        Ok(list) => {
            for (file, owners) in CONF_D_OWNERS {
                if conf_d.iter().any(|n| n == file)
                    && !list.iter().any(|p| owners.contains(&p.name.as_str()))
                {
                    unknown.push(format!("conf.d/{} is not from its package", file));
                }
            }
        }
        Err(_) => unknown.push("package_info_unavailable".into()),
    }
    for d in &a.directives {
        let arg = |i: usize| d.args.get(i).map(String::as_str).unwrap_or("");
        let file = parse::sanitize(&d.file);
        match d.name.as_str() {
            parse::APACHE_OVERLONG => unknown.push(format!("line too long ({})", file)),
            "serverroot" if arg(0).trim_end_matches('/') != "/etc/httpd" || d.args.len() != 1 => {
                unknown.push(format!("ServerRoot {}", parse::sanitize(arg(0))))
            }
            "<virtualhost"
                if !(d.file.ends_with("/conf.d/ssl.conf") && d.args == ["_default_:443"]) =>
            {
                other_use.push(format!("VirtualHost ({})", file))
            }
            "proxypass" | "proxypassmatch" | "proxypassreverse" | "<proxy" | "<proxymatch" => {
                other_use.push(format!("{} ({})", d.name, file))
            }
            "rewriterule" if rewrite_proxies(&d.args) => {
                other_use.push(format!("RewriteRule [P] ({})", file))
            }
            "sethandler" | "addhandler" if !d.file.ends_with("/conf.d/php.conf") => {
                unknown.push(format!("{} outside php.conf ({})", d.name, file))
            }
            "documentroot" if arg(0) != "/var/www/html" || d.args.len() != 1 => {
                other_use.push(format!("DocumentRoot {}", parse::sanitize(arg(0))))
            }
            "include" | "includeoptional" => {
                if !(d.file == "/etc/httpd/conf/httpd.conf"
                    && (arg(0) == "conf.modules.d/*.conf" || arg(0) == "conf.d/*.conf"))
                {
                    unknown.push(format!("Include {}", parse::sanitize(arg(0))));
                }
            }
            "alias" | "scriptalias" | "aliasmatch" | "scriptaliasmatch" if !stock_alias(d) => {
                other_use.push(format!("{} {} ({})", d.name, parse::sanitize(arg(0)), file));
            }
            "listen"
                if !matches!(d.args.as_slice(), [p] if p == "80" || p == "443")
                    && !matches!(d.args.as_slice(), [p, s] if p == "443" && s == "https") =>
            {
                unknown.push(format!("Listen {}", parse::sanitize(&d.args.join(" "))))
            }
            "userdir" if !(d.args.len() == 1 && arg(0).eq_ignore_ascii_case("disabled")) => {
                other_use.push(format!("UserDir {}", parse::sanitize(&d.args.join(" "))))
            }
            // Allowed directives whose values can still enable other use.
            // .htaccess files are never read, so overrides cannot be
            // checked (userdir.conf only applies when UserDir is enabled,
            // which is already "no").
            "allowoverride" | "allowoverridelist"
                if !(d.args.len() == 1 && arg(0).eq_ignore_ascii_case("none"))
                    && d.file != "/etc/httpd/conf.d/userdir.conf" =>
            {
                unknown.push(format!(
                    "{} {} ({})",
                    d.name,
                    parse::sanitize(&d.args.join(" ")),
                    file
                ))
            }
            // application/x-httpd-cgi, -php, ... are handler types.
            "addtype"
                if arg(0).to_ascii_lowercase().contains("x-httpd-")
                    || arg(0).eq_ignore_ascii_case("httpd/send-as-is") =>
            {
                unknown.push(format!("AddType {} ({})", parse::sanitize(arg(0)), file))
            }
            // Server-side includes and CGI execution: ExecCGI only where the
            // nagios RPM puts it, Includes only in userdir.conf (stock
            // IncludesNoExec, effective only when UserDir is enabled).
            "options"
                if d.args.iter().any(|o| {
                    let o = o.trim_start_matches(['+', '-']).to_ascii_lowercase();
                    (o == "execcgi" && !d.file.ends_with("/conf.d/nagios.conf"))
                        || (o.starts_with("includes") && d.file != "/etc/httpd/conf.d/userdir.conf")
                        || o == "all"
                }) =>
            {
                unknown.push(format!(
                    "Options {} ({})",
                    parse::sanitize(&d.args.join(" ")),
                    file
                ))
            }
            "loadmodule" if !stock_module_path(arg(1)) || d.args.len() != 2 => {
                unknown.push(format!("LoadModule {} ({})", parse::sanitize(arg(1)), file))
            }
            // Allowlist: a directive the stock configuration does not use
            // (WSGIScriptAlias, JkMount, Action, RewriteRule, Dav, ...) is
            // not understood, so the host cannot be asserted dedicated.
            n if !n.starts_with("</") && !APACHE_STOCK_DIRECTIVES.contains(&n) => unknown.push(
                format!("directive {} not recognised ({})", parse::sanitize(n), file),
            ),
            _ => {}
        }
    }
    for f in &files {
        if let Some(n) = f.strip_prefix("/etc/httpd/conf.modules.d/") {
            if !stock_module_conf(n) {
                unknown.push(format!(
                    "conf.modules.d/{} is not a stock file",
                    parse::sanitize(n)
                ));
            }
        }
    }
    // A stock name is not enough: every configuration file that is taken
    // as stock must be owned by one of the verified packages, so that
    // `rpm -V` below vouches for its content (P1a-R1 re-review N-1).
    let ql = host.run(Cmd::RpmQueryList).and_then(|o| match o.code {
        None => Err(Unavail::CommandFailed(-1)),
        Some(c) if c != 0 && o.stdout.trim().is_empty() => Err(Unavail::CommandFailed(c)),
        _ => parse::rpm_ql_strict(&o.stdout, crate::host::VERIFY_PACKAGES),
    });
    match ql {
        Ok(owned) => {
            for f in &files {
                let stock_named = f == "/etc/httpd/conf/httpd.conf"
                    || f.starts_with("/etc/httpd/conf.modules.d/")
                    || f.strip_prefix("/etc/httpd/conf.d/")
                        .is_some_and(|n| KNOWN_CONF_D.contains(&n));
                if stock_named && !owned.contains(f) {
                    unknown.push(format!(
                        "{} is not owned by a verified package",
                        parse::sanitize(f)
                    ));
                } else if stock_named {
                    // rpm -V does not check the size or digest of a file
                    // replaced by a symlink (lstat), while reading follows
                    // a root-owned one: an owned name must be a regular
                    // file for rpm -V to vouch for what is read
                    // (P1a-R1 re-review B-1).
                    match host.lstat(f) {
                        Ok(m) if m.kind == crate::host::Kind::File => {}
                        Ok(_) => {
                            unknown.push(format!("{} is not a regular file", parse::sanitize(f)))
                        }
                        Err(e) => unknown.push(format!(
                            "{} unavailable ({})",
                            parse::sanitize(f),
                            e.code()
                        )),
                    }
                }
            }
        }
        Err(e) => unknown.push(format!("rpm_file_list_unavailable ({})", e.code())),
    }
    if let Ok(v) = verify {
        // Any change (size, digest, link) to an RPM file of the web stack's
        // configuration: the file is no longer the stock one. A file rpm
        // could not check is not vouched for either (unknown, reported as
        // not verifiable, P1B-F05). A missing file is not a change of
        // content.
        for l in v {
            let web_cfg = l.path.starts_with("/etc/httpd/")
                || l.path.starts_with("/etc/php-fpm")
                || l.path.starts_with("/etc/sysconfig/httpd")
                || l.path.starts_with("/usr/lib/systemd/system/httpd");
            if web_cfg
                && !l.unreadable
                && l.flags != "missing"
                && l.flags.chars().any(|c| "S5?L".contains(c))
            {
                unknown.push(format!("modified: {}", parse::sanitize(&l.path)));
            } else if web_cfg && l.unreadable {
                // rpm could not read it: not a change, but not vouched for
                // either (P1B-F05).
                unknown.push(format!("not verifiable: {}", parse::sanitize(&l.path)));
            }
        }
    } else {
        unknown.push("rpm_verify_unavailable".into());
    }
    if !a.unreadable_conf.is_empty() {
        unknown.push("apache_config_unreadable".into());
    }
    a.docroot_entries = host.list_dir("/var/www/html").map(|v| v.len());
    a.cgibin_entries = host.list_dir("/var/www/cgi-bin").map(|v| v.len());
    match &a.docroot_entries {
        Ok(0) | Err(Unavail::NotFound) => {}
        Ok(_) => other_use.push("DocumentRoot /var/www/html is not empty".into()),
        Err(_) => unknown.push("docroot_unreadable".into()),
    }
    match &a.cgibin_entries {
        Ok(0) | Err(Unavail::NotFound) => {}
        Ok(_) => other_use.push("/var/www/cgi-bin is not empty".into()),
        Err(_) => unknown.push("cgibin_unreadable".into()),
    }
    php_fpm_checks(host, &mut a, &mut other_use, &mut unknown);
    match f_units {
        Ok(units) => {
            for u in units {
                let id = u.get("Id").map(String::as_str).unwrap_or("");
                if id == "nginx.service" || id == "lighttpd.service" {
                    let active = u.get("ActiveState").map(String::as_str) == Some("active");
                    let enabled = u.get("UnitFileState").map(String::as_str) == Some("enabled");
                    if active || enabled {
                        other_use.push(format!("{} active/enabled", id));
                    }
                }
            }
            match units
                .iter()
                .find(|u| u.get("Id").map(String::as_str) == Some("httpd.service"))
            {
                Some(u) => httpd_unit_checks(host, u, &mut unknown),
                None => unknown.push("httpd_unit_state_unavailable".into()),
            }
        }
        Err(_) => unknown.push("systemd_unit_state_unavailable".into()),
    }
    match host.list_dir("/etc/systemd/system/multi-user.target.wants") {
        Ok(names) => {
            for n in names.iter().filter(|n| n.starts_with("httpd@")) {
                unknown.push(format!(
                    "httpd instance unit enabled ({})",
                    parse::sanitize(n)
                ));
            }
        }
        Err(Unavail::NotFound) => {}
        Err(e) => unknown.push(format!("enabled_units_unavailable ({})", e.code())),
    }
    // httpd as actually running: stock command line only (catches a
    // manually started instance or OPTIONS from any environment).
    match &a.processes {
        Ok(_) => {
            for pid in &httpd_pids {
                match host.read_text(&format!("/proc/{}/cmdline", pid), 64 * 1024) {
                    Ok(t) => {
                        let argv: Vec<&str> = t.split('\0').filter(|x| !x.is_empty()).collect();
                        if argv != ["/usr/sbin/httpd", "-DFOREGROUND"] {
                            unknown.push("httpd running with non-stock arguments".into());
                            break;
                        }
                    }
                    Err(Unavail::NotFound) => {}
                    Err(e) => {
                        unknown.push(format!("httpd command line unreadable ({})", e.code()));
                        break;
                    }
                }
            }
        }
        Err(e) => unknown.push(format!("process_list_unavailable ({})", e.code())),
    }
    match host.run(Cmd::SystemctlShowEnvironment) {
        Ok(o) if o.code == Some(0) => {
            if o.stdout.lines().any(|l| {
                l.strip_prefix("OPTIONS=")
                    .is_some_and(|v| !v.trim().trim_matches('"').trim_matches('\'').is_empty())
            }) {
                unknown.push("systemd manager environment sets OPTIONS".into());
            }
        }
        Ok(_) => unknown.push("systemd_manager_environment_unavailable".into()),
        Err(e) => unknown.push(format!(
            "systemd_manager_environment_unavailable ({})",
            e.code()
        )),
    }
    match &a.port_owners {
        Ok(m) => {
            for (port, owners) in m {
                if *port != 80 && *port != 443 && owners.iter().any(|o| o == "httpd") {
                    unknown.push(format!("httpd also listens on port {}", port));
                }
            }
            for port in [80u16, 443] {
                if let Some(owners) = m.get(&port) {
                    if owners.is_empty() {
                        unknown.push(format!("port {} owner not visible", port));
                    }
                    for o in owners {
                        if o != "httpd" && o != "systemd" {
                            other_use.push(format!("port {} used by {}", port, parse::sanitize(o)));
                        }
                    }
                }
            }
        }
        Err(_) => unknown.push("listening_process_unavailable".into()),
    }
    if !a.nagios_conf_present {
        unknown.push("nagios.conf not found".into());
    }
    a.dedicated = if !other_use.is_empty() {
        Tri::No
    } else if !unknown.is_empty() {
        Tri::Unknown
    } else {
        Tri::Yes
    };
    a.dedicated_reasons = other_use.into_iter().chain(unknown).collect();
    a.coexist = crate::apachecfg::inspect(host);
    a
}

/// Which packages ship each known conf.d file (EL7–EL10). A known name that
/// no installed package explains is not a stock file.
const CONF_D_OWNERS: &[(&str, &[&str])] = &[
    ("autoindex.conf", &["httpd", "httpd-core"]),
    ("userdir.conf", &["httpd", "httpd-core"]),
    ("welcome.conf", &["httpd", "httpd-core"]),
    ("nagios.conf", &["nagios"]),
    ("php.conf", &["php", "php-fpm"]),
    ("ssl.conf", &["mod_ssl"]),
    ("rocky-snipolicy.conf", &["mod_ssl"]),
];

/// The aliases the RPMs themselves configure. Any other alias serves
/// something else.
fn stock_alias(d: &Directive) -> bool {
    let url = d
        .args
        .first()
        .map(|s| s.trim_end_matches('/'))
        .unwrap_or("");
    let target = d.args.get(1).map(|s| s.trim_end_matches('/')).unwrap_or("");
    let in_conf_d = |n: &str| d.file == format!("/etc/httpd/conf.d/{}", n);
    if d.args.len() != 2 {
        return false;
    }
    match d.name.as_str() {
        "scriptalias" => {
            (d.file == "/etc/httpd/conf/httpd.conf"
                && url == "/cgi-bin"
                && target == "/var/www/cgi-bin")
                || (in_conf_d("nagios.conf")
                    && url == "/nagios/cgi-bin"
                    && target == "/usr/lib64/nagios/cgi-bin")
        }
        "alias" => {
            (in_conf_d("nagios.conf") && url == "/nagios" && target == "/usr/share/nagios/html")
                || ((in_conf_d("autoindex.conf") || in_conf_d("welcome.conf"))
                    && target.starts_with("/usr/share/httpd/")
                    && !target.contains(".."))
        }
        _ => false,
    }
}

/// `RewriteRule pattern target [flags]` with the proxy flag (`P`/`proxy`).
fn rewrite_proxies(args: &[String]) -> bool {
    args.get(2).is_some_and(|f| {
        f.trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .any(|x| {
                let x = x.trim().to_ascii_lowercase();
                x == "p" || x == "proxy"
            })
    })
}

/// httpd.service as systemd will start it: stock unit file, stock command
/// line, no drop-in that changes the service, no extra options.
fn httpd_unit_checks(host: &dyn Host, u: &BTreeMap<String, String>, unknown: &mut Vec<String>) {
    let g = |k: &str| u.get(k).map(String::as_str);
    match g("FragmentPath") {
        Some("/usr/lib/systemd/system/httpd.service") => {}
        Some(p) if !p.is_empty() => unknown.push(format!(
            "httpd.service unit file overridden ({})",
            parse::sanitize(p)
        )),
        _ => unknown.push("httpd.service unit file unknown".into()),
    }
    match g("ExecStart").and_then(exec_argv) {
        Some(argv) if argv == ["/usr/sbin/httpd", "$OPTIONS", "-DFOREGROUND"] => {}
        Some(_) => unknown.push("httpd.service has custom start arguments".into()),
        None => unknown.push("httpd.service start command unavailable".into()),
    }
    let dropins: Vec<&str> = g("DropInPaths").unwrap_or("").split_whitespace().collect();
    if dropins.len() > 32 {
        unknown.push("httpd.service has too many drop-ins".into());
    }
    for p in dropins.iter().take(32) {
        match host.read_text(p, MAX_SMALL) {
            Ok(t) if dropin_harmless(&t) => {}
            Ok(_) => unknown.push(format!(
                "httpd.service drop-in changes the service ({})",
                parse::sanitize(p)
            )),
            Err(e) => unknown.push(format!(
                "httpd.service drop-in unreadable ({}: {})",
                parse::sanitize(p),
                e.code()
            )),
        }
    }
    if env_sets_options(g("Environment").unwrap_or("")) {
        unknown.push("httpd.service sets OPTIONS".into());
    }
    for p in g("EnvironmentFiles")
        .unwrap_or("")
        .split_whitespace()
        .filter(|w| w.starts_with('/') || w.starts_with("-/"))
    {
        let p = p.trim_start_matches('-');
        if p != "/etc/sysconfig/httpd" {
            unknown.push(format!(
                "httpd.service environment file {}",
                parse::sanitize(p)
            ));
            continue;
        }
        match host.read_text(p, MAX_SMALL) {
            Ok(t) => {
                for line in t
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                {
                    if let Some((k, v)) = line.split_once('=') {
                        let v = v.trim().trim_matches('"').trim_matches('\'');
                        if (k.trim() == "OPTIONS" || k.trim() == "HTTPD") && !v.is_empty() {
                            unknown.push(format!("{} set in /etc/sysconfig/httpd", k.trim()));
                        }
                    }
                }
            }
            Err(Unavail::NotFound) => {}
            Err(e) => unknown.push(format!("/etc/sysconfig/httpd unreadable ({})", e.code())),
        }
    }
}

/// `OPTIONS=` with a non-empty value anywhere in a `systemctl show`
/// Environment value, quoted (`"OPTIONS=-f x"`) or not.
fn env_sets_options(env: &str) -> bool {
    let mut rest = env;
    while let Some(i) = rest.find("OPTIONS=") {
        let before = rest[..i].chars().last();
        let after = &rest[i + "OPTIONS=".len()..];
        if matches!(before, None | Some(' ') | Some('"') | Some('\'')) {
            let v: String = after
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
                .collect();
            let quoted_value = before == Some('"') && !after.starts_with('"');
            if !v.is_empty() || quoted_value {
                return true;
            }
        }
        rest = after;
    }
    false
}

/// A module path as the RPMs write it: `modules/mod_NAME.so` or
/// `modules/libphpN.so` (relative to ServerRoot, nothing else).
fn stock_module_path(p: &str) -> bool {
    let Some(f) = p.strip_prefix("modules/") else {
        return false;
    };
    let Some(stem) = f.strip_suffix(".so") else {
        return false;
    };
    (stem.starts_with("mod_") || stem.starts_with("libphp"))
        && stem.len() > 4
        && stem.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `NN-name.conf` files the httpd, mod_ssl, mod_http2, mod_ldap,
/// mod_session and php RPMs put in conf.modules.d (EL7–EL10).
fn stock_module_conf(n: &str) -> bool {
    let Some(stem) = n.strip_suffix(".conf") else {
        return false;
    };
    let Some((num, name)) = stem.split_once('-') else {
        return false;
    };
    num.len() == 2
        && num.chars().all(|c| c.is_ascii_digit())
        && matches!(
            name,
            "base"
                | "dav"
                | "lua"
                | "mpm"
                | "optional"
                | "proxy"
                | "systemd"
                | "cgi"
                | "ssl"
                | "h2"
                | "proxy_h2"
                | "php"
                | "brotli"
                | "ldap"
                | "session"
        )
}

/// Directive names used by the stock configuration (httpd.conf,
/// autoindex.conf, userdir.conf, welcome.conf, ssl.conf, php.conf,
/// nagios.conf, conf.modules.d) on EL7–EL10. Values are checked separately
/// for the directives that can publish content.
const APACHE_STOCK_DIRECTIVES: &[&str] = &[
    "serverroot",
    "listen",
    "include",
    "includeoptional",
    "user",
    "group",
    "serveradmin",
    "servername",
    "<directory",
    "<directorymatch",
    "<files",
    "<filesmatch",
    "<location",
    "<locationmatch",
    "<ifmodule",
    "<ifversion",
    "<ifdefine",
    // Rocky mod_ssl vendor file (P1B-F02): a conditional container (the
    // directives inside are still checked one by one) and the SNI policy.
    "<ifdirective",
    "sslvhostsnipolicy",
    "<requireall",
    "<requireany",
    "<virtualhost",
    "<else",
    "<elseif",
    "<if",
    "allowoverride",
    "allowoverridelist",
    "require",
    "documentroot",
    "options",
    "directoryindex",
    "errorlog",
    "loglevel",
    "logformat",
    "customlog",
    "transferlog",
    "scriptalias",
    "alias",
    "typesconfig",
    "addtype",
    "addoutputfilter",
    "adddefaultcharset",
    "addcharset",
    "addlanguage",
    "addencoding",
    "mimemagicfile",
    "enablesendfile",
    "enablemmap",
    "indexoptions",
    "addiconbyencoding",
    "addiconbytype",
    "addicon",
    "defaulticon",
    "readmename",
    "headername",
    "indexignore",
    "errordocument",
    "userdir",
    "sslpassphrasedialog",
    "sslsessioncache",
    "sslsessioncachetimeout",
    "sslcryptodevice",
    "sslrandomseed",
    "sslengine",
    "sslprotocol",
    "sslciphersuite",
    "sslproxyciphersuite",
    "sslproxyprotocol",
    "sslhonorcipherorder",
    "sslcertificatefile",
    "sslcertificatekeyfile",
    "sslcertificatechainfile",
    "sslcacertificatefile",
    "sslcacertificatepath",
    "sslverifyclient",
    "sslverifydepth",
    "ssloptions",
    "sslrequiressl",
    "sslcompression",
    "sslsessiontickets",
    "sslusestapling",
    "browsermatch",
    "setenvif",
    "setenvifnocase",
    "loadmodule",
    "sethandler",
    "addhandler",
    "php_value",
    "php_flag",
    "php_admin_value",
    "php_admin_flag",
    "order",
    "allow",
    "deny",
    "satisfy",
    "authname",
    "authtype",
    "authuserfile",
    "authbasicprovider",
    "protocols",
    "keepalive",
    "timeout",
    "header",
    "requestheader",
];

/// `argv[]=` of a `systemctl show` ExecStart value.
fn exec_argv(v: &str) -> Option<Vec<String>> {
    let rest = v.split_once("argv[]=")?.1;
    let argv = rest.split(" ;").next()?;
    let w: Vec<String> = argv.split_whitespace().map(str::to_string).collect();
    if w.is_empty() {
        None
    } else {
        Some(w)
    }
}

/// A drop-in that only orders httpd after php-fpm (the php-fpm RPM ships one).
fn dropin_harmless(t: &str) -> bool {
    t.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .all(|l| {
            matches!(
                l,
                "[Unit]" | "Wants=php-fpm.service" | "After=php-fpm.service"
            )
        })
}

/// `key = value` lines of an php-fpm ini file with their section.
fn ini(t: &str) -> Vec<(String, String, String)> {
    let mut section = String::new();
    let mut v = Vec::new();
    for line in t.lines().take(100_000).map(str::trim) {
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().to_string();
            v.push((section.clone(), String::new(), String::new()));
            continue;
        }
        if let Some((k, val)) = line.split_once('=') {
            v.push((
                section.clone(),
                k.trim().to_ascii_lowercase(),
                val.trim().trim_matches('"').to_string(),
            ));
        }
    }
    v
}

/// php-fpm: only the stock `www` pool, listening where the RPM puts it.
fn php_fpm_checks(
    host: &dyn Host,
    a: &mut ApacheFacts,
    other_use: &mut Vec<String>,
    unknown: &mut Vec<String>,
) {
    let installed = a.php_fpm_rpm.is_some();
    a.fpm_pools = host
        .list_dir("/etc/php-fpm.d")
        .map(|v| v.into_iter().filter(|n| n.ends_with(".conf")).collect());
    match &a.fpm_pools {
        Ok(pools) => {
            for p in pools {
                if p != "www.conf" {
                    other_use.push(format!("php-fpm pool {}", parse::sanitize(p)));
                }
            }
        }
        Err(Unavail::NotFound) if !installed => return,
        Err(e) => unknown.push(format!("php-fpm pool directory unavailable ({})", e.code())),
    }
    if a.fpm_pools
        .as_ref()
        .is_ok_and(|p| p.iter().any(|n| n == "www.conf"))
    {
        match host.read_text("/etc/php-fpm.d/www.conf", MAX_CFG) {
            Ok(t) => {
                let kv = ini(&t);
                let mut listen = None;
                for (sec, k, v) in &kv {
                    if sec != "www" {
                        other_use.push(format!(
                            "php-fpm pool [{}] in www.conf",
                            parse::sanitize(sec)
                        ));
                    } else if k == "listen" {
                        listen = Some(v.clone());
                    }
                }
                match listen.as_deref() {
                    Some(
                        "/run/php-fpm/www.sock" | "/var/run/php-fpm/www.sock" | "127.0.0.1:9000",
                    ) => {}
                    Some(l) => {
                        unknown.push(format!("php-fpm www listens on {}", parse::sanitize(l)))
                    }
                    None => unknown.push("php-fpm www listen not set".into()),
                }
            }
            Err(e) => unknown.push(format!("php-fpm www.conf unreadable ({})", e.code())),
        }
    }
    match host.read_text("/etc/php-fpm.conf", MAX_CFG) {
        Ok(t) => {
            for (sec, k, v) in ini(&t) {
                // Keys before the first section belong to [global]: the
                // EL8/EL9 file starts with `include=` (P1B-F04).
                if sec != "global" && !sec.is_empty() {
                    other_use.push(format!(
                        "php-fpm pool [{}] in php-fpm.conf",
                        parse::sanitize(&sec)
                    ));
                } else if k == "include" && v != "/etc/php-fpm.d/*.conf" {
                    unknown.push(format!("php-fpm include {}", parse::sanitize(&v)));
                }
            }
        }
        Err(Unavail::NotFound) if !installed => {}
        Err(e) => unknown.push(format!("php-fpm.conf unreadable ({})", e.code())),
    }
}

fn split_users(v: Option<&str>) -> Vec<String> {
    v.map(|s| {
        s.split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()
    })
    .unwrap_or_default()
}

fn collect_auth(host: &dyn Host, n: &NagiosFacts, a: &ApacheFacts) -> AuthFacts {
    let passwd_path = a
        .auth_user_files
        .first()
        .cloned()
        .unwrap_or_else(|| "/etc/nagios/passwd".into());
    let passwd_meta = host.lstat_diag(&passwd_path).map(|(m, _)| m);
    // Several different password files cannot be judged as one: unverified.
    let (entries, passwd_trust) = if a.auth_user_files.len() > 1 {
        (
            Err(Unavail::Parse("multiple AuthUserFile".into())),
            PathTrust::Unverified,
        )
    } else {
        read_diag(host, &passwd_path, auth::MAX_FILE, |t| {
            auth::analyse_with(t, &|t| host.check_passwords(t)).map_err(Unavail::Parse)
        })
    };
    let cgi = n.cgi_cfg.as_ref().ok();
    let get = |k: &str| cgi.and_then(|kv| parse::last(kv, k)).map(str::to_string);
    let all_hosts = split_users(get("authorized_for_all_hosts").as_deref());
    let all_services = split_users(get("authorized_for_all_services").as_deref());
    let use_authentication = get("use_authentication");
    let default_user_name = get("default_user_name");
    let (admin_available, admins) = match (&entries, cgi) {
        (Ok(es), Some(_)) => {
            let auth_on = use_authentication.as_deref() == Some("1");
            let allowed = |u: &str, list: &[String]| list.iter().any(|x| x == "*" || x == u);
            let admins: Vec<String> = es
                .iter()
                .filter(|e| {
                    auth_on
                        && e.format.accepted()
                        && e.default_password == Tri::No
                        && e.username_password == Tri::No
                        && allowed(&e.user, &all_hosts)
                        && allowed(&e.user, &all_services)
                })
                .map(|e| e.user.clone())
                .collect();
            if !admins.is_empty() {
                (Tri::Yes, admins)
            } else {
                let maybe = auth_on
                    && es.iter().any(|e| {
                        e.format.accepted()
                            && (e.default_password == Tri::Unknown
                                || e.username_password == Tri::Unknown)
                            && allowed(&e.user, &all_hosts)
                            && allowed(&e.user, &all_services)
                    });
                (if maybe { Tri::Unknown } else { Tri::No }, Vec::new())
            }
        }
        _ => (Tri::Unknown, Vec::new()),
    };
    // A usable administrator found through a path others than root can
    // change is not established (it would be an apply prerequisite).
    let (admin_available, admins) = if admin_available == Tri::Yes
        && !(passwd_trust.verified() && n.cgi_cfg_trust.verified())
    {
        (Tri::Unknown, Vec::new())
    } else {
        (admin_available, admins)
    };
    AuthFacts {
        passwd_path,
        passwd_meta,
        entries,
        passwd_trust,
        use_authentication,
        default_user_name,
        all_hosts,
        all_services,
        admin_available,
        admins,
    }
}

/// Directives the design relies on, by systemd generation (`04` §5.1.3,
/// evidence/phase0/research/isolation-el7-el10.md). Upstream versions only;
/// availability on the host is not verified by scan.
fn directives_for(v: u32) -> Vec<&'static str> {
    let mut d = vec![
        "User/Group/SupplementaryGroups",
        "PrivateTmp",
        "PrivateDevices",
        "PrivateNetwork",
        "ProtectHome",
        "NoNewPrivileges",
        "CapabilityBoundingSet",
        "SystemCallFilter",
        "RestrictAddressFamilies",
        "ReadOnlyDirectories/InaccessibleDirectories",
    ];
    if v >= 232 {
        d.extend([
            "ProtectSystem=strict",
            "InaccessiblePaths",
            "ProtectKernelTunables/Modules",
            "ProtectControlGroups",
        ]);
    }
    if v >= 233 {
        d.extend(["RestrictNamespaces", "BindReadOnlyPaths"]);
    }
    if v >= 238 {
        d.push("TemporaryFileSystem");
    }
    if v >= 242 {
        d.extend(["RestrictSUIDSGID", "ProtectHostname"]);
    }
    if v >= 250 {
        d.push("ProcSubset");
    }
    d
}

fn collect_isolation(
    host: &dyn Host,
    units: &Obs<Vec<BTreeMap<String, String>>>,
    pkgs: &Obs<Vec<Pkg>>,
    systemd: &Obs<u32>,
) -> IsolationFacts {
    // SELinux: read the kernel interface and the config file; no tools needed.
    let selinux_mode = match host.read_text("/sys/fs/selinux/enforce", 64) {
        Ok(t) => match t.trim() {
            "1" => Ok("enforcing".to_string()),
            "0" => Ok("permissive".to_string()),
            _ => Err(Unavail::Parse("enforce".into())),
        },
        Err(Unavail::NotFound) => match host.lstat("/sys/fs/selinux") {
            Err(Unavail::NotFound) => Ok("disabled".to_string()),
            Ok(_) => Ok("disabled".to_string()),
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    let selinux_config = host
        .read_text("/etc/selinux/config", MAX_SMALL)
        .and_then(|t| {
            t.lines()
                .rev()
                .find_map(|l| l.trim().strip_prefix("SELINUX="))
                .map(|v| parse::sanitize(v.trim()))
                .ok_or(Unavail::Parse("SELINUX=".into()))
        });
    let semodule_present = match exists_any(host, &["/usr/sbin/semodule"]) {
        Ok(true) => Tri::Yes,
        Ok(false) => Tri::No,
        Err(_) => Tri::Unknown,
    };
    let auditd_bin = exists_any(host, &["/usr/sbin/auditd"]);
    let auditd_installed = if pkg(pkgs, "audit").is_some() || auditd_bin == Ok(true) {
        Tri::Yes
    } else if pkgs.is_ok() && auditd_bin == Ok(false) {
        Tri::No
    } else {
        Tri::Unknown
    };
    let auditd_state = units.as_ref().ok().and_then(|u| {
        u.iter()
            .find(|m| m.get("Id").map(String::as_str) == Some("auditd.service"))
            .and_then(|m| m.get("ActiveState").cloned())
    });
    let seccomp = host
        .read_text("/proc/self/status", MAX_SMALL)
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("Seccomp:"))
                .map(|v| format!("supported (current mode {})", v.trim()))
                .ok_or(Unavail::Parse("no Seccomp field".into()))
        });
    let user_ns_max = host
        .read_text("/proc/sys/user/max_user_namespaces", 64)
        .and_then(|t| {
            t.trim()
                .parse()
                .map_err(|_| Unavail::Parse("max_user_namespaces".into()))
        });
    IsolationFacts {
        selinux_mode,
        selinux_config,
        semodule_present,
        auditd_installed,
        auditd_state,
        seccomp,
        mnt_ns: ns_present(host.lstat("/proc/self/ns/mnt")),
        net_ns: ns_present(host.lstat("/proc/self/ns/net")),
        user_ns_max,
        directives: systemd
            .as_ref()
            .map(|v| directives_for(*v))
            .unwrap_or_default(),
    }
}

/// Package NEVRA via `rpm -q` (strict, `parse::rpm_q_strict`). Fails unless
/// every line parses and every queried name is accounted for, so an empty,
/// truncated or malformed output never reads as "not installed", and more
/// instances than the bound is a failure, never a truncation.
fn collect_packages(host: &dyn Host, version_id: Option<&str>) -> Obs<Vec<Pkg>> {
    let mut pkgs = host.run(Cmd::RpmQuery).and_then(|o| {
        if o.code.is_none() {
            return Err(Unavail::CommandFailed(-1));
        }
        let body = parse::strip_end_marker(&o.stdout, crate::host::RPM_END_SENTINEL, "rpm -q")?;
        parse::rpm_q_strict(
            body,
            crate::host::PACKAGES,
            crate::host::MAX_PACKAGE_INSTANCES,
        )
    })?;
    // Module streams (Phase 2-2-R1, P2-2-B02): EL8 and later only. A
    // failed or inconsistent module query leaves every stream unknown
    // (`None`); records with a stream condition are then "unverified".
    let major: Option<u32> = version_id.and_then(|v| {
        v.split('.')
            .next()
            .filter(|m| !m.is_empty() && m.len() <= 3 && m.chars().all(|c| c.is_ascii_digit()))
            .and_then(|m| m.parse().ok())
    });
    if major.is_some_and(|m| m >= 8) {
        if let Ok(mods) = host.run(Cmd::RpmQueryModule).and_then(|o| {
            if o.code.is_none() {
                return Err(Unavail::CommandFailed(-1));
            }
            let body = parse::strip_end_marker(
                &o.stdout,
                crate::host::RPM_END_SENTINEL,
                "rpm -q (module)",
            )?;
            parse::rpm_qm_strict(
                body,
                crate::host::PACKAGES,
                crate::host::MAX_PACKAGE_INSTANCES,
            )
        }) {
            parse::attach_modules(&mut pkgs, &mods);
        }
    }
    Ok(pkgs)
}

/// Only what `--export` needs (OS and packages); no other collection runs.
pub fn collect_vuln_input(host: &dyn Host) -> VulnInput {
    let now = host.now();
    let os = collect_os(host, now);
    let packages = collect_packages(host, os.version_id());
    VulnInput {
        collected_at: now,
        os_id: os.id().map(str::to_string),
        os_version_id: os.version_id().map(str::to_string),
        arch: os.arch.as_ref().ok().cloned(),
        packages_ok: packages.is_ok(),
        packages: packages.unwrap_or_default(),
        queried: crate::host::PACKAGES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        nagios_non_rpm: exists_any(host, NON_RPM_NAGIOS_PATHS).ok(),
    }
}

/// Collect everything. Never writes, never starts anything.
pub fn collect(host: &dyn Host) -> Facts {
    let now = host.now();
    let running_as_root = host
        .read_text("/proc/self/status", MAX_SMALL)
        .ok()
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("Uid:"))
                .and_then(|v| v.split_whitespace().nth(1).map(|e| e == "0"))
        });
    let os = collect_os(host, now);
    let packages = collect_packages(host, os.version_id());
    let units = host
        .run(Cmd::SystemctlShow)
        .and_then(|o| match o.code {
            Some(0) => Ok(parse::systemctl_show(&o.stdout)),
            Some(c) => Err(Unavail::CommandFailed(c)),
            None => Err(Unavail::CommandFailed(-1)),
        })
        .map(|mut v| {
            // Socket units come from their own command (P1B-F01). When it
            // fails they are simply not listed, which reports them as
            // unavailable; the service states are kept.
            if let Ok(o) = host.run(Cmd::SystemctlShowSocket) {
                if o.code == Some(0) {
                    v.extend(parse::systemctl_show(&o.stdout).into_iter().filter(|m| {
                        m.get("Id")
                            .is_some_and(|id| crate::host::SOCKET_UNITS.contains(&id.as_str()))
                    }));
                }
            }
            v
        });
    let service = units.as_ref().ok().and_then(|u| {
        u.iter()
            .find(|m| m.get("Id").map(String::as_str) == Some("nagios.service"))
            .cloned()
    });
    let mut nagios = collect_nagios(host, &packages, service);
    // apache in the nagios group (EPEL scriptlet adds it).
    if let Ok(t) = host.read_text("/etc/group", MAX_CFG) {
        let groups = parse::id_names(&t);
        nagios.apache_in_nagios_group = Some(
            groups
                .values()
                .any(|(name, members)| name == "nagios" && members.iter().any(|m| m == "apache")),
        );
    }
    let apache = collect_apache(host, &packages, &units, &nagios.rpm_verify);
    let auth = collect_auth(host, &nagios, &apache);
    let isolation = collect_isolation(host, &units, &packages, &os.systemd);
    Facts {
        collected_at: now,
        running_as_root,
        os,
        packages,
        units,
        nagios,
        apache,
        auth,
        isolation,
    }
}

/// Names for uid/gid in the report (from /etc/passwd and /etc/group).
pub struct Names {
    users: BTreeMap<u32, (String, Vec<String>)>,
    groups: BTreeMap<u32, (String, Vec<String>)>,
}

impl Names {
    pub fn load(host: &dyn Host) -> Names {
        let r = |p: &str| {
            host.read_text(p, MAX_CFG)
                .map(|t| parse::id_names(&t))
                .unwrap_or_default()
        };
        Names {
            users: r("/etc/passwd"),
            groups: r("/etc/group"),
        }
    }
    pub fn user(&self, id: u32) -> String {
        self.users
            .get(&id)
            .map(|x| parse::sanitize(&x.0))
            .unwrap_or_else(|| id.to_string())
    }
    pub fn group(&self, id: u32) -> String {
        self.groups
            .get(&id)
            .map(|x| parse::sanitize(&x.0))
            .unwrap_or_else(|| id.to_string())
    }
}

pub fn kind_ok(m: &Meta, k: Kind) -> bool {
    m.kind == k
}
