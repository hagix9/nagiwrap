//! The web configuration (`/etc/nagiwrap/web.conf`, design `01` §3.2).
//!
//! `key = value` lines, `#` comments. Unknown keys, repeated keys and
//! values out of range are errors: a mistyped setting never falls back to
//! a default silently.
//!
//! The `test_*` keys exist only for the loopback tests of Phase 3-2 and
//! require `test_mode = true`. Test mode is refused for a privileged
//! process (root or any capability), binds only loopback addresses, and is
//! never a way to publish anything: production listening sockets come from
//! systemd socket activation only (P3-1-B01).

use std::net::SocketAddr;

pub const DEFAULT_PATH: &str = "/etc/nagiwrap/web.conf";
const MAX_CONFIG: u64 = 64 * 1024;
const MAX_NAMES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsSource {
    /// `tls_cert` / `tls_key`, files the administrator chose.
    Files,
    /// A self-signed certificate made by `nagiwrap tls reload` (rcgen).
    SelfSigned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Names and addresses clients use (Host check, redirect target,
    /// self-signed SANs). The first one is the canonical name.
    pub server_names: Vec<ServerName>,
    /// The port clients use for HTTPS (443 unless the socket unit says
    /// otherwise). Part of the Host check and of the redirect target.
    pub https_port: u16,
    /// Port 80 answers with a redirect to HTTPS (O-P3-07).
    pub http_redirect: bool,
    pub http_port: u16,
    pub tls_dir: String,
    pub tls_source: TlsSource,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// Numeric gid that may read the staged key (the web role's group).
    pub tls_group: Option<u32>,
    /// Directory where the web role reports which TLS generation it uses.
    pub status_dir: String,
    /// uid of the web role (owner of `status_dir`), for `tls reload`.
    pub web_uid: Option<u32>,
    pub hsts: bool,
    /// Phase 3-3: the UNIX socket the auth role connects to (the web holds
    /// its listener: from systemd in production, bound by the web itself in
    /// test mode).
    pub auth_ipc: String,
    /// The Nagios passwd file the auth role reads (only the auth role).
    pub auth_passwd: String,
    /// The uid the auth role runs as: the web accepts an IPC connection
    /// only from it (set by apply in Phase 4; without it there is no login).
    pub auth_uid: Option<u32>,
    /// Phase 3-4: the UNIX socket the view role connects to (the web holds
    /// its listener and connects to the view socket before its filters).
    pub view_ipc: String,
    /// Phase 3-5: the UNIX socket of the cmd helper the web connects to
    /// before its filters (the helper is the only FIFO writer).
    pub cmd_ipc: String,
    /// Phase 3-5: the Nagios main configuration the cmd helper reads for
    /// the command file, object cache and status file paths.
    pub nagios_main_cfg: String,
    /// The Nagios CGI directory, `cgi.cfg`, and the HTML root.
    pub nagios_cgi_dir: String,
    pub nagios_cgi_cfg: String,
    pub nagios_html: String,
    /// Phase 3-4-R3: the lock file the CGI supervisors flock so that at most
    /// one CGI process (across every view instance) runs at a time. `None`
    /// uses the production default below the view's runtime directory, or a
    /// temporary path in test mode (see `viewd`).
    pub view_lock_path: Option<String>,
    /// Phase 3-4-R4: SHA-256 manifest of the executed CGI copies
    /// (`<hex>  <name>` lines), verified by the view per request. Only for
    /// configurations whose executed CGIs are verified copies (EL7).
    pub nagios_cgi_manifest: Option<String>,
    /// Phase 3-4-R4: the RPM source CGI directory whose files the view
    /// hashes per request and compares with the manifest (an RPM update
    /// that changes a source file stops CGI execution until the copies
    /// are refreshed by apply).
    pub nagios_cgi_source_dir: Option<String>,
    pub test: Option<TestConfig>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestConfig {
    pub listen_https: SocketAddr,
    pub listen_http: Option<SocketAddr>,
    pub static_root: Option<String>,
    pub static_files: Vec<String>,
    pub port_file: Option<String>,
    /// A stand-in for `/usr/bin/systemctl` used by `nagiwrap tls reload`
    /// in tests (the production path is fixed).
    pub systemctl: Option<String>,
    /// The web binds `auth_ipc` itself (no socket activation in test mode).
    pub auth_listen: bool,
}

/// A configured name: a DNS name (lower case) or an IP address literal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerName {
    Dns(String),
    Ip(std::net::IpAddr),
}

impl ServerName {
    pub fn parse(s: &str) -> Option<ServerName> {
        if let Ok(ip) = s.parse::<std::net::IpAddr>() {
            return Some(ServerName::Ip(ip));
        }
        let s = s.to_ascii_lowercase();
        dns_name_ok(&s).then_some(ServerName::Dns(s))
    }
    /// The authority form for a URL (IPv6 in brackets).
    pub fn authority(&self) -> String {
        match self {
            ServerName::Dns(d) => d.clone(),
            ServerName::Ip(std::net::IpAddr::V4(a)) => a.to_string(),
            ServerName::Ip(std::net::IpAddr::V6(a)) => format!("[{}]", a),
        }
    }
    /// As given to rcgen for a SAN.
    pub fn san(&self) -> String {
        match self {
            ServerName::Dns(d) => d.clone(),
            ServerName::Ip(a) => a.to_string(),
        }
    }
}

/// A DNS name: 1-253 characters, labels of 1-63 characters of `a-z0-9-`,
/// not starting or ending with `-`, no empty label, not all-numeric in the
/// last label (that would be a mistyped IPv4 address).
pub fn dns_name_ok(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 || s.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = s.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    labels.iter().all(label_ok)
        && !labels
            .last()
            .unwrap_or(&"")
            .bytes()
            .all(|b| b.is_ascii_digit())
}

fn parse_bool(k: &str, v: &str) -> Result<bool, String> {
    match v {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!("{}: expected true or false", k)),
    }
}

fn parse_port(k: &str, v: &str) -> Result<u16, String> {
    match v.parse::<u16>() {
        Ok(p) if p != 0 && v.bytes().all(|b| b.is_ascii_digit()) && !v.starts_with('0') => Ok(p),
        _ => Err(format!("{}: expected a port number 1-65535", k)),
    }
}

fn parse_abs_path(k: &str, v: &str) -> Result<String, String> {
    if !v.starts_with('/')
        || v.len() > 1024
        || v.split('/').any(|c| c == "." || c == "..")
        || v.trim() != v
        || v.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(format!("{}: expected an absolute path", k));
    }
    Ok(v.to_string())
}

fn parse_loopback(k: &str, v: &str) -> Result<SocketAddr, String> {
    let a: SocketAddr = v
        .parse()
        .map_err(|_| format!("{}: expected an address and port", k))?;
    if !a.ip().is_loopback() {
        return Err(format!("{}: test listeners must be loopback addresses", k));
    }
    if a.port() != 0 && a.port() < 1024 {
        return Err(format!("{}: test listeners use unprivileged ports", k));
    }
    Ok(a)
}

/// Parse the text of a configuration. `privileged`: the process is root or
/// has capabilities (test mode is refused then).
pub fn parse(text: &str, privileged: bool) -> Result<Config, String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut kv = std::collections::BTreeMap::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("line {}: expected key = value", n + 1));
        };
        let (k, v) = (k.trim(), v.trim());
        if !seen.insert(k.to_string()) {
            return Err(format!("line {}: {} is set twice", n + 1, k));
        }
        kv.insert(k.to_string(), v.to_string());
    }
    let known = [
        "server_names",
        "https_port",
        "http_redirect",
        "http_port",
        "tls_dir",
        "tls_source",
        "tls_cert",
        "tls_key",
        "tls_group",
        "status_dir",
        "web_uid",
        "hsts",
        "auth_ipc",
        "auth_passwd",
        "auth_uid",
        "view_ipc",
        "cmd_ipc",
        "nagios_main_cfg",
        "view_lock_path",
        "nagios_cgi_dir",
        "nagios_cgi_cfg",
        "nagios_cgi_manifest",
        "nagios_cgi_source_dir",
        "nagios_html",
        "test_mode",
        "test_listen_https",
        "test_listen_http",
        "test_static_root",
        "test_static_files",
        "test_port_file",
        "test_systemctl",
        "test_auth_listen",
    ];
    if let Some(k) = kv.keys().find(|k| !known.contains(&k.as_str())) {
        return Err(format!("unknown setting: {}", crate::parse::sanitize(k)));
    }
    let get = |k: &str| kv.get(k).map(String::as_str);
    let mut server_names = Vec::new();
    for s in get("server_names").unwrap_or("").split(',') {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        let n = ServerName::parse(s).ok_or_else(|| {
            format!(
                "server_names: not a host name or address: {}",
                crate::parse::sanitize(s)
            )
        })?;
        if !server_names.contains(&n) {
            server_names.push(n);
        }
    }
    // No guess: without a configured public name the web does not start
    // (P3-1-B03).
    if server_names.is_empty() {
        return Err("server_names: at least one host name or address is required".into());
    }
    if server_names.len() > MAX_NAMES {
        return Err("server_names: too many names".into());
    }
    let https_port = get("https_port").map_or(Ok(443), |v| parse_port("https_port", v))?;
    let http_port = get("http_port").map_or(Ok(80), |v| parse_port("http_port", v))?;
    let http_redirect =
        get("http_redirect").map_or(Ok(true), |v| parse_bool("http_redirect", v))?;
    let hsts = get("hsts").map_or(Ok(false), |v| parse_bool("hsts", v))?;
    let tls_dir = parse_abs_path("tls_dir", get("tls_dir").unwrap_or("/var/lib/nagiwrap/tls"))?;
    let status_dir = parse_abs_path(
        "status_dir",
        get("status_dir").unwrap_or("/run/nagiwrap-web"),
    )?;
    let tls_source = match get("tls_source").unwrap_or("self-signed") {
        "files" => TlsSource::Files,
        "self-signed" => TlsSource::SelfSigned,
        _ => return Err("tls_source: expected files or self-signed".into()),
    };
    let tls_cert = get("tls_cert")
        .map(|v| parse_abs_path("tls_cert", v))
        .transpose()?;
    let tls_key = get("tls_key")
        .map(|v| parse_abs_path("tls_key", v))
        .transpose()?;
    if tls_source == TlsSource::Files && (tls_cert.is_none() || tls_key.is_none()) {
        return Err("tls_source = files needs tls_cert and tls_key".into());
    }
    if tls_source == TlsSource::SelfSigned && (tls_cert.is_some() || tls_key.is_some()) {
        return Err("tls_cert / tls_key are only used with tls_source = files".into());
    }
    let num = |k: &str| -> Result<Option<u32>, String> {
        get(k)
            .map(|v| {
                v.parse::<u32>()
                    .ok()
                    .filter(|_| v.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| format!("{}: expected a number", k))
            })
            .transpose()
    };
    let tls_group = num("tls_group")?;
    let web_uid = num("web_uid")?;
    let auth_uid = num("auth_uid")?;
    if auth_uid == Some(0) {
        return Err("auth_uid: the auth role never runs as root".into());
    }
    let auth_ipc = parse_abs_path(
        "auth_ipc",
        get("auth_ipc").unwrap_or("/run/nagiwrap/auth-ipc.sock"),
    )?;
    // sun_path holds 108 bytes including the terminating NUL
    if auth_ipc.len() > 100 {
        return Err("auth_ipc: the path is too long for a UNIX socket".into());
    }
    let auth_passwd = parse_abs_path(
        "auth_passwd",
        get("auth_passwd").unwrap_or("/etc/nagios/passwd"),
    )?;
    let view_ipc = parse_abs_path(
        "view_ipc",
        get("view_ipc").unwrap_or("/run/nagiwrap/view.sock"),
    )?;
    if view_ipc.len() > 100 {
        return Err("view_ipc: the path is too long for a UNIX socket".into());
    }
    let cmd_ipc = parse_abs_path(
        "cmd_ipc",
        get("cmd_ipc").unwrap_or("/run/nagiwrap/cmd.sock"),
    )?;
    if cmd_ipc.len() > 100 {
        return Err("cmd_ipc: the path is too long for a UNIX socket".into());
    }
    let nagios_main_cfg = parse_abs_path(
        "nagios_main_cfg",
        get("nagios_main_cfg").unwrap_or("/etc/nagios/nagios.cfg"),
    )?;
    let nagios_cgi_dir = parse_abs_path(
        "nagios_cgi_dir",
        get("nagios_cgi_dir").unwrap_or("/usr/lib64/nagios/cgi-bin"),
    )?;
    let nagios_cgi_cfg = parse_abs_path(
        "nagios_cgi_cfg",
        get("nagios_cgi_cfg").unwrap_or("/etc/nagios/cgi.cfg"),
    )?;
    let nagios_html = parse_abs_path(
        "nagios_html",
        get("nagios_html").unwrap_or("/usr/share/nagios/html"),
    )?;
    let view_lock_path = get("view_lock_path")
        .map(|v| parse_abs_path("view_lock_path", v))
        .transpose()?;
    let nagios_cgi_manifest = get("nagios_cgi_manifest")
        .map(|v| parse_abs_path("nagios_cgi_manifest", v))
        .transpose()?;
    let nagios_cgi_source_dir = get("nagios_cgi_source_dir")
        .map(|v| parse_abs_path("nagios_cgi_source_dir", v))
        .transpose()?;
    if nagios_cgi_source_dir.is_some() && nagios_cgi_manifest.is_none() {
        return Err("nagios_cgi_source_dir needs nagios_cgi_manifest".into());
    }
    let test_mode = get("test_mode").map_or(Ok(false), |v| parse_bool("test_mode", v))?;
    let test_keys: Vec<&String> = kv
        .keys()
        .filter(|k| k.starts_with("test_") && *k != "test_mode")
        .collect();
    let test = if test_mode {
        if privileged {
            return Err("test_mode is refused for root or a process with capabilities".into());
        }
        let listen_https = parse_loopback(
            "test_listen_https",
            get("test_listen_https").ok_or("test_mode needs test_listen_https")?,
        )?;
        let listen_http = get("test_listen_http")
            .map(|v| parse_loopback("test_listen_http", v))
            .transpose()?;
        let static_root = get("test_static_root")
            .map(|v| parse_abs_path("test_static_root", v))
            .transpose()?;
        let static_files: Vec<String> = get("test_static_files")
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let port_file = get("test_port_file")
            .map(|v| parse_abs_path("test_port_file", v))
            .transpose()?;
        let systemctl = get("test_systemctl")
            .map(|v| parse_abs_path("test_systemctl", v))
            .transpose()?;
        let auth_listen =
            get("test_auth_listen").map_or(Ok(false), |v| parse_bool("test_auth_listen", v))?;
        Some(TestConfig {
            listen_https,
            listen_http,
            static_root,
            static_files,
            port_file,
            systemctl,
            auth_listen,
        })
    } else {
        if let Some(k) = test_keys.first() {
            return Err(format!("{} needs test_mode = true", k));
        }
        None
    };
    Ok(Config {
        server_names,
        https_port,
        http_redirect,
        http_port,
        tls_dir,
        tls_source,
        tls_cert,
        tls_key,
        tls_group,
        status_dir,
        web_uid,
        hsts,
        auth_ipc,
        auth_passwd,
        auth_uid,
        view_ipc,
        cmd_ipc,
        nagios_main_cfg,
        nagios_cgi_dir,
        nagios_cgi_cfg,
        nagios_html,
        view_lock_path,
        nagios_cgi_manifest,
        nagios_cgi_source_dir,
        test,
    })
}

/// Read and parse the configuration file: a regular file owned by root (an
/// ordinary user: root or the user), not writable by others, read without
/// following symlinks of untrusted owners (`safefs::read_owned_text`).
pub fn load(path: &str) -> Result<Config, String> {
    let privileged = crate::safefs::privileged();
    let text = crate::safefs::read_owned_text_opts(path, MAX_CONFIG, privileged)
        .map_err(|e| format!("cannot read the web configuration: {}", e.code()))?;
    parse(&text, privileged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "server_names = nagios.example.test, 192.0.2.10, 2001:db8::1\n";

    #[test]
    fn defaults_and_names() {
        let c = parse(BASE, false).unwrap();
        assert_eq!(c.https_port, 443);
        assert_eq!(c.http_port, 80);
        assert!(c.http_redirect);
        assert!(!c.hsts);
        assert_eq!(c.tls_source, TlsSource::SelfSigned);
        assert_eq!(c.server_names.len(), 3);
        assert_eq!(c.server_names[2].authority(), "[2001:db8::1]");
        assert!(c.test.is_none());
    }

    #[test]
    fn refused_settings() {
        for bad in [
            "",
            "server_names = \n",
            "server_names = -bad.example\n",
            "server_names = a..b\n",
            "server_names = 999.1.1.1\n",
            "server_names = host_name\n",
            "server_names = a\nserver_names = b\n",
            "server_names = a\nfoo = 1\n",
            "server_names = a\nhttps_port = 0\n",
            "server_names = a\nhttps_port = 080\n",
            "server_names = a\nhttps_port = 70000\n",
            "server_names = a\nhttp_redirect = yes\n",
            "server_names = a\ntls_dir = relative\n",
            "server_names = a\ntls_dir = /a/../b\n",
            "server_names = a\ntls_source = files\n",
            "server_names = a\ntls_cert = /x\n",
            "server_names = a\ntest_listen_https = 127.0.0.1:0\n",
            "server_names = a\ntest_mode = true\n",
            "server_names = a\ntest_mode = true\ntest_listen_https = 0.0.0.0:8443\n",
            "server_names = a\ntest_mode = true\ntest_listen_https = [::]:8443\n",
            "server_names = a\ntest_mode = true\ntest_listen_https = 192.0.2.1:8443\n",
            "server_names = a\ntest_mode = true\ntest_listen_https = 127.0.0.1:443\n",
            "server_names = a\nauth_uid = 0\n",
            "server_names = a\nauth_uid = -1\n",
            "server_names = a\nauth_ipc = run/x.sock\n",
            "server_names = a\nauth_passwd = /etc/../x\n",
            "server_names = a\ntest_auth_listen = true\n",
            "no equals sign\n",
        ] {
            assert!(parse(bad, false).is_err(), "accepted: {:?}", bad);
        }
    }

    #[test]
    fn test_mode_is_loopback_only_and_unprivileged() {
        let t = format!(
            "{}test_mode = true\ntest_listen_https = 127.0.0.1:0\ntest_listen_http = [::1]:0\n",
            BASE
        );
        let c = parse(&t, false).unwrap();
        assert!(c
            .test
            .as_ref()
            .unwrap()
            .listen_http
            .unwrap()
            .ip()
            .is_loopback());
        assert!(parse(&t, true).is_err());
    }
}
