//! In-memory host for tests. Configuration files come from
//! tests/fixtures/nagios-config (EPEL RPM payload excerpts); everything else
//! is synthetic. Vulnerability DB fixtures use made-up identifiers ("TEST-…"):
//! they are not real vulnerability information.
#![allow(dead_code)]

use nagiwrap::host::{Cmd, CmdOut, Host, Kind, Meta, Unavail};
use std::cell::RefCell;
use std::collections::BTreeMap;

pub const EL9_NAGIOS_CFG: &str =
    include_str!("../fixtures/nagios-config/el9/nagios.cfg.effective");
pub const EL9_CGI_CFG: &str = include_str!("../fixtures/nagios-config/el9/cgi.cfg");
pub const EL9_NAGIOS_CONF: &str = include_str!("../fixtures/nagios-config/el9/nagios.conf");
pub const EL7_NAGIOS_CFG: &str =
    include_str!("../fixtures/nagios-config/el7/nagios.cfg.effective");
pub const EL7_CGI_CFG: &str = include_str!("../fixtures/nagios-config/el7/cgi.cfg");
pub const EL7_NAGIOS_CONF: &str = include_str!("../fixtures/nagios-config/el7/nagios.conf");
pub const R9_PHP_CONF: &str =
    include_str!("../fixtures/nagios-config/r9web/etc_httpd_conf.d_php.conf");

/// Synthetic minimal httpd.conf with the stock Include lines.
/// Configuration files the verified packages own in the rocky9 fixture
/// (`rpm -ql`, other files of those packages omitted).
pub const ROCKY9_OWNED: &[&str] = &[
    "/etc/httpd/conf/httpd.conf",
    "/etc/httpd/conf.d/autoindex.conf",
    "/etc/httpd/conf.d/userdir.conf",
    "/etc/httpd/conf.d/welcome.conf",
    "/etc/httpd/conf.d/nagios.conf",
    "/etc/httpd/conf.d/php.conf",
    "/etc/httpd/conf.modules.d/00-base.conf",
    "/etc/httpd/conf.modules.d/00-mpm.conf",
    "/etc/httpd/conf.modules.d/01-cgi.conf",
    "/usr/sbin/httpd",
];

pub const HTTPD_CONF: &str = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nDocumentRoot \"/var/www/html\"\nScriptAlias /cgi-bin/ \"/var/www/cgi-bin/\"\nIncludeOptional conf.d/*.conf\n";

/// `systemctl show -p ExecStart httpd.service` of the stock unit (EL7–EL10).
pub const HTTPD_EXEC: &str = "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd $OPTIONS -DFOREGROUND ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";

pub const T0: &str = "2026-12-01T00:00:00Z";

#[derive(Clone)]
pub enum Node {
    File(Meta, String),
    Dir(Meta),
    Fifo(Meta),
    Symlink,
    Denied,
    /// Any other refusal, for example `Unavail::Untrusted` (a strict-mode
    /// path on a filesystem outside the allowlist, FINAL-B01 §5.2).
    Err(Unavail),
}

pub fn meta(kind: Kind, mode: u32, uid: u32, gid: u32) -> Meta {
    Meta {
        kind,
        mode,
        uid,
        gid,
        size: 0,
    }
}

pub type CmdResult = Result<(Option<i32>, String), Unavail>;

pub struct FixtureHost {
    pub nodes: BTreeMap<String, Node>,
    pub cmds: Vec<(Cmd, CmdResult)>,
    pub now: i64,
    pub ran: RefCell<Vec<Cmd>>,
    pub read: RefCell<Vec<String>>,
    /// Paths whose diagnostic read or lstat reports `PathTrust::Unverified`
    /// (AT-B01: a directory on the way can be changed by others than root).
    pub untrusted: std::collections::BTreeSet<String>,
}

impl FixtureHost {
    pub fn empty() -> Self {
        FixtureHost {
            nodes: BTreeMap::new(),
            cmds: Vec::new(),
            now: nagiwrap::parse::parse_utc(T0).unwrap(),
            ran: RefCell::new(Vec::new()),
            read: RefCell::new(Vec::new()),
            untrusted: std::collections::BTreeSet::new(),
        }
    }
    /// Mark `path` as read through a path others than root can change.
    pub fn untrusted_path(&mut self, path: &str) -> &mut Self {
        self.untrusted.insert(path.into());
        self
    }
    fn absent(&self, e: Unavail, t: nagiwrap::host::PathTrust) -> Unavail {
        if e == Unavail::NotFound && t == nagiwrap::host::PathTrust::Unverified {
            Unavail::Untrusted
        } else {
            e
        }
    }
    fn trust(&self, path: &str) -> nagiwrap::host::PathTrust {
        if self.untrusted.contains(path) {
            nagiwrap::host::PathTrust::Unverified
        } else {
            nagiwrap::host::PathTrust::Verified
        }
    }
    pub fn file(&mut self, path: &str, content: &str) -> &mut Self {
        self.file_m(path, content, 0o644, 0, 0)
    }
    pub fn file_m(
        &mut self,
        path: &str,
        content: &str,
        mode: u32,
        uid: u32,
        gid: u32,
    ) -> &mut Self {
        let mut m = meta(Kind::File, mode, uid, gid);
        m.size = content.len() as u64;
        self.nodes
            .insert(path.into(), Node::File(m, content.into()));
        self
    }
    pub fn dir(&mut self, path: &str, mode: u32, uid: u32, gid: u32) -> &mut Self {
        self.nodes
            .insert(path.into(), Node::Dir(meta(Kind::Dir, mode, uid, gid)));
        self
    }
    pub fn set(&mut self, path: &str, n: Node) -> &mut Self {
        self.nodes.insert(path.into(), n);
        self
    }
    pub fn remove(&mut self, path: &str) -> &mut Self {
        self.nodes.remove(path);
        self
    }
    pub fn cmd(&mut self, c: Cmd, r: CmdResult) -> &mut Self {
        self.cmds.retain(|(x, _)| *x != c);
        self.cmds.push((c, r));
        self
    }
    pub fn content(&self, path: &str) -> String {
        match self.nodes.get(path) {
            Some(Node::File(_, c)) => c.clone(),
            _ => String::new(),
        }
    }

    /// Rocky Linux 9 x86_64, EPEL Nagios + httpd + php-fpm, stock configs.
    pub fn rocky9() -> Self {
        let mut h = FixtureHost::empty();
        h.file("/etc/os-release", "NAME=\"Rocky Linux\"\nVERSION_ID=\"9.6\"\nID=\"rocky\"\nPRETTY_NAME=\"Rocky Linux 9.6 (Blue Onyx)\"\n")
            .file("/proc/sys/kernel/osrelease", "5.14.0-570.el9.x86_64\n")
            .file("/proc/self/status", "Name:\tnagiwrap\nUid:\t0\t0\t0\t0\nSeccomp:\t0\n")
            .file("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\napache:x:48:48::/usr/share/httpd:/sbin/nologin\nnagios:x:996:993::/var/spool/nagios:/sbin/nologin\n")
            .file("/etc/group", "root:x:0:\napache:x:48:\nnagios:x:993:apache\n")
            .file("/etc/nsswitch.conf", "passwd: files systemd\ngroup: files systemd\n")
            .file("/sys/fs/selinux/enforce", "1\n")
            .file("/etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")
            .file("/usr/sbin/semodule", "")
            .file("/usr/sbin/auditd", "")
            .file("/proc/sys/user/max_user_namespaces", "0\n")
            .dir("/proc/self/ns/mnt", 0o777, 0, 0)
            .dir("/proc/self/ns/net", 0o777, 0, 0)
            .dir("/etc/nagios", 0o755, 0, 0)
            .file_m("/etc/nagios/nagios.cfg", EL9_NAGIOS_CFG, 0o644, 0, 0)
            .file_m("/etc/nagios/cgi.cfg", EL9_CGI_CFG, 0o644, 0, 0)
            .dir("/etc/nagios/private", 0o750, 0, 993)
            .file_m("/etc/nagios/private/resource.cfg", "$USER1$=/usr/lib64/nagios/plugins\n", 0o640, 0, 993)
            .dir("/etc/nagios/objects", 0o750, 0, 993)
            .dir("/var/log/nagios", 0o750, 996, 993)
            .file_m("/var/log/nagios/nagios.log", "", 0o644, 996, 993)
            .dir("/var/log/nagios/archives", 0o755, 996, 993)
            .file_m("/var/spool/nagios/status.dat", "", 0o664, 996, 993)
            .dir("/var/spool/nagios/cmd", 0o2775, 996, 48)
            .set("/var/spool/nagios/cmd/nagios.cmd", Node::Fifo(meta(Kind::Fifo, 0o660, 996, 993)))
            .dir("/usr/lib64/nagios/cgi-bin", 0o755, 0, 0)
            .file("/usr/lib64/nagios/cgi-bin/status.cgi", "")
            .file_m("/etc/httpd/conf/httpd.conf", HTTPD_CONF, 0o644, 0, 0)
            .file("/etc/httpd/conf.d/autoindex.conf", "Alias /icons/ \"/usr/share/httpd/icons/\"\n")
            .file("/etc/httpd/conf.d/welcome.conf", "<LocationMatch \"^/+$\">\n</LocationMatch>\n")
            .file("/etc/httpd/conf.d/userdir.conf", "UserDir disabled\n")
            .file("/etc/httpd/conf.d/nagios.conf", EL9_NAGIOS_CONF)
            .file("/etc/httpd/conf.d/php.conf", R9_PHP_CONF)
            .file("/etc/httpd/conf.modules.d/00-base.conf", "LoadModule auth_basic_module modules/mod_auth_basic.so\n")
            .file("/etc/httpd/conf.modules.d/00-mpm.conf", "LoadModule mpm_event_module modules/mod_mpm_event.so\n")
            .file("/etc/httpd/conf.modules.d/01-cgi.conf", "LoadModule cgid_module modules/mod_cgid.so\n")
            .dir("/var/www/html", 0o755, 0, 0)
            .dir("/var/www/cgi-bin", 0o755, 0, 0)
            .file("/etc/php-fpm.d/www.conf", "[www]\nuser = apache\nlisten = /run/php-fpm/www.sock\n")
            .file("/etc/php-fpm.conf", "[global]\npid = /run/php-fpm/php-fpm.pid\ninclude=/etc/php-fpm.d/*.conf\n")
            .file("/proc/net/tcp", "  sl  local_address rem_address   st\n   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n")
            .file("/proc/net/tcp6", "  sl  local_address rem_address   st\n")
            .file("/proc/net/unix", "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000002 00000000 00010000 0001 01 12345 /var/spool/nagios/nagios.qh\n")
            .file("/proc/1234/comm", "httpd\n")
            .file("/proc/1234/cmdline", "/usr/sbin/httpd\0-DFOREGROUND\0")
            .file("/proc/1300/comm", "nagios\n")
            .set("/etc/nagios/passwd", Node::Denied);
        h.passwd(&[("canaryadmin", "Strong-Canary-Passphrase-91")]);
        h.cgi_admin("canaryadmin");
        h.cmd(Cmd::UnameM, Ok((Some(0), "x86_64\n".into())))
            .cmd(Cmd::SystemctlVersion, Ok((Some(0), "systemd 252 (252-51.el9_6.1)\n+PAM +AUDIT +SELINUX\n".into())))
            .cmd(Cmd::RpmQuery, Ok((Some(1), rpm_q(&[
                ("nagios", "4.5.9", "1.el9"),
                ("nagios-common", "4.5.9", "1.el9"),
                ("httpd", "2.4.62", "4.el9"),
                ("httpd-core", "2.4.62", "4.el9"),
                ("php-fpm", "8.0.30", "3.el9"),
                ("audit", "3.1.5", "4.el9"),
            ]))))
            .cmd(Cmd::RpmVerify, Ok((Some(1), rpmv(""))))
            .cmd(Cmd::RpmQueryList, Ok((Some(1), ROCKY9_OWNED.join("\n") + "\npackage mod_ssl is not installed\npackage php is not installed\npackage mod_http2 is not installed\n")))
            .cmd(Cmd::SystemctlShowEnvironment, Ok((Some(0), "LANG=C.UTF-8\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\n".into())))
            .cmd(Cmd::SystemctlShow, Ok((Some(0), units(&[
                ("nagios.service", "loaded", "active", "running", "enabled", "{ path=/usr/sbin/nagios ; argv[]=/usr/sbin/nagios -d /etc/nagios/nagios.cfg ; }"),
                ("httpd.service", "loaded", "active", "running", "enabled", HTTPD_EXEC),
                ("php-fpm.service", "loaded", "active", "running", "disabled", ""),
                ("nginx.service", "not-found", "inactive", "dead", "", ""),
                ("lighttpd.service", "not-found", "inactive", "dead", "", ""),
                ("auditd.service", "loaded", "active", "running", "enabled", ""),
            ]))))
            // socket units have their own command (Phase 1b P1B-F01)
            .cmd(Cmd::SystemctlShowSocket, Ok((Some(0), "Id=httpd.socket\nLoadState=loaded\nActiveState=inactive\nSubState=dead\nUnitFileState=disabled\n\n".into())))
            .cmd(Cmd::SsListen, Ok((Some(0), "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1234,fd=4))\n".into())))
            // Phase 4-2: none of the dedicated accounts exists (getent
            // exit 2: not found) and the publication units as systemd
            // reports them before an introduction
            .cmd(Cmd::GetentPasswd, Ok((Some(2), String::new())))
            .cmd(Cmd::GetentGroup, Ok((Some(2), String::new())))
            .cmd(Cmd::FormalUnitsShow, Ok((Some(0), publication_units_before())));
        h
    }

    /// Replace /etc/nagios/passwd with entries hashed at test time (bcrypt
    /// cost 4). No hash is committed to the repository.
    pub fn passwd(&mut self, users: &[(&str, &str)]) -> &mut Self {
        let mut s = String::new();
        for (u, p) in users {
            s.push_str(&format!("{}:{}\n", u, bcrypt::hash(p, 4).unwrap()));
        }
        self.passwd_raw(&s)
    }
    pub fn passwd_raw(&mut self, text: &str) -> &mut Self {
        self.file_m("/etc/nagios/passwd", text, 0o640, 0, 48)
    }
    pub fn cgi_admin(&mut self, user: &str) -> &mut Self {
        let c = self
            .content("/etc/nagios/cgi.cfg")
            .replace("=nagiosadmin", &format!("={}", user));
        self.file_m("/etc/nagios/cgi.cfg", &c, 0o644, 0, 0)
    }
    pub fn no_nagios(&mut self) -> &mut Self {
        let keys: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| k.contains("nagios"))
            .cloned()
            .collect();
        for k in keys {
            self.nodes.remove(&k);
        }
        let rpm = self
            .cmds
            .iter()
            .find(|(c, _)| *c == Cmd::RpmQuery)
            .and_then(|(_, r)| r.as_ref().ok())
            .map(|(_, s)| s.clone())
            .unwrap_or_default();
        let rpm: String = rpm
            .lines()
            .map(|l| match l.split('\t').next() {
                Some(n) if n.starts_with("nagios") && l.contains('\t') => {
                    format!("package {} is not installed\n", n)
                }
                _ => format!("{}\n", l),
            })
            .collect();
        self.cmd(Cmd::RpmQuery, Ok((Some(1), rpm)));
        self
    }
}

impl FixtureHost {
    fn run_rpm_q_as_module(&self) -> Result<CmdOut, Unavail> {
        match self.cmds.iter().find(|(c, _)| *c == Cmd::RpmQuery) {
            Some((_, Ok((code, out)))) => Ok(CmdOut {
                code: *code,
                stdout: rpm_q_as_module(out, |_| "(none)"),
            }),
            Some((_, Err(e))) => Err(e.clone()),
            None => Err(Unavail::CommandNotFound),
        }
    }
}

/// The `rpm -q` module query output for an `rpm -q` fixture output: the
/// vendor column replaced by the MODULARITYLABEL that `label` gives for a
/// package name.
pub fn rpm_q_as_module(rpm_q: &str, label: impl Fn(&str) -> &'static str) -> String {
    rpm_q
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            if f.len() == 6 {
                format!("{}\t{}\n", f[..5].join("\t"), label(f[0]))
            } else {
                format!("{}\n", l)
            }
        })
        .collect()
}

/// A complete `rpm -V` output: `body` followed by the "not installed"
/// line of the end marker that is always passed last (FINAL-B01).
pub fn rpmv(body: &str) -> String {
    format!(
        "{}package {} is not installed\n",
        body,
        nagiwrap::host::RPM_END_SENTINEL
    )
}

/// RPM vendor of the fixture packages (Phase 2-2): EPEL for Nagios, the
/// Rocky vendor for OS packages (the default fixture host is Rocky 9).
pub fn vendor_for(name: &str) -> &'static str {
    if name.starts_with("nagios") {
        "Fedora Project"
    } else {
        "Rocky Enterprise Software Foundation"
    }
}

pub fn rpm_q(pkgs: &[(&str, &str, &str)]) -> String {
    let mut s = String::new();
    for (n, v, r) in pkgs {
        s.push_str(&format!(
            "{}\t(none)\t{}\t{}\tx86_64\t{}\n",
            n,
            v,
            r,
            vendor_for(n)
        ));
    }
    for n in nagiwrap::host::PACKAGES {
        if !pkgs.iter().any(|(p, _, _)| p == n) {
            s.push_str(&format!("package {} is not installed\n", n));
        }
    }
    s.push_str(&format!(
        "package {} is not installed\n",
        nagiwrap::host::RPM_END_SENTINEL
    ));
    s
}

/// `systemctl show` of the publication units on a host without Nagiwrap
/// (Apache active and enabled, its socket inactive).
pub fn publication_units_before() -> String {
    let mut t = String::new();
    for id in nagiwrap::host::PUBLICATION_UNITS {
        let (l, a, sub, uf) = match *id {
            "httpd.service" => ("loaded", "active", "running", "enabled"),
            "httpd.socket" => ("loaded", "inactive", "dead", "disabled"),
            _ => ("not-found", "inactive", "dead", ""),
        };
        t += &format!(
            "Id={id}\nLoadState={l}\nActiveState={a}\nSubState={sub}\nUnitFileState={uf}\n\n"
        );
    }
    t
}

pub fn units(us: &[(&str, &str, &str, &str, &str, &str)]) -> String {
    let mut s = String::new();
    for (id, load, active, sub, file, exec) in us {
        let fragment = if *load == "loaded" {
            format!("/usr/lib/systemd/system/{}", id)
        } else {
            String::new()
        };
        s.push_str(&format!(
            "Id={}\nLoadState={}\nActiveState={}\nSubState={}\nUnitFileState={}\nExecStart={}\nFragmentPath={}\nDropInPaths=\nEnvironmentFiles=\nEnvironment=\n\n",
            id, load, active, sub, file, exec, fragment
        ));
    }
    s
}

fn children(nodes: &BTreeMap<String, Node>, path: &str) -> Vec<String> {
    let prefix = format!("{}/", path.trim_end_matches('/'));
    let mut v: Vec<String> = nodes
        .keys()
        .filter_map(|k| k.strip_prefix(&prefix))
        .map(|rest| rest.split('/').next().unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .collect();
    v.sort();
    v.dedup();
    v
}

impl Host for FixtureHost {
    fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
        match self.nodes.get(path) {
            Some(Node::File(m, _)) | Some(Node::Dir(m)) | Some(Node::Fifo(m)) => Ok(m.clone()),
            Some(Node::Symlink) => Ok(meta(Kind::Symlink, 0o777, 0, 0)),
            Some(Node::Denied) => Err(Unavail::PermissionDenied),
            Some(Node::Err(e)) => Err(e.clone()),
            None if !children(&self.nodes, path).is_empty() => Ok(meta(Kind::Dir, 0o755, 0, 0)),
            None => Err(Unavail::NotFound),
        }
    }
    fn read_text(&self, path: &str, max: u64) -> Result<String, Unavail> {
        self.read.borrow_mut().push(path.to_string());
        match self.nodes.get(path) {
            Some(Node::File(_, c)) if c.len() as u64 > max => Err(Unavail::TooLarge),
            Some(Node::File(_, c)) => Ok(c.clone()),
            Some(Node::Symlink) => Err(Unavail::Symlink),
            Some(Node::Denied) => Err(Unavail::PermissionDenied),
            Some(Node::Err(e)) => Err(e.clone()),
            Some(_) => Err(Unavail::NotRegular),
            None if !children(&self.nodes, path).is_empty() => Err(Unavail::NotRegular),
            None => Err(Unavail::NotFound),
        }
    }
    fn sha256_file(&self, path: &str, max: u64) -> Result<String, Unavail> {
        use sha2::Digest as _;
        let c = self.read_text(path, max)?;
        Ok(nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(
            c.as_bytes(),
        )))
    }
    fn read_text_diag(
        &self,
        path: &str,
        max: u64,
    ) -> Result<(String, nagiwrap::host::PathTrust), Unavail> {
        // as safefs: "not found" below an unverified path is not an answer
        let t = self.trust(path);
        self.read_text(path, max)
            .map(|c| (c, t))
            .map_err(|e| self.absent(e, t))
    }
    fn lstat_diag(&self, path: &str) -> Result<(Meta, nagiwrap::host::PathTrust), Unavail> {
        let t = self.trust(path);
        self.lstat(path)
            .map(|m| (m, t))
            .map_err(|e| self.absent(e, t))
    }
    fn check_passwords(&self, text: &str) -> nagiwrap::auth::Checks {
        // Fixtures check in-process (no child process in unit tests).
        nagiwrap::auth::check_in_process(text)
    }
    fn list_dir(&self, path: &str) -> Result<Vec<String>, Unavail> {
        match self.nodes.get(path) {
            Some(Node::Denied) => Err(Unavail::PermissionDenied),
            Some(Node::Err(e)) => Err(e.clone()),
            Some(Node::Dir(_)) => Ok(children(&self.nodes, path)),
            Some(_) => Err(Unavail::NotRegular),
            None => {
                let c = children(&self.nodes, path);
                if c.is_empty() {
                    Err(Unavail::NotFound)
                } else {
                    Ok(c)
                }
            }
        }
    }
    fn read_db_store(&self, dir: &str) -> Result<nagiwrap::host::StoreFile, Unavail> {
        // as safefs: no symlink, nothing but a regular file is read; the
        // fixture reader is root (strict rules)
        let dir = dir.trim_end_matches('/');
        let dmeta = match self.nodes.get(dir) {
            Some(Node::Dir(m)) => m.clone(),
            Some(Node::Symlink) => return Err(Unavail::Symlink),
            Some(Node::Denied) => return Err(Unavail::PermissionDenied),
            Some(Node::Err(e)) => return Err(e.clone()),
            Some(_) => return Err(Unavail::NotRegular),
            None if !children(&self.nodes, dir).is_empty() => meta(Kind::Dir, 0o755, 0, 0),
            None => return Err(Unavail::NotFound),
        };
        let path = format!("{}/{}", dir, nagiwrap::dbsig::STORE);
        self.read.borrow_mut().push(path.clone());
        match self.nodes.get(&path) {
            Some(Node::File(m, c)) if c.len() as u64 > nagiwrap::dbsig::MAX_STORE => {
                let _ = m;
                Err(Unavail::TooLarge)
            }
            Some(Node::File(m, c)) => Ok(nagiwrap::host::StoreFile {
                text: c.clone(),
                dir: dmeta,
                file: m.clone(),
                nlink: 1,
                euid: 0,
                strict: true,
            }),
            Some(Node::Symlink) => Err(Unavail::Symlink),
            Some(Node::Denied) => Err(Unavail::PermissionDenied),
            Some(Node::Err(e)) => Err(e.clone()),
            Some(_) => Err(Unavail::NotRegular),
            None => Err(Unavail::NotFound),
        }
    }
    fn run(&self, cmd: Cmd) -> Result<CmdOut, Unavail> {
        self.ran.borrow_mut().push(cmd);
        if cmd == Cmd::RpmQueryModule && !self.cmds.iter().any(|(c, _)| *c == cmd) {
            // not set by the test: the rpm -q answer with no module labels
            // (every build is not modular)
            return self.run_rpm_q_as_module();
        }
        if cmd == Cmd::SssdShow && !self.cmds.iter().any(|(c, _)| *c == cmd) {
            // not set by the test (Phase 4-2-R3): SSSD installed, not running
            return Ok(CmdOut {
                code: Some(0),
                stdout: "LoadState=loaded\nActiveState=inactive\nExecStart=\n".into(),
            });
        }
        match self.cmds.iter().find(|(c, _)| *c == cmd) {
            Some((_, Ok((code, out)))) => Ok(CmdOut {
                code: *code,
                stdout: out.clone(),
            }),
            Some((_, Err(e))) => Err(e.clone()),
            None => Err(Unavail::CommandNotFound),
        }
    }
    fn now(&self) -> i64 {
        self.now
    }
}

// ------------------------------------------------------------ test DB
//
// Test keys: deterministic Ed25519 keys made from fixed seeds, used only
// by the tests. They are never compiled into the binary
// (`dbsig::EMBEDDED_ROOT_KEYS` is empty; `tests/dbsig.rs` checks that no
// test public key appears in `src/` or in the release binary).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use blake2::Digest as _;
use ed25519_dalek::Signer as _;
use nagiwrap::dbsig::{PublicKey, TrustAnchors};
use serde_json::{json, Value};

pub struct TestKey {
    sk: ed25519_dalek::SigningKey,
    pub id: [u8; 8],
}

impl TestKey {
    pub fn new(seed: u8) -> TestKey {
        TestKey {
            sk: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]),
            id: [seed, 0x54, 0x45, 0x53, 0x54, 0x4b, 0x45, 0x59],
        }
    }
    /// minisign public key line.
    pub fn public_line(&self) -> String {
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(self.sk.verifying_key().as_bytes());
        B64.encode(b)
    }
    pub fn public(&self) -> PublicKey {
        PublicKey::parse(&self.public_line()).unwrap()
    }
    /// minisign `ED` signature file of `data`.
    pub fn sign(&self, data: &[u8]) -> String {
        self.sign_tc(data, "nagiwrap test signature")
    }
    pub fn sign_tc(&self, data: &[u8], tc: &str) -> String {
        let digest = blake2::Blake2b512::digest(data);
        let sig = self.sk.sign(digest.as_slice()).to_bytes();
        let mut g = sig.to_vec();
        g.extend_from_slice(tc.as_bytes());
        let global = self.sk.sign(&g).to_bytes();
        let mut l1 = b"ED".to_vec();
        l1.extend_from_slice(&self.id);
        l1.extend_from_slice(&sig);
        format!(
            "untrusted comment: nagiwrap test key\n{}\ntrusted comment: {}\n{}\n",
            B64.encode(l1),
            tc,
            B64.encode(global)
        )
    }
}

/// Root key 1 (trusted by `anchors(true)`).
pub fn root() -> TestKey {
    TestKey::new(1)
}
/// A second root key (key rotation tests).
pub fn root2() -> TestKey {
    TestKey::new(2)
}
/// A root key nobody trusts.
pub fn rogue_root() -> TestKey {
    TestKey::new(99)
}
/// DB signing key of `epoch`.
pub fn signer(epoch: u64) -> TestKey {
    TestKey::new(10 + epoch as u8)
}

/// Trust anchors: `true` → the test root key; `false` → only a root key
/// that did not sign anything (every DB is "unknown key").
pub fn anchors(ok: bool) -> TrustAnchors {
    let k = if ok { root() } else { rogue_root() };
    TrustAnchors::new(vec![k.public()]).unwrap()
}

pub fn anchors_with(keys: &[&TestKey]) -> TrustAnchors {
    TrustAnchors::new(keys.iter().map(|k| k.public()).collect()).unwrap()
}

pub fn shift(t: &str, days: i64) -> String {
    nagiwrap::parse::fmt_utc(nagiwrap::parse::parse_utc(t).unwrap() + days * 86_400)
}

pub fn cert_json(epoch: u64, key: &TestKey, from: &str, until: &str) -> String {
    json!({
        "format": "nagiwrap-db-signing-key", "version": 1, "epoch": epoch,
        "public_key": key.public_line(), "valid_from": from, "valid_until": until,
        "purpose": "db",
    })
    .to_string()
}

pub fn rev_json(seq: u64, revoked: &[u64], min: u64) -> String {
    json!({
        "format": "nagiwrap-db-revocations", "version": 1, "seq": seq,
        "issued_at": "2026-11-01T00:00:00Z", "revoked_epochs": revoked, "min_valid_epoch": min,
    })
    .to_string()
}

pub const ALL_OS: &[&str] = &["el7", "el8", "el9", "el10"];

/// A DB document under construction (schema 3).
#[derive(Clone)]
pub struct DbSpec {
    pub serial: u64,
    pub generated: String,
    pub not_before: String,
    pub expires: String,
    pub epoch: u64,
    pub sources: Vec<Value>,
    pub coverage: Vec<Value>,
    pub os_support: Vec<Value>,
    pub vulns: Vec<Value>,
    pub records: Vec<Value>,
    /// revocation list of the bundle
    pub rev: (u64, Vec<u64>, u64),
    /// certificate validity (from, until)
    pub cert_valid: (String, String),
}

pub fn source(name: &str, status: &str) -> Value {
    json!({"name": name, "kind": "vendor_advisory", "url": "https://example.invalid/advisories",
           "fetched_at": "2026-11-29T00:00:00Z", "source_updated_at": "2026-11-28T00:00:00Z",
           "status": status, "completeness": "complete", "coverage": ALL_OS})
}

pub fn record(
    cve: &str,
    os: &str,
    package: &str,
    status: &str,
    fixed: Option<&str>,
    src: &str,
) -> Value {
    json!({"cve": cve, "os": os, "minor": null, "distribution": null, "package": package,
           "repository": null, "arch": null, "stream": null, "status": status, "fixed_evr": fixed,
           "advisory": null, "source": src, "rationale": null})
}

pub const DISTRIBUTIONS: &[&str] = &["rhel", "rocky", "centos"];

/// Coverage entries for every OS major release and distribution, for the
/// RPM vendors of the fixture packages (`vendor_for`): the OS packages by
/// the Rocky vendor, the Nagios packages by the Fedora Project (EPEL).
pub fn coverage_for(sources: &[&str]) -> Vec<Value> {
    let (nag, os): (Vec<&str>, Vec<&str>) = nagiwrap::host::PACKAGES
        .iter()
        .partition(|p| p.starts_with("nagios"));
    let mut v = Vec::new();
    for o in ALL_OS {
        for d in DISTRIBUTIONS {
            v.push(
                json!({"os": o, "distribution": d, "vendor": vendor_for("httpd"),
                          "packages": os, "sources": sources}),
            );
            v.push(
                json!({"os": o, "distribution": d, "vendor": vendor_for("nagios"),
                          "packages": nag, "sources": sources}),
            );
        }
    }
    v
}

impl DbSpec {
    pub fn new(generated: &str, expires: &str) -> DbSpec {
        DbSpec {
            serial: 7,
            generated: generated.into(),
            not_before: generated.into(),
            expires: expires.into(),
            epoch: 1,
            sources: vec![source("test-src", "ok")],
            coverage: coverage_for(&["test-src"]),
            os_support: ALL_OS
                .iter()
                .map(|o| json!({"os": o, "distribution": null, "status": "supported", "eol_at": null, "note": null}))
                .collect(),
            vulns: vec![],
            records: vec![],
            rev: (1, vec![], 0),
            cert_valid: (shift(generated, -30), shift(generated, 90)),
        }
    }
    pub fn doc(&self) -> String {
        json!({
            "format": "nagiwrap-vulndb", "schema": 3, "serial": self.serial,
            "generated_at": self.generated, "not_before": self.not_before,
            "expires_at": self.expires, "signing_epoch": self.epoch,
            "sources": self.sources, "coverage": self.coverage,
            "os_support": self.os_support, "vulnerabilities": self.vulns,
            "records": self.records,
        })
        .to_string()
    }
    /// Signed bundle: DB by `signer(epoch)`, certificate and revocation
    /// list by `root()`.
    pub fn bundle(&self) -> String {
        let doc = self.doc();
        let k = signer(self.epoch);
        let cert = cert_json(self.epoch, &k, &self.cert_valid.0, &self.cert_valid.1);
        let rev = rev_json(self.rev.0, &self.rev.1, self.rev.2);
        let r = root();
        nagiwrap::dbsig::encode_bundle(
            (doc.as_bytes(), &k.sign(doc.as_bytes())),
            &[(cert.as_bytes(), &r.sign(cert.as_bytes()))],
            (rev.as_bytes(), &r.sign(rev.as_bytes())),
        )
    }
}

/// Convert the old-style fix list ({id, package, os, fixed_evr, source,
/// kev}) of the Phase 1a tests to records of status `fixed`.
pub fn spec_from_fixes(generated: &str, expires: &str, sources_ok: bool, fixes: &str) -> DbSpec {
    let mut s = DbSpec::new(generated, expires);
    if !sources_ok {
        s.sources = vec![source("test-src", "failed")];
    }
    let v: Value = serde_json::from_str(fixes).unwrap();
    for f in v.as_array().unwrap() {
        let src = f["source"].as_str().unwrap();
        if s.sources.iter().all(|x| x["name"] != src) {
            s.sources.push(source(src, "ok"));
        }
        s.records.push(record(
            f["id"].as_str().unwrap(),
            f["os"].as_str().unwrap(),
            f["package"].as_str().unwrap(),
            "fixed",
            f["fixed_evr"].as_str(),
            src,
        ));
        let id = f["id"].as_str().unwrap();
        if s.vulns.iter().all(|x| x["cve"] != id) {
            s.vulns.push(
                json!({"cve": id, "kev": f["kev"].as_bool().unwrap_or(false),
                                "urgency": "unknown", "summary": null}),
            );
        }
    }
    s
}

pub const DB_DIR: &str = "/var/lib/nagiwrap/db";

/// Install a signed bundle as the fixture host's DB.
/// The rollback state `db import` would store with `bundle` on an empty
/// DB area: verified with a test root when possible (import time = the
/// DB's generation time). A bundle no test root verifies gets a consistent
/// state naming it, so that loading it fails at verification, as before.
pub fn state_for(bundle: &str) -> nagiwrap::dbsig::TrustState {
    use nagiwrap::dbsig::{self, Accepted, Bundle, TrustState};
    let empty = TrustState::default();
    let parsed = Bundle::parse(bundle).ok();
    if let Some(b) = &parsed {
        for a in [anchors(true), anchors_with(&[&root2()]), anchors(false)] {
            if let Ok(v) = dbsig::verify(b, &a, &empty) {
                let at = v.doc.generated_at;
                return dbsig::next_state(&empty, &v, at).unwrap();
            }
        }
    }
    let data = parsed
        .as_ref()
        .map(|b| b.db.data.clone())
        .unwrap_or_else(|| bundle.as_bytes().to_vec());
    let (serial, epoch, at) = std::str::from_utf8(&data)
        .ok()
        .and_then(|t| nagiwrap::dbdoc::parse(t).ok())
        .map(|d| (d.serial, d.signing_epoch.max(1), d.generated_at))
        .unwrap_or((1, 1, t0()));
    let cur = Accepted {
        serial,
        sha256: dbsig::sha256(&data),
        epoch,
    };
    TrustState {
        accepted: vec![cur.clone()],
        max_epoch: epoch,
        revocation_seq: Some(0),
        revocation_sha256: Some([0; 32]),
        last_import_at: Some(at),
        current: Some(cur),
        ..TrustState::default()
    }
}

/// The store file `db import` leaves for `bundle` on an empty DB area.
pub fn store_for(bundle: &str) -> String {
    nagiwrap::dbsig::encode_store(&state_for(bundle), bundle)
}

/// Install a bundle as `db import` leaves it: `db.store` (bundle and
/// rollback state) in a root-owned directory.
pub fn install_bundle(h: &mut FixtureHost, bundle: &str) {
    h.dir(DB_DIR, 0o755, 0, 0).file(
        &format!("{}/{}", DB_DIR, nagiwrap::dbsig::STORE),
        &store_for(bundle),
    );
}

/// Install a synthetic signed DB under /var/lib/nagiwrap/db.
pub fn install_db(
    h: &mut FixtureHost,
    generated: &str,
    expires: &str,
    sources_ok: bool,
    fixes: &str,
) {
    let b = spec_from_fixes(generated, expires, sources_ok, fixes).bundle();
    install_bundle(h, &b);
}

/// One synthetic advisory: nagios on el9 fixed in `evr`.
pub fn fix_nagios(evr: &str) -> String {
    format!("[{{\"id\":\"TEST-0001\",\"package\":\"nagios\",\"os\":\"el9\",\"fixed_evr\":\"{}\",\"source\":\"test-src\",\"kev\":false}}]", evr)
}

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run_with(h: &FixtureHost, v: &TrustAnchors, args: &[&str]) -> Out {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut o = Vec::new();
    let mut e = Vec::new();
    let env = |_: &str| None;
    let code = nagiwrap::run(&args, h, v, &env, &mut o, &mut e);
    Out {
        code,
        stdout: String::from_utf8(o).unwrap(),
        stderr: String::from_utf8(e).unwrap(),
    }
}

pub fn run(h: &FixtureHost, args: &[&str]) -> Out {
    run_with(h, &TrustAnchors::embedded(), args)
}

pub fn json(h: &FixtureHost, v: &TrustAnchors, args: &[&str]) -> (i32, serde_json::Value) {
    let mut a = args.to_vec();
    a.push("--json");
    let o = run_with(h, v, &a);
    (o.code, serde_json::from_str(&o.stdout).expect("valid JSON"))
}

pub fn finding<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id)
        .unwrap_or_else(|| panic!("finding {} missing", id))
}

pub fn judgment(v: &serde_json::Value, id: &str) -> String {
    finding(v, id)["current"]["judgment"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The real filesystem (`RealHost`) with a fixed clock, for DB tests that
/// import into a real directory and then judge at a known time. Commands
/// are never run.
pub struct RealAt(pub i64);

impl Host for RealAt {
    // the real observation (no symlink followed, link target read),
    // without the strict privileged rules (the test runs unprivileged)
    fn observe_entry(
        &self,
        path: &str,
        max: u64,
    ) -> Result<Option<nagiwrap::safefs::Entry>, Unavail> {
        nagiwrap::safefs::observe_entry(path, max, false)
    }
    fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
        nagiwrap::host::RealHost.lstat(path)
    }
    fn read_text(&self, path: &str, max: u64) -> Result<String, Unavail> {
        nagiwrap::host::RealHost.read_text(path, max)
    }
    fn sha256_file(&self, path: &str, max: u64) -> Result<String, Unavail> {
        nagiwrap::host::RealHost.sha256_file(path, max)
    }
    fn read_text_diag(
        &self,
        path: &str,
        max: u64,
    ) -> Result<(String, nagiwrap::host::PathTrust), Unavail> {
        nagiwrap::host::RealHost.read_text_diag(path, max)
    }
    fn lstat_diag(&self, path: &str) -> Result<(Meta, nagiwrap::host::PathTrust), Unavail> {
        nagiwrap::host::RealHost.lstat_diag(path)
    }
    fn list_dir(&self, path: &str) -> Result<Vec<String>, Unavail> {
        nagiwrap::host::RealHost.list_dir(path)
    }
    fn read_db_store(&self, dir: &str) -> Result<nagiwrap::host::StoreFile, Unavail> {
        nagiwrap::host::RealHost.read_db_store(dir)
    }
    fn run(&self, _cmd: Cmd) -> Result<CmdOut, Unavail> {
        Err(Unavail::CommandNotFound)
    }
    fn check_passwords(&self, text: &str) -> nagiwrap::auth::Checks {
        nagiwrap::host::RealHost.check_passwords(text)
    }
    fn now(&self) -> i64 {
        self.0
    }
}

pub fn t0() -> i64 {
    nagiwrap::parse::parse_utc(T0).unwrap()
}

/// A fresh private directory under the target tmp dir (mode 0700).
pub fn tmpdir(name: &str) -> std::path::PathBuf {
    let base = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("nagiwrap-db-tests");
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(
        &base,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let d = base.join(format!("{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    d
}
