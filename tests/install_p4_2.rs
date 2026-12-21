//! Phase 4-2: the formal operations (`install`) against a simulated
//! system (`World`: files, accounts, systemd units, listeners, the TLS
//! store and the publication probe), with the real ledger in a temporary
//! directory. These are fixture results, not real-OS results: the real
//! system is exercised by the VM acceptance (design `07`, report `08`).
//!
//! Covered: the full cycle (P42-G04), refusals with nothing changed,
//! fault injection at every external change of apply, rollback and
//! uninstall (an error, an error after the change took effect, and a
//! process crash right after the change: P42-G01), recovery through the
//! ordinary operations, orphan detection over the whole layout (P42-G02)
//! and tampering.
//!
//! No child process is started here (the ledger lock rule of R1-NB05).

use nagiwrap::deploy::{self, Variant};
use nagiwrap::host::{Admin, Cmd, CmdOut, Host, Kind, Meta, PathTrust, StoreFile, Unavail};
use nagiwrap::install::{self, ApplyInputs, Env, Outcome};
use nagiwrap::ledger::{
    self, AssetPresence, AssetState, FailureKind, InstallState, LockState, Op, Phase,
    ReconcileStatus, Snapshot, Store,
};
use nagiwrap::sysops::Sys;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, Ordering};

// ------------------------------------------------------------------ world

#[derive(Clone, Debug, PartialEq, Eq)]
enum Obj {
    File(Vec<u8>),
    Dir,
    Link(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Node {
    obj: Obj,
    uid: u32,
    gid: u32,
    mode: u32,
    /// identity (0: made by the fixture or a third party)
    ino: u64,
    /// inode change time (Phase 4-2-R2: part of a link's identity; 0:
    /// not set)
    ctime: i64,
}

const FP: &str = "abababababababababababababababababababababababababababababababab";
const IP: &str = "192.0.2.10";
/// Synthetic stock Nagios Apache configuration for the coexistence fixture.
const EL9_COEXIST_NAGIOS: &str = "ScriptAlias /nagios/cgi-bin \"/usr/lib64/nagios/cgi-bin/\"\n<Directory \"/usr/lib64/nagios/cgi-bin/\">\n  AllowOverride None\n  Options ExecCGI\n  Require all granted\n</Directory>\nAlias /nagios \"/usr/share/nagios/html\"\n<Directory \"/usr/share/nagios/html\">\n  Options None\n  AllowOverride None\n  AuthName \"Nagios Core\"\n  AuthType Basic\n  AuthUserFile /etc/nagios/passwd\n  Require valid-user\n</Directory>\n";

#[derive(Clone, Debug, PartialEq, Eq)]
struct State {
    fs: BTreeMap<String, Node>,
    users: BTreeMap<String, (u32, u32)>,
    /// the comment (GECOS) of each user
    gecos: BTreeMap<String, String>,
    groups: BTreeMap<String, u32>,
    /// supplementary members of each group
    members: BTreeMap<String, Vec<String>>,
    active: BTreeSet<String>,
    /// systemd's view (load state, unit-file state), refreshed by
    /// daemon-reload only
    view: BTreeMap<String, (String, String)>,
    next_id: u32,
    next_ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// the change does not happen; the call fails
    Error,
    /// the change happens; the call still reports a failure
    AfterEffect,
    /// the change happens; the process dies right after (a crash)
    Crash,
    /// the process dies right before the change (Phase 4-2-R1)
    CrashBefore,
}

struct World {
    s: RefCell<State>,
    /// mutating calls so far (labels)
    ops: RefCell<Vec<String>>,
    fault: Cell<Option<(usize, Mode)>>,
    /// labels whose call fails (by prefix), independent of the counter
    fail_label: RefCell<Option<String>>,
    probe_ok: Cell<bool>,
    /// Phase 4-2-EL7-R1: the view helper serves status.cgi
    view_ok: Cell<bool>,
    /// Phase 4-2-EL7-R1: the command helper keeps restarting (a new
    /// MainPID each time it is asked)
    cmd_flapping: Cell<bool>,
    pid_calls: Cell<u32>,
    getent_ok: Cell<bool>,
    now: Cell<i64>,
    /// httpd was started by anybody (counts)
    httpd_starts: Cell<u32>,
    /// Phase 4-2-R1: an active httpd that holds no listener
    httpd_no_listen: Cell<bool>,
    /// Phase 4-2-R1: `httpd -t` passes
    httpd_conf_ok: Cell<bool>,
    /// Phase 4-2-R1: Apache answers the CGI without asking for credentials
    httpd_open: Cell<bool>,
    /// Phase 4-2-R1: the node put at a path right before the labelled call
    /// (a third party swapping the object between two calls)
    swap: RefCell<Option<(String, String, Node)>>,
    /// Phase 4-2-R1: the port Apache listens on (80 or 443)
    httpd_port: Cell<u16>,
    /// Phase 4-2-R1: another process also listens on 443
    extra_listener: Cell<bool>,
    /// Phase 4-2-R2: "unreadable" makes /etc/sssd unreadable (an I/O
    /// error); otherwise SSSD's configuration is read from the files
    sssd: RefCell<String>,
    /// Phase 4-2-R2 (R1-NB05): another socket unit is listed on 443
    foreign_socket: Cell<bool>,
    garbled_sockets: Cell<bool>,
    /// Phase 4-2-R2 (R1-NB06): settle waits asked for (no real sleep)
    pauses: Cell<u32>,
    /// Phase 4-2-R2 (R1-NB01): the address Apache listens at ("*")
    httpd_addr: RefCell<String>,
    /// Phase 4-2-R3: lock files somebody holds (a TLS reload, a view
    /// request)
    held: RefCell<BTreeSet<String>>,
    /// Phase 4-2-R3: what `systemctl show sssd.service` answers
    sssd_show: RefCell<String>,
    httpd_instances: RefCell<String>,
    /// Phase 4-3-R2: the binary that runs apply
    binary: RefCell<Vec<u8>>,
    /// Phase 4-3-R2: a process that still runs an earlier binary (its inode)
    stale_process: Cell<Option<u64>>,
    /// Phase 4-3-R2 (Rocky Linux 9 run 2): paths with an access ACL, and
    /// RPM files with a second hard link
    acl: RefCell<BTreeSet<String>>,
    links2: RefCell<BTreeSet<String>>,
    /// Phase 4-3-R2: what the RPM verifier prints (EL8 to EL10)
    rpm_pkg: RefCell<String>,
    /// Phase 4-3-R2: the web lost its view connections
    view_lost: Cell<bool>,
    /// Phase 4-4-A (P43R2-B01): the command helper ended and systemd
    /// started it again this many microseconds after the web started (its
    /// new process holds none of the web's connections)
    cmd_restarted: Cell<Option<u64>>,
    /// Phase 4-4-A: the view instance is active but holds no connection
    view_unheld: Cell<bool>,
    /// Phase 4-4-A: the helpers holding the connections are stopped (SIGSTOP)
    helper_halted: Cell<bool>,
    /// Phase 4-4-A: `/proc` cannot be read for the connections
    holders_fail: Cell<bool>,
    /// Phase 4-4-A (P43R2-N01): a Nagiwrap process whose executable cannot
    /// be read; the stale process runs a deleted file
    procs_unreadable: Cell<bool>,
    stale_deleted: Cell<bool>,
    /// Phase 4-4-A: `systemctl show` of the helpers fails
    starts_show_fail: Cell<bool>,
    /// Phase 1 coexistence fixture: Apache listens on 80 and 443, the web
    /// socket uses the selected ports, and the reload/placeholder behavior
    /// is active.
    coexist: Cell<bool>,
    httpd_reload_ok: Cell<bool>,
    reloads: Cell<u32>,
    httpd_pid_after_reload: Cell<Option<u32>>,
    rpm_ql: RefCell<String>,
    rpm_verify: RefCell<String>,
}

/// Phase 4-2-R3: the identity the fixture's TLS stage gives what it makes
/// (standing for the store's own record: `web::tls` is exercised on real
/// files by `web_tls_p3_2`); anything else in the store is not shown to
/// be the store's.
const STORE_MADE: u64 = u64::MAX - 7;

fn store_made(mut n: Node) -> Node {
    n.ino = STORE_MADE;
    n
}

fn dir(mode: u32) -> Node {
    Node {
        obj: Obj::Dir,
        uid: 0,
        gid: 0,
        mode,
        ino: 0,
        ctime: 0,
    }
}

fn file(bytes: &[u8]) -> Node {
    Node {
        obj: Obj::File(bytes.to_vec()),
        uid: 0,
        gid: 0,
        mode: 0o644,
        ino: 0,
        ctime: 0,
    }
}

fn hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(b))
}

impl World {
    /// An EL9 host: Apache active and enabled, Nagios installed, the
    /// wants directories present, none of the Nagiwrap layout.
    fn el9() -> World {
        let mut fs = BTreeMap::new();
        for d in [
            "/",
            "/etc",
            "/etc/nagios",
            "/etc/systemd",
            "/etc/systemd/system",
            "/etc/systemd/system/sockets.target.wants",
            "/etc/systemd/system/multi-user.target.wants",
            "/usr",
            "/usr/local",
            "/usr/local/libexec",
            "/var",
            "/var/lib",
            "/var/lib/nagiwrap",
            "/run",
        ] {
            fs.insert(d.to_string(), dir(0o755));
        }
        fs.insert("/etc/nagios/nagios.cfg".into(), file(b"cfg_file=x\n"));
        fs.insert(
            "/etc/nagios/cgi.cfg".into(),
            file(b"use_authentication=1\n"),
        );
        fs.insert(
            "/etc/os-release".into(),
            file(b"NAME=\"Rocky Linux\"\nVERSION_ID=\"9.4\"\n"),
        );
        fs.insert(
            "/etc/nsswitch.conf".into(),
            file(b"passwd: files systemd\ngroup: files systemd\n"),
        );
        fs.insert(
            "/etc/systemd/system/multi-user.target.wants/nagios.service".into(),
            Node {
                obj: Obj::Link("/usr/lib/systemd/system/nagios.service".into()),
                uid: 0,
                gid: 0,
                mode: 0o777,
                ino: 0,
                ctime: 0,
            },
        );
        let mut groups = BTreeMap::new();
        groups.insert("nagios".to_string(), 993);
        let mut s = State {
            fs,
            users: BTreeMap::new(),
            gecos: BTreeMap::new(),
            groups,
            members: BTreeMap::new(),
            active: ["httpd.service".to_string(), "nagios.service".to_string()]
                .into_iter()
                .collect(),
            view: BTreeMap::new(),
            next_id: 980,
            next_ino: 1000,
        };
        refresh(&mut s);
        World {
            s: RefCell::new(s),
            ops: RefCell::new(Vec::new()),
            fault: Cell::new(None),
            fail_label: RefCell::new(None),
            probe_ok: Cell::new(true),
            view_ok: Cell::new(true),
            cmd_flapping: Cell::new(false),
            pid_calls: Cell::new(0),
            getent_ok: Cell::new(true),
            now: Cell::new(1_800_000_000),
            httpd_starts: Cell::new(0),
            httpd_no_listen: Cell::new(false),
            httpd_conf_ok: Cell::new(true),
            httpd_open: Cell::new(false),
            swap: RefCell::new(None),
            httpd_port: Cell::new(80),
            extra_listener: Cell::new(false),
            sssd: RefCell::new(String::new()),
            foreign_socket: Cell::new(false),
            garbled_sockets: Cell::new(false),
            pauses: Cell::new(0),
            httpd_addr: RefCell::new("*".into()),
            held: RefCell::new(BTreeSet::new()),
            sssd_show: RefCell::new("LoadState=loaded\nActiveState=inactive\nExecStart=\n".into()),
            httpd_instances: RefCell::new(String::new()),
            binary: RefCell::new(b"\x7fELF nagiwrap test binary".to_vec()),
            stale_process: Cell::new(None),
            acl: RefCell::new(BTreeSet::new()),
            links2: RefCell::new(BTreeSet::new()),
            rpm_pkg: RefCell::new(String::new()),
            view_lost: Cell::new(false),
            cmd_restarted: Cell::new(None),
            view_unheld: Cell::new(false),
            helper_halted: Cell::new(false),
            holders_fail: Cell::new(false),
            procs_unreadable: Cell::new(false),
            stale_deleted: Cell::new(false),
            starts_show_fail: Cell::new(false),
            coexist: Cell::new(false),
            httpd_reload_ok: Cell::new(true),
            reloads: Cell::new(0),
            httpd_pid_after_reload: Cell::new(None),
            rpm_ql: RefCell::new(String::new()),
            rpm_verify: RefCell::new(String::new()),
        }
    }

    fn httpd_pid(&self) -> u32 {
        if self.reloads.get() > 0 {
            self.httpd_pid_after_reload.get().unwrap_or(1234)
        } else {
            1234
        }
    }

    /// The dedicated fixture plus a synthetic Apache application, the stock
    /// Nagios configuration and its signed RPM metadata.
    fn coexist_ready() -> World {
        let w = World::el9();
        let stock = EL9_COEXIST_NAGIOS;
        let mut s = w.s.borrow_mut();
        for d in ["/etc/httpd", "/etc/httpd/conf.d", "/var/www/app"] {
            s.fs.entry(d.to_string()).or_insert(dir(0o755));
        }
        s.fs.insert(
            "/etc/httpd/conf/httpd.conf".into(),
            file(b"ServerRoot \"/etc/httpd\"\nListen 80\nIncludeOptional conf.d/*.conf\n"),
        );
        s.fs.insert(
            "/etc/httpd/conf.d/nagios.conf".into(),
            file(stock.as_bytes()),
        );
        s.fs.insert(
            "/etc/httpd/conf.d/app.conf".into(),
            file(b"<VirtualHost *:80>\n  DocumentRoot \"/var/www/app\"\n</VirtualHost>\n"),
        );
        s.fs.insert(
            "/var/www/app/index.php".into(),
            file(b"<?php echo 'synthetic';\n"),
        );
        s.fs.insert(
            "/etc/httpd/conf.d/nagios.conf".into(),
            file(stock.as_bytes()),
        );
        drop(s);
        w.coexist.set(true);
        w.rpm_ql
            .replace("/etc/httpd/conf/httpd.conf\n/etc/httpd/conf.d/nagios.conf\n".into());
        w.rpm_verify
            .replace("package nagiwrap-end-of-list-sentinel is not installed\n".into());
        let digest = hex(stock.as_bytes());
        w.rpm_pkg.replace(format!(
            "C\t1\nV\t0\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: OK\nS\tRSA/SHA256, Mon Jan  1 00:00:00 2024, Key ID 8a3872bf350d275d\nN\tnagios\t(none)\t4.5.9\t1.el9\tx86_64\t8\nF\t{digest}\t100644\troot\troot\t17\t/etc/httpd/conf.d/nagios.conf\nE\nZ\n"
        ));
        w
    }

    fn state(&self) -> State {
        self.s.borrow().clone()
    }

    /// Count a mutating call; apply the injected fault.
    fn gate(
        &self,
        label: String,
        change: impl FnOnce(&mut State) -> Result<(), String>,
    ) -> Result<(), String> {
        let n = {
            let mut ops = self.ops.borrow_mut();
            ops.push(label.clone());
            ops.len() - 1
        };
        let swap = self.swap.borrow().clone();
        if let Some((l, path, node)) = swap {
            if label == l {
                self.s.borrow_mut().fs.insert(path, node);
            }
        }
        if let Some(p) = self.fail_label.borrow().as_ref() {
            if label.starts_with(p.as_str()) {
                return Err(format!("injected failure: {label}"));
            }
        }
        match self.fault.get() {
            Some((k, m)) if k == n => match m {
                Mode::Error => Err(format!("injected failure: {label}")),
                Mode::AfterEffect => {
                    let _ = change(&mut self.s.borrow_mut());
                    Err(format!("injected failure after the change: {label}"))
                }
                Mode::Crash => {
                    let _ = change(&mut self.s.borrow_mut());
                    panic!("injected crash after {label}");
                }
                Mode::CrashBefore => panic!("injected crash before {label}"),
            },
            _ => change(&mut self.s.borrow_mut()),
        }
    }

    fn masked(&self, unit: &str) -> bool {
        matches!(
            self.s.borrow().fs.get(&format!("/etc/systemd/system/{unit}")),
            Some(Node { obj: Obj::Link(t), .. }) if t == "/dev/null"
        )
    }
}

fn web_ports_in(s: &State) -> Vec<u16> {
    if let Some(Node {
        obj: Obj::File(b), ..
    }) = s.fs.get(deploy::WEB_CONF)
    {
        let t = String::from_utf8_lossy(b);
        let get = |k: &str| -> Option<u16> {
            t.lines()
                .find_map(|l| l.trim().strip_prefix(k))
                .and_then(|v| v.trim().parse::<u16>().ok())
        };
        let https = get("https_port =");
        let http = get("http_port =");
        let redirect = t.lines().any(|l| l.trim() == "http_redirect = true");
        let mut v = Vec::new();
        if let Some(p) = https {
            v.push(p);
        }
        if redirect {
            if let Some(p) = http {
                v.push(p);
            }
        }
        if !v.is_empty() {
            return v;
        }
    }
    vec![443, 80]
}

fn parent(p: &str) -> String {
    match p.rsplit_once('/') {
        Some(("", _)) => "/".into(),
        Some((d, _)) => d.into(),
        None => "/".into(),
    }
}

fn children(s: &State, d: &str) -> Vec<String> {
    let pre = if d == "/" {
        "/".to_string()
    } else {
        format!("{d}/")
    };
    s.fs.keys()
        .filter(|k| k.starts_with(&pre) && k.len() > pre.len() && !k[pre.len()..].contains('/'))
        .cloned()
        .collect()
}

/// systemd's view after a daemon-reload.
fn refresh(s: &mut State) {
    let mut v = BTreeMap::new();
    for id in nagiwrap::host::PUBLICATION_UNITS
        .iter()
        .chain(["nagios.service"].iter())
    {
        let path = format!("/etc/systemd/system/{id}");
        let entry = match s.fs.get(&path).map(|n| &n.obj) {
            Some(Obj::Link(t)) if t == "/dev/null" => ("masked".into(), "masked".into()),
            Some(Obj::File(_)) => {
                let enabled = s.fs.iter().any(|(k, n)| {
                    k.contains(".target.wants/") && matches!(&n.obj, Obj::Link(t) if *t == path)
                });
                let ufs = if *id == "nagiwrap-tls-stage.service" {
                    "static"
                } else if enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                ("loaded".into(), ufs.into())
            }
            _ => match *id {
                "httpd.service" | "nagios.service" => ("loaded".into(), "enabled".into()),
                "httpd.socket" => ("loaded".into(), "disabled".into()),
                _ => ("not-found".into(), String::new()),
            },
        };
        v.insert(id.to_string(), entry);
    }
    s.view = v;
}

fn snap_of(path: &str, n: &Node) -> Snapshot {
    let (kind, sha, link) = match &n.obj {
        Obj::File(b) => ("file", Some(hex(b)), None),
        Obj::Dir => ("directory", None, None),
        Obj::Link(t) => ("symlink", None, Some(t.clone())),
    };
    Snapshot {
        path: path.into(),
        exists: true,
        kind: Some(kind.into()),
        uid: Some(n.uid),
        gid: Some(n.gid),
        mode: Some(n.mode),
        sha256: sha,
        link_target: link,
    }
}

impl Host for World {
    fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
        let s = self.s.borrow();
        // the real host's privileged path rule: every directory above the
        // object must be root's (EL9's /etc/sssd belongs to sssd)
        let mut up = path;
        while let Some((parent, _)) = up.rsplit_once('/') {
            if let Some(d) = s.fs.get(parent) {
                // Phase 4-2-R3: nor writable by group or others
                if d.uid != 0 || d.mode & 0o022 != 0 {
                    return Err(Unavail::Untrusted);
                }
            }
            up = parent;
        }
        let n = s.fs.get(path).ok_or(Unavail::NotFound)?;
        Ok(Meta {
            kind: match n.obj {
                Obj::File(_) => Kind::File,
                Obj::Dir => Kind::Dir,
                Obj::Link(_) => Kind::Symlink,
            },
            mode: n.mode,
            uid: n.uid,
            gid: n.gid,
            size: match &n.obj {
                Obj::File(b) => b.len() as u64,
                _ => 0,
            },
        })
    }
    fn read_text(&self, path: &str, _max: u64) -> Result<String, Unavail> {
        match self.s.borrow().fs.get(path).map(|n| &n.obj) {
            Some(Obj::File(b)) => {
                String::from_utf8(b.clone()).map_err(|_| Unavail::Parse("utf-8".into()))
            }
            Some(_) => Err(Unavail::NotRegular),
            None => Err(Unavail::NotFound),
        }
    }
    fn read_text_diag(&self, p: &str, m: u64) -> Result<(String, PathTrust), Unavail> {
        // The fixture's lstat already applies the strict directory rule;
        // root-owned, non-writable files in those directories are verified.
        let t = self.read_text(p, m)?;
        Ok((t, PathTrust::Verified))
    }
    fn lstat_diag(&self, p: &str) -> Result<(Meta, PathTrust), Unavail> {
        match self.lstat(p) {
            Ok(m) => Ok((m, PathTrust::Verified)),
            Err(Unavail::Untrusted) => {
                // Real lstat_diag still returns the file's metadata with an
                // Unverified path trust when a directory on the path is
                // group-writable (the fixture's plain lstat is stricter).
                let s = self.s.borrow();
                let n = s.fs.get(p).ok_or(Unavail::NotFound)?;
                Ok((
                    Meta {
                        kind: match n.obj {
                            Obj::File(_) => Kind::File,
                            Obj::Dir => Kind::Dir,
                            Obj::Link(_) => Kind::Symlink,
                        },
                        mode: n.mode,
                        uid: n.uid,
                        gid: n.gid,
                        size: match &n.obj {
                            Obj::File(b) => b.len() as u64,
                            _ => 0,
                        },
                    },
                    PathTrust::Unverified,
                ))
            }
            Err(e) => Err(e),
        }
    }
    fn list_dir(&self, p: &str) -> Result<Vec<String>, Unavail> {
        // Phase 4-2-R3: the entries' names (the view directory's check)
        let s = self.s.borrow();
        match s.fs.get(p).map(|n| &n.obj) {
            None => Err(Unavail::NotFound),
            Some(Obj::Dir) => Ok(children(&s, p)
                .iter()
                .map(|c| c.rsplit('/').next().unwrap().to_string())
                .collect()),
            Some(_) => Err(Unavail::Untrusted),
        }
    }
    fn sssd_configured(&self) -> Result<bool, Unavail> {
        // like `safefs::sssd_configured`: /etc/sssd may be the sssd
        // account's (EL8 to EL10), but not writable by group or others
        if *self.sssd.borrow() == "unreadable" {
            return Err(Unavail::Io("permission denied".into()));
        }
        let s = self.s.borrow();
        let Some(d) = s.fs.get("/etc/sssd") else {
            return Ok(false);
        };
        if d.obj != Obj::Dir || d.mode & 0o022 != 0 {
            return Err(Unavail::Untrusted);
        }
        if s.fs.contains_key("/etc/sssd/sssd.conf") {
            return Ok(true);
        }
        Ok(match s.fs.get("/etc/sssd/conf.d") {
            None => false,
            Some(n) if n.obj == Obj::Dir => !children(&s, "/etc/sssd/conf.d").is_empty(),
            Some(_) => true,
        })
    }
    fn read_db_store(&self, _d: &str) -> Result<StoreFile, Unavail> {
        Err(Unavail::NotApplicable)
    }
    fn check_passwords(&self, _t: &str) -> nagiwrap::auth::Checks {
        Vec::new()
    }
    fn now(&self) -> i64 {
        self.now.get()
    }
    fn observe_entry(
        &self,
        path: &str,
        _max: u64,
    ) -> Result<Option<nagiwrap::safefs::Entry>, Unavail> {
        let m = match self.lstat(path) {
            Ok(m) => m,
            Err(Unavail::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let s = self.s.borrow();
        let n = &s.fs[path];
        let (sha256, link_target) = match &n.obj {
            Obj::File(b) => (Some(hex(b)), None),
            Obj::Link(t) => (None, Some(t.clone())),
            Obj::Dir => (None, None),
        };
        Ok(Some(nagiwrap::safefs::Entry {
            meta: m,
            dev: 1,
            ino: n.ino,
            nlink: 1,
            sha256,
            link_target,
            ctime_ns: n.ctime,
        }))
    }
    fn ipc_holders(
        &self,
        path: &str,
        client: u32,
    ) -> Result<Vec<nagiwrap::procipc::IpcHolder>, Unavail> {
        assert_eq!(
            client, 4242,
            "the connections are read in the web's own namespace"
        );
        use nagiwrap::procipc::IpcHolder;
        if self.holders_fail.get() {
            return Err(Unavail::Io(
                "/proc/net/unix cannot be read: permission denied".into(),
            ));
        }
        let s = self.s.borrow();
        let mut v = Vec::new();
        let halted = self.helper_halted.get();
        if path == nagiwrap::install::CMD_SOCK
            && s.active.contains("nagiwrap-cmd.service")
            && self.cmd_restarted.get().is_none()
        {
            v.push(IpcHolder {
                pid: 4444,
                unit: "nagiwrap-cmd.service".into(),
                held: 2,
                halted,
            });
        }
        if path == nagiwrap::install::VIEW_SOCK
            && s.active.contains("nagiwrap-web.service")
            && !self.view_lost.get()
            && !self.view_unheld.get()
        {
            v.push(IpcHolder {
                pid: 5555,
                unit: "nagiwrap-view@0-4242-993.service".into(),
                held: 1,
                halted,
            });
        }
        Ok(v)
    }
    fn access_acl(&self, path: &str) -> Result<bool, Unavail> {
        Ok(self.acl.borrow().contains(path))
    }
    fn source_entry(&self, path: &str) -> Result<Option<nagiwrap::safefs::Entry>, Unavail> {
        // the view's rule: no trust rule on the directories above
        let nlink = if self.links2.borrow().contains(path) {
            2
        } else {
            1
        };
        let s = self.s.borrow();
        let Some(n) = s.fs.get(path) else {
            return Ok(None);
        };
        let (kind, sha256) = match &n.obj {
            Obj::File(b) => (Kind::File, Some(hex(b))),
            Obj::Dir => (Kind::Dir, None),
            Obj::Link(_) => return Err(Unavail::Symlink),
        };
        Ok(Some(nagiwrap::safefs::Entry {
            meta: Meta {
                kind,
                mode: n.mode,
                uid: n.uid,
                gid: n.gid,
                size: 0,
            },
            dev: 1,
            ino: n.ino,
            nlink,
            sha256,
            link_target: None,
            ctime_ns: 0,
        }))
    }
    fn run(&self, cmd: Cmd) -> Result<CmdOut, Unavail> {
        let s = self.s.borrow();
        let out = |t: String| {
            Ok(CmdOut {
                code: Some(0),
                stdout: t,
            })
        };
        match cmd {
            Cmd::GetentPasswd | Cmd::GetentGroup if !self.getent_ok.get() => {
                Err(Unavail::CommandNotFound)
            }
            Cmd::GetentPasswd => {
                let mut t = String::new();
                for n in nagiwrap::host::ACCOUNT_NAMES {
                    if let Some((u, g)) = s.users.get(*n) {
                        let c = s.gecos.get(*n).cloned().unwrap_or_default();
                        t += &format!("{n}:x:{u}:{g}:{c}:/:/sbin/nologin\n");
                    }
                }
                let all = nagiwrap::host::ACCOUNT_NAMES
                    .iter()
                    .all(|n| s.users.contains_key(*n));
                Ok(CmdOut {
                    code: Some(if all { 0 } else { 2 }),
                    stdout: t,
                })
            }
            Cmd::GetentGroup => {
                let mut t = String::new();
                for n in nagiwrap::host::ACCOUNT_NAMES {
                    if let Some(g) = s.groups.get(*n) {
                        let m = s.members.get(*n).cloned().unwrap_or_default().join(",");
                        t += &format!("{n}:x:{g}:{m}\n");
                    }
                }
                let all = nagiwrap::host::ACCOUNT_NAMES
                    .iter()
                    .all(|n| s.groups.contains_key(*n));
                Ok(CmdOut {
                    code: Some(if all { 0 } else { 2 }),
                    stdout: t,
                })
            }
            Cmd::FormalUnitsShow => {
                let mut t = String::new();
                for id in nagiwrap::host::PUBLICATION_UNITS {
                    let (l, uf) = s.view[*id].clone();
                    let a = if s.active.contains(*id) {
                        "active"
                    } else {
                        "inactive"
                    };
                    t += &format!(
                        "Id={id}\nLoadState={l}\nActiveState={a}\nSubState=x\nUnitFileState={uf}\n\n"
                    );
                }
                out(t)
            }
            Cmd::ServicePidsShow => {
                // systemd prints MainPID before Id (the real order)
                let mut t = String::new();
                for id in nagiwrap::host::PUBLICATION_SERVICES {
                    let pid = match (*id, s.active.contains(*id)) {
                        ("httpd.service", true) => self.httpd_pid(),
                        ("nagiwrap-web.service", true) => 4242,
                        ("nagiwrap-auth.service", true) => 4343,
                        ("nagiwrap-cmd.service", true) if self.cmd_flapping.get() => {
                            5000 + self.pid_calls.get()
                        }
                        ("nagiwrap-cmd.service", true) => 4444,
                        _ => 0,
                    };
                    t += &format!("MainPID={pid}\nId={id}\n\n");
                }
                self.pid_calls.set(self.pid_calls.get() + 1);
                out(t)
            }
            Cmd::SsListen => {
                let mut t = "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"
                    .to_string();
                if s.active.contains("httpd.service") && !self.httpd_no_listen.get() {
                    let ports: Vec<u16> = if self.coexist.get() {
                        vec![80, 443]
                    } else {
                        vec![self.httpd_port.get()]
                    };
                    for p in ports {
                        t += &format!(
                            "LISTEN 0 511 {}:{} *:* users:((\"httpd\",pid={},fd=4))\n",
                            self.httpd_addr.borrow(),
                            p,
                            self.httpd_pid()
                        );
                    }
                }
                if self.extra_listener.get() {
                    t += "LISTEN 0 128 0.0.0.0:443 0.0.0.0:* users:((\"stunnel\",pid=777,fd=3))\n";
                }
                if s.active.contains("nagiwrap-web.socket") {
                    for p in web_ports_in(&s) {
                        t +=
                            &format!("LISTEN 0 4096 *:{p} *:* users:((\"systemd\",pid=1,fd=40))\n");
                    }
                }
                out(t)
            }
            Cmd::ListSockets => {
                // the real format: address, unit, activated units; a
                // netlink address has a space in it; a socket activating
                // several units lists the others on continuation lines
                // (EL9, the view's per-connection instances); an AF_UNIX
                // address may end in `.socket` (EL10)
                let mut t = String::from(
                    "/run/dbus/system_bus_socket   dbus.socket   dbus.service\nkobject-uevent 1   systemd-udevd-kernel.socket   systemd-udevd.service\n/run/nagiwrap/view.sock   nagiwrap-view.socket   nagiwrap-view@1-1-992.service\n                                 nagiwrap-view@0-1-992.service\n/run/systemd/coredump   systemd-coredump.socket   -\n/run/lvm/lvmpolld.socket   lvm2-lvmpolld.socket   lvm2-lvmpolld.service\nvsock::22   sshd-vsock.socket   -\n[::]:9090   cockpit.socket   cockpit.service\n",
                );
                if s.active.contains("nagiwrap-web.socket") {
                    for p in web_ports_in(&s) {
                        t += &format!("[::]:{p} nagiwrap-web.socket nagiwrap-web.service\n");
                    }
                }
                if self.foreign_socket.get() {
                    t += "[::]:443 other-web.socket other-web.service\n";
                }
                if self.garbled_sockets.get() {
                    t += "[::]:443 something-unexpected\n";
                }
                out(t)
            }
            Cmd::SssdShow => out(self.sssd_show.borrow().clone()),
            Cmd::ApacheInstancesList => out(self.httpd_instances.borrow().clone()),
            // systemd 252's search path (Rocky Linux 9), generators included
            Cmd::UnitPathShow => out("UnitPath=/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early /etc/systemd/system /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system /usr/lib/systemd/system /run/systemd/generator.late\n".into()),
            Cmd::RpmEl9Package => out(self.rpm_pkg.borrow().clone()),
            Cmd::RpmQueryList => out(self.rpm_ql.borrow().clone()),
            Cmd::RpmVerify => out(self.rpm_verify.borrow().clone()),
            // Phase 4-3-R2 (P43R1-N02): the web's connections
            Cmd::HelperStartsShow if self.starts_show_fail.get() => Err(Unavail::CommandFailed(1)),
            Cmd::HelperStartsShow => {
                let mut t = String::new();
                for (id, pid) in [
                    ("nagiwrap-web.service", 4242),
                    ("nagiwrap-auth.service", 4343),
                    ("nagiwrap-cmd.service", 4444),
                ] {
                    let on = s.active.contains(id);
                    let start = if id == "nagiwrap-cmd.service" {
                        self.cmd_restarted.get().unwrap_or(1_000_000)
                    } else {
                        0
                    };
                    t += &format!(
                        "Id={id}\nActiveState={}\nMainPID={}\nExecMainStartTimestampMonotonic={start}\n\n",
                        if on { "active" } else { "inactive" },
                        if on { pid } else { 0 }
                    );
                }
                out(t)
            }
            Cmd::ViewInstancesList => out(
                if s.active.contains("nagiwrap-web.service") && !self.view_lost.get() {
                    "nagiwrap-view@0-4242-993.service loaded active running Nagiwrap CGI view\n".into()
                } else {
                    String::new()
                },
            ),
            Cmd::HttpdCoexistState => {
                let active = s.active.contains("httpd.service");
                out(format!(
                    "Id=httpd.service\nLoadState=loaded\nActiveState={}\nSubState=running\nUnitFileState=enabled\nMainPID={}\nCanReload={}\n",
                    if active { "active" } else { "inactive" },
                    if active { self.httpd_pid() } else { 0 },
                    if self.httpd_reload_ok.get() { "yes" } else { "no" }
                ))
            }
            _ => Err(Unavail::CommandNotFound),
        }
    }
}

/// What the fixture's store can account for: its record, the generation
/// it made, and the lock files (the ledger's).
fn tls_inventory(s: &State, path: &str) -> Result<(), String> {
    for c in children(s, path) {
        let name = c.rsplit('/').next().unwrap();
        let lock = ["lock", "reload-lock"].contains(&name);
        if !lock && s.fs[&c].ino != STORE_MADE {
            return Err(format!(
                "{name}: not shown by the store's record; left in place"
            ));
        }
        if !lock && children(s, &c).iter().any(|g| s.fs[g].ino != STORE_MADE) {
            return Err(format!("{name}: holds what the store did not make"));
        }
    }
    Ok(())
}

fn mk(s: &mut State, path: &str, n: Node) -> Result<(), String> {
    if s.fs.contains_key(path) {
        return Err(format!("{path}: exists"));
    }
    if !matches!(s.fs.get(&parent(path)).map(|n| &n.obj), Some(Obj::Dir)) {
        return Err(format!("{path}: no parent directory"));
    }
    s.fs.insert(path.into(), n);
    Ok(())
}

fn rmpath(s: &mut State, path: &str) -> Result<(), String> {
    if !children(s, path).is_empty() {
        return Err(format!("{path}: not empty"));
    }
    s.fs.remove(path);
    Ok(())
}

impl Sys for World {
    fn set_conf_mode(
        &self,
        path: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        expect: Option<(u64, u64)>,
        record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        let ino = {
            let s = self.s.borrow();
            match s.fs.get(path) {
                Some(n)
                    if n.obj == Obj::Dir
                        && n.uid == uid
                        && n.gid == gid
                        && n.mode == from
                        && expect.is_none_or(|x| x == (1, n.ino)) =>
                {
                    n.ino
                }
                _ => return Err(format!("{path} is not as Nagiwrap recorded it")),
            }
        };
        record(1, ino)?;
        self.gate(format!("chmod {path}"), |s| match s.fs.get_mut(path) {
            Some(n) if n.ino == ino => {
                n.mode = to;
                Ok(())
            }
            _ => Err(format!("{path}: changed")),
        })
    }
    fn pause(&self, _d: std::time::Duration) {
        // the fixture world settles at once (R1-NB06)
        self.pauses.set(self.pauses.get() + 1);
    }
    fn new_dir(&self, path: &str) -> Result<(u64, u64), String> {
        let id = Cell::new(0);
        self.gate(format!("mkdir {path}"), |s| {
            s.next_ino += 1;
            id.set(s.next_ino);
            let ino = s.next_ino;
            mk(
                s,
                path,
                Node {
                    obj: Obj::Dir,
                    uid: 0,
                    gid: 0,
                    mode: 0o700,
                    ino,
                    ctime: 0,
                },
            )
        })?;
        Ok((1, id.get()))
    }
    fn finish_dir(&self, path: &str, id: (u64, u64), gid: u32, mode: u32) -> Result<(), String> {
        self.gate(format!("prepdir {path}"), |s| match s.fs.get_mut(path) {
            Some(n) if n.obj == Obj::Dir && n.ino == id.1 && n.mode == 0o700 => {
                n.gid = gid;
                n.mode = mode;
                Ok(())
            }
            _ => Err(format!("{path}: not the directory just created")),
        })
    }
    fn new_file(&self, path: &str) -> Result<(u64, u64), String> {
        let id = Cell::new(0);
        self.gate(format!("create {path}"), |s| {
            s.next_ino += 1;
            id.set(s.next_ino);
            let ino = s.next_ino;
            mk(
                s,
                path,
                Node {
                    obj: Obj::File(Vec::new()),
                    uid: 0,
                    gid: 0,
                    mode: 0o600,
                    ino,
                    ctime: 0,
                },
            )
        })?;
        Ok((1, id.get()))
    }
    fn finish_file(
        &self,
        path: &str,
        id: (u64, u64),
        bytes: &[u8],
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<(), String> {
        self.gate(format!("write {path}"), |s| match s.fs.get_mut(path) {
            Some(n)
                if n.obj == Obj::File(Vec::new())
                    && n.ino == id.1
                    && n.mode == 0o600
                    && n.uid == 0 =>
            {
                n.obj = Obj::File(bytes.to_vec());
                n.uid = uid;
                n.gid = gid;
                n.mode = mode;
                Ok(())
            }
            _ => Err(format!("{path}: not the file just created")),
        })
    }
    fn new_link(&self, path: &str, target: &str) -> Result<(u64, u64, i64), String> {
        let id = Cell::new(0);
        self.gate(format!("symlink {path}"), |s| {
            s.next_ino += 1;
            id.set(s.next_ino);
            let ino = s.next_ino;
            mk(
                s,
                path,
                Node {
                    obj: Obj::Link(target.into()),
                    uid: 0,
                    gid: 0,
                    mode: 0o777,
                    ino,
                    ctime: ino as i64 * 1_000,
                },
            )
        })?;
        Ok((1, id.get(), id.get() as i64 * 1_000))
    }
    fn remove_link(&self, path: &str, target: &str, id: (u64, u64, i64)) -> Result<(), String> {
        self.gate(format!("unlink {path}"), |s| match s.fs.get(path) {
            None => Ok(()),
            Some(n) => {
                if n.obj != Obj::Link(target.into())
                    || n.uid != 0
                    || n.ino != id.1
                    || n.ctime != id.2
                {
                    return Err(format!("{path}: not the link Nagiwrap made"));
                }
                rmpath(s, path)
            }
        })
    }
    fn remove(&self, expected: &Snapshot, id: Option<(u64, u64)>) -> Result<(), String> {
        let path = expected.path.clone();
        self.gate(format!("remove {path}"), |s| match s.fs.get(&path) {
            None => Ok(()),
            Some(n) => {
                if snap_of(&path, n) != *expected || id.is_some_and(|i| i.1 != n.ino) {
                    return Err(format!("{path}: not as recorded"));
                }
                rmpath(s, &path)
            }
        })
    }
    fn clear_tls_store(&self, path: &str) -> Result<(), String> {
        self.gate(format!("cleartls {path}"), |s| {
            // like `web::tls::clear_store`: every entry is accounted for
            // first; the lock files are the ledger's
            tls_inventory(s, path)?;
            for c in children(s, path) {
                if s.fs[&c].ino != STORE_MADE {
                    continue;
                }
                for g in children(s, &c) {
                    s.fs.remove(&g);
                }
                s.fs.remove(&c);
            }
            Ok(())
        })
    }
    fn check_tls_store(&self, path: &str) -> Result<(), String> {
        tls_inventory(&self.s.borrow(), path)
    }
    fn lock_in_use(&self, path: &str) -> Result<bool, String> {
        Ok(self.held.borrow().contains(path))
    }
    fn admin(&self, a: &Admin) -> Result<CmdOut, String> {
        // a check that changes nothing: not a counted call
        if *a == Admin::HttpdConfigTest {
            return Ok(CmdOut {
                code: Some(if self.httpd_conf_ok.get() { 0 } else { 1 }),
                stdout: String::new(),
            });
        }
        let label = format!("admin {a:?}");
        let mut code = 0;
        let r = self.gate(label, |s| {
            match a {
                Admin::GroupAdd(n) => {
                    if s.groups.contains_key(*n) {
                        code = 9;
                    } else {
                        s.next_id += 1;
                        let g = s.next_id;
                        s.groups.insert(n.to_string(), g);
                    }
                }
                Admin::UserAdd { name, token, .. } => {
                    // -U: the user and its private group, or nothing
                    if s.groups.contains_key(*name) || s.users.contains_key(*name) {
                        code = 9;
                    } else {
                        s.next_id += 1;
                        let id = s.next_id;
                        s.groups.insert(name.to_string(), id);
                        s.users.insert(name.to_string(), (id, id));
                        s.gecos
                            .insert(name.to_string(), ledger::account_comment(*token));
                    }
                }
                Admin::UserDel(n) => {
                    if s.users.remove(*n).is_none() {
                        code = 6;
                    }
                    s.gecos.remove(*n);
                    // USERGROUPS_ENAB: the same-named group goes too
                    s.groups.remove(*n);
                }
                Admin::GroupDel(n) => {
                    if s.groups.remove(*n).is_none() {
                        code = 6;
                    }
                }
                Admin::DaemonReload => refresh(s),
                Admin::Start(names) => {
                    for n in names {
                        let (l, _) = s.view.get(*n).cloned().unwrap_or_default();
                        if l != "loaded" {
                            code = 5;
                            return Ok(());
                        }
                        match *n {
                            "nagiwrap-tls-stage.service" => {
                                if !s.fs.contains_key(deploy::TLS_DIR) {
                                    code = 1;
                                    return Ok(());
                                }
                                for (p, node) in [
                                    ("current", store_made(file(b"g000001 fp\n"))),
                                    ("g000001", store_made(dir(0o750))),
                                ] {
                                    s.fs.insert(format!("{}/{p}", deploy::TLS_DIR), node);
                                }
                                // the stage takes its lock (made by apply;
                                // created only when missing)
                                s.fs.entry(format!("{}/lock", deploy::TLS_DIR))
                                    .or_insert(file(b""));
                                continue;
                            }
                            "nagiwrap-web.socket" => {
                                if s.active.contains("httpd.service")
                                    && web_ports_in(s).iter().any(|p| *p == 80 || *p == 443)
                                {
                                    code = 1;
                                    return Ok(());
                                }
                                s.fs.entry(deploy::RUN_DIR.into()).or_insert(dir(0o755));
                            }
                            "nagiwrap-web.service" => {
                                s.fs.entry(deploy::RUN_WEB_DIR.into()).or_insert(dir(0o750));
                            }
                            "nagiwrap-view.socket" if s.fs.contains_key(deploy::VIEW_DIR) => {
                                // made by the view as its own user, 0600
                                let uid = s.users.get("nagiwrap-view").map_or(0, |u| u.0);
                                // only when missing (apply made them)
                                for n in deploy::VIEW_LOCKS {
                                    let mut f = file(b"");
                                    f.uid = uid;
                                    f.mode = 0o600;
                                    s.fs.entry(format!("{}/{n}", deploy::VIEW_DIR)).or_insert(f);
                                }
                            }
                            _ => {}
                        }
                        s.active.insert(n.to_string());
                    }
                }
                Admin::Stop(names) => {
                    for n in names {
                        s.active.remove(*n);
                        if *n == "nagiwrap-web.service" {
                            // RuntimeDirectory=: systemd removes it
                            s.fs.remove(deploy::RUN_WEB_DIR);
                            // a new web connects to the view and the helper
                            // anew (Phase 4-3-R2)
                            self.view_lost.set(false);
                            self.view_unheld.set(false);
                            self.cmd_restarted.set(None);
                        }
                    }
                    // ExecStopPost=-/usr/bin/rmdir /run/nagiwrap of each
                    // socket (Phase 4-3-R2): removed once empty, by the
                    // socket stopped last. Stopped in the same call as
                    // another socket, the jobs' order is not kept and the
                    // rmdir finds its socket file (seen on EL9, Phase
                    // 4-2-R4): the directory stays.
                    const SOCKETS: [&str; 3] = [
                        "nagiwrap-web.socket",
                        "nagiwrap-view.socket",
                        "nagiwrap-cmd.socket",
                    ];
                    let socks = names.iter().filter(|n| SOCKETS.contains(*n)).count();
                    if socks == 1
                        && SOCKETS.iter().all(|n| !s.active.contains(*n))
                        && children(s, deploy::RUN_DIR).is_empty()
                    {
                        s.fs.remove(deploy::RUN_DIR);
                    }
                }
                Admin::HttpdReload => {
                    if !self.httpd_reload_ok.get() || !s.active.contains("httpd.service") {
                        code = 1;
                    } else {
                        self.reloads.set(self.reloads.get() + 1);
                    }
                }
                _ => {}
            }
            Ok(())
        });
        if let Admin::Start(n) = a {
            if n.contains(&"httpd.service") && r.is_ok() && code == 0 {
                self.httpd_starts.set(self.httpd_starts.get() + 1);
            }
        }
        if let Admin::IpAddr = a {
            return Ok(CmdOut {
                code: Some(0),
                stdout: format!("2: eth0    inet {IP}/24 brd 192.0.2.255 scope global eth0\n"),
            });
        }
        r.map(|_| CmdOut {
            code: Some(code),
            stdout: String::new(),
        })
    }
    fn self_binary(&self) -> Result<Vec<u8>, String> {
        Ok(self.binary.borrow().clone())
    }
    fn replace_file(
        &self,
        temp: &str,
        temp_id: (u64, u64),
        path: &str,
        old_id: (u64, u64),
    ) -> Result<(), String> {
        self.gate(format!("rename {path}"), |s| {
            match (s.fs.get(temp), s.fs.get(path)) {
                (Some(t), Some(o))
                    if matches!(t.obj, Obj::File(_))
                        && t.ino == temp_id.1
                        && matches!(o.obj, Obj::File(_))
                        && o.ino == old_id.1 => {}
                _ => return Err(format!("{path}: not as recorded")),
            }
            let n = s.fs.remove(temp).ok_or("temp gone")?;
            s.fs.insert(path.to_string(), n);
            Ok(())
        })
    }
    fn installed_binary_processes(&self) -> Result<Vec<(u32, u64, u64, bool)>, String> {
        if self.procs_unreadable.get() {
            return Err("the executable of a Nagiwrap process cannot be confirmed (pid 300 (nagiwrap-web.service): its executable cannot be read (permission denied))".into());
        }
        let s = self.s.borrow();
        let mut v = Vec::new();
        if let Some(n) = s.fs.get(deploy::BINARY) {
            if s.active.iter().any(|u| u.starts_with("nagiwrap-")) {
                v.push((100, 1, n.ino, false));
            }
        }
        if let Some(ino) = self.stale_process.get() {
            v.push((200, 1, ino, self.stale_deleted.get()));
        }
        Ok(v)
    }
    fn set_file_mode(
        &self,
        path: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        expect: Option<(u64, u64)>,
        digest: Option<&str>,
        record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        let ino = {
            let s = self.s.borrow();
            match s.fs.get(path) {
                Some(n)
                    if matches!(&n.obj, Obj::File(b) if digest.is_none_or(|d| hex(b) == d))
                        && n.uid == uid
                        && n.gid == gid
                        && n.mode == from
                        && expect.is_none_or(|x| x == (1, n.ino)) =>
                {
                    n.ino
                }
                _ => return Err(format!("{path} is not as Nagiwrap recorded or found it")),
            }
        };
        record(1, ino)?;
        self.gate(format!("chmod {path}"), |s| match s.fs.get_mut(path) {
            Some(n) if n.ino == ino => {
                n.mode = to;
                Ok(())
            }
            _ => Err(format!("{path}: changed")),
        })
    }
    fn probe(&self, host: &str, fingerprint: &str) -> Vec<String> {
        let s = self.s.borrow();
        let mut v = Vec::new();
        if !self.probe_ok.get() {
            v.push("injected probe failure".into());
        }
        if !s.active.contains("nagiwrap-web.socket") || s.active.contains("httpd.service") {
            v.push("not served by Nagiwrap".into());
        }
        if fingerprint != FP || host != IP {
            v.push("wrong certificate or name".into());
        }
        v
    }
    fn probe_ports(
        &self,
        host: &str,
        fingerprint: &str,
        https_port: u16,
        http_port: Option<u16>,
    ) -> Vec<String> {
        let s = self.s.borrow();
        let mut v = Vec::new();
        if !self.probe_ok.get() {
            v.push("injected probe failure".into());
        }
        if !s.active.contains("nagiwrap-web.socket") {
            v.push("not served by Nagiwrap".into());
        }
        if fingerprint != FP || host != IP {
            v.push("wrong certificate or name".into());
        }
        let ports = web_ports_in(&s);
        if !ports.contains(&https_port) || http_port.is_some_and(|p| !ports.contains(&p)) {
            v.push("selected port differs from the installed web.conf".into());
        }
        v
    }
    fn legacy_route_disabled(&self, _port: u16, _tls: bool, _v6: bool) -> Result<(), String> {
        let s = self.s.borrow();
        match s.fs.get(deploy::NAGIOS_APACHE_CONF).map(|n| &n.obj) {
            Some(Obj::File(b)) if b == deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes() => Ok(()),
            _ => Err("the old Nagios route is not denied".into()),
        }
    }
    fn view_probe(&self) -> Result<(), String> {
        let s = self.s.borrow();
        if !self.view_ok.get() {
            return Err("injected: the view helper closed the connection".into());
        }
        if !s.active.contains("nagiwrap-view.socket") {
            return Err("the view helper cannot be reached".into());
        }
        Ok(())
    }
    fn auth_probe(&self, port: u16, _tls: bool, _v6: bool) -> String {
        let s = self.s.borrow();
        let listening = if self.coexist.get() {
            (port == 80 || port == 443)
                && s.active.contains("httpd.service")
                && !self.httpd_no_listen.get()
        } else {
            port == self.httpd_port.get()
                && s.active.contains("httpd.service")
                && !self.httpd_no_listen.get()
        };
        if listening {
            if self.httpd_open.get() {
                "status 200".into()
            } else {
                "status 401 challenge".into()
            }
        } else {
            "error connect".into()
        }
    }
    fn tls_fingerprint(&self, tls_dir: &str) -> Result<String, String> {
        if self
            .s
            .borrow()
            .fs
            .contains_key(&format!("{tls_dir}/current"))
        {
            Ok(FP.into())
        } else {
            Err("no generation".into())
        }
    }
}

// ----------------------------------------------------------------- driver

fn tmpdir(tag: &str) -> String {
    static N: AtomicU32 = AtomicU32::new(0);
    // Phase 4-2-R2 (R1-NB06): every ledger write is fsynced (file and
    // directory) and the exhaustive failure tests write the ledger
    // hundreds of thousands of times, which dominated their run time on a
    // VM disk. On Linux the ledgers of these tests live on the memory
    // filesystem when it is there (the product's fsyncs still run; only
    // their cost differs). The crashes are simulated, so no test relies
    // on the disk's durability.
    let base = match std::fs::metadata("/dev/shm") {
        Ok(m) if cfg!(target_os = "linux") && m.is_dir() => std::path::PathBuf::from("/dev/shm"),
        _ => std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")),
    };
    let d = base.join(format!(
        "nagiwrap-install-{}-{}-{}",
        tag,
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    d.to_string_lossy().into_owned()
}

fn inputs() -> ApplyInputs {
    ApplyInputs {
        variant: Some(Variant::El9Plus),
        server_names: vec![IP.into()],
        auth_passwd: "/etc/nagios/passwd".into(),
        mode: nagiwrap::deploy::Mode::Dedicated,
        coexist: None,
        refusals: Vec::new(),
        notices: Vec::new(),
    }
}

fn coexist_inputs(https_port: u16, http_port: Option<u16>) -> ApplyInputs {
    ApplyInputs {
        variant: Some(Variant::El9Plus),
        server_names: vec![IP.into()],
        auth_passwd: "/etc/nagios/passwd".into(),
        mode: nagiwrap::deploy::Mode::Coexist,
        coexist: Some(deploy::CoexistSpec {
            https_port,
            http_port,
        }),
        refusals: Vec::new(),
        notices: Vec::new(),
    }
}

struct Rig {
    w: World,
    dir: String,
    store: Store,
}

impl Rig {
    fn new(tag: &str) -> Rig {
        Self::with(tag, World::el9())
    }
    fn new_coexist(tag: &str) -> Rig {
        Self::with(tag, World::coexist_ready())
    }
    fn with(tag: &str, w: World) -> Rig {
        let dir = tmpdir(tag);
        let store = Store::open_or_create(&dir, false).unwrap();
        Rig { w, dir, store }
    }
    fn run(&self, op: Op) -> install::Report {
        let i = inputs();
        self.run_with(op, &i)
    }
    fn run_with(&self, op: Op, i: &ApplyInputs) -> install::Report {
        self.w.now.set(self.w.now.get() + 10);
        let w = &self.w;
        let now = || {
            w.now.set(w.now.get() + 1);
            w.now.get()
        };
        let env = Env {
            host: &self.w,
            sys: &self.w,
            store: &self.store,
            now: &now,
            diagnose: None,
        };
        install::run(&env, op, (op == Op::Apply).then_some(i))
    }
    /// Run and catch an injected crash (the process "dies"; the ledger
    /// lock is released as the kernel would).
    fn run_crash(&self, op: Op) -> Option<install::Report> {
        let i = inputs();
        self.run_crash_with(op, &i)
    }
    fn run_crash_with(&self, op: Op, i: &ApplyInputs) -> Option<install::Report> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.run_with(op, i))).ok()
    }
    fn ledger(&self) -> Option<ledger::Ledger> {
        self.store.load().unwrap()
    }
    /// The state status would show (the same derivation).
    fn status(&self) -> (InstallState, install::Check) {
        let l = self.ledger();
        let (rec, reasons) = match &l {
            Some(l) => {
                let c = install::reconcile(&self.w, l);
                (c.status, c)
            }
            None => (
                ReconcileStatus::Unknown,
                install::Check {
                    status: ReconcileStatus::Unknown,
                    reasons: Vec::new(),
                },
            ),
        };
        let unrecorded = if l.is_none() {
            install::presence(&self.w)
        } else {
            AssetPresence::Absent
        };
        (
            ledger::derive_state(&ledger::StateInputs {
                ledger: l.as_ref(),
                ledger_unreadable: false,
                lock: LockState::NotHeld,
                reconcile: rec,
                unrecorded,
            }),
            reasons,
        )
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn done(r: &install::Report) -> InstallState {
    match &r.outcome {
        Outcome::Done(s) => *s,
        other => panic!(
            "{:?}: expected done, got {other:?} (steps {:?})",
            r.op, r.done
        ),
    }
}

/// The host is exactly as before the introduction (files, accounts, the
/// Apache units active and enabled, nothing masked, nothing listening but
/// Apache).
fn assert_pristine(w: &World, before: &State, ctx: &str) {
    let s = w.state();
    assert_eq!(s.fs, before.fs, "{ctx}: files");
    assert_eq!(s.users, before.users, "{ctx}: users");
    assert_eq!(s.groups, before.groups, "{ctx}: groups");
    assert_eq!(s.active, before.active, "{ctx}: active units");
    let mut v = s.clone();
    refresh(&mut v);
    assert_eq!(v.view, before.view, "{ctx}: unit files");
}

/// Coexistence restores the stock nagios.conf by an atomic rename, so its
/// inode is new; everything else must be exactly as before.
fn assert_coexist_pristine(w: &World, before: &State, ctx: &str) {
    let mut got = w.state();
    let mut want = before.clone();
    if let (Some(g), Some(w)) = (
        got.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
        want.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
    ) {
        w.ino = g.ino;
        w.ctime = g.ctime;
        g.ino = w.ino;
    }
    assert_eq!(got.fs, want.fs, "{ctx}: files");
    assert_eq!(got.users, before.users, "{ctx}: users");
    assert_eq!(got.groups, before.groups, "{ctx}: groups");
    assert_eq!(got.active, before.active, "{ctx}: active units");
    refresh(&mut got);
    assert_eq!(got.view, before.view, "{ctx}: unit files");
}

/// Apache is never re-published by Nagiwrap: when it is not running it
/// is masked (unless it was not running before the introduction).
fn assert_apache_not_reexposed(w: &World, ctx: &str) {
    let s = w.state();
    if !s.active.contains("httpd.service") {
        assert!(
            w.masked("httpd.service") && w.masked("httpd.socket"),
            "{ctx}: Apache stopped but not masked"
        );
    }
    assert!(
        !(s.active.contains("httpd.service") && s.active.contains("nagiwrap-web.socket")),
        "{ctx}: both on the ports"
    );
}

// ------------------------------------------------------------------ tests

#[test]
fn the_full_cycle_works_and_restores_the_host() {
    // P42-G04: not installed -> apply -> rollback -> apply -> uninstall
    // -> apply -> uninstall
    let r = Rig::new("cycle");
    let pristine = r.w.state();
    assert_eq!(r.status().0, InstallState::NotInstalled);

    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let (st, c) = r.status();
    assert_eq!(st, InstallState::Applied, "{:?}", c.reasons);
    let s = r.w.state();
    assert!(!s.active.contains("httpd.service"));
    assert!(r.w.masked("httpd.service") && r.w.masked("httpd.socket"));
    assert!(s.active.contains("nagiwrap-web.socket"));
    assert!(s.users.contains_key("nagiwrap-web"));
    let l = r.ledger().unwrap();
    assert_eq!(l.phase, Phase::Applied);
    // every created asset is registered; no link is
    let created: Vec<_> = l.managed.iter().map(|a| a.target.clone()).collect();
    for p in deploy::path_items()
        .iter()
        .filter(|p| p.only.is_empty() || p.only.contains(&deploy::Variant::El9Plus))
    {
        assert!(
            created.contains(&p.path.to_string()),
            "{} registered",
            p.path
        );
    }
    for (n, _) in deploy::ACCOUNTS {
        assert_eq!(
            created.iter().filter(|t| *t == n).count(),
            2,
            "{n} user+group"
        );
    }
    assert!(l
        .managed
        .iter()
        .all(|a| a.asset_type != ledger::AssetType::Link));
    assert_eq!(r.w.httpd_starts.get(), 0);

    // apply again: a confirmed no-op
    assert!(matches!(
        r.run(Op::Apply).outcome,
        Outcome::NoOp(InstallState::Applied)
    ));

    // rollback: Apache back, Nagiwrap assets kept
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    let (st, c) = r.status();
    assert_eq!(st, InstallState::RolledBack, "{:?}", c.reasons);
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    assert!(!r.w.masked("httpd.service") && !r.w.masked("httpd.socket"));
    assert!(!s.active.iter().any(|u| u.starts_with("nagiwrap-")));
    assert!(
        s.fs.contains_key(deploy::BINARY),
        "rollback is not uninstall"
    );
    assert!(s.users.contains_key("nagiwrap-web"));
    assert_eq!(r.w.httpd_starts.get(), 1);
    assert!(matches!(r.run(Op::Rollback).outcome, Outcome::NoOp(_)));

    // re-apply reuses the registered assets
    let managed_before = r.ledger().unwrap().managed;
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(r.ledger().unwrap().managed, managed_before);
    assert_eq!(r.status().0, InstallState::Applied);

    // uninstall from applied
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(r.status().0, InstallState::Removed);
    assert_pristine(&r.w, &pristine, "after uninstall");
    let l = r.ledger().unwrap();
    assert!(l.managed.iter().all(|a| a.state == AssetState::Released));
    assert!(matches!(r.run(Op::Uninstall).outcome, Outcome::NoOp(_)));
    assert!(matches!(r.run(Op::Rollback).outcome, Outcome::NoOp(_)));

    // a new cycle
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(r.status().0, InstallState::Applied);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "after the second uninstall");

    // uninstall from rolled back
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "uninstall after rollback");
}

#[test]
fn apache_that_was_stopped_before_is_not_started() {
    let r = Rig::new("stopped");
    r.w.s.borrow_mut().active.remove("httpd.service");
    let pristine = r.w.state();
    done(&r.run(Op::Apply));
    done(&r.run(Op::Rollback));
    assert!(!r.w.state().active.contains("httpd.service"));
    assert_eq!(r.w.httpd_starts.get(), 0);
    done(&r.run(Op::Uninstall));
    assert_pristine(&r.w, &pristine, "stopped Apache");
}

#[test]
fn refusals_change_nothing() {
    // the preconditions refused
    let r = Rig::new("ref-inputs");
    let pristine = r.w.state();
    let w = &r.w;
    let now = || w.now.get();
    let env = Env {
        host: &r.w,
        sys: &r.w,
        store: &r.store,
        now: &now,
        diagnose: None,
    };
    let mut i = inputs();
    i.refusals.push(("事前条件".into(), "precondition".into()));
    let rep = install::run(&env, Op::Apply, Some(&i));
    assert!(matches!(rep.outcome, Outcome::Refused(_)));
    let mut i = inputs();
    i.variant = None;
    assert!(matches!(
        install::run(&env, Op::Apply, Some(&i)).outcome,
        Outcome::Refused(_)
    ));
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.ledger(), None, "nothing written to the ledger");
    assert_pristine(&r.w, &pristine, "refused inputs");

    // an existing object at any name of the layout (never taken over)
    let mut conflicts: Vec<(String, Node)> = deploy::path_items()
        .iter()
        .map(|p| (p.path.to_string(), file(b"someone else's\n")))
        .collect();
    for l in deploy::links() {
        conflicts.push((
            l.path.clone(),
            Node {
                obj: Obj::Link(l.target.clone()),
                uid: 0,
                gid: 0,
                mode: 0o777,
                ino: 0,
                ctime: 0,
            },
        ));
    }
    for (path, node) in conflicts {
        let r = Rig::new("ref-conflict");
        {
            let mut s = r.w.s.borrow_mut();
            // the parent for paths whose parent apply would create
            let p = parent(&path);
            s.fs.entry(p).or_insert(dir(0o755));
            s.fs.insert(path.clone(), node);
        }
        let pristine = r.w.state();
        let rep = r.run(Op::Apply);
        assert!(
            matches!(rep.outcome, Outcome::Refused(_)),
            "{path}: {rep:?}"
        );
        assert!(r.w.ops.borrow().is_empty(), "{path}");
        assert_eq!(r.ledger(), None, "{path}");
        assert_eq!(r.w.state(), pristine, "{path}");
        // the existing object is reported, not adopted
        if !path.ends_with("/httpd.service")
            && !path.ends_with("/httpd.socket")
            && !path.ends_with("/httpd@.service")
        {
            assert_eq!(r.status().0, InstallState::OrphanedAssets, "{path}");
        }
    }

    // an existing account (local or from NSS)
    for name in nagiwrap::host::ACCOUNT_NAMES {
        for user in [false, true] {
            let r = Rig::new("ref-account");
            {
                let mut s = r.w.s.borrow_mut();
                s.groups.insert(name.to_string(), 5000);
                if user {
                    s.users.insert(name.to_string(), (5000, 5000));
                }
            }
            let rep = r.run(Op::Apply);
            assert!(matches!(rep.outcome, Outcome::Refused(_)), "{name}");
            assert!(r.w.ops.borrow().is_empty());
            assert_eq!(r.ledger(), None);
            assert_eq!(r.status().0, InstallState::OrphanedAssets);
        }
    }

    // NSS cannot be confirmed: refused, and not "not installed"
    let r = Rig::new("ref-nss");
    r.w.getent_ok.set(false);
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::Refused(_)));
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.status().0, InstallState::Unknown);

    // rollback / uninstall on a clean host: confirmed no-ops
    let r = Rig::new("ref-noop");
    assert!(matches!(
        r.run(Op::Rollback).outcome,
        Outcome::NoOp(InstallState::NotInstalled)
    ));
    assert!(matches!(
        r.run(Op::Uninstall).outcome,
        Outcome::NoOp(InstallState::NotInstalled)
    ));
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.ledger(), None);
}

/// The mutating calls of a clean apply, rollback and uninstall.
fn clean_ops() -> (Vec<String>, Vec<String>, Vec<String>) {
    let r = Rig::new("ops");
    done(&r.run(Op::Apply));
    let a = r.w.ops.replace(Vec::new());
    done(&r.run(Op::Rollback));
    let b = r.w.ops.replace(Vec::new());
    done(&r.run(Op::Apply));
    r.w.ops.replace(Vec::new());
    done(&r.run(Op::Uninstall));
    let c = r.w.ops.replace(Vec::new());
    (a, b, c)
}

/// After a failed apply: the failure is recorded, nothing is undone
/// automatically, Apache is not re-exposed; then uninstall (repeated
/// once if it stops on the same injected condition) restores the host
/// exactly.
fn recover_with_uninstall(r: &Rig, pristine: &State, ctx: &str) {
    assert_apache_not_reexposed(&r.w, ctx);
    let (st, _) = r.status();
    assert!(
        matches!(st, InstallState::Failed | InstallState::Interrupted),
        "{ctx}: {st:?}"
    );
    // apply never supersedes it
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{ctx}: {rep:?}");
    let rep = r.run(Op::Uninstall);
    // P42-R1-B01: a link the crash left without its evidence refuses the
    // restoration before anything changes; the administrator removes it
    let rep = if settle_unconfirmed_links(r, &rep, ctx) {
        r.run(Op::Uninstall)
    } else {
        rep
    };
    // P42-B01: an object the crash left without its creation evidence is
    // `unconfirmed`: reported and kept; the administrator removes it,
    // then the same uninstall completes
    let unconfirmed = settle_unconfirmed(r, &rep, ctx);
    let rep = if unconfirmed {
        r.run(Op::Uninstall)
    } else {
        rep
    };
    assert_eq!(done(&rep), InstallState::Removed, "{ctx}");
    assert_pristine(&r.w, pristine, ctx);
    assert_eq!(r.status().0, InstallState::Removed, "{ctx}");
    // and the host can be introduced again
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied, "{ctx}");
}

/// When a restoration was refused for publication links an interrupted
/// apply may have made without persisting their evidence (P42-R1-B01):
/// nothing changed, each such link is still there and named in the
/// refusal; the test then plays the administrator who removes them.
fn settle_unconfirmed_links(r: &Rig, rep: &install::Report, ctx: &str) -> bool {
    let Some(l) = r.ledger() else { return false };
    let un: Vec<String> = deploy::links()
        .into_iter()
        .map(|x| x.path)
        .filter(|p| ledger::link_evidence(&l, p) == ledger::LinkEvidence::Unconfirmed)
        .filter(|p| r.w.state().fs.contains_key(p))
        .collect();
    if un.is_empty() {
        return false;
    }
    let Outcome::Refused(why) = &rep.outcome else {
        panic!("{ctx}: an unconfirmed link must refuse the restoration: {rep:?}")
    };
    assert!(
        why.iter()
            .any(|(_, en)| en.contains(&un[0]) && en.contains("cannot confirm")),
        "{ctx}: {why:?}"
    );
    let mut s = r.w.s.borrow_mut();
    for p in un {
        s.fs.remove(&p);
    }
    true
}

/// When the uninstall stopped on `unconfirmed` entries: they were kept,
/// the outcome is not a success, and the test then plays the
/// administrator who removes them. Returns whether there were any.
fn settle_unconfirmed(r: &Rig, rep: &install::Report, ctx: &str) -> bool {
    let l = r.ledger().unwrap();
    let un: Vec<_> = l
        .managed
        .iter()
        .filter(|a| a.state == AssetState::Unconfirmed)
        .cloned()
        .collect();
    if un.is_empty() {
        return false;
    }
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{ctx}: an unconfirmed object must not end in success: {rep:?}"
    );
    let mut s = r.w.s.borrow_mut();
    for a in un {
        if a.asset_type.is_account() {
            assert!(
                s.groups.contains_key(&a.target) || s.users.contains_key(&a.target),
                "{ctx}: {} was removed",
                a.target
            );
            s.groups.remove(&a.target);
        } else {
            assert!(
                s.fs.contains_key(&a.target),
                "{ctx}: {} was removed",
                a.target
            );
            s.fs.remove(&a.target);
        }
    }
    true
}

#[test]
fn every_apply_change_can_fail_and_be_recovered() {
    let (apply_ops, _, _) = clean_ops();
    assert!(apply_ops.len() > 30, "{apply_ops:?}");
    for (k, label) in apply_ops.iter().enumerate() {
        for mode in [Mode::Error, Mode::AfterEffect, Mode::Crash] {
            let ctx = format!("apply op {k} ({label}) {mode:?}");
            let r = Rig::new("f-apply");
            let pristine = r.w.state();
            r.w.fault.set(Some((k, mode)));
            match r.run_crash(Op::Apply) {
                None => assert_eq!(mode, Mode::Crash, "{ctx}"),
                Some(rep) => match rep.outcome {
                    Outcome::Failed { recorded, kind, .. } => {
                        assert!(recorded, "{ctx}");
                        assert_ne!(kind, FailureKind::PersistenceUncertain, "{ctx}");
                        assert_eq!(r.ledger().unwrap().phase, Phase::Failed, "{ctx}");
                    }
                    other => panic!("{ctx}: {other:?}"),
                },
            }
            r.w.fault.set(None);
            recover_with_uninstall(&r, &pristine, &ctx);
        }
    }
}

#[test]
fn rollback_and_uninstall_changes_can_fail_and_be_completed() {
    let (_, rb_ops, un_ops) = clean_ops();
    for (op, ops) in [(Op::Rollback, rb_ops), (Op::Uninstall, un_ops)] {
        for (k, label) in ops.iter().enumerate() {
            for mode in [Mode::Error, Mode::AfterEffect, Mode::Crash] {
                let ctx = format!("{op:?} op {k} ({label}) {mode:?}");
                let r = Rig::new("f-restore");
                let pristine = r.w.state();
                done(&r.run(Op::Apply));
                if op == Op::Uninstall {
                    done(&r.run(Op::Rollback));
                    done(&r.run(Op::Apply));
                }
                r.w.ops.replace(Vec::new());
                r.w.fault.set(Some((k, mode)));
                match r.run_crash(op) {
                    None => assert_eq!(mode, Mode::Crash, "{ctx}"),
                    Some(rep) => assert!(
                        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
                        "{ctx}: {rep:?}"
                    ),
                }
                r.w.fault.set(None);
                let (st, _) = r.status();
                assert!(
                    matches!(st, InstallState::Failed | InstallState::Interrupted),
                    "{ctx}: {st:?}"
                );
                assert!(
                    matches!(r.run(Op::Apply).outcome, Outcome::Refused(_)),
                    "{ctx}"
                );
                // the same operation completes it
                assert_eq!(
                    done(&r.run(op)),
                    if op == Op::Rollback {
                        InstallState::RolledBack
                    } else {
                        InstallState::Removed
                    },
                    "{ctx}"
                );
                if op == Op::Rollback {
                    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{ctx}");
                }
                assert_pristine(&r.w, &pristine, &ctx);
            }
        }
    }
}

#[test]
fn a_failed_publication_check_is_never_a_success() {
    let r = Rig::new("probe");
    let pristine = r.w.state();
    r.w.probe_ok.set(false);
    let rep = r.run(Op::Apply);
    match rep.outcome {
        Outcome::Failed {
            kind,
            recorded,
            ref detail,
            ..
        } => {
            assert!(recorded);
            assert_eq!(kind, FailureKind::PublicationMismatch, "{detail}");
        }
        other => panic!("{other:?}"),
    }
    // Apache stays masked and stopped: no automatic revival
    assert_apache_not_reexposed(&r.w, "probe");
    assert!(!r.w.state().active.contains("httpd.service"));
    assert_eq!(r.w.httpd_starts.get(), 0);
    r.w.probe_ok.set(true);
    // the explicit restore brings Apache back; then a clean re-apply
    done(&r.run(Op::Rollback));
    assert!(r.w.state().active.contains("httpd.service"));
    done(&r.run(Op::Apply));
    done(&r.run(Op::Uninstall));
    assert_pristine(&r.w, &pristine, "after a failed probe");
}

/// Phase 4-2-EL7-R1 (P42-EL7-B04): a published web whose CGI pages cannot
/// be served (the view helper fails), or whose command helper keeps
/// restarting, is never a verified apply: the failure is recorded, Apache
/// is not brought back automatically, and the explicit rollback restores.
#[test]
fn an_unusable_cgi_or_helper_is_never_a_success() {
    type Inject = fn(&World, bool);
    let cases: [(&str, Inject); 2] = [
        ("view", |w, bad| w.view_ok.set(!bad)),
        ("cmd", |w, bad| w.cmd_flapping.set(bad)),
    ];
    for (name, inject) in cases {
        let r = Rig::new(name);
        let pristine = r.w.state();
        inject(&r.w, true);
        let rep = r.run(Op::Apply);
        match rep.outcome {
            Outcome::Failed {
                kind,
                recorded,
                ref detail,
                ..
            } => {
                assert!(recorded, "{name}");
                assert_eq!(kind, FailureKind::PublicationMismatch, "{name}: {detail}");
                let want = if name == "view" {
                    "the CGI pages cannot be served"
                } else {
                    "nagiwrap-cmd.service is not running steadily"
                };
                assert!(detail.contains(want), "{name}: {detail}");
            }
            other => panic!("{name}: {other:?}"),
        }
        assert_apache_not_reexposed(&r.w, name);
        assert_eq!(r.w.httpd_starts.get(), 0, "{name}");
        // the failure stays visible, not a verified application
        assert_ne!(r.status().0, InstallState::Applied, "{name}");
        inject(&r.w, false);
        done(&r.run(Op::Rollback));
        assert!(r.w.state().active.contains("httpd.service"), "{name}");
        done(&r.run(Op::Apply));
        assert_eq!(r.status().0, InstallState::Applied, "{name}");
        done(&r.run(Op::Uninstall));
        assert_pristine(&r.w, &pristine, name);
    }
}

#[test]
fn drift_and_orphans_are_detected_over_the_whole_layout() {
    // P42-G02: after apply, every managed asset, link and unit state is
    // reconciled; an unregistered object at a layout name is drift.
    let r = Rig::new("drift");
    done(&r.run(Op::Apply));
    let base = r.w.state();
    type Case = (String, Box<dyn Fn(&mut State)>);
    let mut cases: Vec<Case> = Vec::new();
    for p in deploy::path_items()
        .iter()
        .filter(|p| p.only.is_empty() || p.only.contains(&deploy::Variant::El9Plus))
    {
        let path = p.path.to_string();
        cases.push((
            format!("mode {path}"),
            Box::new(move |s: &mut State| {
                s.fs.get_mut(&path).unwrap().mode ^= 0o002;
            }),
        ));
    }
    let wc = deploy::WEB_CONF.to_string();
    cases.push((
        "content web.conf".into(),
        Box::new(move |s: &mut State| {
            s.fs.get_mut(&wc).unwrap().obj = Obj::File(b"tampered\n".to_vec());
        }),
    ));
    for l in deploy::links() {
        let path = l.path.clone();
        cases.push((
            format!("missing link {path}"),
            Box::new(move |s: &mut State| {
                s.fs.remove(&path);
            }),
        ));
        let path = l.path.clone();
        cases.push((
            format!("retargeted link {path}"),
            Box::new(move |s: &mut State| {
                s.fs.get_mut(&path).unwrap().obj = Obj::Link("/elsewhere".into());
            }),
        ));
    }
    for (n, _) in deploy::ACCOUNTS {
        cases.push((
            format!("user {n} uid"),
            Box::new(move |s: &mut State| {
                s.users.get_mut(n).unwrap().0 += 1;
            }),
        ));
        cases.push((
            format!("group {n} gone"),
            Box::new(move |s: &mut State| {
                s.groups.remove(n);
            }),
        ));
    }
    cases.push((
        "Apache started".into(),
        Box::new(|s: &mut State| {
            s.active.insert("httpd.service".into());
        }),
    ));
    cases.push((
        "web socket stopped".into(),
        Box::new(|s: &mut State| {
            s.active.remove("nagiwrap-web.socket");
        }),
    ));
    let ledger_file = format!("{}/ledger.json", r.dir);
    let base_ledger = std::fs::read(&ledger_file).unwrap();
    for (what, f) in cases {
        for op in [Op::Apply, Op::Rollback, Op::Uninstall] {
            *r.w.s.borrow_mut() = base.clone();
            std::fs::write(&ledger_file, &base_ledger).unwrap();
            f(&mut r.w.s.borrow_mut());
            refresh(&mut r.w.s.borrow_mut());
            let (st, c) = r.status();
            assert_eq!(st, InstallState::DriftDetected, "{what}: {:?}", c.reasons);
            assert!(!c.reasons.is_empty(), "{what}");
            let before = r.w.state();
            r.w.ops.borrow_mut().clear();
            r.w.httpd_starts.set(0);
            let rep = r.run(op);
            let ctx = format!("{what} {op:?}");
            // Phase 4-2-R2: apply never starts on a drift; a rollback or
            // uninstall of the completed apply starts only when every
            // asset it would touch is as recorded or gone, and refuses
            // before any change otherwise
            // what a restoration repairs anyway (a link gone, a unit
            // state) or, for uninstall, an account already gone; every
            // changed asset (mode, content, link target, another uid or
            // gid) refuses before any change
            // Phase 4-3-R1 (P43-A01/A02): an apply of the completed apply
            // under drift is a refresh: it repairs a lost Apache mask (and
            // nothing else) without starting Apache
            if op == Op::Apply && what.starts_with("missing link /etc/systemd/system/httpd") {
                assert_eq!(done(&rep), InstallState::Applied, "{ctx}");
                assert_eq!(r.status().0, InstallState::Applied, "{ctx}");
                assert!(!r.w.state().active.contains("httpd.service"), "{ctx}");
                assert_eq!(r.w.httpd_starts.get(), 0, "{ctx}");
                continue;
            }
            let completes = op != Op::Apply
                && (what.starts_with("missing link ")
                    || what == "Apache started"
                    || what == "web socket stopped"
                    || (op == Op::Uninstall && what.ends_with(" gone")));
            if !completes {
                assert_refused_unchanged(&r, &rep, &before, &ctx);
                continue;
            }
            done(&rep);
            let want = if op == Op::Uninstall {
                InstallState::Removed
            } else {
                InstallState::RolledBack
            };
            assert_eq!(r.status().0, want, "{ctx}");
            assert!(r.w.state().active.contains("httpd.service"), "{ctx}");
        }
    }
    std::fs::write(&ledger_file, &base_ledger).unwrap();
    // unconfirmable: unknown, never a match
    *r.w.s.borrow_mut() = base.clone();
    r.w.getent_ok.set(false);
    assert_eq!(r.status().0, InstallState::Unknown);
    r.w.getent_ok.set(true);
    assert_eq!(r.status().0, InstallState::Applied);

    // after removal: the runtime directories and a re-created account
    // are drift too
    done(&r.run(Op::Uninstall));
    let removed = r.w.state();
    r.w.s
        .borrow_mut()
        .fs
        .insert(deploy::RUN_DIR.into(), dir(0o755));
    assert_eq!(r.status().0, InstallState::DriftDetected);
    *r.w.s.borrow_mut() = removed.clone();
    r.w.s
        .borrow_mut()
        .groups
        .insert("nagiwrap-cmd".into(), 4000);
    assert_eq!(r.status().0, InstallState::DriftDetected);
    *r.w.s.borrow_mut() = removed;
    assert_eq!(r.status().0, InstallState::Removed);
}

#[test]
fn uninstall_refuses_to_remove_what_changed() {
    let r = Rig::new("tamper");
    done(&r.run(Op::Apply));
    done(&r.run(Op::Rollback));
    // web.conf edited by somebody: drift, nothing removed
    r.w.s.borrow_mut().fs.get_mut(deploy::WEB_CONF).unwrap().obj = Obj::File(b"edited\n".to_vec());
    let n = r.w.ops.borrow().len();
    assert!(matches!(r.run(Op::Uninstall).outcome, Outcome::Refused(_)));
    assert_eq!(r.w.ops.borrow().len(), n);
    assert!(r.w.state().fs.contains_key(deploy::WEB_CONF));
    // a foreign file in a created directory: the removal stops there
    // (never recursive), recorded as failed
    let r = Rig::new("foreign");
    done(&r.run(Op::Apply));
    r.w.s
        .borrow_mut()
        .fs
        .insert(format!("{}/extra.conf", deploy::CONF_DIR), file(b"x"));
    let rep = r.run(Op::Uninstall);
    assert!(
        matches!(
            rep.outcome,
            Outcome::Failed { recorded: true, .. } | Outcome::Refused(_)
        ),
        "{rep:?}"
    );
    assert!(r
        .w
        .state()
        .fs
        .contains_key(&format!("{}/extra.conf", deploy::CONF_DIR)));
    // Phase 4-2-R3 (P42-R2-B01): the view's two lock files are apply's
    // registered assets; a foreign entry beside them refuses the
    // uninstall before any change and nothing in the directory is removed
    let r = Rig::new("viewdir");
    done(&r.run(Op::Apply));
    for n in deploy::VIEW_LOCKS {
        assert!(r
            .w
            .state()
            .fs
            .contains_key(&format!("{}/{n}", deploy::VIEW_DIR)));
    }
    let foreign = format!("{}/cgi.lock.c", deploy::VIEW_DIR);
    r.w.s.borrow_mut().fs.insert(foreign.clone(), file(b""));
    let before = r.w.state();
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Uninstall);
    assert_refused_unchanged(&r, &rep, &before, "foreign view entry");
    let st = r.w.state();
    assert!(st.fs.contains_key(&foreign));
    for n in deploy::VIEW_LOCKS {
        assert!(st.fs.contains_key(&format!("{}/{n}", deploy::VIEW_DIR)));
    }
    // once the foreign entry is gone, the same explicit uninstall completes
    r.w.s.borrow_mut().fs.remove(&foreign);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert!(!r.w.state().fs.contains_key(deploy::VIEW_DIR));
}

#[test]
fn an_account_replaced_after_a_failure_is_not_removed() {
    let r = Rig::new("acct-swap");
    r.w.fault.set(Some((usize::MAX, Mode::Error)));
    r.w.fail_label
        .replace(Some("admin Start([\"nagiwrap-tls-stage".into()));
    assert!(matches!(
        r.run(Op::Apply).outcome,
        Outcome::Failed { recorded: true, .. }
    ));
    r.w.fail_label.replace(None);
    // somebody replaces a dedicated user (same name, other ids)
    r.w.s
        .borrow_mut()
        .users
        .insert("nagiwrap-cmd".into(), (4321, 4321));
    // Phase 4-2-R2: refused before any change (the planner checks the
    // accounts first); before R2 the uninstall stopped part-way at it
    let before = r.w.state();
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Uninstall);
    assert_refused_unchanged(&r, &rep, &before, "replaced account");
    assert_eq!(r.w.state().users.get("nagiwrap-cmd"), Some(&(4321, 4321)));
}

// ------------------------------------------------- Phase 4-2-R1 (repro)

/// The index of the first mutating call whose label starts with `pre`
/// in a clean apply.
fn apply_op_index(pre: &str) -> usize {
    let (a, _, _) = clean_ops();
    a.iter()
        .position(|l| l.starts_with(pre))
        .unwrap_or_else(|| panic!("{pre}: {a:?}"))
}

#[test]
fn r1_b01_a_third_party_file_made_after_a_crash_is_never_adopted_or_removed() {
    // the apply dies right before it writes web.conf; somebody then puts
    // their own file at that name; the recovery must leave it in place
    let k = apply_op_index(&format!("write {}", deploy::WEB_CONF));
    let r = Rig::new("r1-b01");
    r.w.fault.set(Some((k, Mode::CrashBefore)));
    assert!(r.run_crash(Op::Apply).is_none());
    r.w.fault.set(None);
    let theirs = file(b"somebody else's web.conf\n");
    r.w.s
        .borrow_mut()
        .fs
        .insert(deploy::WEB_CONF.into(), theirs.clone());
    let _ = r.run(Op::Uninstall);
    assert_eq!(
        r.w.state().fs.get(deploy::WEB_CONF),
        Some(&theirs),
        "the third party's file was removed"
    );
    let l = r.ledger().unwrap();
    assert!(
        !l.managed
            .iter()
            .any(|a| a.target == deploy::WEB_CONF && a.state == AssetState::Managed),
        "the third party's file was adopted"
    );
}

#[test]
fn r1_b04_no_temporary_name_is_used_or_touched() {
    // creation happens at the final name (O_EXCL): an object beside it,
    // at the name the Phase 4-2 temporary file had, is never touched
    let beside = "/etc/systemd/system/.nagiwrap-web.service.nagiwrap-new";
    for fail in [false, true] {
        let r = Rig::new("r1-b04");
        r.w.s
            .borrow_mut()
            .fs
            .insert(beside.into(), file(b"an administrator's file\n"));
        let pristine = r.w.state();
        if fail {
            r.w.fail_label
                .replace(Some("admin Start([\"nagiwrap-tls-stage".into()));
            assert!(matches!(
                r.run(Op::Apply).outcome,
                Outcome::Failed { recorded: true, .. }
            ));
            r.w.fail_label.replace(None);
        } else {
            done(&r.run(Op::Apply));
        }
        assert!(
            r.w.ops
                .borrow()
                .iter()
                .all(|l| !l.contains(".nagiwrap-new")),
            "{:?}",
            r.w.ops.borrow()
        );
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
        assert_eq!(
            r.w.state().fs.get(beside),
            Some(&file(b"an administrator's file\n"))
        );
        assert_pristine(&r.w, &pristine, "beside");
    }
}

#[test]
fn r1_b04_an_object_swapped_in_before_filling_is_never_written_or_removed() {
    // a third party replaces the new, still empty object between its
    // creation and its filling: the filling refuses (another object), the
    // apply stops, and nothing removes or adopts the replacement
    for path in [deploy::WEB_CONF, "/etc/systemd/system/nagiwrap-web.service"] {
        let theirs: Vec<(&str, Node)> = vec![
            ("a root file", file(b"root's own\n")),
            ("an empty root file", file(b"")),
            (
                "a symlink",
                Node {
                    obj: Obj::Link("/etc/shadow".into()),
                    uid: 0,
                    gid: 0,
                    mode: 0o777,
                    ino: 0,
                    ctime: 0,
                },
            ),
            ("a directory", dir(0o755)),
        ];
        for (what, node) in theirs {
            let ctx = format!("{path} {what}");
            let r = Rig::new("r1-swap");
            let pristine = r.w.state();
            r.w.swap
                .replace(Some((format!("write {path}"), path.into(), node.clone())));
            let rep = r.run(Op::Apply);
            assert!(
                matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
                "{ctx}: {rep:?}"
            );
            r.w.swap.replace(None);
            assert_eq!(r.w.state().fs.get(path), Some(&node), "{ctx}: written");
            for op in [Op::Rollback, Op::Uninstall] {
                let rep = r.run(op);
                assert!(
                    !matches!(rep.outcome, Outcome::Done(_)),
                    "{ctx} {op:?}: {rep:?}"
                );
                assert_eq!(
                    r.w.state().fs.get(path),
                    Some(&node),
                    "{ctx} {op:?}: removed"
                );
                assert!(
                    !r.ledger()
                        .unwrap()
                        .managed
                        .iter()
                        .any(|a| a.target == path && a.state == AssetState::Managed),
                    "{ctx} {op:?}: adopted"
                );
            }
            // the administrator removes it; the same uninstall completes
            r.w.s.borrow_mut().fs.remove(path);
            assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{ctx}");
            assert_pristine(&r.w, &pristine, &ctx);
        }
    }
}

#[test]
fn r1_b03_an_active_apache_without_its_listeners_is_not_a_restoration() {
    let r = Rig::new("r1-b03");
    done(&r.run(Op::Apply));
    r.w.httpd_no_listen.set(true);
    let rep = r.run(Op::Rollback);
    assert!(
        !matches!(rep.outcome, Outcome::Done(_)),
        "rollback reported done while Apache holds no listener: {rep:?}"
    );
}

// ------------------------------------------- Phase 4-2-R1 (remediation)

/// The web.conf node a clean apply writes (same content, owner and mode).
fn clean_web_conf() -> Node {
    let r = Rig::new("r1-wc");
    done(&r.run(Op::Apply));
    let mut n = r.w.state().fs[deploy::WEB_CONF].clone();
    n.ino = 0;
    n
}

#[test]
fn r1_b01_third_party_objects_after_a_crash_are_never_adopted_or_removed() {
    // P42-B01: the apply dies (a) before the creating step was even
    // started, (b) after it was recorded as started but before the
    // object was made; then a third party puts something at the name.
    // Equal content and attributes are no evidence.
    let create = apply_op_index(&format!("create {}", deploy::WEB_CONF));
    let theirs: Vec<(&str, Node)> = vec![
        ("different content", file(b"somebody else's web.conf\n")),
        ("same content and attributes", clean_web_conf()),
        ("a directory", dir(0o755)),
        (
            "a symlink",
            Node {
                obj: Obj::Link("/etc/passwd".into()),
                uid: 0,
                gid: 0,
                mode: 0o777,
                ino: 0,
                ctime: 0,
            },
        ),
    ];
    for (k, when) in [(create - 1, "planned"), (create, "started")] {
        for (what, node) in &theirs {
            let ctx = format!("{when}: {what}");
            let r = Rig::new("r1-b01");
            let pristine = r.w.state();
            r.w.fault.set(Some((k, Mode::CrashBefore)));
            assert!(r.run_crash(Op::Apply).is_none(), "{ctx}");
            r.w.fault.set(None);
            r.w.s
                .borrow_mut()
                .fs
                .insert(deploy::WEB_CONF.into(), node.clone());
            for op in [Op::Rollback, Op::Uninstall] {
                let rep = r.run(op);
                assert!(
                    !matches!(rep.outcome, Outcome::Done(_)),
                    "{ctx} {op:?}: {rep:?}"
                );
                assert_eq!(
                    r.w.state().fs.get(deploy::WEB_CONF),
                    Some(node),
                    "{ctx} {op:?}: the third party's object was removed"
                );
                let l = r.ledger().unwrap();
                assert!(
                    !l.managed
                        .iter()
                        .any(|a| a.target == deploy::WEB_CONF && a.state == AssetState::Managed),
                    "{ctx} {op:?}: adopted as Nagiwrap's"
                );
                assert_apache_not_reexposed(&r.w, &ctx);
            }
            // never recorded as a successful recovery while it is there;
            // once the administrator removed it, the uninstall completes
            r.w.s.borrow_mut().fs.remove(deploy::WEB_CONF);
            assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{ctx}");
            assert_pristine(&r.w, &pristine, &ctx);
        }
    }
}

#[test]
fn r1_b01_third_party_accounts_after_a_crash_are_never_adopted_or_removed() {
    let add = apply_op_index("admin UserAdd { name: \"nagiwrap-cmd\"");
    type Make = Box<dyn Fn(&mut State)>;
    let cases: Vec<(&str, Make)> = vec![
        (
            "user and group",
            Box::new(|s: &mut State| {
                s.groups.insert("nagiwrap-cmd".into(), 4000);
                s.users.insert("nagiwrap-cmd".into(), (4000, 4000));
            }),
        ),
        (
            "group only",
            Box::new(|s: &mut State| {
                s.groups.insert("nagiwrap-cmd".into(), 4000);
            }),
        ),
        (
            "user with another Nagiwrap token",
            Box::new(|s: &mut State| {
                s.groups.insert("nagiwrap-cmd".into(), 4000);
                s.users.insert("nagiwrap-cmd".into(), (4000, 4000));
                s.gecos
                    .insert("nagiwrap-cmd".into(), ledger::account_comment(1));
            }),
        ),
    ];
    for (k, when) in [(add - 1, "planned"), (add, "started")] {
        for (what, make) in &cases {
            let ctx = format!("{when}: {what}");
            let r = Rig::new("r1-b01-acct");
            r.w.fault.set(Some((k, Mode::CrashBefore)));
            assert!(r.run_crash(Op::Apply).is_none(), "{ctx}");
            r.w.fault.set(None);
            make(&mut r.w.s.borrow_mut());
            let theirs = r.w.state();
            for op in [Op::Rollback, Op::Uninstall] {
                let rep = r.run(op);
                assert!(
                    !matches!(rep.outcome, Outcome::Done(_)),
                    "{ctx} {op:?}: {rep:?}"
                );
                let s = r.w.state();
                assert_eq!(
                    s.users.get("nagiwrap-cmd"),
                    theirs.users.get("nagiwrap-cmd"),
                    "{ctx} {op:?}"
                );
                assert_eq!(
                    s.groups.get("nagiwrap-cmd"),
                    theirs.groups.get("nagiwrap-cmd"),
                    "{ctx} {op:?}"
                );
                assert!(
                    !r.ledger()
                        .unwrap()
                        .managed
                        .iter()
                        .any(|a| a.target == "nagiwrap-cmd" && a.state == AssetState::Managed),
                    "{ctx} {op:?}: adopted"
                );
            }
        }
    }
}

#[test]
fn r1_b01_what_the_crashed_apply_provably_made_is_recovered() {
    // the evidence was persisted: the objects are Nagiwrap's and go
    for pre in [
        format!("write {}", deploy::WEB_CONF),
        format!("prepdir {}", deploy::TLS_DIR),
        "admin UserAdd { name: \"nagiwrap-web\"".to_string(),
    ] {
        let k = apply_op_index(&pre);
        let r = Rig::new("r1-b01-ours");
        let pristine = r.w.state();
        r.w.fault.set(Some((k, Mode::Crash)));
        assert!(r.run_crash(Op::Apply).is_none(), "{pre}");
        r.w.fault.set(None);
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{pre}");
        assert_pristine(&r.w, &pristine, &pre);
    }
    // the evidence was not persisted (the object was made, the process
    // died before its inode was recorded): unconfirmed, kept, reported
    let k = apply_op_index(&format!("create {}", deploy::WEB_CONF));
    let r = Rig::new("r1-b01-window");
    r.w.fault.set(Some((k, Mode::Crash)));
    assert!(r.run_crash(Op::Apply).is_none());
    r.w.fault.set(None);
    let rep = r.run(Op::Uninstall);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    assert!(r.w.state().fs.contains_key(deploy::WEB_CONF));

    let l = r.ledger().unwrap();
    assert!(l
        .managed
        .iter()
        .any(|a| a.target == deploy::WEB_CONF && a.state == AssetState::Unconfirmed));
    // apply is refused while it is recorded
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::Refused(_)));
}

impl Rig {
    fn run_diag(&self, op: Op, d: &dyn Fn() -> ApplyInputs) -> install::Report {
        let d = |_: bool| d();
        self.w.now.set(self.w.now.get() + 10);
        let w = &self.w;
        let now = || {
            w.now.set(w.now.get() + 1);
            w.now.get()
        };
        let env = Env {
            host: &self.w,
            sys: &self.w,
            store: &self.store,
            now: &now,
            diagnose: Some(&d),
        };
        let i = inputs();
        install::run(&env, op, (op == Op::Apply).then_some(&i))
    }
}

#[test]
fn r1_b02_the_preconditions_are_judged_again_under_the_lock() {
    // the diagnosis before the lock passed; a later one does not. The
    // per-precondition judgement is `apply_inputs` (Phase 4-2); this is
    // about when it is made.
    let reasons = [
        "dedicated-host: Apache serves another site",
        "admin-account: no usable administrator",
        "default-password: the default password is in use",
        "cgi-trust: the CGI configuration changed",
        "port-443-conflict: another process listens on 443",
        "systemd: httpd.service changed",
    ];
    for reason in reasons {
        // 1: the final diagnosis, under the lock, before anything
        let r = Rig::new("r1-b02-final");
        let pristine = r.w.state();
        let calls = Cell::new(0);
        let d = || {
            calls.set(calls.get() + 1);
            let mut i = inputs();
            i.refusals.push((reason.into(), reason.into()));
            i
        };
        let rep = r.run_diag(Op::Apply, &d);
        assert!(
            matches!(rep.outcome, Outcome::Refused(_)),
            "{reason}: {rep:?}"
        );
        assert_eq!(calls.get(), 1, "{reason}");
        assert!(r.w.ops.borrow().is_empty(), "{reason}");
        assert_eq!(r.ledger(), None, "{reason}");
        assert_eq!(r.w.state(), pristine, "{reason}");

        // 2: right before Apache is masked: the apply stops there
        let r = Rig::new("r1-b02-recheck");
        let pristine = r.w.state();
        let calls = Cell::new(0);
        let d = || {
            calls.set(calls.get() + 1);
            let mut i = inputs();
            if calls.get() >= 2 {
                i.refusals.push((reason.into(), reason.into()));
            }
            i
        };
        let rep = r.run_diag(Op::Apply, &d);
        match &rep.outcome {
            Outcome::Failed {
                recorded: true,
                detail,
                ..
            } => assert!(detail.contains("preconditions changed"), "{detail}"),
            other => panic!("{reason}: {other:?}"),
        }
        assert_eq!(calls.get(), 2, "{reason}");
        let s = r.w.state();
        assert!(s.active.contains("httpd.service"), "{reason}");
        assert!(!r.w.masked("httpd.service") && !r.w.masked("httpd.socket"));
        assert!(!r.w.ops.borrow().iter().any(|l| l.contains("httpd")));
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
        assert_pristine(&r.w, &pristine, reason);
    }
    // a planned asset made by somebody after the first diagnosis: the plan
    // observes the layout under the lock and refuses
    let r = Rig::new("r1-b02-asset");
    let d = || {
        r.w.s
            .borrow_mut()
            .fs
            .entry(deploy::CONF_DIR.into())
            .or_insert(dir(0o755));
        inputs()
    };
    let rep = r.run_diag(Op::Apply, &d);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.ledger(), None);
}

#[test]
fn r1_b03_a_broken_apache_configuration_keeps_nagiwrap_running() {
    for op in [Op::Rollback, Op::Uninstall] {
        let r = Rig::new("r1-b03-conf");
        done(&r.run(Op::Apply));
        r.w.httpd_conf_ok.set(false);
        let n = r.w.ops.borrow().len();
        let rep = r.run(op);
        assert!(
            matches!(rep.outcome, Outcome::Refused(_)),
            "{op:?}: {rep:?}"
        );
        assert_eq!(r.w.ops.borrow().len(), n, "{op:?}: something was changed");
        assert!(r.w.state().active.contains("nagiwrap-web.socket"));
        assert_eq!(r.status().0, InstallState::Applied);
        r.w.httpd_conf_ok.set(true);
        assert!(matches!(r.run(op).outcome, Outcome::Done(_)), "{op:?}");
    }
    // an Apache that was stopped before is not started, so its
    // configuration is not a condition
    let r = Rig::new("r1-b03-conf-stopped");
    r.w.s.borrow_mut().active.remove("httpd.service");
    done(&r.run(Op::Apply));
    r.w.httpd_conf_ok.set(false);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(!r.w.state().active.contains("httpd.service"));
}

#[test]
fn r1_b03_a_restoration_is_verified_before_it_is_recorded() {
    // Apache does not start
    let r = Rig::new("r1-b03-start");
    let pristine = r.w.state();
    done(&r.run(Op::Apply));
    r.w.fail_label
        .replace(Some("admin Start([\"httpd.service\"".into()));
    let rep = r.run(Op::Rollback);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    r.w.fail_label.replace(None);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    done(&r.run(Op::Uninstall));
    assert_pristine(&r.w, &pristine, "start failure");

    // active, listening, but the authentication boundary answers
    // differently (the CGI is served without credentials)
    for op in [Op::Rollback, Op::Uninstall] {
        let r = Rig::new("r1-b03-auth");
        done(&r.run(Op::Apply));
        r.w.httpd_open.set(true);
        let rep = r.run(op);
        match &rep.outcome {
            Outcome::Failed { detail, .. } => {
                assert!(detail.contains("unauthenticated answer"), "{detail}")
            }
            other => panic!("{op:?}: {other:?}"),
        }
        r.w.httpd_open.set(false);
        assert!(matches!(r.run(op).outcome, Outcome::Done(_)), "{op:?}");
    }

    // HTTPS only (Apache on 443 alone) and HTTP only (the default world)
    for port in [443u16, 80] {
        let r = Rig::new("r1-b03-port");
        r.w.httpd_port.set(port);
        let pristine = r.w.state();
        done(&r.run(Op::Apply));
        assert_eq!(
            done(&r.run(Op::Rollback)),
            InstallState::RolledBack,
            "{port}"
        );
        assert_eq!(r.status().0, InstallState::RolledBack, "{port}");
        done(&r.run(Op::Uninstall));
        assert_pristine(&r.w, &pristine, "port");
    }
}

#[test]
fn r1_nb01_an_extra_listener_on_the_published_ports_is_drift() {
    let r = Rig::new("r1-nb01");
    done(&r.run(Op::Apply));
    assert_eq!(r.status().0, InstallState::Applied);
    r.w.extra_listener.set(true);
    let (st, c) = r.status();
    assert_eq!(st, InstallState::DriftDetected, "{:?}", c.reasons);
    assert!(
        c.reasons.iter().any(|x| x.contains("another process")),
        "{:?}",
        c.reasons
    );
}

#[test]
fn r1_nb03_an_account_somebody_uses_is_not_deleted() {
    // a member in the private group
    let r = Rig::new("r1-nb03-member");
    done(&r.run(Op::Apply));
    r.w.s
        .borrow_mut()
        .members
        .insert("nagiwrap-cmd".into(), vec!["someone".into()]);
    let rep = r.run(Op::Uninstall);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    assert!(r.w.state().users.contains_key("nagiwrap-cmd"));
    assert!(r.w.state().groups.contains_key("nagiwrap-cmd"));
    // the account's comment (its creation evidence) changed
    let r = Rig::new("r1-nb03-comment");
    done(&r.run(Op::Apply));
    r.w.s
        .borrow_mut()
        .gecos
        .insert("nagiwrap-cmd".into(), "repurposed".into());
    assert!(!matches!(r.run(Op::Uninstall).outcome, Outcome::Done(_)));
    assert!(r.w.state().users.contains_key("nagiwrap-cmd"));
}

#[test]
fn r2_b02_nss_absence_is_decided_from_the_current_configuration_only() {
    use nagiwrap::install::{nss_absence, NssAbsence};
    let sss = "passwd: sss files systemd\ngroup: sss files systemd\n";
    // (nsswitch.conf, how /etc/sssd looks, expected class)
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Sssd {
        Absent,
        /// EL8 to EL10 stock: sssd:sssd 0700, an empty conf.d
        StockEmpty,
        /// /etc/sssd without conf.d
        NoConfD,
        Conf,
        /// a configuration added later in conf.d (SSSD not restarted)
        DropIn,
        /// conf.d is not a directory
        ConfDFile,
        Unreadable,
        /// /etc/sssd writable by others
        Writable,
    }
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Want {
        Trusted,
        External,
        Unconfirmable,
        Uninterpretable,
    }
    let cases: &[(&str, Sssd, Want)] = &[
        ("passwd: files\ngroup: files\n", Sssd::Conf, Want::Trusted),
        (
            "passwd: files systemd\ngroup: files systemd\n",
            Sssd::Conf,
            Want::Trusted,
        ),
        (
            "passwd: files altfiles\ngroup: files altfiles\n",
            Sssd::Conf,
            Want::Trusted,
        ),
        (sss, Sssd::Absent, Want::Trusted),
        (sss, Sssd::StockEmpty, Want::Trusted),
        (sss, Sssd::NoConfD, Want::Trusted),
        // whether SSSD runs makes no difference (an active SSSD with an
        // offline backend answers "not found" from its cache; a stopped
        // one cannot answer): configured means unknown
        (sss, Sssd::Conf, Want::External),
        (sss, Sssd::DropIn, Want::External),
        (sss, Sssd::ConfDFile, Want::External),
        (sss, Sssd::Unreadable, Want::Unconfirmable),
        (sss, Sssd::Writable, Want::Unconfirmable),
        (
            "passwd: files ldap\ngroup: files ldap\n",
            Sssd::Absent,
            Want::External,
        ),
        (
            "passwd: files winbind\ngroup: files winbind\n",
            Sssd::Absent,
            Want::External,
        ),
        (
            "passwd: compat\ngroup: files\n",
            Sssd::Absent,
            Want::Uninterpretable,
        ),
        // passwd and group configured differently
        (
            "passwd: files\ngroup: files nis\n",
            Sssd::Absent,
            Want::External,
        ),
        (
            "passwd: files sss\ngroup: files\n",
            Sssd::Conf,
            Want::External,
        ),
        (
            "passwd: files [NOTFOUND=return] sss\ngroup: files sss\n",
            Sssd::Absent,
            Want::Uninterpretable,
        ),
        ("passwd: files\n", Sssd::Absent, Want::Uninterpretable),
        (
            "passwd: files\npasswd: files\ngroup: files\n",
            Sssd::Absent,
            Want::Uninterpretable,
        ),
        (
            "passwd: sss\ngroup: sss\n",
            Sssd::Absent,
            Want::Uninterpretable,
        ),
        ("", Sssd::Absent, Want::Uninterpretable),
    ];
    for (conf, sssd, want) in cases.iter().copied() {
        let r = Rig::new("r2-b02");
        {
            let mut s = r.w.s.borrow_mut();
            s.fs.insert("/etc/nsswitch.conf".into(), file(conf.as_bytes()));
            if sssd != Sssd::Absent {
                let mut d = dir(0o700);
                d.uid = 990;
                if sssd == Sssd::Writable {
                    d.mode = 0o777;
                }
                s.fs.insert("/etc/sssd".into(), d);
            }
            match sssd {
                Sssd::StockEmpty | Sssd::DropIn => {
                    let mut d = dir(0o711);
                    d.uid = 990;
                    s.fs.insert("/etc/sssd/conf.d".into(), d);
                    if sssd == Sssd::DropIn {
                        s.fs.insert("/etc/sssd/conf.d/ldap.conf".into(), file(b"[domain/x]\n"));
                    }
                }
                Sssd::Conf => {
                    s.fs.insert("/etc/sssd".into(), dir(0o700));
                    s.fs.insert("/etc/sssd/sssd.conf".into(), file(b"[sssd]\n"));
                }
                Sssd::ConfDFile => {
                    s.fs.insert("/etc/sssd/conf.d".into(), file(b""));
                }
                _ => {}
            }
        }
        if sssd == Sssd::Unreadable {
            r.w.sssd.replace("unreadable".into());
        }
        let got = nss_absence(&r.w);
        let class = match &got {
            NssAbsence::Trusted => Want::Trusted,
            NssAbsence::External(_) => Want::External,
            NssAbsence::Unconfirmable(_) => Want::Unconfirmable,
            NssAbsence::Uninterpretable(_) => Want::Uninterpretable,
        };
        assert_eq!(class, want, "{conf:?} {sssd:?}: {got:?}");
        let rep = r.run(Op::Apply);
        if want == Want::Trusted {
            assert_eq!(done(&rep), InstallState::Applied, "{conf:?} {sssd:?}");
            continue;
        }
        // never read as absent: apply refused before any change, with the
        // reason, and without touching SSSD or nsswitch.conf
        let Outcome::Refused(why) = &rep.outcome else {
            panic!("{conf:?} {sssd:?}: {:?}", rep.outcome)
        };
        let reason = got.reason().unwrap();
        assert!(
            why.iter().any(|(_, en)| en.contains(reason)),
            "{conf:?} {sssd:?}: {why:?}"
        );
        assert!(
            why.iter()
                .all(|(_, en)| !en.contains("stop SSSD") || en.contains("does not stop SSSD"))
                && why.iter().all(|(ja, _)| !ja.is_empty())
        );
        assert!(r.w.ops.borrow().is_empty(), "{conf:?} {sssd:?}");
        assert_eq!(r.status().0, InstallState::Unknown, "{conf:?} {sssd:?}");
    }
    // getent itself failing (a timeout or an abnormal exit): unknown
    let r = Rig::new("r2-b02-getent");
    r.w.getent_ok.set(false);
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::Refused(_)));
    assert!(r.w.ops.borrow().is_empty());
}

#[test]
fn r1_b01_a_third_party_unit_at_a_planned_name_is_never_stopped() {
    // real-OS finding (Rocky 9/10): the apply dies before it writes the
    // cmd service; a third party places (and loads) a unit with that name.
    // The recovery stops only units whose file is proven Nagiwrap's.
    let unit = "nagiwrap-cmd.service";
    let path = format!("{}/{unit}", deploy::UNIT_DIR);
    let k = apply_op_index(&format!("create {path}"));
    for op in [Op::Rollback, Op::Uninstall] {
        let r = Rig::new("r1-b01-unit");
        r.w.fault.set(Some((k - 1, Mode::CrashBefore)));
        assert!(r.run_crash(Op::Apply).is_none());
        r.w.fault.set(None);
        let theirs = file(b"[Unit]\nDescription=third party\n");
        {
            let mut s = r.w.s.borrow_mut();
            s.fs.insert(path.clone(), theirs.clone());
            s.view
                .insert(unit.into(), ("loaded".into(), "disabled".into()));
        }
        r.w.ops.borrow_mut().clear();
        let _ = r.run(op);
        let stops: Vec<String> =
            r.w.ops
                .borrow()
                .iter()
                .filter(|l| l.starts_with("admin Stop"))
                .cloned()
                .collect();
        assert!(
            stops.iter().all(|l| !l.contains(unit)),
            "{op:?}: a third party's unit was stopped: {stops:?}"
        );
        assert_eq!(r.w.state().fs.get(&path), Some(&theirs), "{op:?}");
        assert_apache_not_reexposed(&r.w, &format!("{op:?}"));
    }
}

#[test]
fn r1_b03_apache_listeners_changed_after_a_restoration_are_not_drift() {
    // real-OS finding: the restoration is verified when it completes; the
    // administrator may change Apache's listeners afterwards (here: HTTP
    // only on 8080 instead of 80) without that being Nagiwrap's drift,
    // and a new introduction may begin
    let r = Rig::new("r1-b03-after");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    r.w.httpd_port.set(8080);
    assert_eq!(r.status().0, InstallState::Removed);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
}

// ------------------------------------------------------- Phase 4-2-R2

const MASK: &str = "/etc/systemd/system/httpd.service";
const WEB_LINK: &str = "/etc/systemd/system/sockets.target.wants/nagiwrap-web.socket";

fn link_node(target: &str, ino: u64, ctime: i64) -> Node {
    Node {
        obj: Obj::Link(target.into()),
        uid: 0,
        gid: 0,
        mode: 0o777,
        ino,
        ctime,
    }
}

/// The restoration was refused before any change: the host is exactly
/// as it was, and the record still says it needs a decision.
fn assert_refused_unchanged(r: &Rig, rep: &install::Report, before: &State, ctx: &str) {
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{ctx}: {rep:?}");
    assert!(r.w.ops.borrow().is_empty(), "{ctx}: {:?}", r.w.ops.borrow());
    assert_eq!(r.w.state(), *before, "{ctx}");
}

#[test]
fn r2_b01_a_link_existing_before_apply_is_never_taken_over() {
    for (path, target) in [
        (MASK, "/dev/null"),
        (WEB_LINK, "/etc/systemd/system/nagiwrap-web.socket"),
    ] {
        let r = Rig::new("r2-b01-pre");
        r.w.s
            .borrow_mut()
            .fs
            .insert(path.into(), link_node(target, 0, 7));
        let before = r.w.state();
        let rep = r.run(Op::Apply);
        assert!(
            matches!(rep.outcome, Outcome::Refused(_)),
            "{path}: {rep:?}"
        );
        assert!(r.w.ops.borrow().is_empty(), "{path}");
        assert_eq!(r.w.state(), before, "{path}");
    }
}

#[test]
fn r2_b01_links_made_by_a_third_party_after_an_interrupted_apply_are_kept() {
    // the apply dies right before it creates the link; a third party then
    // makes a link at that name — the same target or another one. Neither
    // is ever removed, and the Apache mask is never lifted (so Apache is
    // never started through it).
    for (path, target) in [
        (MASK, "/dev/null"),
        (MASK, "/etc/systemd/system/other.service"),
        (WEB_LINK, "/etc/systemd/system/nagiwrap-web.socket"),
    ] {
        // the crash before the step began (its link step never started:
        // the link is not Nagiwrap's), or right before `symlinkat` once the
        // step was recorded started (Nagiwrap cannot tell: unconfirmed)
        for (op, started) in [
            (Op::Rollback, false),
            (Op::Uninstall, false),
            (Op::Rollback, true),
            (Op::Uninstall, true),
        ] {
            let ctx = format!("{path} -> {target} {op:?} started={started}");
            let k = apply_op_index(&format!("symlink {path}"));
            let r = Rig::new("r2-b01-third");
            r.w.fault
                .set(Some((if started { k } else { k - 1 }, Mode::CrashBefore)));
            assert!(r.run_crash(Op::Apply).is_none(), "{ctx}");
            r.w.fault.set(None);
            r.w.s
                .borrow_mut()
                .fs
                .insert(path.into(), link_node(target, 4242, 99));
            let before = r.w.state();
            let starts = r.w.httpd_starts.get();
            r.w.ops.borrow_mut().clear();
            let rep = r.run(op);
            assert_refused_unchanged(&r, &rep, &before, &ctx);
            let Outcome::Refused(why) = &rep.outcome else {
                unreachable!()
            };
            let expect = if started {
                "cannot confirm it is its own"
            } else {
                "is not the link Nagiwrap made"
            };
            assert!(
                why.iter()
                    .any(|(_, en)| en.contains(path) && en.contains(expect)),
                "{ctx}: {why:?}"
            );
            assert_eq!(r.w.httpd_starts.get(), starts, "{ctx}");
            assert!(r.w.state().fs.contains_key(path), "{ctx}");
            // never reported as restored
            assert!(
                matches!(
                    r.status().0,
                    InstallState::Failed | InstallState::Interrupted
                ),
                "{ctx}"
            );
        }
    }
}

#[test]
fn r2_b01_a_link_made_right_before_the_crash_is_unconfirmed_and_kept() {
    // the crash comes after `symlinkat` and before its identity was
    // persisted: Nagiwrap may have made it, but cannot show it
    for path in [MASK, WEB_LINK] {
        let k = apply_op_index(&format!("symlink {path}"));
        let r = Rig::new("r2-b01-window");
        r.w.fault.set(Some((k, Mode::Crash)));
        assert!(r.run_crash(Op::Apply).is_none(), "{path}");
        r.w.fault.set(None);
        let l = r.ledger().unwrap();
        assert_eq!(
            ledger::link_evidence(&l, path),
            ledger::LinkEvidence::Unconfirmed,
            "{path}"
        );
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Uninstall);
        assert_refused_unchanged(&r, &rep, &before, path);
        let Outcome::Refused(why) = &rep.outcome else {
            unreachable!()
        };
        assert!(
            why.iter()
                .any(|(_, en)| en.contains("cannot confirm it is its own")),
            "{path}: {why:?}"
        );
        // no deletion command is put forward
        assert!(
            why.iter().all(|(_, en)| !en.contains("rm -")
                && !en.contains("`rm")
                && !en.contains("unlink ")),
            "{why:?}"
        );
        // the administrator removes it; the same uninstall then completes
        r.w.s.borrow_mut().fs.remove(path);
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{path}");
    }
}

#[test]
fn r2_b01_a_link_whose_evidence_was_persisted_is_recovered() {
    // the crash comes right after the evidence: the link is provably
    // Nagiwrap's and the recovery removes exactly it
    for path in [MASK, WEB_LINK] {
        let k = apply_op_index(&format!("symlink {path}"));
        let r = Rig::new("r2-b01-proven");
        let pristine = r.w.state();
        r.w.fault.set(Some((k + 1, Mode::CrashBefore)));
        assert!(r.run_crash(Op::Apply).is_none(), "{path}");
        r.w.fault.set(None);
        assert!(matches!(
            ledger::link_evidence(&r.ledger().unwrap(), path),
            ledger::LinkEvidence::Proven(_)
        ));
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{path}");
        assert_pristine(&r.w, &pristine, path);
    }
}

#[test]
fn r2_b01_a_replaced_link_is_drift_and_is_never_removed() {
    // after a complete apply the real link is replaced: by a third party's
    // link to the same target (a new inode, or the very inode number
    // reused with a later change time), or by a file or a directory
    let cases: Vec<(&str, Node)> = vec![
        (MASK, link_node("/dev/null", 0, 5)),
        (
            WEB_LINK,
            link_node("/etc/systemd/system/nagiwrap-web.socket", 0, 5),
        ),
        (MASK, file(b"")),
        (WEB_LINK, dir(0o755)),
    ];
    for (i, (path, node)) in cases.into_iter().enumerate() {
        for op in [Op::Rollback, Op::Uninstall] {
            let ctx = format!("case {i} {path} {op:?}");
            let r = Rig::new("r2-b01-swap");
            done(&r.run(Op::Apply));
            let mut node = node.clone();
            if i == 0 {
                // the same inode number, a later change time
                let cur = r.w.state().fs[path].clone();
                node.ino = cur.ino;
                node.ctime = cur.ctime + 1;
            }
            r.w.s.borrow_mut().fs.insert(path.into(), node.clone());
            let (st, c) = r.status();
            assert_eq!(st, InstallState::DriftDetected, "{ctx}");
            assert!(c.reasons.iter().any(|x| x.contains(path)), "{ctx}: {c:?}");
            let before = r.w.state();
            r.w.ops.borrow_mut().clear();
            let rep = r.run(op);
            assert_refused_unchanged(&r, &rep, &before, &ctx);
            assert_eq!(r.w.state().fs[path], node, "{ctx}");
            assert!(!r.w.state().active.contains("httpd.service"), "{ctx}");
            // the administrator removes what replaced the link: the drift
            // stays (Nagiwrap's link is gone), and the explicit operation
            // completes without the link (never a dead end)
            r.w.s.borrow_mut().fs.remove(path);
            assert_eq!(r.status().0, InstallState::DriftDetected, "{ctx}");
            done(&r.run(op));
            assert!(!r.w.state().fs.contains_key(path), "{ctx}");
            if op == Op::Uninstall {
                assert_eq!(r.status().0, InstallState::Removed, "{ctx}");
            } else {
                assert_eq!(r.status().0, InstallState::RolledBack, "{ctx}");
                done(&r.run(Op::Uninstall));
            }
            assert!(r.w.state().active.contains("httpd.service"), "{ctx}");
        }
    }
}

#[test]
fn r2_b01_own_links_are_restored_and_removed_by_their_identity() {
    let r = Rig::new("r2-b01-own");
    let pristine = r.w.state();
    done(&r.run(Op::Apply));
    let l = r.ledger().unwrap();
    for x in deploy::links() {
        let n = r.w.state().fs[&x.path].clone();
        assert_eq!(
            ledger::link_evidence(&l, &x.path),
            ledger::LinkEvidence::Proven(ledger::Proof::Link {
                dev: 1,
                ino: n.ino,
                ctime_ns: n.ctime
            }),
            "{}",
            x.path
        );
    }
    done(&r.run(Op::Rollback));
    for x in deploy::links() {
        assert!(!r.w.state().fs.contains_key(&x.path), "{}", x.path);
    }
    // the rollback carried each link's evidence into its unlink step
    let l = r.ledger().unwrap();
    assert!(l
        .steps
        .iter()
        .filter(|s| s.id.starts_with("unlink-"))
        .all(|s| matches!(s.proof, Some(ledger::Proof::Link { .. }))));
    done(&r.run(Op::Apply));
    done(&r.run(Op::Uninstall));
    assert_pristine(&r.w, &pristine, "own links");
}

#[test]
fn r2_b01_a_schema_5_record_never_promotes_its_links() {
    // a record written before link evidence existed: its links are
    // unconfirmed (the restoration is refused, nothing changes), never
    // taken as Nagiwrap's by their target
    let r = Rig::new("r2-b01-schema5");
    done(&r.run(Op::Apply));
    let path = format!("{}/{}", r.dir, ledger::FILE);
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v["schema"] = 5.into();
    for s in v["steps"].as_array_mut().unwrap() {
        if s["proof"].get("link").is_some() {
            s["proof"] = serde_json::Value::Null;
        }
    }
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    let l = r.ledger().unwrap();
    assert_eq!(l.schema, 5);
    assert_eq!(
        ledger::link_evidence(&l, MASK),
        ledger::LinkEvidence::Unconfirmed
    );
    let before = r.w.state();
    for op in [Op::Rollback, Op::Uninstall] {
        r.w.ops.borrow_mut().clear();
        let rep = r.run(op);
        assert_refused_unchanged(&r, &rep, &before, &format!("{op:?}"));
    }
    // a schema 5 record cannot carry link evidence
    v["steps"][0]["proof"] = serde_json::json!({"link": {"dev": 1, "ino": 2, "ctime_ns": 3}});
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(r.store.load().is_err());
}

#[test]
fn r2_nb02_apache_is_the_administrators_after_a_removal() {
    let r = Rig::new("r2-nb02");
    done(&r.run(Op::Apply));
    done(&r.run(Op::Uninstall));
    assert_eq!(r.status().0, InstallState::Removed);
    // stop, disable, mask, reconfigure, start again: none of it is drift
    type Change = Box<dyn Fn(&World)>;
    let changes: Vec<Change> = vec![
        Box::new(|w: &World| {
            w.s.borrow_mut().active.remove("httpd.service");
        }),
        Box::new(|w: &World| {
            let mut s = w.s.borrow_mut();
            s.fs.remove("/etc/systemd/system/multi-user.target.wants/httpd.service");
            refresh(&mut s);
        }),
        Box::new(|w: &World| {
            let mut s = w.s.borrow_mut();
            s.fs.insert(MASK.into(), link_node("/dev/null", 0, 3));
            refresh(&mut s);
        }),
        Box::new(|w: &World| {
            let mut s = w.s.borrow_mut();
            s.fs.remove(MASK);
            s.fs.insert(
                "/etc/httpd/conf.d/local.conf".into(),
                file(b"Listen 8080\n"),
            );
            refresh(&mut s);
        }),
        Box::new(|w: &World| {
            w.s.borrow_mut().active.insert("httpd.service".into());
            w.httpd_port.set(443);
        }),
    ];
    for (i, c) in changes.iter().enumerate() {
        c(&r.w);
        let (st, chk) = r.status();
        assert_eq!(st, InstallState::Removed, "change {i}: {chk:?}");
    }
    // Nagios keeps running throughout
    assert!(r.w.state().active.contains("nagios.service"));
    // re-introduced on a new baseline (Apache now on 443 only)
    let old = r.ledger().unwrap().baseline.baseline_id.clone();
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let l = r.ledger().unwrap();
    assert_ne!(l.baseline.baseline_id, old);
    assert!(l.baseline.listeners.iter().all(|x| x.port == 443));
    // and rolled back to that new baseline
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(r.w.state().active.contains("httpd.service"));
    // a Nagiwrap object left at its name after a removal stays drift
    let r = Rig::new("r2-nb02-orphan");
    done(&r.run(Op::Apply));
    done(&r.run(Op::Uninstall));
    r.w.s.borrow_mut().fs.insert(
        WEB_LINK.into(),
        link_node("/etc/systemd/system/nagiwrap-web.socket", 0, 1),
    );
    assert_eq!(r.status().0, InstallState::DriftDetected);
}

#[test]
fn r2_nb02_apply_rollback_uninstall_with_apache_stopped_before() {
    let r = Rig::new("r2-nb02-stopped");
    r.w.s.borrow_mut().active.remove("httpd.service");
    let pristine = r.w.state();
    done(&r.run(Op::Apply));
    done(&r.run(Op::Rollback));
    assert!(!r.w.state().active.contains("httpd.service"));
    done(&r.run(Op::Apply));
    let rep = r.run(Op::Uninstall);
    assert_eq!(done(&rep), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "stopped before");
    // the scope of the check says there was nothing to compare
    assert!(rep
        .notices
        .iter()
        .any(|(_, en)| en.contains("nothing listened on 80/443 before")));
}

#[test]
fn r2_nb01_an_unconfirmable_authentication_boundary_refuses_apply() {
    // Apache bound to a specific address only: loopback cannot reach it,
    // so a later restoration could not be confirmed — apply refuses
    let r = Rig::new("r2-nb01-ip");
    r.w.httpd_addr.replace("192.0.2.10".into());
    let before = r.w.state();
    let rep = r.run(Op::Apply);
    let Outcome::Refused(why) = &rep.outcome else {
        panic!("{rep:?}")
    };
    assert!(
        why.iter()
            .any(|(_, en)| en.contains("192.0.2.10") && en.contains("cannot be confirmed")),
        "{why:?}"
    );
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.w.state(), before);
    // a normal restoration states what it checked and what it did not
    let r = Rig::new("r2-nb01-scope");
    done(&r.run(Op::Apply));
    let rep = r.run(Op::Rollback);
    done(&rep);
    assert!(rep.notices.iter().any(|(ja, en)| en.contains("port 80")
        && en.contains("Authenticated CGI operations were not checked")
        && ja.contains("認証済み CGI 操作は確認していません")));
}

#[test]
fn r2_nb01_an_empty_comparison_is_no_restoration() {
    // a record whose baseline lists Apache's listener but no answer for it
    // (a specific address): the restoration is not recorded complete
    let l = {
        let r = Rig::new("r2-nb01-empty");
        done(&r.run(Op::Apply));
        r.ledger().unwrap()
    };
    let mut ls = l.baseline.listeners.clone();
    assert!(!ls.is_empty());
    assert!(install::auth_coverage(&ls, &l.baseline.auth).is_ok());
    assert!(install::auth_coverage(&ls, &[]).is_err());
    let err = vec![ledger::AuthSnap {
        port: ls[0].port,
        tls: false,
        result: "error connect".into(),
    }];
    assert!(install::auth_coverage(&ls, &err).is_err());
    ls.clear();
    assert!(install::auth_coverage(&ls, &[]).is_ok());
}

#[test]
fn r2_nb04_view_locks_not_made_by_the_view_are_kept() {
    // Phase 4-2-R3: the lock files are registered assets; one changed by
    // somebody else is drift and refuses the uninstall before any change
    for (i, tweak) in [
        // a third party's file at the regular name
        |n: &mut Node| n.uid = 4321,
        // group-readable
        |n: &mut Node| n.mode = 0o640,
        // a symlink at the regular name
        |n: &mut Node| n.obj = Obj::Link("/etc/shadow".into()),
    ]
    .into_iter()
    .enumerate()
    {
        let r = Rig::new("r2-nb04");
        done(&r.run(Op::Apply));
        let p = format!("{}/{}", deploy::VIEW_DIR, deploy::VIEW_LOCK);
        tweak(r.w.s.borrow_mut().fs.get_mut(&p).unwrap());
        let n = r.w.state().fs[&p].clone();
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Uninstall);
        assert_refused_unchanged(&r, &rep, &before, &format!("case {i}"));
        let st = r.w.state();
        assert_eq!(st.fs[&p], n, "case {i}");
        assert!(st
            .fs
            .contains_key(&format!("{}/{}", deploy::VIEW_DIR, deploy::VIEW_LOCKS[1])));
    }
}

#[test]
fn r2_nb05_another_socket_unit_on_the_published_ports_is_not_nagiwraps() {
    let r = Rig::new("r2-nb05");
    done(&r.run(Op::Apply));
    assert_eq!(r.status().0, InstallState::Applied);
    r.w.foreign_socket.set(true);
    let (st, c) = r.status();
    assert_eq!(st, InstallState::DriftDetected);
    assert!(
        c.reasons.iter().any(|x| x.contains("other-web.socket")),
        "{c:?}"
    );
    // a listing line that is neither a socket's nor a continuation line
    // leaves the mapping unconfirmed, never confirmed
    r.w.foreign_socket.set(false);
    assert_eq!(r.status().0, InstallState::Applied);
    r.w.garbled_sockets.set(true);
    let (st, c) = r.status();
    assert_eq!(st, InstallState::Unknown, "{c:?}");
}

#[test]
fn r2_nb06_settle_waits_are_not_real_sleeps_in_the_fixture() {
    // an Apache that never gets its listeners back: the restoration waits
    // its bounded settle, asked of `Sys::pause` (the real host sleeps)
    let r = Rig::new("r2-nb06");
    done(&r.run(Op::Apply));
    r.w.httpd_no_listen.set(true);
    let t = std::time::Instant::now();
    let rep = r.run(Op::Rollback);
    assert!(matches!(rep.outcome, Outcome::Failed { .. }), "{rep:?}");
    assert!(r.w.pauses.get() > 0);
    assert!(t.elapsed() < std::time::Duration::from_secs(5));
}

// ------------------------------------------------- Phase 4-2-R3 (B01)

/// Phase 4-2-R3: what apply registers for the inside of its directories.
#[test]
fn r3_b01_apply_registers_the_lock_files_with_their_creation_evidence() {
    let r = Rig::new("r3-locks");
    done(&r.run(Op::Apply));
    let l = r.ledger().unwrap();
    let st = r.w.state();
    let view_uid = st.users["nagiwrap-view"].0;
    for p in deploy::LOCK_FILES {
        let m = l
            .managed
            .iter()
            .find(|m| m.target == p && m.state == AssetState::Managed)
            .unwrap_or_else(|| panic!("{p} not registered"));
        assert!(
            matches!(m.proof, Some(ledger::Proof::Inode { .. })),
            "{p}: {:?}",
            m.proof
        );
        let n = &st.fs[p];
        assert_eq!(n.mode, 0o600, "{p}");
        // one random line, recorded by its hash (Content::Lock)
        let Obj::File(bytes) = &n.obj else {
            panic!("{p}: {:?}", n.obj)
        };
        assert!(
            bytes.starts_with(b"nagiwrap lock ") && bytes.len() == 47,
            "{p}"
        );
        assert_eq!(
            m.expected.as_ref().and_then(|e| e.sha256.clone()),
            Some(hex(bytes)),
            "{p}"
        );
        let want = if p.starts_with(deploy::VIEW_DIR) {
            view_uid
        } else {
            0
        };
        assert_eq!(n.uid, want, "{p}");
    }
    // the normal cycle removes them by their identity, and re-apply works
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    let st = r.w.state();
    for p in deploy::LOCK_FILES {
        assert!(!st.fs.contains_key(p), "{p}");
    }
    for d in [
        deploy::TLS_DIR,
        deploy::VIEW_DIR,
        deploy::RUN_DIR,
        deploy::RUN_WEB_DIR,
    ] {
        assert!(!st.fs.contains_key(d), "{d}");
    }
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
}

/// Phase 4-2-R3: a lock file replaced by one with the same name, owner,
/// type, mode and link count (another inode) is not Nagiwrap's: drift,
/// the uninstall refuses before any change and it is kept.
#[test]
fn r3_b01_a_same_attribute_replacement_of_a_lock_is_kept() {
    for p in deploy::LOCK_FILES {
        let r = Rig::new("r3-lock-swap");
        done(&r.run(Op::Apply));
        {
            let mut s = r.w.s.borrow_mut();
            s.next_ino += 1;
            let ino = s.next_ino;
            s.fs.get_mut(p).unwrap().ino = ino;
        }
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Uninstall);
        assert_refused_unchanged(&r, &rep, &before, p);
        assert_ne!(r.status().0, InstallState::Removed, "{p}");
    }
    // deleted and re-created with the same name and attributes on a file
    // system that reuses the inode number at once (XFS, seen on EL7): the
    // device/inode is the recorded one; the content (the random line of
    // the lock Nagiwrap made) is not
    for p in deploy::LOCK_FILES {
        let r = Rig::new("r3-lock-reuse");
        done(&r.run(Op::Apply));
        match &r.w.state().fs[p].obj {
            Obj::File(b) => assert!(b.starts_with(b"nagiwrap lock ") && b.len() == 47, "{p}"),
            o => panic!("{p}: {o:?}"),
        }
        r.w.s.borrow_mut().fs.get_mut(p).unwrap().obj = Obj::File(Vec::new());
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Uninstall);
        assert_refused_unchanged(&r, &rep, &before, p);
        assert_ne!(r.status().0, InstallState::Removed, "{p}");
    }
}

/// Phase 4-2-R3: a lock file somebody holds is never removed; the
/// uninstall stops (recorded, never "removed") and an explicit re-run
/// completes once it is released.
#[test]
fn r3_b01_a_lock_in_use_is_kept_and_a_rerun_completes() {
    for p in deploy::LOCK_FILES {
        let r = Rig::new("r3-lock-held");
        done(&r.run(Op::Apply));
        r.w.held.borrow_mut().insert(p.to_string());
        let rep = r.run(Op::Uninstall);
        assert!(
            matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
            "{p}: {rep:?}"
        );
        assert!(r.w.state().fs.contains_key(p), "{p}");
        assert_ne!(r.status().0, InstallState::Removed, "{p}");
        r.w.held.borrow_mut().clear();
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{p}");
        assert!(!r.w.state().fs.contains_key(p));
    }
}

/// Phase 4-2-R3: in the TLS store only what the store's record shows it
/// made is removed. A third party's directory with a regular generation
/// name, a work-directory name, a record-like name, or an extra file in a
/// generation refuses the uninstall before any change and is kept; once
/// it is gone, the same explicit uninstall completes.
#[test]
fn r3_b01_third_party_entries_in_the_tls_store_are_kept() {
    let g1 = format!("{}/g000001", deploy::TLS_DIR);
    let cases: Vec<(&str, Vec<(String, Node)>)> = vec![
        (
            "generation name",
            vec![(format!("{}/g000002", deploy::TLS_DIR), dir(0o750))],
        ),
        (
            "work name",
            vec![(format!("{}/.tmp-g000002", deploy::TLS_DIR), dir(0o700))],
        ),
        (
            "record name",
            vec![(
                format!("{}/.current-g000002.tmp", deploy::TLS_DIR),
                file(b""),
            )],
        ),
        (
            "journal name",
            vec![(format!("{}/.stage-g000002", deploy::TLS_DIR), file(b""))],
        ),
        (
            "old temp name",
            vec![(format!("{}/.current.tmp", deploy::TLS_DIR), file(b""))],
        ),
        (
            "regular root files in a generation",
            vec![
                (format!("{}/g000003", deploy::TLS_DIR), dir(0o750)),
                (format!("{}/g000003/cert.pem", deploy::TLS_DIR), file(b"c")),
                (format!("{}/g000003/key.pem", deploy::TLS_DIR), file(b"k")),
            ],
        ),
        (
            "extra file in the store's generation",
            vec![(format!("{g1}/extra.pem"), file(b"x"))],
        ),
    ];
    for (what, nodes) in cases {
        let r = Rig::new("r3-tls-3p");
        done(&r.run(Op::Apply));
        for (p, n) in &nodes {
            r.w.s.borrow_mut().fs.insert(p.clone(), n.clone());
        }
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Uninstall);
        assert_refused_unchanged(&r, &rep, &before, what);
        // removed by the administrator: the same uninstall completes
        for (p, _) in nodes.iter().rev() {
            r.w.s.borrow_mut().fs.remove(p);
        }
        assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{what}");
        assert!(!r.w.state().fs.contains_key(deploy::TLS_DIR), "{what}");
    }
    // the store's generation replaced by a same-named directory (another
    // object): kept
    let r = Rig::new("r3-tls-swap");
    done(&r.run(Op::Apply));
    r.w.s.borrow_mut().fs.get_mut(&g1).unwrap().ino = 77;
    let before = r.w.state();
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Uninstall);
    assert_refused_unchanged(&r, &rep, &before, "replaced generation");
}

/// Phase 4-2-R3: the runtime directories are systemd's. A normal stop
/// removes them; one that holds a third party's file after the units
/// stopped (or a directory a third party made) is never removed: the
/// uninstall is recorded as failed, never as removed, and an explicit
/// re-run completes once the administrator moved it away.
#[test]
fn r3_b01_runtime_directories_are_never_removed_by_nagiwrap() {
    // a third party's file in /run/nagiwrap: systemd's rmdir leaves it
    let r = Rig::new("r3-run-file");
    done(&r.run(Op::Apply));
    let f = format!("{}/admin-note", deploy::RUN_DIR);
    r.w.s.borrow_mut().fs.insert(f.clone(), file(b"x"));
    let rep = r.run(Op::Uninstall);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    assert!(r.w.state().fs.contains_key(&f));
    assert!(r.w.state().fs.contains_key(deploy::RUN_DIR));
    assert_ne!(r.status().0, InstallState::Removed);
    // the same uninstall again, with the directory still there: nothing
    // removed (empty now or not, it is not shown to be Nagiwrap's)
    r.w.s.borrow_mut().fs.remove(&f);
    let rep = r.run(Op::Uninstall);
    assert!(!matches!(rep.outcome, Outcome::Done(_)), "{rep:?}");
    assert!(r.w.state().fs.contains_key(deploy::RUN_DIR));
    // moved away by the administrator: completes
    r.w.s.borrow_mut().fs.remove(deploy::RUN_DIR);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    // a third party's empty directory with the web's attributes, made
    // after the web stopped: kept
    let r = Rig::new("r3-run-dir");
    done(&r.run(Op::Apply));
    let web_gid = r.w.state().groups["nagiwrap-web"];
    let mut n = dir(0o750);
    n.gid = web_gid;
    // put there after the web stopped (right before the store is cleared)
    r.w.swap.replace(Some((
        format!("cleartls {}", deploy::TLS_DIR),
        deploy::RUN_WEB_DIR.into(),
        n,
    )));
    let rep = r.run(Op::Uninstall);
    r.w.swap.replace(None);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    assert!(r.w.state().fs.contains_key(deploy::RUN_WEB_DIR));
    assert_ne!(r.status().0, InstallState::Removed);
    r.w.s.borrow_mut().fs.remove(deploy::RUN_WEB_DIR);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    // a directory that exists before apply: apply refuses, nothing changed
    let r = Rig::new("r3-run-pre");
    r.w.s
        .borrow_mut()
        .fs
        .insert(deploy::RUN_WEB_DIR.into(), dir(0o750));
    let before = r.w.state();
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert!(r.w.ops.borrow().is_empty());
    assert_eq!(r.w.state(), before);
}

/// Phase 4-2-R3 (NB02): SSSD with no standard configuration — not
/// running or running with its standard command line is trusted (EL8's
/// implicit files domain); running with a configuration named on its
/// command line, or a state that cannot be read, cannot be confirmed.
#[test]
fn r3_nb02_sssd_running_without_its_standard_configuration() {
    use nagiwrap::install::NssAbsence;
    let r = Rig::new("r3-sssd");
    r.w.s.borrow_mut().fs.insert(
        "/etc/nsswitch.conf".into(),
        file(b"passwd: files sss systemd\ngroup: files sss systemd\n"),
    );
    let show = |state: &str, exec: &str| {
        format!("LoadState=loaded\nActiveState={state}\nExecStart={exec}\n")
    };
    let std_exec = "{ path=/usr/sbin/sssd ; argv[]=/usr/sbin/sssd -i ${DEBUG_LOGGER} ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }";
    for (answer, trusted) in [
        (show("inactive", ""), true),
        (show("failed", ""), true),
        (
            "LoadState=not-found\nActiveState=inactive\nExecStart=\n".to_string(),
            true,
        ),
        (show("active", std_exec), true),
        (
            show("active", &std_exec.replace("-i ", "-i -c /opt/sssd.conf ")),
            false,
        ),
        (
            show(
                "active",
                &std_exec.replace("-i ", "-i --config=/opt/sssd.conf "),
            ),
            false,
        ),
        (
            show("active", &std_exec.replace("-i ", "-i -c/opt/sssd.conf ")),
            false,
        ),
        (show("active", "garbage"), false),
        (show("maintenance", ""), false),
        (
            "LoadState=masked\nActiveState=inactive\n".to_string(),
            false,
        ),
    ] {
        r.w.sssd_show.replace(answer.clone());
        let got = install::nss_absence(&r.w);
        assert_eq!(
            matches!(got, NssAbsence::Trusted),
            trusted,
            "{answer:?}: {got:?}"
        );
    }
}

// ------------------------------------------------- Phase 4-3-R1 (refresh)

fn conf_mode(w: &World) -> u32 {
    w.s.borrow().fs["/etc/nagios"].mode
}

fn set_conf(w: &World, mode: u32, ino: u64) {
    let mut s = w.s.borrow_mut();
    let n = s.fs.get_mut("/etc/nagios").unwrap();
    n.mode = mode;
    n.ino = ino;
}

/// P43-A02: apply masks the template of Apache's instance service as well,
/// with its evidence; rollback and uninstall remove it.
#[test]
fn p43r1_a02_the_template_is_masked_with_evidence() {
    let r = Rig::new("tmpl");
    let pristine = r.w.state();
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert!(r.w.masked("httpd@.service"));
    let l = r.ledger().unwrap();
    let p = "/etc/systemd/system/httpd@.service";
    assert!(matches!(
        ledger::link_evidence(&l, p),
        ledger::LinkEvidence::Proven(_)
    ));
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(!r.w.masked("httpd@.service"));
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "after uninstall");
}

/// P43-A02: an instance of the template in use, or a unit file of an
/// instance (loaded instead of the masked template), refuses apply before
/// any change.
#[test]
fn p43r1_a02_an_apache_instance_refuses_apply() {
    for p in [
        "/etc/systemd/system/httpd@site.service",
        "/etc/systemd/system/multi-user.target.wants/httpd@site.service",
        "/run/systemd/system/httpd@x.service.d",
        "loaded: httpd@site.service loaded active running The Apache HTTP Server",
        "loaded: \u{25cf} httpd@site.service loaded failed failed The Apache HTTP Server",
        "loaded: httpd@site.service masked activating start The Apache HTTP Server",
    ] {
        let r = Rig::new("inst");
        {
            let mut s = r.w.s.borrow_mut();
            for d in ["/run/systemd", "/run/systemd/system"] {
                s.fs.insert(d.into(), dir(0o755));
            }
            if let Some(l) = p.strip_prefix("loaded: ") {
                r.w.httpd_instances.replace(format!("{l}\n"));
            } else {
                s.fs.insert(
                    p.into(),
                    if p.ends_with(".d") {
                        dir(0o755)
                    } else {
                        file(b"[Service]\n")
                    },
                );
            }
        }
        let before = r.w.state();
        let rep = r.run(Op::Apply);
        let Outcome::Refused(why) = &rep.outcome else {
            panic!("{p}: {rep:?}")
        };
        assert!(
            why.iter().any(|(_, en)| en.contains("instance")),
            "{p}: {why:?}"
        );
        assert_eq!(r.w.state().fs, before.fs, "{p}");
        assert_eq!(r.w.httpd_starts.get(), 0);
    }
}

/// P43-A02 / A04: a mask removed after the introduction (a third party's
/// unmask) is drift; apply masks it again without starting Apache, and the
/// restorations work after.
#[test]
fn p43r1_a04_an_unmask_is_repaired_by_apply() {
    let r = Rig::new("unmask");
    let pristine = r.w.state();
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    r.w.s
        .borrow_mut()
        .fs
        .remove("/etc/systemd/system/httpd.service");
    assert_eq!(r.status().0, InstallState::DriftDetected);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert!(r.w.masked("httpd.service"));
    assert_eq!(r.status().0, InstallState::Applied);
    assert!(ledger::is_refresh(&r.ledger().unwrap()));
    assert_eq!(r.w.httpd_starts.get(), 0);
    // nothing left to do
    assert!(matches!(
        r.run(Op::Apply).outcome,
        Outcome::NoOp(InstallState::Applied)
    ));
    // a mask replaced by somebody else's link is not taken over
    let before = r.w.state();
    r.w.s.borrow_mut().fs.insert(
        "/etc/systemd/system/httpd.socket".into(),
        link_node("/dev/null", 4242, 77),
    );
    let before2 = r.w.state();
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before2.fs);
    r.w.s.borrow_mut().fs = before.fs.clone();
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "after uninstall");
}

/// P43-A03: on EL9 a group-writable /etc/nagios loses only its group write
/// (evidence in the ledger); uninstall puts it back on that very directory.
#[test]
fn p43r1_a03_group_write_removed_and_put_back_on_el9() {
    let r = Rig::new("conf9");
    set_conf(&r.w, 0o775, 501);
    let pristine = r.w.state();
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(conf_mode(&r.w), 0o755);
    let l = r.ledger().unwrap();
    let (dev, ino, b) = ledger::conf_record(&l, "/etc/nagios").expect("evidence");
    assert_eq!((dev, ino, b.mode), (1, 501, Some(0o775)));
    assert!(
        !l.managed.iter().any(|a| a.target == "/etc/nagios"),
        "never registered"
    );
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(conf_mode(&r.w), 0o775);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(conf_mode(&r.w), 0o755);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_pristine(&r.w, &pristine, "after uninstall");
}

/// P43-A03: an RPM update that sets the group write again while applied is
/// repaired by apply (Apache stays masked, never started); later
/// restorations put back what Nagiwrap changed last; a directory put in its
/// place (same owner and mode) is left as it is.
#[test]
fn p43r1_a03_an_rpm_reset_is_repaired_and_a_replaced_dir_left_alone() {
    let r = Rig::new("conf-reset");
    let pristine = r.w.state();
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(conf_mode(&r.w), 0o755);
    // the RPM sets 0775 on the same directory
    set_conf(&r.w, 0o775, 0);
    assert_eq!(r.status().0, InstallState::Applied);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied);
    assert_eq!(conf_mode(&r.w), 0o755);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_apache_not_reexposed(&r.w, "refresh");
    let l = r.ledger().unwrap();
    assert!(ledger::is_refresh(&l));
    assert_eq!(
        ledger::conf_record(&l, "/etc/nagios").map(|x| x.2.mode),
        Some(Some(0o775))
    );
    // nothing else to do: a no-op, and the evidence is kept
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::NoOp(_)));
    // uninstall puts back 0775 (what it was right before Nagiwrap's change)
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(conf_mode(&r.w), 0o775);
    set_conf(&r.w, 0o755, 0);
    assert_pristine(&r.w, &pristine, "after uninstall");

    // a replaced directory (another inode, same owner and mode) is not
    // changed by the restoration
    let r = Rig::new("conf-swap");
    set_conf(&r.w, 0o775, 601);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    set_conf(&r.w, 0o755, 602);
    let rep = r.run(Op::Rollback);
    assert_eq!(done(&rep), InstallState::RolledBack);
    assert_eq!(
        conf_mode(&r.w),
        0o755,
        "the replaced directory is left as it is"
    );
    assert!(
        rep.done.iter().any(|d| d == "conf-mode-kept"),
        "{:?}",
        rep.done
    );
}

/// Phase 4-3-R1 (Rocky Linux 9, nagios-4.4.14-1.el9): EL8 to EL10 run the
/// RPM CGIs in place; a group-writable CGI directory or CGI refuses apply
/// before any change and refuses a refresh (Nagiwrap does not change the
/// RPM's CGI modes); the current state names it, and a 0755 build again is
/// refreshed with nothing else to do.
#[test]
fn p43r1_group_writable_rpm_cgis_refuse_apply_and_are_named() {
    let cgi = |w: &World, dmode: u32, fmode: u32| {
        let mut s = w.s.borrow_mut();
        for d in ["/usr/lib64", "/usr/lib64/nagios"] {
            s.fs.entry(d.into()).or_insert_with(|| dir(0o755));
        }
        let mut n = dir(0o755);
        n.mode = dmode;
        s.fs.insert("/usr/lib64/nagios/cgi-bin".into(), n);
        let mut n = file(b"\x7fELF");
        n.mode = fmode;
        s.fs.insert("/usr/lib64/nagios/cgi-bin/status.cgi".into(), n);
    };
    for (d, f) in [(0o775, 0o755), (0o755, 0o775), (0o755, 0o757)] {
        let r = Rig::new("rpmcgi");
        cgi(&r.w, d, f);
        let before = r.w.state();
        let rep = r.run(Op::Apply);
        // Phase 4-3-R2 (P43R1-B02): the group write is removed only of what
        // the signed header of the authenticated package lists with that
        // mode; here the package cannot be verified (or the CGI is
        // world-writable): refused before any change
        let Outcome::Refused(why) = &rep.outcome else {
            panic!("{d:o}/{f:o}: {rep:?}")
        };
        assert!(
            why.iter()
                .any(|(_, en)| en.contains("verif") || en.contains("everybody")),
            "{why:?}"
        );
        assert_eq!(r.w.state().fs, before.fs, "{d:o}/{f:o}");
        assert_eq!(r.w.httpd_starts.get(), 0);
    }
    // applied with a 0755 build, then the RPM sets 0775
    let r = Rig::new("rpmcgi-upd");
    cgi(&r.w, 0o755, 0o755);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    cgi(&r.w, 0o775, 0o775);
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::CgiUpdate, "{c:?}");
    assert!(
        c.reasons
            .iter()
            .any(|(_, en)| en.contains("/usr/lib64/nagios/cgi-bin)")),
        "{c:?}"
    );
    assert!(c.next.1.contains("nagiwrap apply"), "{c:?}");
    let before = r.w.state();
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_apache_not_reexposed(&r.w, "refused refresh");
    // a 0755 build again: protected, nothing to do
    cgi(&r.w, 0o755, 0o755);
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::Protected, "{c:?}");
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::NoOp(_)));
}

/// P43-A01 / §2.5: a refresh that fails or crashes at any of its changes
/// never re-exposes Apache, and an apply resumes it to the end (a mask link
/// made without its evidence by the crash is the administrator's to settle,
/// as for a first apply).
#[test]
fn p43r1_every_refresh_change_can_fail_and_be_resumed() {
    let mut k = 0;
    loop {
        for mode in [Mode::Error, Mode::Crash] {
            let ctx = format!("refresh op {k} {mode:?}");
            let r = Rig::new("f-refresh");
            assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
            r.w.s
                .borrow_mut()
                .fs
                .remove("/etc/systemd/system/httpd@.service");
            set_conf(&r.w, 0o775, 0);
            let n0 = r.w.ops.borrow().len();
            r.w.fault.set(Some((n0 + k, mode)));
            let first = r.run_crash(Op::Apply);
            r.w.fault.set(None);
            let hit = r.w.ops.borrow().len() > n0 + k;
            assert_apache_not_reexposed(&r.w, &ctx);
            assert_eq!(r.w.httpd_starts.get(), 0, "{ctx}");
            if !hit {
                // past the last change: the refresh completed
                assert!(
                    matches!(first.map(|x| x.outcome), Some(Outcome::Done(_))),
                    "{ctx}"
                );
                return;
            }
            let mut rep = r.run(Op::Apply);
            if let Outcome::Refused(why) = &rep.outcome {
                // the crash left the new mask without its evidence
                let p = "/etc/systemd/system/httpd@.service";
                let l = r.ledger().unwrap();
                assert_eq!(
                    ledger::link_evidence(&l, p),
                    ledger::LinkEvidence::Unconfirmed,
                    "{ctx}: {why:?}"
                );
                // Phase 4-4-A (P43R2-N03): the repair the refusal gives
                // keeps Apache masked all along (a runtime mask meanwhile)
                assert!(
                    why.iter().any(|(j, e)| (j.clone() + e)
                        .contains("systemctl mask --runtime httpd@.service")),
                    "{ctx}: {why:?}"
                );
                let rt = "/run/systemd/system/httpd@.service";
                {
                    let mut s = r.w.s.borrow_mut();
                    for d in ["/run/systemd", "/run/systemd/system"] {
                        s.fs.entry(d.into()).or_insert_with(|| dir(0o755));
                    }
                    s.fs.insert(rt.into(), link_node("/dev/null", 0, 990));
                    s.fs.remove(p);
                }
                rep = r.run(Op::Apply);
                assert_eq!(done(&rep), InstallState::Applied, "{ctx}");
                assert!(r.w.masked("httpd@.service"), "{ctx}");
                r.w.s.borrow_mut().fs.remove(rt);
            }
            assert_eq!(done(&rep), InstallState::Applied, "{ctx}");
            // the resume (as every refresh) starts the web again, so that
            // it connects to the view anew (Phase 4-3-R1 c7 run 2s), and
            // only after the sockets listen (c7 run 3)
            assert!(
                r.ledger().unwrap().steps.iter().any(|s| s.id == "stop-web"),
                "{ctx}"
            );
            assert_sockets_started_first(&r.w, &ctx);
            assert!(r.w.masked("httpd@.service"), "{ctx}");
            assert_eq!(conf_mode(&r.w), 0o755, "{ctx}");
            assert_eq!(r.w.httpd_starts.get(), 0, "{ctx}");
            assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{ctx}");
        }
        k += 1;
        assert!(k < 200, "the refresh never completed");
    }
}

// Phase 4-3-R1's p43r1_the_web_side_is_stopped_with_its_socket is superseded by
// p43r2_n01_the_web_side_is_stopped_first_and_the_sockets_one_by_one (the order changed: P43R1-N01).

/// Every start of the Nagiwrap units starts the sockets in a call of their
/// own, before the services (Phase 4-3-R1, CentOS 7 run 3: started in one
/// call, the web started before the view socket listened and its CGI pages
/// stayed 503).
fn assert_sockets_started_first(w: &World, ctx: &str) {
    let ops = w.ops.borrow();
    let starts: Vec<&String> = ops
        .iter()
        .filter(|o| o.starts_with("admin Start(") && o.contains("nagiwrap-"))
        .filter(|o| !o.contains("tls-stage"))
        .collect();
    let services = |o: &str| o.contains(".service");
    let sockets = |o: &str| o.contains("nagiwrap-view.socket") && !o.contains(".service");
    assert!(starts.iter().any(|o| services(o)), "{ctx}: no start");
    // each start of the services follows a start of the sockets at once (a
    // failed start of the sockets, an injected fault, starts no service)
    for (i, o) in starts.iter().enumerate() {
        if services(o) {
            assert!(o.contains("nagiwrap-web.service"), "{ctx}: {starts:?}");
            assert!(i > 0 && sockets(starts[i - 1]), "{ctx}: {starts:?}");
        }
    }
}

/// P43-A04 / A06: the current state, apart from the recorded one: what the
/// host shows now, the reason and the next command.
#[test]
fn p43r1_a06_the_current_state_is_told_apart_from_the_record() {
    use nagiwrap::CurrentKind as K;
    let r = Rig::new("current");
    let cur = |r: &Rig| {
        let (st, _) = r.status();
        nagiwrap::current_state(&r.w, r.ledger().as_ref(), st)
    };
    assert_eq!(cur(&r).kind, K::NotInstalled);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let c = cur(&r);
    assert_eq!(c.kind, K::Protected, "{:?}", c.reasons);
    // the RPM sets the group write again: protected, the sign-in unusable
    set_conf(&r.w, 0o775, 0);
    let c = cur(&r);
    assert_eq!(c.kind, K::AuthUnavailable, "{:?}", c.reasons);
    assert!(c.next.1.contains("nagiwrap apply"), "{:?}", c.next);
    set_conf(&r.w, 0o755, 0);
    // a third party unmasks Apache: the record still says applied
    r.w.s
        .borrow_mut()
        .fs
        .remove("/etc/systemd/system/httpd.service");
    refresh(&mut r.w.s.borrow_mut());
    let c = cur(&r);
    assert_eq!(c.kind, K::ApachePath, "{:?}", c.reasons);
    assert!(
        c.reasons.iter().any(|(_, en)| en.contains("httpd.service")),
        "{:?}",
        c.reasons
    );
    assert!(c.next.1.contains("nagiwrap apply"), "{:?}", c.next);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(cur(&r).kind, K::Protected);
    // the authentication service stopped (an administrator, or a stop of
    // the web socket it requires): protected, the sign-in unusable, and the
    // unit to start named (Phase 4-3-R1 c7 run 5)
    r.w.s.borrow_mut().active.remove("nagiwrap-auth.service");
    let c = cur(&r);
    assert_eq!(c.kind, K::AuthUnavailable, "{:?}", c.reasons);
    assert!(
        c.next.1.contains("systemctl start nagiwrap-auth.service"),
        "{:?}",
        c.next
    );
    // a socket stopped as well: not reported as protected
    r.w.s.borrow_mut().active.remove("nagiwrap-view.socket");
    let c = cur(&r);
    assert_eq!(c.kind, K::Unknown, "{:?}", c.reasons);
    assert!(c.next.1.contains("nagiwrap-view.socket"), "{:?}", c.next);
    for u in ["nagiwrap-auth.service", "nagiwrap-view.socket"] {
        r.w.s.borrow_mut().active.insert(u.to_string());
    }
    assert_eq!(cur(&r).kind, K::Protected);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(cur(&r).kind, K::Unprotected);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(cur(&r).kind, K::NotInstalled);
}

// ------------------------------------------------- Phase 4-3-R2 (P43R1-*)

const NEW_BINARY: &[u8] = b"\x7fELF nagiwrap test binary, the next version";

fn binary_node(w: &World) -> Node {
    w.state().fs[deploy::BINARY].clone()
}

fn update_temp(p: &str) -> String {
    format!("{p}{}", ledger::UPDATE_TEMP_SUFFIX)
}

/// P43R1-B01: a new Nagiwrap binary is installed by `nagiwrap apply` in the
/// applied state (a refresh), with Apache masked throughout and never
/// started; the register then holds the new file; the same binary again is
/// a confirmed no-op; uninstall removes the new file.
#[test]
fn p43r2_b01_apply_updates_the_binary_without_apache() {
    let r = Rig::new("upd");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let old = binary_node(&r.w);
    r.w.binary.replace(NEW_BINARY.to_vec());
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    let new = binary_node(&r.w);
    assert_eq!(new.obj, Obj::File(NEW_BINARY.to_vec()));
    assert_ne!(new.ino, old.ino, "a new object, renamed in place");
    assert_eq!((new.uid, new.gid, new.mode), (old.uid, old.gid, old.mode));
    assert!(!r.w.state().fs.contains_key(&update_temp(deploy::BINARY)));
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_apache_not_reexposed(&r.w, "update");
    for u in deploy::MASKED_UNITS {
        assert!(r.w.masked(u), "{u}");
    }
    let ops = r.w.ops.borrow().clone();
    assert!(
        !ops.iter()
            .any(|o| o.contains("unlink /etc/systemd/system/httpd")),
        "{ops:?}"
    );
    // every unit was stopped (the web side first) before the rename and
    // started from the new file after it
    let rename = ops.iter().position(|o| o.starts_with("rename ")).unwrap();
    let stop = ops
        .iter()
        .position(|o| o.starts_with("admin Stop([\"nagiwrap-web.socket\""))
        .unwrap();
    let start = ops
        .iter()
        .rposition(|o| o.starts_with("admin Start("))
        .unwrap();
    assert!(stop < rename && rename < start, "{ops:?}");
    let l = r.ledger().unwrap();
    let m = l
        .managed
        .iter()
        .find(|m| m.target == deploy::BINARY)
        .unwrap();
    assert_eq!(
        m.proof,
        Some(ledger::Proof::Inode {
            dev: 1,
            ino: new.ino
        })
    );
    assert_eq!(
        m.expected.as_ref().unwrap().sha256.as_deref(),
        Some(hex(NEW_BINARY).as_str())
    );
    assert_eq!(r.status().0, InstallState::Applied);
    assert_eq!(
        r.status().1.status,
        ReconcileStatus::Match,
        "{:?}",
        r.status().1
    );
    // the same binary: nothing to do
    r.w.ops.borrow_mut().clear();
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::NoOp(_)));
    assert!(r.w.ops.borrow().is_empty());
    // the former binary run again is an update too (no downgrade is made
    // on its own: only what the operator runs)
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert!(!r.w.state().fs.contains_key(deploy::BINARY));
}

/// NAGIWRAP-SSI-PERMISSION-WARNING: an applied v0.1.0 installation has the
/// old view unit (`InaccessiblePaths=-/usr/share/nagios/html/ssi`). Running
/// `nagiwrap apply` with the fixed binary replaces that managed unit in
/// place (same path, owner and mode — the supported refresh update), keeps
/// Apache masked throughout, records the new unit and leaves no temporary
/// file; uninstall then removes it and restores Apache.
#[test]
fn ssi_fix_view_unit_is_refreshed_in_place_from_v010() {
    let r = Rig::new("ssi-unit-update");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let unit = "/etc/systemd/system/nagiwrap-view@.service";
    let new = deploy::unit_text("nagiwrap-view@.service", Variant::El9Plus).unwrap();
    let old = new.replace(
        "# the HTML assets the CGIs use. The SSI directory is replaced in the product's\n\
             # own mount namespace (__view-ns-init) by an empty, read-only tmpfs, never an\n\
             # inaccessible mount: the Nagios CGIs stat SSI files and print a permissions\n\
             # error on EACCES, while an empty directory makes them absent (ENOENT) and\n\
             # hides every host SSI file. The start fails closed if that mount cannot be\n\
             # confirmed.\n\
             ReadOnlyPaths=/usr/share/nagios/html\n\
             InaccessiblePaths=-/usr/bin",
        "# the HTML assets the CGIs use, but never the SSI files (they can run commands)\n\
             ReadOnlyPaths=/usr/share/nagios/html\n\
             InaccessiblePaths=-/usr/share/nagios/html/ssi -/usr/bin",
    );
    assert_ne!(new, old);
    assert!(old.contains("InaccessiblePaths=-/usr/share/nagios/html/ssi -/usr/bin"));
    // The same recorded object now holds the v0.1.0 unit text, and the
    // ledger records that text as its expected state (what v0.1.0 wrote).
    let old_bytes = old.as_bytes().to_vec();
    r.w.s.borrow_mut().fs.get_mut(unit).unwrap().obj = Obj::File(old_bytes.clone());
    let ledger_file = format!("{}/ledger.json", r.dir);
    let mut lv: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&ledger_file).unwrap()).unwrap();
    let mut changed = false;
    for m in lv["managed"].as_array_mut().unwrap() {
        if m["target"].as_str() == Some(unit) {
            m["expected"]["sha256"] = serde_json::Value::String(hex(&old_bytes));
            changed = true;
        }
    }
    assert!(changed, "the unit is in the ledger");
    std::fs::write(&ledger_file, serde_json::to_vec(&lv).unwrap()).unwrap();
    r.w.binary.replace(NEW_BINARY.to_vec());
    r.w.ops.borrow_mut().clear();
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(r.w.state().fs[unit].obj, Obj::File(new.as_bytes().to_vec()));
    assert!(!r.w.state().fs.contains_key(&update_temp(unit)));
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_apache_not_reexposed(&r.w, "ssi unit update");
    for u in deploy::MASKED_UNITS {
        assert!(r.w.masked(u), "{u}");
    }
    let l = r.ledger().unwrap();
    let m = l.managed.iter().find(|m| m.target == unit).unwrap();
    assert_eq!(
        m.expected.as_ref().unwrap().sha256.as_deref(),
        Some(hex(new.as_bytes()).as_str())
    );
    assert_eq!(r.status().1.status, ReconcileStatus::Match);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert!(!r.w.state().fs.contains_key(unit));
}

/// P43R1-B01 / §3.6: an update that fails or crashes at any of its changes
/// never re-exposes Apache, and `nagiwrap apply` (the same new binary)
/// resumes it; a temporary file the crash left without its evidence is
/// named and kept (removed by the administrator, as the guide says).
#[test]
fn p43r2_b01_every_update_change_can_fail_and_be_resumed() {
    let mut k = 0;
    let mut unproven = 0;
    loop {
        for mode in [Mode::Error, Mode::Crash, Mode::CrashBefore] {
            let ctx = format!("update op {k} {mode:?}");
            let r = Rig::new("f-update");
            assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
            r.w.binary.replace(NEW_BINARY.to_vec());
            let n0 = r.w.ops.borrow().len();
            r.w.fault.set(Some((n0 + k, mode)));
            let first = r.run_crash(Op::Apply);
            r.w.fault.set(None);
            let hit = r.w.ops.borrow().len() > n0 + k;
            assert_apache_not_reexposed(&r.w, &ctx);
            assert_eq!(r.w.httpd_starts.get(), 0, "{ctx}");
            for u in deploy::MASKED_UNITS {
                assert!(r.w.masked(u), "{ctx}: {u}");
            }
            if !hit {
                assert!(
                    matches!(first.map(|x| x.outcome), Some(Outcome::Done(_))),
                    "{ctx}"
                );
                assert!(unproven > 0, "no crash left an unproven temporary file");
                return;
            }
            let temp = update_temp(deploy::BINARY);
            let mut rep = r.run(Op::Apply);
            if let Outcome::Refused(why) = &rep.outcome {
                // the crash came between the creation of the temporary file
                // and the persistence of its evidence: it is kept and named
                assert!(
                    why.iter().any(|(_, en)| en.contains(&temp)),
                    "{ctx}: {why:?}"
                );
                assert!(r.w.state().fs.contains_key(&temp), "{ctx}");
                unproven += 1;
                r.w.s.borrow_mut().fs.remove(&temp);
                rep = r.run(Op::Apply);
            }
            assert_eq!(done(&rep), InstallState::Applied, "{ctx}: {rep:?}");
            assert_eq!(
                binary_node(&r.w).obj,
                Obj::File(NEW_BINARY.to_vec()),
                "{ctx}"
            );
            assert!(!r.w.state().fs.contains_key(&temp), "{ctx}");
            assert_eq!(r.status().1.status, ReconcileStatus::Match, "{ctx}");
            assert_eq!(r.w.httpd_starts.get(), 0, "{ctx}");
            assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed, "{ctx}");
            assert!(!r.w.state().fs.contains_key(deploy::BINARY), "{ctx}");
        }
        k += 1;
        assert!(k < 200, "the update never completed");
    }
}

/// P43R1-B01: what an update does not prove to be its own is refused and
/// left: a temporary name that exists before the update, an installed binary
/// somebody replaced, a process of an earlier binary still running.
#[test]
fn p43r2_b01_third_party_objects_and_stale_processes_refuse() {
    // a file at the temporary name before the update
    let r = Rig::new("upd-temp");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    r.w.binary.replace(NEW_BINARY.to_vec());
    let temp = update_temp(deploy::BINARY);
    r.w.s
        .borrow_mut()
        .fs
        .insert(temp.clone(), file(b"somebody's"));
    let before = r.w.state();
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    // the installed binary replaced by somebody (same content, other object)
    let r = Rig::new("upd-swap");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let mut n = binary_node(&r.w);
    n.ino = 0;
    r.w.s.borrow_mut().fs.insert(deploy::BINARY.into(), n);
    r.w.binary.replace(NEW_BINARY.to_vec());
    let before = r.w.state();
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    // a process that still runs the earlier binary: the update is not
    // verified (Apache stays masked; nothing of it is undone)
    let r = Rig::new("upd-stale");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let old = binary_node(&r.w).ino;
    r.w.stale_process.set(Some(old));
    r.w.binary.replace(NEW_BINARY.to_vec());
    let rep = r.run(Op::Apply);
    match &rep.outcome {
        Outcome::Failed { detail, .. } => {
            assert!(
                detail.contains("run another file than the one installed now"),
                "{detail}"
            )
        }
        o => panic!("{o:?}"),
    }
    assert_apache_not_reexposed(&r.w, "stale");
    assert_eq!(binary_node(&r.w).obj, Obj::File(NEW_BINARY.to_vec()));
    r.w.stale_process.set(None);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(r.w.httpd_starts.get(), 0);
}

/// P43R1-N01: every operation that stops the Nagiwrap units stops the web
/// side first (its socket named first: nothing listens on 443/80 from
/// then on), then the internal services, then the view socket and the
/// command socket, each in a call of its own; the last socket's rmdir
/// removes /run/nagiwrap (systemd's; Nagiwrap never removes it).
#[test]
fn p43r2_n01_the_web_side_is_stopped_first_and_the_sockets_one_by_one() {
    for op in [Op::Rollback, Op::Uninstall] {
        let r = Rig::new("stop-order2");
        assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
        r.w.ops.borrow_mut().clear();
        let rep = r.run(op);
        assert!(
            matches!(done(&rep), InstallState::RolledBack | InstallState::Removed),
            "{rep:?}"
        );
        let ops = r.w.ops.borrow();
        let stops: Vec<&String> = ops
            .iter()
            .filter(|o| o.starts_with("admin Stop(") && o.contains("nagiwrap-"))
            .collect();
        assert!(stops.len() >= 4, "{op:?}: {stops:?}");
        assert!(
            stops[0].starts_with("admin Stop([\"nagiwrap-web.socket\""),
            "{op:?}: {stops:?}"
        );
        for u in ["nagiwrap-web.service", "nagiwrap-auth.service"] {
            assert!(stops[0].contains(u), "{op:?}: {stops:?}");
        }
        assert!(
            !stops[0].contains("view") && !stops[0].contains("cmd"),
            "{stops:?}"
        );
        let n = stops.len();
        assert_eq!(
            stops[n - 2].as_str(),
            "admin Stop([\"nagiwrap-view.socket\"])",
            "{stops:?}"
        );
        assert_eq!(
            stops[n - 1].as_str(),
            "admin Stop([\"nagiwrap-cmd.socket\"])",
            "{stops:?}"
        );
        assert!(!r.w.state().fs.contains_key(deploy::RUN_DIR), "{op:?}");
    }
}

fn rpm_cgi(w: &World, dmode: u32, fmode: u32, content: &[u8]) {
    let mut s = w.s.borrow_mut();
    for d in ["/usr/lib64", "/usr/lib64/nagios"] {
        s.fs.entry(d.into()).or_insert_with(|| dir(0o755));
    }
    let mut n = dir(dmode);
    n.ino = 0;
    s.fs.insert("/usr/lib64/nagios/cgi-bin".into(), n);
    let mut n = file(content);
    n.mode = fmode;
    s.next_ino += 1;
    n.ino = s.next_ino;
    s.fs.insert("/usr/lib64/nagios/cgi-bin/status.cgi".into(), n);
}

/// Rocky Linux 9: the CGI directory and all 13 CGIs with these modes (each
/// CGI a new file, as an RPM update makes them).
fn rpm_cgi_all(w: &World, mode: u32, content: &[u8]) {
    rpm_cgi(w, mode, mode, content);
    let mut s = w.s.borrow_mut();
    for p in nagiwrap::el7::rpm_cgi_paths().into_iter().skip(1) {
        let mut n = file(content);
        n.mode = mode;
        s.next_ino += 1;
        n.ino = s.next_ino;
        s.fs.insert(p, n);
    }
}

/// The verifier's output listing the CGI directory and all 13 CGIs.
fn rpm_pkg_all(mode: u32, content: &[u8]) -> String {
    let mut t = format!(
        "C\t1\nV\t0\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: OK\nS\tRSA/SHA256, Mon Jan  1 00:00:00 2024, Key ID 8a3872bf350d275d\nN\tnagios\t(none)\t4.4.14\t1.el9\tx86_64\t8\nF\t\t{:o}\troot\troot\t0\t/usr/lib64/nagios/cgi-bin\n",
        0o040000 | mode
    );
    for p in nagiwrap::el7::rpm_cgi_paths().into_iter().skip(1) {
        t.push_str(&format!(
            "F\t{}\t{:o}\troot\troot\t0\t{p}\n",
            hex(content),
            0o100000 | mode
        ));
    }
    t.push_str("E\nZ\n");
    t
}

/// The verifier's output for a signed package listing the CGI directory
/// and status.cgi with these modes and digest.
fn rpm_pkg(dmode: u32, fmode: u32, content: &[u8]) -> String {
    format!(
        "C\t1\nV\t0\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: OK\nS\tRSA/SHA256, Mon Jan  1 00:00:00 2024, Key ID 8a3872bf350d275d\nN\tnagios\t(none)\t4.4.14\t1.el9\tx86_64\t8\nF\t\t{:o}\troot\troot\t0\t/usr/lib64/nagios/cgi-bin\nF\t{}\t{:o}\troot\troot\t0\t/usr/lib64/nagios/cgi-bin/status.cgi\nE\nZ\n",
        0o040000 | dmode,
        hex(content),
        0o100000 | fmode
    )
}

fn mode_of(w: &World, p: &str) -> u32 {
    w.state().fs[p].mode
}

const CGI_DIR: &str = "/usr/lib64/nagios/cgi-bin";
const STATUS_CGI: &str = "/usr/lib64/nagios/cgi-bin/status.cgi";

/// P43R1-B02 (the Owner's limited mode change, method B): EL8 to EL10 —
/// the group write of an RPM CGI directory and CGI that are as the signed
/// header lists them is removed by apply (one path per step, owner and group
/// unchanged) and put back by uninstall on the very objects; anything the
/// header does not prove is refused before any change.
#[test]
fn p43r2_b02_group_writable_rpm_cgis_are_hardened_and_put_back() {
    const ELF: &[u8] = b"\x7fELF status";
    let r = Rig::new("b02");
    rpm_cgi(&r.w, 0o775, 0o775, ELF);
    r.w.rpm_pkg.replace(rpm_pkg(0o775, 0o775, ELF));
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o755);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
    assert_eq!(r.status().1.status, ReconcileStatus::Match);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o775);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o775);
    // the same with rollback, then a reapply and an RPM update to another
    // 0775 build (a new file): the refresh removes its group write again
    let r = Rig::new("b02-upd");
    rpm_cgi(&r.w, 0o755, 0o755, ELF);
    r.w.rpm_pkg.replace(rpm_pkg(0o755, 0o755, ELF));
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    const ELF2: &[u8] = b"\x7fELF status, the next build";
    rpm_cgi(&r.w, 0o775, 0o775, ELF2);
    r.w.rpm_pkg.replace(rpm_pkg(0o775, 0o775, ELF2));
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::CgiUpdate, "{c:?}");
    assert!(c.next.1.contains("nagiwrap apply"), "{c:?}");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o755);
    assert_eq!(r.w.httpd_starts.get(), 0);
    // nothing more to do; a third party then sets the CGI back to 0775:
    // that object is not changed by uninstall... it is a new mode change
    // only when apply is run; uninstall leaves the third party's mode
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::NoOp(_)));
    r.w.s.borrow_mut().fs.get_mut(STATUS_CGI).unwrap().mode = 0o750;
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(
        mode_of(&r.w, STATUS_CGI),
        0o750,
        "a third party's mode is kept"
    );
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o775, "the directory goes back");
    // Rocky Linux 9 run 3: introduced over 0775 (hardened), an RPM update
    // to 0755, then back to 0775 (the directory keeps its inode, the CGI is
    // a new file): the refresh removes the group write again
    let r = Rig::new("b02-again");
    rpm_cgi_all(&r.w, 0o775, ELF);
    r.w.rpm_pkg.replace(rpm_pkg_all(0o775, ELF));
    r.w.s.borrow_mut().fs.get_mut("/etc/nagios").unwrap().mode = 0o775;
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    rpm_cgi_all(&r.w, 0o755, ELF2);
    r.w.rpm_pkg.replace(rpm_pkg_all(0o755, ELF2));
    // r9: this refresh restarted the web (a refresh is then recorded, with
    // the earlier changes' evidence carried over)
    r.w.view_lost.set(true);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    rpm_cgi_all(&r.w, 0o775, ELF);
    r.w.rpm_pkg.replace(rpm_pkg_all(0o775, ELF));
    r.w.s.borrow_mut().fs.get_mut("/etc/nagios").unwrap().mode = 0o775;
    // the view refused the group-writable CGIs: the web lost its view
    r.w.view_lost.set(true);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o755);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
    assert_eq!(mode_of(&r.w, "/etc/nagios"), 0o755);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    // an RPM update after the change replaced the file: kept as it is
    let r = Rig::new("b02-repl");
    rpm_cgi(&r.w, 0o755, 0o775, ELF);
    r.w.rpm_pkg.replace(rpm_pkg(0o755, 0o775, ELF));
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    rpm_cgi(&r.w, 0o755, 0o755, ELF2);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(
        mode_of(&r.w, STATUS_CGI),
        0o755,
        "the RPM's new file is left"
    );
}

#[test]
fn p43r2_b02_what_the_signed_header_does_not_prove_is_refused() {
    const ELF: &[u8] = b"\x7fELF status";
    let cases: Vec<(&str, u32, u32, &[u8], String)> = vec![
        (
            "digest",
            0o755,
            0o775,
            b"\x7fELF tampered",
            rpm_pkg(0o755, 0o775, ELF),
        ),
        ("header-mode", 0o755, 0o775, ELF, rpm_pkg(0o755, 0o755, ELF)),
        ("world", 0o755, 0o777, ELF, rpm_pkg(0o755, 0o777, ELF)),
        (
            "nokey",
            0o775,
            0o755,
            ELF,
            rpm_pkg(0o775, 0o755, ELF).replace(
                "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: OK",
                "V\t4\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: NOKEY",
            ),
        ),
        ("unverified", 0o775, 0o755, ELF, String::new()),
        (
            "not-listed",
            0o775,
            0o755,
            ELF,
            rpm_pkg(0o775, 0o755, ELF)
                .replace("/usr/lib64/nagios/cgi-bin\n", "/usr/lib64/nagios/other\n"),
        ),
    ];
    // Rocky Linux 9 run 2: an ACL or a second link found only when the
    // mode was changed failed the apply after other modes had changed;
    // they are refused when planning, before any change
    let signed = rpm_pkg(0o775, 0o775, ELF);
    type Case<'a> = (&'a str, u32, u32, &'a [u8], String, Vec<(&'a str, &'a str)>);
    let mut cases: Vec<Case> = cases
        .into_iter()
        .map(|(t, d, f, c, p)| (t, d, f, c, p, Vec::new()))
        .collect();
    cases.push((
        "acl-cgi",
        0o775,
        0o775,
        ELF,
        signed.clone(),
        vec![("acl", STATUS_CGI)],
    ));
    cases.push((
        "acl-dir",
        0o775,
        0o775,
        ELF,
        signed.clone(),
        vec![("acl", CGI_DIR)],
    ));
    cases.push((
        "acl-conf",
        0o775,
        0o775,
        ELF,
        signed.clone(),
        vec![("conf", ""), ("acl", "/etc/nagios")],
    ));
    cases.push((
        "hardlink",
        0o775,
        0o775,
        ELF,
        signed,
        vec![("links2", STATUS_CGI)],
    ));
    for (tag, d, f, content, pkg, extra) in cases {
        let r = Rig::new("b02-neg");
        rpm_cgi(&r.w, d, f, content);
        r.w.rpm_pkg.replace(pkg);
        for (k, p) in &extra {
            match *k {
                "acl" => {
                    r.w.acl.borrow_mut().insert(p.to_string());
                }
                "links2" => {
                    r.w.links2.borrow_mut().insert(p.to_string());
                }
                _ => {
                    r.w.s.borrow_mut().fs.get_mut("/etc/nagios").unwrap().mode = 0o775;
                }
            }
        }
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Apply);
        assert!(matches!(rep.outcome, Outcome::Refused(_)), "{tag}: {rep:?}");
        assert_eq!(mode_of(&r.w, CGI_DIR), d, "{tag}");
        assert_eq!(mode_of(&r.w, STATUS_CGI), f, "{tag}");
        assert_eq!(r.w.httpd_starts.get(), 0, "{tag}");
        assert_eq!(r.w.state().fs, before.fs, "{tag}");
        assert!(r.ledger().is_none(), "{tag}");
    }
}

/// P43R1-N02: the current state tells the web's lost connections and an
/// unstarted web apart from a working protection; apply is not verified
/// while the web holds no connection to the view.
#[test]
fn p43r2_n02_usage_is_told_apart_and_required_by_apply() {
    use nagiwrap::CurrentKind as K;
    let r = Rig::new("n02");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let cur = || nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    let c = cur();
    assert_eq!(c.kind, K::Protected, "{c:?}");
    assert!(c.facets.contains(&("cgi", "available")), "{c:?}");
    assert!(c.facets.contains(&("apache", "blocked")), "{c:?}");
    r.w.view_lost.set(true);
    let c = cur();
    assert_eq!(c.kind, K::ConnectionLost, "{c:?}");
    assert!(c.facets.contains(&("cgi", "unavailable")), "{c:?}");
    // P44A-N04: the usual repair is apply; no systemctl of an internal
    // unit is asked for
    assert!(c.next.1.contains("nagiwrap apply"), "{c:?}");
    assert!(
        !c.next.0.contains("systemctl") && !c.next.1.contains("systemctl"),
        "{c:?}"
    );
    r.w.view_lost.set(false);
    r.w.cmd_restarted.set(Some(60_000_000));
    let c = cur();
    assert_eq!(c.kind, K::ConnectionLost, "{c:?}");
    assert!(c.facets.contains(&("commands", "unavailable")), "{c:?}");
    r.w.cmd_restarted.set(None);
    r.w.s.borrow_mut().active.remove("nagiwrap-web.service");
    let c = cur();
    assert_eq!(c.kind, K::ProtectedUnconfirmed, "{c:?}");
    assert!(c.facets.contains(&("cgi", "unconfirmed")), "{c:?}");
    // the drift of a stopped command helper is the lost connection, not an
    // unknown protection (c7: it was "cannot be confirmed")
    r.w.s
        .borrow_mut()
        .active
        .insert("nagiwrap-web.service".into());
    r.w.s.borrow_mut().active.remove("nagiwrap-cmd.service");
    let c = cur();
    assert_eq!(c.kind, K::ConnectionLost, "{c:?}");
    assert!(c.facets.contains(&("apache", "blocked")), "{c:?}");
    assert!(c.facets.contains(&("commands", "unavailable")), "{c:?}");
    // apply repairs it: the units and the web started again, verified
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied);
    assert_eq!(cur().kind, K::Protected);
    // the Nagiwrap sockets stopped by an administrator: the protection is
    // unconfirmed, but the Apache facet stays blocked (r9: it was
    // "unconfirmed" though the masks were confirmed)
    for u in ["nagiwrap-web.socket", "nagiwrap-view.socket"] {
        r.w.s.borrow_mut().active.remove(u);
    }
    let c = cur();
    assert!(c.facets.contains(&("apache", "blocked")), "{c:?}");
    for u in ["nagiwrap-web.socket", "nagiwrap-view.socket"] {
        r.w.s.borrow_mut().active.insert(u.into());
    }
    assert_eq!(cur().kind, K::Protected);
    r.w.view_lost.set(true);
    assert_eq!(cur().kind, K::ConnectionLost);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied);
    assert_eq!(cur().kind, K::Protected);
    assert_apache_not_reexposed(&r.w, "n02 repair");
    // a fresh apply: not verified while the web holds no view connection
    // (the direct view probe alone passes)
    let r = Rig::new("n02-apply");
    r.w.view_lost.set(true);
    let rep = r.run(Op::Apply);
    assert!(matches!(rep.outcome, Outcome::Failed { .. }), "{rep:?}");
    assert_apache_not_reexposed(&r.w, "n02");
}

/// Phase 4-4-A (P43R2-B01): the web's connections are judged from what the
/// kernel shows (the helper's own process holds the web's connections),
/// never from how soon after the web a helper started; whatever cannot be
/// read is unconfirmed, and apply is not verified on it. The current state
/// is read-only.
#[test]
fn p44a_b01_usage_follows_the_connections_the_helpers_hold() {
    use nagiwrap::install::Usable as U;
    use nagiwrap::CurrentKind as K;
    let r = Rig::new("p44a-b01");
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let u = || nagiwrap::install::usage(&r.w);
    let cur = || nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!((u().cgi, u().commands), (U::Yes, U::Yes));
    assert_eq!(cur().kind, K::Protected);
    // the helper ended right after the web started and systemd started it
    // again 3 s after the web (Restart=always, 1 s): the 10 s rule of
    // Phase 4-3-R2 called this available; its new process holds nothing
    r.w.cmd_restarted.set(Some(3_000_000));
    assert_eq!(u().commands, U::No, "early restart");
    assert_eq!(cur().kind, K::ConnectionLost);
    // later than 10 s: the same
    r.w.cmd_restarted.set(Some(30_000_000));
    assert_eq!(u().commands, U::No, "late restart");
    r.w.cmd_restarted.set(None);
    // the view instance is active but holds no connection
    r.w.view_unheld.set(true);
    assert_eq!(u().cgi, U::No);
    assert_eq!(cur().kind, K::ConnectionLost);
    r.w.view_unheld.set(false);
    // the view instance is gone
    r.w.view_lost.set(true);
    assert_eq!(u().cgi, U::No);
    r.w.view_lost.set(false);
    // stopped helpers (SIGSTOP) hold the connections but cannot answer
    r.w.helper_halted.set(true);
    assert_eq!((u().cgi, u().commands), (U::No, U::No));
    r.w.helper_halted.set(false);
    // /proc cannot be read: unconfirmed, never available
    r.w.holders_fail.set(true);
    assert_eq!((u().cgi, u().commands), (U::Unconfirmed, U::Unconfirmed));
    assert_ne!(cur().kind, K::Protected);
    // Phase 4-4-B (P44A-N01 / N02): the web runs; the state says the
    // connections could not be read, not that the web has not started
    let c = cur();
    assert!(u().web_running);
    assert_eq!(c.kind, K::ProtectedUnconfirmed, "{c:?}");
    assert!(
        c.reasons.iter().any(|x| x.1.contains("could not be read")),
        "{c:?}"
    );
    assert!(
        !c.reasons.iter().any(|x| x.1.contains("has not started")),
        "{c:?}"
    );
    r.w.holders_fail.set(false);
    // systemd's state cannot be read: unconfirmed
    r.w.starts_show_fail.set(true);
    let x = u();
    assert_eq!(
        (x.web_running, x.cgi, x.commands),
        (false, U::Unconfirmed, U::Unconfirmed)
    );
    r.w.starts_show_fail.set(false);
    // the web not running: unconfirmed
    r.w.s.borrow_mut().active.remove("nagiwrap-web.service");
    assert_eq!((u().cgi, u().commands), (U::Unconfirmed, U::Unconfirmed));
    r.w.s
        .borrow_mut()
        .active
        .insert("nagiwrap-web.service".into());
    // the state is read-only: nothing was run, changed or recorded
    let before = r.w.state();
    let l0 = r.ledger();
    r.w.ops.borrow_mut().clear();
    r.w.cmd_restarted.set(Some(3_000_000));
    let _ = cur();
    r.w.holders_fail.set(true);
    let _ = cur();
    assert!(r.w.ops.borrow().is_empty(), "{:?}", r.w.ops.borrow());
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.ledger(), l0);
    r.w.holders_fail.set(false);
    // apply repairs a lost connection (the refresh restarts the web)
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(u().commands, U::Yes);
    assert_apache_not_reexposed(&r.w, "p44a repair");
    // a fresh apply is not verified while the connections are not shown
    for (tag, f) in [("early", 0u8), ("unconfirmed", 1), ("halted", 2)] {
        let r = Rig::new(&format!("p44a-b01-{tag}"));
        match f {
            0 => r.w.cmd_restarted.set(Some(3_000_000)),
            1 => r.w.holders_fail.set(true),
            _ => r.w.helper_halted.set(true),
        }
        let rep = r.run(Op::Apply);
        assert!(
            matches!(rep.outcome, Outcome::Failed { .. }),
            "{tag}: {rep:?}"
        );
        assert_apache_not_reexposed(&r.w, tag);
    }
}

/// Phase 4-4-A (P43R2-N01): a process that still runs the binary the update
/// replaced (deleted), one that runs another file, and a Nagiwrap process
/// whose executable cannot be read: the update is not verified (Apache
/// stays masked); with only the new binary running it is.
#[test]
fn p44a_n01_running_binaries_that_cannot_be_confirmed_are_not_verified() {
    for (tag, deleted, unreadable, want) in [
        ("deleted", true, false, "replaced by the update (deleted)"),
        (
            "other",
            false,
            false,
            "run another file than the one installed now",
        ),
        ("unreadable", false, true, "cannot be confirmed"),
    ] {
        let r = Rig::new(&format!("p44a-n01-{tag}"));
        assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
        let old = binary_node(&r.w).ino;
        if unreadable {
            r.w.procs_unreadable.set(true);
        } else {
            r.w.stale_process.set(Some(old));
            r.w.stale_deleted.set(deleted);
        }
        r.w.binary.replace(NEW_BINARY.to_vec());
        let rep = r.run(Op::Apply);
        match &rep.outcome {
            Outcome::Failed { detail, .. } => assert!(detail.contains(want), "{tag}: {detail}"),
            o => panic!("{tag}: {o:?}"),
        }
        assert_apache_not_reexposed(&r.w, tag);
        r.w.stale_process.set(None);
        r.w.procs_unreadable.set(false);
        let rep = r.run(Op::Apply);
        assert_eq!(done(&rep), InstallState::Applied, "{tag}: {rep:?}");
        assert_eq!(binary_node(&r.w).obj, Obj::File(NEW_BINARY.to_vec()));
        assert_eq!(r.w.httpd_starts.get(), 0);
    }
}

/// Phase 4-4-A (P43R2-N02): a CGI's group write goes back only while its
/// content is the one recorded before Nagiwrap's change: the same file
/// rewritten in place, a new file, a third party's mode and an access ACL
/// added since are left as they are; the directory goes back as before.
#[test]
fn p44a_n02_a_cgi_mode_goes_back_only_with_its_recorded_content() {
    const ELF: &[u8] = b"\x7fELF status";
    let setup = |tag: &str| {
        let r = Rig::new(tag);
        rpm_cgi(&r.w, 0o775, 0o775, ELF);
        r.w.rpm_pkg.replace(rpm_pkg(0o775, 0o775, ELF));
        assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
        assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
        r
    };
    // unchanged: back to 0775 (and the directory)
    let r = setup("p44a-n02-same");
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o775);
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o775);
    // the same inode, its content rewritten: kept
    let r = setup("p44a-n02-content");
    if let Some(n) = r.w.s.borrow_mut().fs.get_mut(STATUS_CGI) {
        n.obj = Obj::File(b"\x7fELF rewritten in place".to_vec());
    }
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755, "content changed: kept");
    assert_eq!(mode_of(&r.w, CGI_DIR), 0o775, "the directory goes back");
    // a new file (an RPM update): kept
    let r = setup("p44a-n02-inode");
    rpm_cgi(&r.w, 0o755, 0o755, ELF);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
    // a third party's chmod: kept
    let r = setup("p44a-n02-chmod");
    r.w.s.borrow_mut().fs.get_mut(STATUS_CGI).unwrap().mode = 0o750;
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o750);
    // an access ACL added since: kept (not restored over the ACL mask)
    let r = setup("p44a-n02-acl");
    r.w.acl.borrow_mut().insert(STATUS_CGI.to_string());
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755);
    // the content rewritten between the plan and the restoration: the
    // descriptor's check refuses (never restored), and the next run keeps it
    let r = setup("p44a-n02-race");
    let mut n = r.w.s.borrow().fs[STATUS_CGI].clone();
    n.obj = Obj::File(b"\x7fELF rewritten during the rollback".to_vec());
    r.w.swap.replace(Some((
        format!("chmod {CGI_DIR}"),
        STATUS_CGI.to_string(),
        n,
    )));
    let rep = r.run(Op::Rollback);
    match &rep.outcome {
        Outcome::Failed { detail, .. } => {
            // the fixture's descriptor check (the real one names the content)
            assert!(
                detail.contains("status.cgi is not as Nagiwrap recorded"),
                "{detail}"
            )
        }
        o => panic!("{o:?}"),
    }
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755, "never restored");
    r.w.swap.replace(None);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(mode_of(&r.w, STATUS_CGI), 0o755, "kept on the next run");
}

/// §8.1: an Apache instance from a generator or a transient directory is
/// found (systemd's UnitPath is searched, not only three directories).
#[test]
fn p43r2_apache_instances_in_every_unit_directory_are_found() {
    let r = Rig::new("unitpath");
    {
        let mut s = r.w.s.borrow_mut();
        for d in ["/run/systemd", "/run/systemd/generator"] {
            s.fs.insert(d.into(), dir(0o755));
        }
        s.fs.insert(
            "/run/systemd/generator/httpd@gen.service".into(),
            file(b"[Unit]\n"),
        );
    }
    let v = nagiwrap::install::apache_instances(&r.w).unwrap();
    assert!(
        v.iter()
            .any(|x| x == "/run/systemd/generator/httpd@gen.service"),
        "{v:?}"
    );
    assert!(nagiwrap::install::unit_path("UnitPath=/etc/../x\n").is_err());
    assert!(nagiwrap::install::unit_path("Other=1\n").is_err());
}

/// Phase 4-4-B (P44A-N03, the real-OS check on CentOS 7): an apply killed
/// right after its first Apache mask link, before the link's evidence.
/// rollback and uninstall restore the publication path from before the
/// introduction, so their refusal gives the repair that removes the link
/// and runs the same operation again (no runtime mask: it made rollback
/// fail at "start httpd" on CentOS 7), and the repair completes them.
#[test]
fn p44b_n03_rollback_and_uninstall_repair_an_unrecorded_mask_without_a_runtime_mask() {
    let k = apply_op_index(&format!("symlink {MASK}"));
    for op in [Op::Rollback, Op::Uninstall] {
        let ctx = format!("{op:?}");
        let r = Rig::new("p44b-n03");
        r.w.fault.set(Some((k, Mode::Crash)));
        assert!(r.run_crash(Op::Apply).is_none(), "{ctx}");
        r.w.fault.set(None);
        let l = r.ledger().unwrap();
        assert_eq!(
            ledger::link_evidence(&l, MASK),
            ledger::LinkEvidence::Unconfirmed,
            "{ctx}"
        );
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(op);
        assert_refused_unchanged(&r, &rep, &before, &ctx);
        let Outcome::Refused(why) = &rep.outcome else {
            unreachable!()
        };
        let text: String = why.iter().map(|(_, en)| en.clone()).collect();
        assert!(
            text.contains("cannot confirm it is its own"),
            "{ctx}: {text}"
        );
        assert!(
            text.contains(MASK) && text.contains("remove only it"),
            "{ctx}: {text}"
        );
        assert!(
            text.contains("run the same operation again"),
            "{ctx}: {text}"
        );
        // no runtime mask for an operation that publishes Apache at its end
        assert!(!text.contains("--runtime"), "{ctx}: {text}");
        // the repair: the administrator removes only that link, then the
        // same operation completes
        r.w.s.borrow_mut().fs.remove(MASK);
        let want = if op == Op::Rollback {
            InstallState::RolledBack
        } else {
            InstallState::Removed
        };
        assert_eq!(done(&r.run(op)), want, "{ctx}");
    }
}

/// Phase 4-4-B (P44A-N03): while an interrupted apply (not a refresh) leaves
/// a way to start Apache, status does not name apply (which refuses in that
/// state) but the administrator's decision: rollback or uninstall.
#[test]
fn p44b_n03_status_names_the_recovery_decision_when_apply_cannot_start() {
    use nagiwrap::CurrentKind as K;
    let mut seen = false;
    for k in 0..apply_op_index(&format!("symlink {MASK}")) + 1 {
        let r = Rig::new("p44b-n03-status");
        r.w.fault.set(Some((k, Mode::Crash)));
        if r.run_crash(Op::Apply).is_some() {
            continue;
        }
        r.w.fault.set(None);
        let (st, _) = r.status();
        if !matches!(st, InstallState::Interrupted | InstallState::Failed) {
            continue;
        }
        let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), st);
        if c.kind != K::ApachePath {
            continue;
        }
        seen = true;
        assert!(
            c.next.1.contains("nagiwrap rollback") && c.next.1.contains("nagiwrap uninstall"),
            "op {k}: {:?}",
            c.next
        );
        assert!(
            !c.next.1.contains("then run nagiwrap apply"),
            "op {k}: {:?}",
            c.next
        );
        // and apply indeed refuses in that state, without a change
        let before = r.w.state();
        r.w.ops.borrow_mut().clear();
        let rep = r.run(Op::Apply);
        assert_refused_unchanged(&r, &rep, &before, &format!("op {k}"));
    }
    assert!(
        seen,
        "no crash left a way to start Apache in an interrupted apply"
    );
}

// ------------------------------------------------- Phase 4-6 (cgi.cfg)

const CGI_CFG: &str = "/etc/nagios/cgi.cfg";

fn cgi_cfg(w: &World, mode: u32, gid: u32, content: &[u8]) {
    let mut s = w.s.borrow_mut();
    let mut n = file(content);
    n.mode = mode;
    n.gid = gid;
    s.next_ino += 1;
    n.ino = s.next_ino;
    s.fs.insert(CGI_CFG.into(), n);
}

/// Phase 4-6 (AT-R1-NB01, the Owner's limited mode change of Phase 4-2-EL7,
/// which names cgi.cfg): a diagnostic read is verified only when the file
/// itself can be changed by root alone, and EPEL7 ships cgi.cfg 0664
/// root:root. Apply removes its group write (owner and group unchanged, the
/// change in the ledger); uninstall and rollback put it back on the very
/// file while its content is the one recorded; a file rewritten since, a new
/// file of an RPM update and a third party's mode are left as they are; an
/// access ACL refuses before any change; a group of another user or a
/// world-writable file is never changed.
#[test]
fn p46_the_group_write_of_cgi_cfg_is_removed_and_put_back() {
    const CFG: &[u8] = b"authorized_for_all_services=nagiosadmin\n";
    // EL7's stock mode: removed by apply, back with uninstall
    let r = Rig::new("p46-cfg");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644);
    let l = r.ledger().unwrap();
    assert!(
        ledger::conf_record(&l, CGI_CFG).is_some(),
        "the change and its evidence are in the ledger"
    );
    assert_eq!(r.status().1.status, ReconcileStatus::Match);
    assert!(matches!(r.run(Op::Apply).outcome, Outcome::NoOp(_)));
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o664, "the mode before goes back");
    // rollback, then apply again from rolled_back
    let r = Rig::new("p46-cfg-rb");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o664);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o664);
    // the administrator edits cgi.cfg in place after apply: its mode is left
    // (0644), never set back over content Nagiwrap did not check
    let r = Rig::new("p46-cfg-edit");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    if let Some(n) = r.w.s.borrow_mut().fs.get_mut(CGI_CFG) {
        n.obj = Obj::File(b"authorized_for_all_services=nagiosadmin,other\n".to_vec());
    }
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644, "a rewritten file is left");
    // an RPM update installs cgi.cfg 0664 again (a new file): the next apply
    // removes the group write again; uninstall then puts back the mode of
    // the file the record proves
    let r = Rig::new("p46-cfg-rpm");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    cgi_cfg(&r.w, 0o664, 0, CFG);
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644);
    assert_eq!(r.w.httpd_starts.get(), 0, "Apache never started");
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o664);
    // a third party sets another mode after apply: kept
    let r = Rig::new("p46-cfg-3p");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    r.w.s.borrow_mut().fs.get_mut(CGI_CFG).unwrap().mode = 0o640;
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(
        mode_of(&r.w, CGI_CFG),
        0o640,
        "a third party's mode is kept"
    );
    // an access ACL: refused before any change
    let r = Rig::new("p46-cfg-acl");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    r.w.acl.borrow_mut().insert(CGI_CFG.to_string());
    let pristine = r.w.state();
    let rep = r.run(Op::Apply);
    assert!(
        matches!(rep.outcome, Outcome::Refused(_)),
        "an ACL refuses: {rep:?}"
    );
    assert_eq!(r.w.state(), pristine, "nothing was changed");
    // two links: never changed (not one of root's own files; on a real host
    // the precondition cgi-trust then refuses, the diagnosis being injected
    // here)
    let r = Rig::new("p46-cfg-links");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    r.w.links2.borrow_mut().insert(CGI_CFG.to_string());
    let _ = r.run(Op::Apply);
    assert_eq!(
        mode_of(&r.w, CGI_CFG),
        0o664,
        "a file with two links is left"
    );
    assert!(r
        .ledger()
        .as_ref()
        .is_none_or(|l| ledger::conf_record(l, CGI_CFG).is_none()));
    // the stock modes of EL8 to EL10 (0644) and a group of another user or
    // a world-writable file: never changed by Nagiwrap
    for (mode, gid) in [(0o644, 0), (0o664, 48), (0o666, 0)] {
        let r = Rig::new("p46-cfg-none");
        cgi_cfg(&r.w, mode, gid, CFG);
        let _ = r.run(Op::Apply);
        assert_eq!(mode_of(&r.w, CGI_CFG), mode, "{mode:04o} gid {gid}");
        let l = r.ledger();
        assert!(
            l.as_ref()
                .is_none_or(|l| ledger::conf_record(l, CGI_CFG).is_none()),
            "no change recorded for {mode:04o} gid {gid}"
        );
    }
}

/// Phase 4-6-R1 (P46-B01): after an RPM update sets cgi.cfg back to 0664,
/// current_state names the concrete reason and next apply; apply removes
/// the group write again and the state returns to protected. An ACL is
/// named too (and never lifted by the plan).
#[test]
fn p46r1_untrusted_cgi_cfg_is_named_by_status_and_repaired_by_apply() {
    const CFG: &[u8] = b"authorized_for_all_services=nagiosadmin\n";
    let r = Rig::new("p46r1-status");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::Protected, "{c:?}");
    assert_eq!(
        c.facets
            .iter()
            .find(|(k, _)| *k == "commands")
            .map(|(_, v)| *v),
        Some("available")
    );
    // RPM update: a new group-writable cgi.cfg while the directory stays 0755
    cgi_cfg(&r.w, 0o664, 0, CFG);
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::CgiUpdate, "{c:?}");
    assert!(
        c.reasons
            .iter()
            .any(|(_, en)| en.contains("/etc/nagios/cgi.cfg") && en.contains("group-writable")),
        "{c:?}"
    );
    assert!(c.next.1.contains("nagiwrap apply"), "{c:?}");
    assert_eq!(
        c.facets
            .iter()
            .find(|(k, _)| *k == "commands")
            .map(|(_, v)| *v),
        Some("unavailable"),
        "{c:?}"
    );
    // apply (refresh) repairs it without restarting Nagios or unmasking Apache
    let rep = r.run(Op::Apply);
    assert_eq!(done(&rep), InstallState::Applied, "{rep:?}");
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644);
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::Protected, "{c:?}");
    // an access ACL is untrusted and named; apply refuses it before a change
    let r = Rig::new("p46r1-acl-status");
    cgi_cfg(&r.w, 0o664, 0, CFG);
    assert_eq!(done(&r.run(Op::Apply)), InstallState::Applied);
    r.w.acl.borrow_mut().insert(CGI_CFG.to_string());
    let c = nagiwrap::current_state(&r.w, r.ledger().as_ref(), InstallState::Applied);
    assert_eq!(c.kind, nagiwrap::CurrentKind::CgiUpdate, "{c:?}");
    assert!(
        c.reasons.iter().any(|(_, en)| en.contains("access ACL")),
        "{c:?}"
    );
    // a refresh must not report a no-op while status names the ACL: it
    // refuses before any change and the mode stays as it is
    let rep = r.run(Op::Apply);
    assert!(
        matches!(rep.outcome, Outcome::Refused(_)),
        "an ACL refuses a refresh: {rep:?}"
    );
    assert_eq!(mode_of(&r.w, CGI_CFG), 0o644);
    // the plan view of this host does not claim the ACL file is trusted
    let f = nagiwrap::facts::collect(&r.w);
    assert!(!f.nagios.cgi_cfg_trust.verified());
    assert_eq!(f.nagios.cgi_cfg_issue.code(), "acl");
}

// ------------------------------------------------- Phase 1 coexistence

fn coexist_snapshot_httpd_other(w: &World) -> Vec<(String, Node)> {
    let s = w.state();
    s.fs.into_iter()
        .filter(|(p, _)| p.starts_with("/etc/httpd/conf.d/app") || p.starts_with("/var/www/app"))
        .collect()
}

#[test]
fn coexist_full_cycle_keeps_apache_and_other_apps() {
    let r = Rig::new_coexist("coexist-cycle");
    let pristine = r.w.state();
    let other_before = coexist_snapshot_httpd_other(&r.w);
    let stock = EL9_COEXIST_NAGIOS.as_bytes();
    let i = coexist_inputs(8443, None);

    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    assert!(!r.w.masked("httpd.service") && !r.w.masked("httpd.socket"));
    assert_eq!(r.w.reloads.get(), 1);
    assert_eq!(r.w.httpd_starts.get(), 0);
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    match &s.fs[deploy::APACHE_CONF_BACKUP].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), stock),
        other => panic!("{other:?}"),
    }
    let app_conf = &s.fs["/etc/httpd/conf.d/app.conf"];
    assert_eq!(coexist_snapshot_httpd_other(&r.w), other_before);
    assert!(app_conf.mode == 0o644 && app_conf.uid == 0);
    match &s.fs[deploy::WEB_CONF].obj {
        Obj::File(b) => {
            let t = String::from_utf8_lossy(b);
            assert!(t.contains("https_port = 8443\n"), "{t}");
            assert!(t.contains("http_port = 80\nhttp_redirect = false\n"), "{t}");
        }
        other => panic!("{other:?}"),
    }
    match &s.fs["/etc/systemd/system/nagiwrap-web.socket"].obj {
        Obj::File(b) => {
            let t = String::from_utf8_lossy(b);
            assert!(t.contains("ListenStream=8443"), "{t}");
            assert!(!t.contains("ListenStream=443"), "{t}");
            assert!(!t.contains("ListenStream=80"), "{t}");
        }
        other => panic!("{other:?}"),
    }
    let l = r.ledger().unwrap();
    assert_eq!(l.schema, ledger::SCHEMA_COEXIST);
    assert_eq!(l.mode, deploy::Mode::Coexist);
    let c = l.coexist.as_ref().unwrap();
    assert_eq!(c.spec.https_port, 8443);
    assert_eq!(c.spec.http_port, None);
    assert_eq!(c.original.sha256.as_deref(), Some(hex(stock).as_str()));
    assert_eq!(
        c.placeholder.sha256.as_deref(),
        Some(hex(deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()).as_str())
    );
    ledger::validate_ledger(&l).unwrap();
    assert!(l
        .managed
        .iter()
        .any(|a| a.target == deploy::APACHE_CONF_BACKUP));
    assert!(
        !l.managed
            .iter()
            .any(|a| a.target == "/etc/systemd/system/httpd.service"),
        "coexistence never masks Apache"
    );
    let (st, c) = r.status();
    assert_eq!(st, InstallState::Applied, "{:?}", c.reasons);

    // refresh with the same mode/ports is a confirmed no-op
    assert!(matches!(
        r.run_with(Op::Apply, &i).outcome,
        Outcome::NoOp(InstallState::Applied)
    ));

    // rollback restores the stock nagios.conf, never stops/starts Apache
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_eq!(r.w.reloads.get(), 2);
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), stock),
        other => panic!("{other:?}"),
    }
    assert_eq!(coexist_snapshot_httpd_other(&r.w), other_before);
    assert!(!s.active.iter().any(|u| u.starts_with("nagiwrap-")));
    assert!(s.fs.contains_key(deploy::APACHE_CONF_BACKUP));
    assert!(s.users.contains_key("nagiwrap-web"));

    // re-apply the same recorded cycle
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    assert_eq!(r.w.reloads.get(), 3);
    assert_eq!(r.w.httpd_starts.get(), 0);

    // uninstall from applied restores Apache and removes only Nagiwrap's
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert!(r.w.state().active.contains("httpd.service"));
    // Unlike the base fixture, the atomic replacement gives nagios.conf a
    // new inode; all content, owner and mode must be identical.
    let mut got = r.w.state();
    let mut want = pristine.clone();
    if let (Some(g), Some(w)) = (
        got.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
        want.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
    ) {
        w.ino = g.ino;
        w.ctime = g.ctime;
    }
    assert_eq!(got.fs, want.fs, "coexist uninstall: files");
    assert_eq!(got.users, pristine.users);
    assert_eq!(got.groups, pristine.groups);
    assert_eq!(got.active, pristine.active);
    refresh(&mut got);
    assert_eq!(got.view, pristine.view);
    let l = r.ledger().unwrap();
    assert!(l.managed.iter().all(|a| a.state == AssetState::Released));
    assert!(l
        .managed
        .iter()
        .any(|a| a.target == deploy::APACHE_CONF_BACKUP && a.state == AssetState::Released));
}

#[test]
fn coexist_http_redirect_port_is_managed_and_restored() {
    let r = Rig::new_coexist("coexist-http");
    let pristine = r.w.state();
    let i = coexist_inputs(8443, Some(8080));
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    let s = r.w.state();
    match &s.fs[deploy::WEB_CONF].obj {
        Obj::File(b) => {
            let t = String::from_utf8_lossy(b);
            assert!(t.contains("https_port = 8443\n"), "{t}");
            assert!(
                t.contains("http_port = 8080\nhttp_redirect = true\n"),
                "{t}"
            );
        }
        other => panic!("{other:?}"),
    }
    match &s.fs["/etc/systemd/system/nagiwrap-web.socket"].obj {
        Obj::File(b) => {
            let t = String::from_utf8_lossy(b);
            assert!(t.contains("ListenStream=8443"), "{t}");
            assert!(t.contains("ListenStream=8080"), "{t}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        r.ledger().unwrap().coexist.as_ref().unwrap().spec.http_port,
        Some(8080)
    );
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    let mut got = r.w.state();
    let mut want = pristine.clone();
    if let (Some(g), Some(w)) = (
        got.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
        want.fs.get_mut(deploy::NAGIOS_APACHE_CONF),
    ) {
        w.ino = g.ino;
    }
    assert_eq!(got.fs, want.fs, "coexist http redirect: files");
    assert_eq!(got.users, pristine.users);
    assert_eq!(got.active, pristine.active);
}

#[test]
fn coexist_httpd_config_test_failure_puts_original_back_before_reload() {
    let r = Rig::new_coexist("coexist-testfail");
    let pristine = r.w.state();
    let i = coexist_inputs(8443, None);
    r.w.httpd_conf_ok.set(false);
    let rep = r.run_with(Op::Apply, &i);
    match &rep.outcome {
        Outcome::Failed {
            recorded: true,
            detail,
            ..
        } => {
            assert!(detail.contains("put back before reload"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
    let s = r.w.state();
    assert_eq!(r.w.reloads.get(), 0, "httpd was not reloaded");
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert!(s.active.contains("httpd.service"));
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), EL9_COEXIST_NAGIOS.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert!(!s.active.contains("nagiwrap-web.socket"));
    assert_eq!(r.ledger().unwrap().phase, Phase::Failed);
    // fix the synthetic syntax check, then rollback recovers
    r.w.httpd_conf_ok.set(true);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(r.w.reloads.get(), 1);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_coexist_pristine(&r.w, &pristine, "config test failure recovered");
}

#[test]
fn coexist_reload_failure_is_fail_closed_and_rollback_config_failure_keeps_placeholder() {
    let r = Rig::new_coexist("coexist-reloadfail");
    let pristine = r.w.state();
    let i = coexist_inputs(8443, None);
    r.w.httpd_reload_ok.set(false);
    let rep = r.run_with(Op::Apply, &i);
    match &rep.outcome {
        Outcome::Failed { recorded: true, .. } => {}
        other => panic!("{other:?}"),
    }
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.ledger().unwrap().phase, Phase::Failed);
    // a rollback whose httpd -t fails puts the placeholder back and fails
    r.w.httpd_reload_ok.set(true);
    r.w.httpd_conf_ok.set(false);
    let rep = r.run(Op::Rollback);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.w.reloads.get(), 0);
    // with the check passing, rollback restores and uninstall is clean
    r.w.httpd_conf_ok.set(true);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(r.w.reloads.get(), 1);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_coexist_pristine(&r.w, &pristine, "reload failure recovered");
}

#[test]
fn coexist_mainpid_change_across_reload_is_refused() {
    let r = Rig::new_coexist("coexist-pid");
    let i = coexist_inputs(8443, None);
    r.w.httpd_pid_after_reload.set(Some(5678));
    let rep = r.run_with(Op::Apply, &i);
    match &rep.outcome {
        Outcome::Failed {
            recorded: true,
            detail,
            ..
        } => {
            assert!(detail.contains("MainPID changed"), "{detail}")
        }
        other => panic!("{other:?}"),
    }
    assert!(r.w.state().active.contains("httpd.service"));
    match &r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    r.w.httpd_pid_after_reload.set(None);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert_eq!(r.w.httpd_starts.get(), 0);
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
}

#[test]
fn coexist_failed_replace_and_post_replace_crash_recover() {
    // failure at the rename gate, before the placeholder is in place: the
    // temporary file is proven, removed by rollback, and Apache stays up
    let r = Rig::new_coexist("coexist-prename");
    let pristine = r.w.state();
    let i = coexist_inputs(8443, None);
    r.w.fail_label
        .replace(Some("rename /etc/httpd/conf.d/nagios.conf".into()));
    let rep = r.run_with(Op::Apply, &i);
    assert!(
        matches!(rep.outcome, Outcome::Failed { recorded: true, .. }),
        "{rep:?}"
    );
    r.w.fail_label.replace(None);
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    assert!(s
        .fs
        .contains_key("/etc/httpd/conf.d/nagios.conf.nagiwrap-new"));
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), EL9_COEXIST_NAGIOS.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.w.reloads.get(), 0);
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(!r
        .w
        .state()
        .fs
        .contains_key("/etc/httpd/conf.d/nagios.conf.nagiwrap-new"));
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_coexist_pristine(&r.w, &pristine, "pre-rename failure recovered");

    // a crash right after the rename took effect (the placeholder is on
    // disk, the ledger transaction is interrupted)
    let probe = Rig::new_coexist("coexist-probe");
    assert_eq!(done(&probe.run_with(Op::Apply, &i)), InstallState::Applied);
    let ops = probe.w.ops.borrow().clone();
    let k = ops
        .iter()
        .position(|l| l == "rename /etc/httpd/conf.d/nagios.conf")
        .expect("rename gate");
    let r = Rig::new_coexist("coexist-crash");
    let pristine = r.w.state();
    r.w.fault.set(Some((k, Mode::Crash)));
    assert!(r.run_crash_with(Op::Apply, &i).is_none());
    r.w.fault.set(None);
    let s = r.w.state();
    assert!(s.active.contains("httpd.service"));
    match &s.fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        r.run(Op::Apply).outcome,
        Outcome::Refused(_) | Outcome::Failed { .. }
    ));
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    match &r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), EL9_COEXIST_NAGIOS.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_coexist_pristine(&r.w, &pristine, "post-rename crash recovered");
}

#[test]
fn coexist_tampered_placeholder_or_backup_is_refused() {
    // a third party's nagios.conf is never overwritten by rollback
    let r = Rig::new_coexist("coexist-tamper");
    let pristine = r.w.state();
    let i = coexist_inputs(8443, None);
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    r.w.s.borrow_mut().fs.insert(
        deploy::NAGIOS_APACHE_CONF.into(),
        file(b"Alias /nagios /tmp/elsewhere\n"),
    );
    let before = r.w.state();
    let rep = r.run(Op::Rollback);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.w.reloads.get(), 1);
    // the recorded placeholder back in place: rollback succeeds
    r.w.s.borrow_mut().fs.insert(
        deploy::NAGIOS_APACHE_CONF.into(),
        file(deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
    );
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    match &r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), EL9_COEXIST_NAGIOS.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_coexist_pristine(&r.w, &pristine, "placeholder tamper");
    // a changed backup refuses rollback before any change; the recorded
    // creation inode is part of the identity, so restoring bytes alone is
    // not adopted as Nagiwrap's backup
    let r = Rig::new_coexist("coexist-tamper-backup");
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    r.w.s.borrow_mut().fs.insert(
        deploy::APACHE_CONF_BACKUP.into(),
        file(b"not the recorded original\n"),
    );
    let before = r.w.state();
    let rep = r.run(Op::Rollback);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.w.reloads.get(), 1);
}

#[test]
fn coexist_transition_from_dedicated_rollback_reuses_assets_and_store() {
    let r = Rig::new_coexist("coexist-transition");
    let i_ded = inputs();
    let i_co = coexist_inputs(8443, None);
    // v0.1.1 dedicated apply: schema 6, Apache masked/stopped, 443/80 held
    assert_eq!(done(&r.run_with(Op::Apply, &i_ded)), InstallState::Applied);
    let l = r.ledger().unwrap();
    assert_eq!(l.schema, ledger::SCHEMA);
    assert_eq!(l.mode, deploy::Mode::Dedicated);
    assert!(r.w.masked("httpd.service"));
    assert!(!r.w.state().active.contains("httpd.service"));
    let tls_before = r.w.state().fs[&format!("{}/current", deploy::TLS_DIR)].clone();
    let users_before = r.w.state().users.clone();
    // rollback in dedicated mode (Apache is started again)
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(r.w.state().active.contains("httpd.service"));
    assert!(!r.w.masked("httpd.service"));
    // R1 real-v0.1.1 migration: the running candidate binary differs from
    // the binary the dedicated installation recorded; the transition must
    // atomically replace it like web.conf and the socket unit.
    r.w.binary.replace(NEW_BINARY.to_vec());
    // then apply with --mode coexist: transition from the dedicated record
    assert_eq!(done(&r.run_with(Op::Apply, &i_co)), InstallState::Applied);
    assert_eq!(
        binary_node(&r.w).obj,
        Obj::File(NEW_BINARY.to_vec()),
        "the coexistence transition installs the running candidate binary"
    );
    let l = r.ledger().unwrap();
    assert_eq!(l.schema, ledger::SCHEMA_COEXIST);
    assert_eq!(l.mode, deploy::Mode::Coexist);
    assert_eq!(l.coexist.as_ref().unwrap().spec.https_port, 8443);
    ledger::validate_ledger(&l).unwrap();
    assert!(r.w.state().active.contains("httpd.service"));
    assert!(!r.w.masked("httpd.service"));
    assert_eq!(r.w.state().users, users_before, "accounts are reused");
    assert_eq!(
        r.w.state().fs[&format!("{}/current", deploy::TLS_DIR)],
        tls_before,
        "the TLS generation is reused"
    );
    match &r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b, deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        r.w.httpd_starts.get(),
        1,
        "only the dedicated rollback started Apache"
    );
    // uninstall returns to the original host state
    let pristine = World::coexist_ready().state();
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert_eq!(r.w.httpd_starts.get(), 1);
    assert_coexist_pristine(&r.w, &pristine, "transition uninstall");
}

#[test]
fn coexist_rollback_after_package_update_uses_only_verified_rpmnew() {
    let r = Rig::new_coexist("coexist-rpmupdate");
    let i = coexist_inputs(8443, None);
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    // the signed package is updated: a newer stock nagios.conf digest
    let newer = format!("{EL9_COEXIST_NAGIOS}# newer stock from package update\n");
    let d2 = hex(newer.as_bytes());
    let pkg =
        r.w.rpm_pkg
            .borrow()
            .lines()
            .map(|l| {
                if l.starts_with("F\t") && l.ends_with("/etc/httpd/conf.d/nagios.conf") {
                    let mut f: Vec<&str> = l.split('\t').collect();
                    f[1] = &d2;
                    f.join("\t")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
    r.w.rpm_pkg.replace(pkg);
    let before = r.w.state();
    // no .rpmnew: rollback refuses to put the old configuration back
    let rep = r.run(Op::Rollback);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.w.reloads.get(), 1);
    // a .rpmnew that does not match the current signed digest is refused
    r.w.s.borrow_mut().fs.insert(
        "/etc/httpd/conf.d/nagios.conf.rpmnew".into(),
        file(b"an unverified file\n"),
    );
    let rep = r.run(Op::Rollback);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(
        r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj,
        Obj::File(deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes().to_vec())
    );
    // the verified newer stock .rpmnew is accepted for the restoration
    r.w.s.borrow_mut().fs.insert(
        "/etc/httpd/conf.d/nagios.conf.rpmnew".into(),
        file(newer.as_bytes()),
    );
    assert_eq!(done(&r.run(Op::Rollback)), InstallState::RolledBack);
    assert!(r.w.state().active.contains("httpd.service"));
    match &r.w.state().fs[deploy::NAGIOS_APACHE_CONF].obj {
        Obj::File(b) => assert_eq!(b.as_slice(), newer.as_bytes()),
        other => panic!("{other:?}"),
    }
    assert_eq!(r.w.reloads.get(), 2);
    assert_eq!(r.w.httpd_starts.get(), 0);
    // uninstall from rolled back removes the managed assets only
    assert_eq!(done(&r.run(Op::Uninstall)), InstallState::Removed);
    assert!(r.w.state().active.contains("httpd.service"));
    assert!(!r.w.state().fs.contains_key(deploy::APACHE_CONF_BACKUP));
    assert!(r
        .w
        .state()
        .fs
        .contains_key("/etc/httpd/conf.d/nagios.conf.rpmnew"));
}

#[test]
fn coexist_refresh_refuses_when_another_nagios_route_appears() {
    let r = Rig::new_coexist("coexist-extra-route");
    let i = coexist_inputs(8443, None);
    assert_eq!(done(&r.run_with(Op::Apply, &i)), InstallState::Applied);
    r.w.s.borrow_mut().fs.insert(
        "/etc/httpd/conf.d/zz-other-route.conf".into(),
        file(b"Alias /nagios-extra \"/usr/share/nagios/html\"\n"),
    );
    let before = r.w.state();
    let rep = r.run_with(Op::Apply, &i);
    assert!(matches!(rep.outcome, Outcome::Refused(_)), "{rep:?}");
    assert_eq!(r.w.state().fs, before.fs);
    assert_eq!(r.w.reloads.get(), 1);
    // remove the extra route and refresh is a confirmed no-op again
    r.w.s
        .borrow_mut()
        .fs
        .remove("/etc/httpd/conf.d/zz-other-route.conf");
    assert!(matches!(
        r.run_with(Op::Apply, &i).outcome,
        Outcome::NoOp(InstallState::Applied)
    ));
}
