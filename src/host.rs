//! Read-only access to the host.
//!
//! Every observation of the system goes through the [`Host`] trait. The trait
//! has no method that writes, so the collection code cannot change the system.
//! External commands are a closed set ([`Cmd`]) with fixed arguments; nothing
//! read from the host is ever placed on a command line.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Packages whose NEVRA is collected. Fixed list: it is the only input to
/// `rpm -q`, and the same list bounds the export schema.
pub const PACKAGES: &[&str] = &[
    "nagios",
    "nagios-common",
    "nagios-selinux",
    "httpd",
    "httpd-core",
    "httpd-tools",
    "mod_ssl",
    "mod_http2",
    "php",
    "php-fpm",
    "php-cli",
    "php-common",
    "apr",
    "apr-util",
    "audit",
];

/// Service units whose state is read with `systemctl show`.
pub const UNITS: &[&str] = &[
    "nagios.service",
    "httpd.service",
    "php-fpm.service",
    "nginx.service",
    "lighttpd.service",
    "auditd.service",
];

/// Socket units, read with their own `systemctl show` and only the
/// properties every unit type has. systemd 219 (EL7) fails the whole
/// `systemctl show` and stops printing when a socket unit that does not
/// exist is asked for service properties such as `ExecStart` (Phase 1b
/// real-host finding P1B-F01: on CentOS 7 every unit state was lost).
pub const SOCKET_UNITS: &[&str] = &["httpd.socket"];

/// A package name that is never installed, passed last to `rpm -V`
/// (FINAL-B01) and to `rpm -q` (Phase 1b-AT, AT-NB03: a cut between two
/// instances of the last queried package would otherwise go unnoticed). `rpm` handles its arguments in order, so its "package ...
/// is not installed" line comes after the results of every real package.
/// The parser requires it as the last line: output cut short (for example
/// `rpm` ended by a signal from a process with the same uid, which makes
/// it exit 1 with what it printed so far) is never read as "no changes".
pub const RPM_END_SENTINEL: &str = "nagiwrap-end-of-list-sentinel";

/// Packages passed to `rpm -V`.
pub const VERIFY_PACKAGES: &[&str] = &[
    "nagios",
    "nagios-common",
    "httpd",
    "httpd-core",
    "mod_ssl",
    "php",
    "php-common",
    "php-fpm",
    "mod_http2",
    // EL9: owns conf.modules.d/00-lua.conf, installed with httpd as a weak
    // dependency (Phase 1b real-host finding P1B-F03).
    "mod_lua",
];

/// Upper bound on installed package instances (all names together) that a
/// collection may report. More is a collection failure, never truncation;
/// the export schema has the same bound.
pub const MAX_PACKAGE_INSTANCES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Fifo,
    Socket,
    CharDev,
    BlockDev,
    Other,
}

impl Kind {
    pub fn code(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Dir => "directory",
            Kind::Symlink => "symlink",
            Kind::Fifo => "fifo",
            Kind::Socket => "socket",
            Kind::CharDev => "char_device",
            Kind::BlockDev => "block_device",
            Kind::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    /// Permission bits including setuid/setgid/sticky (mode & 0o7777).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
}

/// How far the path of a diagnostic file read could be trusted (Phase
/// 1b-AT-R1, AT-B01; see `safefs::read_text_diag`). Reading a file safely,
/// trusting its content, the file matching its RPM, and allowing a future
/// apply are separate questions: this answers only whether somebody other
/// than root could have redirected the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathTrust {
    /// Every directory from `/` to the file is root-owned and not group- or
    /// world-writable (the strict rule): only root can redirect the path.
    Verified,
    /// The file was read, but a directory on the way can be changed by
    /// others than root (for a privileged process: only the file's own
    /// directory, root-owned, group-writable, not world-writable). The
    /// content may be another file than the one Nagios reads; it is shown
    /// as information and never supports a safe judgment.
    Unverified,
}

impl PathTrust {
    pub fn verified(self) -> bool {
        self == PathTrust::Verified
    }
}

/// Why an observation could not be made. Never contains file contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unavail {
    NotFound,
    PermissionDenied,
    NotRegular,
    Symlink,
    TooLarge,
    Io(String),
    CommandNotFound,
    CommandFailed(i32),
    Timeout,
    OutputTooLarge,
    Parse(String),
    NotApplicable,
    /// A privileged process refused a path that is not under root-owned,
    /// non-group/world-writable directories (Phase 1b-R1, NB08 / N3).
    Untrusted,
    /// A command could not be run with verified dropped privileges; it was
    /// not run with the caller's privileges instead (Phase 1b-R1, P1B-G01).
    PrivilegeDrop,
    /// The file changed while it was read (size, modification or change
    /// time differ before and after the read; `assess` input, AT-NB05).
    Changed,
}

impl Unavail {
    pub fn code(&self) -> &'static str {
        match self {
            Unavail::NotFound => "not_found",
            Unavail::PermissionDenied => "permission_denied",
            Unavail::NotRegular => "not_regular_file",
            Unavail::Symlink => "symlink_not_followed",
            Unavail::TooLarge => "too_large",
            Unavail::Io(_) => "io_error",
            Unavail::CommandNotFound => "command_not_found",
            Unavail::CommandFailed(_) => "command_failed",
            Unavail::Timeout => "timeout",
            Unavail::OutputTooLarge => "output_too_large",
            Unavail::Parse(_) => "parse_error",
            Unavail::NotApplicable => "not_applicable",
            Unavail::Untrusted => "untrusted_path",
            Unavail::PrivilegeDrop => "privilege_drop_failed",
            Unavail::Changed => "changed_while_read",
        }
    }
}

pub struct CmdOut {
    pub code: Option<i32>,
    pub stdout: String,
}

/// The complete set of external commands Nagiwrap's diagnostics may run.
/// All of them only read state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// `rpm -q --qf ... <PACKAGES>` (the rpm commands run without the
    /// caller's privileges: `privsep`)
    RpmQuery,
    /// `rpm -q --qf <RPM_QF_MODULE> <PACKAGES>`: the module stream of each
    /// installed build (Phase 2-2-R1, P2-2-B02). Run only on EL8 and later
    /// (EL7's rpm has no `MODULARITYLABEL` tag and EL7 has no modules).
    RpmQueryModule,
    /// `rpm -V --nodeps --noscripts <VERIFY_PACKAGES> <RPM_END_SENTINEL>`
    /// (`--noscripts` keeps `%verifyscript` from running).
    RpmVerify,
    /// `rpm -ql <VERIFY_PACKAGES>`: the files those packages own (to tell
    /// a stock configuration file from one that only has a stock name)
    RpmQueryList,
    /// Phase 4-2-EL7 (R1: P42-EL7-B03): `python2.7 -E -s -B -c
    /// <el7::RPM_VERIFY_PY> <rpmdb>`: rpm's verification of the installed
    /// `nagios` header and, when it verified, its signed file list (digest
    /// algorithm, every file's digest, mode, owner and flags)
    RpmEl7Package,
    /// Phase 4-3-R2 (P43R1-B02): the same program as [`Cmd::RpmEl7Package`]
    /// run by EL8's `/usr/libexec/platform-python` (its rpm module, which
    /// `dnf` requires)
    RpmEl8Package,
    /// Phase 4-3-R2 (P43R1-B02): the same program run by EL9 and EL10's
    /// `/usr/bin/python3` (`python3-rpm`, which `dnf` requires)
    RpmEl9Package,
    /// `systemctl --version`
    SystemctlVersion,
    /// `systemctl show --no-pager -p ... <UNITS>`
    SystemctlShow,
    /// `systemctl show --no-pager -p Id -p LoadState -p ActiveState -p
    /// SubState -p UnitFileState <SOCKET_UNITS>`
    SystemctlShowSocket,
    /// `ss -ltnp`
    SsListen,
    /// `systemctl show-environment` (only checked for `OPTIONS=`; never
    /// printed)
    SystemctlShowEnvironment,
    /// `uname -m`
    UnameM,
    /// `systemctl show --no-pager -p ... nagiwrap-web.service`: the state
    /// of the web service as systemd tracks it (`nagiwrap tls reload`,
    /// P3-2-R1, P3-2-B02)
    WebServiceShow,
    /// `systemctl --no-ask-password reload nagiwrap-web.service`: systemd
    /// runs the unit's `ExecReload=` against the main process it tracks
    WebServiceReload,
    /// Phase 4-2: `getent passwd <the dedicated accounts>` (through NSS:
    /// local files, SSSD, LDAP…; exit 2 when one is not found)
    GetentPasswd,
    /// Phase 4-2: `getent group <the dedicated groups>`
    GetentGroup,
    /// Phase 4-2: `systemctl show --no-pager -p Id -p LoadState -p
    /// ActiveState -p SubState -p UnitFileState <formal units> httpd.service
    /// httpd.socket` (the units of the publication path)
    FormalUnitsShow,
    /// Phase 4-2-R1 (P42-NB01): `systemctl show --no-pager -p Id -p
    /// MainPID <the service units of the publication path>` (who holds a
    /// listener). Service units only: systemd 219 (EL7) rejects `MainPID`
    /// for a socket unit and stops the whole `show` (exit 1), so it is
    /// never asked together with `FormalUnitsShow`.
    ServicePidsShow,
    /// Phase 4-2-R2 (R1-NB05): `systemctl list-sockets --no-legend
    /// --no-pager` (which socket unit holds each listening address;
    /// systemd 219 has it)
    ListSockets,
    /// Phase 4-2-R3 (P42-R2-NB02): `systemctl show --no-pager -p LoadState
    /// -p ActiveState -p ExecStart sssd.service` (whether SSSD runs, and
    /// with which command line, when no standard configuration exists)
    SssdShow,
    /// Phase 4-3-R1 (P43-A02): `systemctl list-units --all --no-legend
    /// --no-pager httpd@*` (the instances of Apache's template that systemd
    /// has loaded or runs; systemd 219 takes the pattern). Asked of systemd
    /// rather than read from the cgroup tree, whose filesystem the strict
    /// file rules do not trust.
    ApacheInstancesList,
    /// Phase 4-3-R2 (P43R1-N02): `systemctl show --no-pager -p Id -p
    /// ActiveState -p MainPID -p ExecMainStartTimestampMonotonic
    /// nagiwrap-web.service nagiwrap-auth.service nagiwrap-cmd.service`
    /// (service units only, as `ServicePidsShow`)
    HelperStartsShow,
    /// Phase 4-3-R2 (P43R1-N02): `systemctl list-units --all --no-legend
    /// --no-pager nagiwrap-view@*` (the view instances: one per connection
    /// to the view socket, named after the connecting process)
    ViewInstancesList,
    /// Phase 4-3-R2 (8.1): `systemctl show --no-pager -p UnitPath` (the
    /// directories systemd loads units from, generators included)
    UnitPathShow,
    /// Phase 1 coexistence: `systemctl show --no-pager -p Id -p LoadState
    /// -p ActiveState -p SubState -p UnitFileState -p MainPID -p CanReload
    /// httpd.service` (whether the running Apache accepts a graceful reload).
    HttpdCoexistState,
}

/// The dedicated account names (`deploy::ACCOUNTS`), as `getent` keys.
pub const ACCOUNT_NAMES: &[&str] = &[
    "nagiwrap-web",
    "nagiwrap-auth",
    "nagiwrap-view",
    "nagiwrap-cmd",
];

/// The units of the publication path (`deploy`'s formal units and the
/// masked Apache units), as `systemctl show` arguments.
pub const PUBLICATION_UNITS: &[&str] = &[
    "nagiwrap-tls-stage.service",
    "nagiwrap-web.socket",
    "nagiwrap-web.service",
    "nagiwrap-auth.service",
    "nagiwrap-view.socket",
    "nagiwrap-cmd.socket",
    "nagiwrap-cmd.service",
    "httpd.service",
    "httpd.socket",
];

/// The web service `nagiwrap tls reload` asks systemd about (fixed).
pub const WEB_SERVICE: &str = "nagiwrap-web.service";

/// The service units of `PUBLICATION_UNITS` (the ones that have a
/// `MainPID`).
pub const PUBLICATION_SERVICES: &[&str] = &[
    "nagiwrap-tls-stage.service",
    "nagiwrap-web.service",
    "nagiwrap-auth.service",
    "nagiwrap-cmd.service",
    "httpd.service",
];

/// Phase 4-2-EL7-R1: the interpreter of [`Cmd::RpmEl7Package`] (rpm-python).
pub const RPM_PYTHON: &str = "/usr/bin/python2.7";
/// Phase 4-3-R2: the interpreters of [`Cmd::RpmEl8Package`] and
/// [`Cmd::RpmEl9Package`].
pub const RPM_PYTHON_EL8: &str = "/usr/libexec/platform-python";
pub const RPM_PYTHON_EL9: &str = "/usr/bin/python3";

pub const RPM_QF: &str = "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{VENDOR}\\n";
pub const RPM_QF_MODULE: &str =
    "%{NAME}\\t%{EPOCH}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{MODULARITYLABEL}\\n";

impl Cmd {
    pub fn argv(self) -> (&'static str, Vec<&'static str>) {
        match self {
            Cmd::RpmQuery => {
                let mut a = vec!["-q", "--qf", RPM_QF];
                a.extend_from_slice(PACKAGES);
                a.push(RPM_END_SENTINEL);
                ("/usr/bin/rpm", a)
            }
            Cmd::RpmQueryModule => {
                let mut a = vec!["-q", "--qf", RPM_QF_MODULE];
                a.extend_from_slice(PACKAGES);
                a.push(RPM_END_SENTINEL);
                ("/usr/bin/rpm", a)
            }
            Cmd::RpmVerify => {
                let mut a = vec!["-V", "--nodeps", "--noscripts"];
                a.extend_from_slice(VERIFY_PACKAGES);
                a.push(RPM_END_SENTINEL);
                ("/usr/bin/rpm", a)
            }
            Cmd::RpmQueryList => {
                let mut a = vec!["-ql"];
                a.extend_from_slice(VERIFY_PACKAGES);
                ("/usr/bin/rpm", a)
            }
            // the one fixed verification program, run by the interpreter
            // whose rpm module the package manager of that OS uses
            Cmd::RpmEl7Package | Cmd::RpmEl8Package | Cmd::RpmEl9Package => (
                match self {
                    Cmd::RpmEl7Package => RPM_PYTHON,
                    Cmd::RpmEl8Package => RPM_PYTHON_EL8,
                    _ => RPM_PYTHON_EL9,
                },
                vec!["-E", "-s", "-B", "-c", crate::el7::RPM_VERIFY_PY],
            ),
            Cmd::SystemctlVersion => ("/usr/bin/systemctl", vec!["--version"]),
            Cmd::SystemctlShow => {
                let mut a = vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "UnitFileState",
                    "-p",
                    "ExecStart",
                    "-p",
                    "FragmentPath",
                    "-p",
                    "DropInPaths",
                    "-p",
                    "EnvironmentFiles",
                    "-p",
                    "Environment",
                ];
                a.extend_from_slice(UNITS);
                ("/usr/bin/systemctl", a)
            }
            Cmd::SystemctlShowSocket => {
                let mut a = vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "UnitFileState",
                ];
                a.extend_from_slice(SOCKET_UNITS);
                ("/usr/bin/systemctl", a)
            }
            Cmd::SsListen => ("/usr/sbin/ss", vec!["-ltnp"]),
            Cmd::SystemctlShowEnvironment => ("/usr/bin/systemctl", vec!["show-environment"]),
            Cmd::UnameM => ("/usr/bin/uname", vec!["-m"]),
            Cmd::WebServiceShow => (
                "/usr/bin/systemctl",
                vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "MainPID",
                    "-p",
                    "ExecMainStartTimestampMonotonic",
                    WEB_SERVICE,
                ],
            ),
            Cmd::WebServiceReload => (
                "/usr/bin/systemctl",
                vec!["--no-ask-password", "reload", WEB_SERVICE],
            ),
            Cmd::GetentPasswd => {
                let mut a = vec!["passwd"];
                a.extend_from_slice(ACCOUNT_NAMES);
                ("/usr/bin/getent", a)
            }
            Cmd::GetentGroup => {
                let mut a = vec!["group"];
                a.extend_from_slice(ACCOUNT_NAMES);
                ("/usr/bin/getent", a)
            }
            Cmd::FormalUnitsShow => {
                let mut a = vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "UnitFileState",
                ];
                a.extend_from_slice(PUBLICATION_UNITS);
                ("/usr/bin/systemctl", a)
            }
            Cmd::ListSockets => (
                "/usr/bin/systemctl",
                vec!["list-sockets", "--no-legend", "--no-pager"],
            ),
            Cmd::ApacheInstancesList => (
                "/usr/bin/systemctl",
                vec![
                    "list-units",
                    "--all",
                    "--no-legend",
                    "--no-pager",
                    "httpd@*",
                ],
            ),
            Cmd::SssdShow => (
                "/usr/bin/systemctl",
                vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "ExecStart",
                    "sssd.service",
                ],
            ),
            Cmd::ServicePidsShow => {
                let mut a = vec!["show", "--no-pager", "-p", "Id", "-p", "MainPID"];
                a.extend_from_slice(PUBLICATION_SERVICES);
                ("/usr/bin/systemctl", a)
            }
            Cmd::HelperStartsShow => (
                "/usr/bin/systemctl",
                vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "ActiveState",
                    "-p",
                    "MainPID",
                    "-p",
                    "ExecMainStartTimestampMonotonic",
                    "nagiwrap-web.service",
                    "nagiwrap-auth.service",
                    "nagiwrap-cmd.service",
                ],
            ),
            Cmd::ViewInstancesList => (
                "/usr/bin/systemctl",
                vec![
                    "list-units",
                    "--all",
                    "--no-legend",
                    "--no-pager",
                    "nagiwrap-view@*",
                ],
            ),
            Cmd::UnitPathShow => (
                "/usr/bin/systemctl",
                vec!["show", "--no-pager", "-p", "UnitPath"],
            ),
            Cmd::HttpdCoexistState => (
                "/usr/bin/systemctl",
                vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "UnitFileState",
                    "-p",
                    "MainPID",
                    "-p",
                    "CanReload",
                    "httpd.service",
                ],
            ),
        }
    }

    pub fn timeout(self) -> Duration {
        match self {
            Cmd::RpmVerify => Duration::from_secs(120),
            Cmd::RpmQuery
            | Cmd::RpmQueryModule
            | Cmd::RpmQueryList
            | Cmd::RpmEl7Package
            | Cmd::RpmEl8Package
            | Cmd::RpmEl9Package => Duration::from_secs(30),
            Cmd::WebServiceReload => Duration::from_secs(20),
            _ => Duration::from_secs(10),
        }
    }
}

/// The local DB store file as read through descriptors pinned to the
/// opened directory and file (P2-1-B01/B04): `dir` and `file` are the
/// `fstat` of exactly what was read, never of a path looked up again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreFile {
    pub text: String,
    pub dir: Meta,
    pub file: Meta,
    pub nlink: u64,
    /// Effective uid of the reader and whether the strict (privileged)
    /// rules were applied to the path.
    pub euid: u32,
    pub strict: bool,
}

/// Who can change a trusted DB store (`safefs::db_store_trust`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreTrust {
    /// Read with the strict rules; directory and file owned by root and
    /// changeable by root only. The only kind a privileged process uses.
    Root,
    /// Read by an ordinary user: root or this user can change it. Never a
    /// basis for a root decision (a future apply).
    User,
}

impl StoreTrust {
    pub fn code(self) -> &'static str {
        match self {
            StoreTrust::Root => "root",
            StoreTrust::User => "user",
        }
    }
}

pub trait Host {
    /// `lstat(2)`: never follows the final symlink. Intermediate symlinks
    /// are followed only when trusted (root-owned symlink in a root-owned,
    /// non-group/world-writable directory; `safefs`).
    fn lstat(&self, path: &str) -> Result<Meta, Unavail>;
    /// Read a regular file. Untrusted symlinks (any component), FIFOs,
    /// sockets and devices, and files larger than `max` bytes are refused.
    fn read_text(&self, path: &str, max: u64) -> Result<String, Unavail>;
    /// Read one of the Nagios diagnostic files (nagios.cfg, cgi.cfg, the
    /// htpasswd file) with the trust of its path (AT-B01). Only for those
    /// files: see `safefs::read_text_diag`.
    fn read_text_diag(&self, path: &str, max: u64) -> Result<(String, PathTrust), Unavail>;
    /// `lstat` with the trust of the path (metadata only; nothing opened).
    fn lstat_diag(&self, path: &str) -> Result<(Meta, PathTrust), Unavail>;
    /// Entry names of a directory, sorted. At most `MAX_DIR_ENTRIES`.
    fn list_dir(&self, path: &str) -> Result<Vec<String>, Unavail>;
    /// Whether SSSD has any configuration right now (Phase 4-2-R2,
    /// P42-R1-B02): `/etc/sssd/sssd.conf` exists (as anything), or
    /// `/etc/sssd/conf.d` exists and is not an empty directory. No
    /// `/etc/sssd`: `false`. Whatever cannot be read: an error (never
    /// "not configured"). The default (fixture hosts) combines `lstat`
    /// and `list_dir`.
    fn sssd_configured(&self) -> Result<bool, Unavail> {
        match self.lstat("/etc/sssd") {
            Err(Unavail::NotFound) => return Ok(false),
            Ok(m) if m.kind == Kind::Dir => {}
            Ok(_) => return Err(Unavail::Untrusted),
            Err(e) => return Err(e),
        }
        match self.lstat("/etc/sssd/sssd.conf") {
            Err(Unavail::NotFound) => {}
            Ok(_) => return Ok(true),
            Err(e) => return Err(e),
        }
        match self.lstat("/etc/sssd/conf.d") {
            Err(Unavail::NotFound) => Ok(false),
            Ok(m) if m.kind == Kind::Dir => Ok(!self.list_dir("/etc/sssd/conf.d")?.is_empty()),
            Ok(_) => Ok(true),
            Err(e) => Err(e),
        }
    }
    /// Read the local DB store file of `dir` (`dbsig::STORE`): no symlink
    /// anywhere in the path, the file pinned before it is opened (no FIFO,
    /// device or socket is opened), attributes of the opened objects.
    fn read_db_store(&self, dir: &str) -> Result<StoreFile, Unavail>;
    /// Run one of the fixed read-only commands.
    fn run(&self, cmd: Cmd) -> Result<CmdOut, Unavail>;
    /// Hash checks of an htpasswd text (`auth`): in a killable child
    /// process on the real host.
    fn check_passwords(&self, text: &str) -> crate::auth::Checks;
    /// Current time, seconds since the Unix epoch (UTC).
    fn now(&self) -> i64;
    /// SHA-256 (hex) of the exact bytes of a regular file of at most
    /// `max` bytes (`safefs::sha256_file`; Phase 4-1-R2, R1-NB04). A host
    /// that cannot hash reports an error, which callers treat as "cannot
    /// confirm" — never as a match.
    fn sha256_file(&self, path: &str, max: u64) -> Result<String, Unavail> {
        let _ = (path, max);
        Err(Unavail::Io("hashing is not available".into()))
    }
    /// Phase 4-3-R2 (P43R1-B02): an RPM CGI directory or CGI under the
    /// view's rule (`el7::source_entry`). The default: the observation.
    fn source_entry(&self, path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
        self.observe_entry(path, crate::el7::MAX_COPY)
    }
    /// Phase 4-3-R2 (P43R1-B02, Rocky Linux 9 run 2): whether the directory
    /// or regular file at `path` (opened without following a symlink
    /// anywhere on its path) has a POSIX access ACL. Read only. The plan
    /// refuses a mode change of one that has (its group bits are the ACL
    /// mask there), before any change. The default (fixture hosts): none.
    fn access_acl(&self, path: &str) -> Result<bool, Unavail> {
        let _ = path;
        Ok(false)
    }
    /// Phase 4-4-A (P43R2-B01): the processes of the command helper and
    /// the view instances that hold accepted connections on the IPC socket
    /// `path` from the process `client` (the web; `procipc::ipc_holders`;
    /// read-only). The default (fixture hosts): not shown, which is never
    /// "available".
    fn ipc_holders(
        &self,
        path: &str,
        client: u32,
    ) -> Result<Vec<crate::procipc::IpcHolder>, Unavail> {
        let _ = (path, client);
        Err(Unavail::NotApplicable)
    }
    /// Observe one path of the formal layout without following any
    /// symlink (Phase 4-2, P42-G03; `safefs::observe_entry` on the real
    /// host: every attribute and the hash taken through descriptors of
    /// one object). `Ok(None)`: absent. The default (fixture hosts)
    /// combines `lstat` and `sha256_file` and cannot read a link target.
    /// Whether this view is the real system the formal operations may
    /// change (`RealHost` only). Fixture hosts never are, so a test that
    /// runs `apply` through the CLI cannot reach the real ledger or system.
    fn is_real_system(&self) -> bool {
        false
    }

    fn observe_entry(&self, path: &str, max: u64) -> Result<Option<crate::safefs::Entry>, Unavail> {
        let m = match self.lstat(path) {
            Ok(m) => m,
            Err(Unavail::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let sha256 = match m.kind {
            Kind::File => Some(self.sha256_file(path, max)?),
            Kind::Symlink => return Err(Unavail::Io("link target is not available".into())),
            _ => None,
        };
        Ok(Some(crate::safefs::Entry {
            meta: m,
            dev: 0,
            ino: 0,
            nlink: 1,
            sha256,
            link_target: None,
            ctime_ns: 0,
        }))
    }
}

pub const MAX_DIR_ENTRIES: usize = 65_536;
const MAX_CMD_OUTPUT: u64 = 4 * 1024 * 1024;

/// After a command has ended (or was killed at its timeout): how long its
/// output reader is waited for. A command therefore takes at most its
/// timeout + `OUTPUT_GRACE` plus the reaping of a killed process (NB01).
const OUTPUT_GRACE: Duration = Duration::from_secs(5);

/// The real system.
pub struct RealHost;

fn map_io(e: &std::io::Error) -> Unavail {
    match e.kind() {
        std::io::ErrorKind::NotFound => Unavail::NotFound,
        std::io::ErrorKind::PermissionDenied => Unavail::PermissionDenied,
        _ => {
            if e.raw_os_error() == Some(libc::ELOOP) {
                Unavail::Symlink
            } else {
                Unavail::Io(e.kind().to_string())
            }
        }
    }
}

impl Host for RealHost {
    fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
        crate::safefs::lstat(path)
    }

    fn ipc_holders(
        &self,
        path: &str,
        client: u32,
    ) -> Result<Vec<crate::procipc::IpcHolder>, Unavail> {
        crate::procipc::ipc_holders(path, client).map_err(Unavail::Io)
    }

    fn read_text(&self, path: &str, max: u64) -> Result<String, Unavail> {
        crate::safefs::read_text(path, max)
    }

    fn sha256_file(&self, path: &str, max: u64) -> Result<String, Unavail> {
        crate::safefs::sha256_file(path, max)
    }

    fn source_entry(&self, path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
        crate::el7::source_entry_real(path)
    }
    fn access_acl(&self, path: &str) -> Result<bool, Unavail> {
        crate::el7::access_acl_real(path)
    }

    fn observe_entry(&self, path: &str, max: u64) -> Result<Option<crate::safefs::Entry>, Unavail> {
        crate::safefs::observe_entry(path, max, crate::safefs::privileged())
    }

    fn is_real_system(&self) -> bool {
        true
    }

    fn read_text_diag(&self, path: &str, max: u64) -> Result<(String, PathTrust), Unavail> {
        crate::safefs::read_text_diag(path, max)
    }

    fn lstat_diag(&self, path: &str) -> Result<(Meta, PathTrust), Unavail> {
        crate::safefs::lstat_diag(path)
    }

    fn list_dir(&self, path: &str) -> Result<Vec<String>, Unavail> {
        crate::safefs::list_dir(path, MAX_DIR_ENTRIES)
    }

    fn sssd_configured(&self) -> Result<bool, Unavail> {
        crate::safefs::sssd_configured(crate::safefs::privileged())
    }

    fn read_db_store(&self, dir: &str) -> Result<StoreFile, Unavail> {
        crate::safefs::read_db_store(
            dir,
            crate::dbsig::STORE,
            crate::dbsig::MAX_STORE,
            crate::safefs::privileged(),
        )
    }

    fn run(&self, cmd: Cmd) -> Result<CmdOut, Unavail> {
        run_command(crate::privsep::SELF_EXE, cmd)
    }

    fn check_passwords(&self, text: &str) -> crate::auth::Checks {
        crate::auth::check_in_child(crate::privsep::SELF_EXE, text, crate::auth::CHECK_DEADLINE)
    }

    fn now(&self) -> i64 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        }
    }
}

/// Run one of the fixed commands. The rpm commands run in the helper
/// started from `exe` (this executable) with verified dropped privileges
/// (`privsep`, P1B-G01); if that is not possible they are not run at all.
/// The other commands run directly. Environment cleared to a fixed set,
/// working directory `/`, stdin from /dev/null, stderr discarded, output
/// capped, killed at the timeout.
pub fn run_command(exe: &str, cmd: Cmd) -> Result<CmdOut, Unavail> {
    let (prog, _) = cmd.argv();
    run_at(exe, cmd, prog)
}

/// Run one of the web service commands (`nagiwrap tls reload`). The
/// program is the fixed `/usr/bin/systemctl`; only test mode (refused for
/// root and for a process with capabilities, `web::config`) may name a
/// stand-in program, so the same code path can be tested without systemd.
/// Fixed arguments, no shell, cleared environment, timeout as
/// [`run_command`].
pub fn run_web_control(cmd: Cmd, test_prog: Option<&str>) -> Result<CmdOut, Unavail> {
    if !matches!(cmd, Cmd::WebServiceShow | Cmd::WebServiceReload) {
        return Err(Unavail::Io("not a web control command".into()));
    }
    let prog = match test_prog {
        Some(p) if !crate::safefs::privileged() => p,
        Some(_) => return Err(Unavail::PermissionDenied),
        None => cmd.argv().0,
    };
    run_at(crate::privsep::SELF_EXE, cmd, prog)
}

/// Phase 4-2: the commands of the formal operations (`apply`, `rollback`,
/// `uninstall`; design `docs/phase4/07`), run by the operation itself as
/// root. Fixed programs, no shell, cleared environment; every argument
/// is a constant of the formal layout (`deploy`): the dedicated account
/// names, the formal and masked unit names. Anything else is refused
/// before a process is started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admin {
    /// `groupadd -r NAME`
    GroupAdd(&'static str),
    /// `useradd -r -U -c "Nagiwrap TOKEN" [-G SUPP] -d / -M -s
    /// /sbin/nologin NAME` (Phase 4-2-R1: the account and its private
    /// group in one operation, carrying the transaction's token as the
    /// creation evidence; `-U` fails when the group exists)
    UserAdd {
        name: &'static str,
        supplementary: Option<&'static str>,
        token: u64,
    },
    /// Phase 4-2-R1: `httpd -t` (Apache's own configuration syntax check;
    /// changes nothing)
    HttpdConfigTest,
    /// Phase 1 coexistence (Owner O-02): graceful reload of the running
    /// Apache after `httpd -t`; never stop/restart/mask/unmask.
    HttpdReload,
    /// `userdel NAME` (no `-r`: the accounts have no home)
    UserDel(&'static str),
    /// `groupdel NAME`
    GroupDel(&'static str),
    /// `getent passwd NAME` (through NSS: local files, SSSD, LDAP…)
    GetentPasswd(&'static str),
    /// `getent group NAME`
    GetentGroup(&'static str),
    /// `systemctl --no-ask-password daemon-reload`
    DaemonReload,
    /// `systemctl --no-ask-password start UNITS…`
    Start(Vec<&'static str>),
    /// `systemctl --no-ask-password stop UNITS…`
    Stop(Vec<&'static str>),
    /// `systemctl show --no-pager -p Id -p LoadState -p ActiveState -p
    /// SubState -p UnitFileState UNITS…`
    Show(Vec<&'static str>),
    /// `ip -o addr show scope global` (the server names apply proposes)
    IpAddr,
}

fn admin_account_ok(n: &str) -> bool {
    crate::deploy::ACCOUNTS.iter().any(|(a, _)| *a == n)
}

fn admin_unit_ok(n: &str) -> bool {
    crate::deploy::unit_names_for(crate::deploy::Variant::El7).contains(&n)
        || crate::deploy::STOP_ORDER.contains(&n)
        || crate::deploy::MASKED_UNITS.contains(&n)
}

impl Admin {
    /// Program and arguments, or `None` when an argument is not one of
    /// the allowed constants.
    pub fn argv(&self) -> Option<(&'static str, Vec<String>)> {
        if let Admin::UserAdd {
            name,
            supplementary,
            token,
        } = self
        {
            if !admin_account_ok(name) || !supplementary.is_none_or(|g| g == "nagios") {
                return None;
            }
            let mut a: Vec<String> = ["-r", "-U", "--comment"].map(String::from).to_vec();
            a.push(crate::ledger::account_comment(*token));
            if let Some(g) = supplementary {
                a.extend(["-G".to_string(), g.to_string()]);
            }
            a.extend(["-d", "/", "-M", "-s", "/sbin/nologin", name].map(String::from));
            return Some(("/usr/sbin/useradd", a));
        }
        self.argv_static()
            .map(|(p, a)| (p, a.into_iter().map(String::from).collect()))
    }

    fn argv_static(&self) -> Option<(&'static str, Vec<&'static str>)> {
        let sc = "/usr/bin/systemctl";
        Some(match self {
            Admin::GroupAdd(n) if admin_account_ok(n) => ("/usr/sbin/groupadd", vec!["-r", n]),
            Admin::HttpdConfigTest => ("/usr/sbin/httpd", vec!["-t"]),
            Admin::HttpdReload => (sc, vec!["--no-ask-password", "reload", "httpd.service"]),
            Admin::UserDel(n) if admin_account_ok(n) => ("/usr/sbin/userdel", vec![n]),
            Admin::GroupDel(n) if admin_account_ok(n) => ("/usr/sbin/groupdel", vec![n]),
            Admin::GetentPasswd(n) if admin_account_ok(n) => ("/usr/bin/getent", vec!["passwd", n]),
            Admin::GetentGroup(n) if admin_account_ok(n) || *n == "nagios" || *n == "apache" => {
                ("/usr/bin/getent", vec!["group", n])
            }
            Admin::DaemonReload => (sc, vec!["--no-ask-password", "daemon-reload"]),
            Admin::Start(u) if !u.is_empty() && u.iter().all(|n| admin_unit_ok(n)) => {
                let mut a = vec!["--no-ask-password", "start"];
                a.extend(u.iter().copied());
                (sc, a)
            }
            Admin::Stop(u) if !u.is_empty() && u.iter().all(|n| admin_unit_ok(n)) => {
                let mut a = vec!["--no-ask-password", "stop"];
                a.extend(u.iter().copied());
                (sc, a)
            }
            Admin::Show(u) if !u.is_empty() && u.iter().all(|n| admin_unit_ok(n)) => {
                let mut a = vec![
                    "show",
                    "--no-pager",
                    "-p",
                    "Id",
                    "-p",
                    "LoadState",
                    "-p",
                    "ActiveState",
                    "-p",
                    "SubState",
                    "-p",
                    "UnitFileState",
                ];
                a.extend(u.iter().copied());
                (sc, a)
            }
            Admin::IpAddr => (
                "/usr/sbin/ip",
                vec!["-o", "addr", "show", "scope", "global"],
            ),
            _ => return None,
        })
    }

    pub fn timeout(&self) -> Duration {
        match self {
            Admin::Start(_) | Admin::Stop(_) | Admin::HttpdReload => Duration::from_secs(120),
            Admin::DaemonReload => Duration::from_secs(60),
            Admin::GroupAdd(_) | Admin::UserAdd { .. } | Admin::UserDel(_) | Admin::GroupDel(_) => {
                Duration::from_secs(60)
            }
            _ => Duration::from_secs(20),
        }
    }
}

/// Run one of the formal operations' commands ([`Admin`]). Same rules as
/// [`run_command`]: fixed program, its own process group (killed with
/// everything it started at the timeout), cleared environment, `/` as
/// the working directory, stdin from /dev/null, stderr discarded.
pub fn run_admin(a: &Admin) -> Result<CmdOut, Unavail> {
    let Some((prog, args)) = a.argv() else {
        return Err(Unavail::Io("not an allowed administrative command".into()));
    };
    match std::fs::metadata(prog) {
        Ok(m) if m.is_file() => {}
        _ => return Err(Unavail::CommandNotFound),
    }
    let mut c = Command::new(prog);
    c.args(&args)
        .env_clear()
        .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .current_dir("/");
    std::os::unix::process::CommandExt::process_group(&mut c, 0);
    collect(c, a.timeout(), false)
}

/// The program of the sandbox inheritance probe: this executable.
pub const SANDBOX_PROBE_EXE: &str = "/proc/self/exe";

/// Phase 3-2-R2: a sandboxed role's start-time check runs this executable
/// with the fixed hidden argument [`crate::sandbox::PROBE_ARG`] as its
/// child, to see that the seccomp filters are inherited. Fixed program and
/// argument, cleared environment, no input or output; the probe only tries
/// to open sockets and exits, so it needs no timeout. True only for exit 0.
pub fn run_sandbox_probe() -> bool {
    Command::new(SANDBOX_PROBE_EXE)
        .arg(crate::sandbox::PROBE_ARG)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.code() == Some(0))
        .unwrap_or(false)
}

/// Phase 3-3: the auth role's start-time check, after its filters: making
/// a child process must fail (`clone` without `CLONE_THREAD`, `fork`,
/// `vfork` and `execve` are refused). The same fixed program and argument
/// as [`run_sandbox_probe`]; if the child were made after all, the probe
/// runs and exits (it is waited for) and the answer is false.
pub fn process_creation_refused() -> bool {
    match Command::new(SANDBOX_PROBE_EXE)
        .arg(crate::sandbox::PROBE_ARG)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Err(_) => true,
        Ok(mut ch) => {
            let _ = ch.wait();
            false
        }
    }
}

fn run_at(exe: &str, cmd: Cmd, prog: &str) -> Result<CmdOut, Unavail> {
    let (_, args) = cmd.argv();
    match std::fs::metadata(prog) {
        Ok(m) if m.is_file() => {}
        _ => return Err(Unavail::CommandNotFound),
    }
    let via_helper = matches!(
        cmd,
        Cmd::RpmQuery
            | Cmd::RpmQueryModule
            | Cmd::RpmVerify
            | Cmd::RpmQueryList
            | Cmd::RpmEl7Package
            | Cmd::RpmEl8Package
            | Cmd::RpmEl9Package
    );
    let command = if via_helper {
        crate::privsep::rpm_command(exe, cmd)?
    } else {
        let mut c = Command::new(prog);
        c.args(&args)
            .env_clear()
            .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("SYSTEMD_PAGER", "")
            .env("SYSTEMD_COLORS", "0")
            .current_dir("/");
        // Its own process group, so a timeout kills what it started too.
        // (A helper instead leads its own session; see privsep.)
        std::os::unix::process::CommandExt::process_group(&mut c, 0);
        c
    };
    collect(command, cmd.timeout(), via_helper)
}

/// Spawn a prepared command and collect its output (stdin from
/// /dev/null, stderr discarded, output capped, its process group killed
/// at the timeout).
fn collect(mut command: Command, timeout: Duration, via_helper: bool) -> Result<CmdOut, Unavail> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| {
            if via_helper {
                Unavail::PrivilegeDrop
            } else {
                map_io(&e)
            }
        })?;
    let Some(stdout) = child.stdout.take() else {
        crate::privsep::kill_tree(&mut child);
        return Err(Unavail::Io("no stdout".into()));
    };
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let r = stdout.take(MAX_CMD_OUTPUT + 1).read_to_end(&mut buf);
        let _ = tx.send(r.map(|_| buf));
    });
    let deadline = Instant::now() + timeout;
    // Exit: its group is killed before reaping; timeout: child and group
    // killed and reaped (privsep::wait_until, NB01).
    let Some(status) = crate::privsep::wait_until(&mut child, deadline) else {
        return Err(Unavail::Timeout);
    };
    // Its pipe is closed now; the reader is still not waited for unbounded.
    let buf = match rx.recv_timeout(OUTPUT_GRACE) {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return Err(map_io(&e)),
        Err(_) => return Err(Unavail::Timeout),
    };
    if buf.len() as u64 > MAX_CMD_OUTPUT {
        return Err(Unavail::OutputTooLarge);
    }
    if via_helper && status.code() == Some(crate::privsep::EXIT_REFUSED) {
        return Err(Unavail::PrivilegeDrop);
    }
    Ok(CmdOut {
        code: status.code(),
        stdout: String::from_utf8_lossy(&buf).into_owned(),
    })
}
