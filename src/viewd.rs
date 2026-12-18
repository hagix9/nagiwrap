//! The view role (Phase 3-4, design `18`): runs the read-only Nagios CGIs for
//! the web. It never runs as root, it is the only role that starts a CGI, and
//! it does one CGI at a time.
//!
//! Start (`nagiwrap __view --config FILE`, as `nagiwrap-view`; the connection
//! to the web is on stdin/stdout: systemd's `Accept=yes` socket in production,
//! a socketpair in test mode):
//!
//! 1. not root; not dumpable, no core files;
//! 2. install the view filters ([`crate::sandbox::Role::View`]) while this is
//!    the only thread, then check from inside that they are in effect (no
//!    socket, no write open);
//! 3. read one request line at a time (`C <id> <cgi> <G|H> <user> <query>`),
//!    validate it again (the web may be compromised: the CGI is an index of
//!    the fixed table and the query names are checked here too), and run
//!    that CGI through the helper `nagiwrap __cgi-exec`;
//! 4. frame the answer (`R <id> <status> <n>`, headers, `B <len>`, body,
//!    `E <id>`) or a fixed error (`X <id> <code>`).
//!
//! The CGI is a grandchild through two helpers (Phase 3-4-R3): the view
//! opens and checks the CGI file as a descriptor (regular file, root, no
//! setuid/ setgid, one link, no capability, trusted ancestors), takes the
//! exclusive flock on the persistent admission lock file (Lock A) and
//! spawns the supervisor (`nagiwrap __cgi-exec`), which makes its own
//! process group and spawns the executor (`nagiwrap __cgi-run`); the
//! executor takes the stricter child filter and execs the held file through
//! `/proc/self/fd/<n>` (no path is opened again). Phase 4-6-R2 (P46R1-B01)
//! changed the ownership of Lock A: the view holds it on the fixed
//! descriptor [`crate::sandbox::ADMISSION_LOCK_FD`] (FD_CLOEXEC cleared) and
//! every supervisor, executor and CGI inherits the same open file
//! description. The CGI child filter refuses to close, duplicate, re-flag,
//! unlock or leave the process group of that descriptor, so the kernel
//! releases the flock only after the whole CGI task has ended; the view
//! additionally unlocks only after the supervisor's process group is
//! confirmed gone (never merely on error or view shutdown). If that
//! confirmation fails (timeout or check error) the view keeps the lock and
//! refuses every later CGI in this and every other view until a fresh
//! non-signalling check proves the group gone; another view or a view
//! restarted after the old one dies waits on the same flock as long as a
//! residual CGI exists. Lock B (the executor/CGI-held lock) remains as the
//! second, inherited layer. The view supervises the supervisor with a
//! wall-clock deadline ([`cgi::CGI_WALL`]), kills its process group while
//! the supervisor is unreaped (so the pgid cannot be reused), reaps it and
//! confirms the group gone; a view that is stopped itself is ended by
//! systemd's watchdog (its cgroup includes the supervisor and the CGI) and
//! on EL8 to EL10 by its PID namespace.

use crate::cgi::{self, Answer, Header, Lines, Request};
use crate::watchdog::Watchdog;
use crate::web::config::Config;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const VIEW_ARG: &str = "__view";
/// The supervisor: takes the CGI lock, spawns the executor, waits for the
/// CGI and propagates its exact termination (exit code or signal).
pub const CGI_EXEC_ARG: &str = "__cgi-exec";
/// The executor: takes the child filter and execs the held CGI file.
pub const CGI_RUN_ARG: &str = "__cgi-run";
/// The production lock path, in a directory apply creates persistently
/// (never a runtime directory systemd removes between generations: the
/// lock inode must stay the same for the life of the host's views, or a
/// supervisor orphaned by a killed view and a fresh view would lock
/// different inodes and could run CGIs concurrently).
pub const DEFAULT_LOCK_PATH: &str = "/var/lib/nagiwrap/view/cgi.lock";

const EXIT_START: i32 = 1;
const EXIT_REFUSED: i32 = 2;

/// The wall-clock limit of writing one answer to the web (a slow reader must
/// not hold the view).
const WRITE_WALL: Duration = Duration::from_secs(10);
/// The descriptor number the helper keeps the CGI file on.
const CGI_FD: i32 = 8;
/// The largest CGI file accepted (a sanity limit; it is not read).
const MAX_EXEC: u64 = 64 * 1024 * 1024;
/// Phase 4-6-R2 (P46R1-B01): how long a killed CGI process group may take
/// to disappear before the view stops admitting CGIs (fail closed).
const GROUP_END_WAIT: Duration = Duration::from_secs(2);
/// Test-mode only (never reached by the production view): a file whose
/// content forces the group-existence check to a deterministic answer.
const TEST_GROUP_STATE_ENV: &str = "NAGIWRAP_VIEW_TEST_GROUP_STATE";

type Log = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

fn log_line(l: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{}", l);
}

fn config_arg(args: &[String]) -> Result<String, ()> {
    match args {
        [] => Ok(crate::web::config::DEFAULT_PATH.to_string()),
        [k, v] if k == "--config" => Ok(v.clone()),
        _ => Err(()),
    }
}

/// The lock path for this configuration: the configured one, else a
/// temporary path in test mode (the same string for every view instance of
/// the test, so they serialize with each other), else the production path
/// in the view units' runtime directory.
pub fn effective_lock_path(cfg: &Config) -> String {
    if let Some(p) = &cfg.view_lock_path {
        return p.clone();
    }
    if cfg.test.is_some() {
        return std::env::temp_dir()
            .join("nagiwrap-view-cgi.lock")
            .to_string_lossy()
            .into_owned();
    }
    DEFAULT_LOCK_PATH.to_string()
}

/// The second lock path (Phase 3-4-R5, R2-B01 completion): held by the
/// executor/CGI process itself for its whole lifetime, on a different
/// inode than the admission lock (Lock A). Lock A (Phase 4-6-R2) is held by
/// the view and inherited on the protected descriptor
/// [`crate::sandbox::ADMISSION_LOCK_FD`]; this second lock remains as the
/// inherited defense layer against a supervisor that died before its CGI
/// finished.
pub fn effective_lock_b_path(cfg: &Config) -> String {
    format!("{}.b", effective_lock_path(cfg))
}

/// Create the lock file if it does not exist (mode 0600, no follow). Called
/// before the view's filters are installed, because after them no file may
/// be created. The file is never unlinked by the view: replacing it would
/// split the lock between two inodes. Fails closed when the directory is
/// missing or the path is not a regular file owned by this user.
fn create_lock_file(path: &str) -> bool {
    let fd = match rustix::fs::open(
        path,
        rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW,
        rustix::fs::Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(_) => return false,
    };
    rustix::fs::fstat(&fd).is_ok_and(|st| {
        st.st_uid == rustix::process::geteuid().as_raw()
            && rustix::fs::FileType::from_raw_mode(st.st_mode as _)
                == rustix::fs::FileType::RegularFile
    })
}

/// Phase 4-6-R2 (P46R1-B01): open the admission lock read-only on the
/// fixed descriptor [`crate::sandbox::ADMISSION_LOCK_FD`] and clear
/// FD_CLOEXEC so the supervisor, executor and CGI inherit the same open
/// file description. The flock is taken by the view before a supervisor is
/// started, and the descriptor stays open in every process of that CGI's
/// process group; the child filter refuses to close, duplicate, re-flag or
/// unlock it, so a residual CGI keeps the lock held across view death or a
/// systemd restart. The view unlocks only after the group is confirmed gone.
/// A target descriptor that is already occupied fails closed (None).
fn open_view_lock_fd(path: &str) -> Option<std::os::fd::OwnedFd> {
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let ok = rustix::fs::fstat(&fd).is_ok_and(|st| {
        st.st_uid == rustix::process::geteuid().as_raw()
            && st.st_nlink == 1
            && rustix::fs::FileType::from_raw_mode(st.st_mode as _)
                == rustix::fs::FileType::RegularFile
    });
    if !ok {
        return None;
    }
    let target = rustix::io::fcntl_dupfd_cloexec(&fd, crate::sandbox::ADMISSION_LOCK_FD).ok()?;
    if rustix::fd::AsRawFd::as_raw_fd(&target) != crate::sandbox::ADMISSION_LOCK_FD {
        return None;
    }
    rustix::io::fcntl_setfd(&target, rustix::io::FdFlags::empty()).ok()?;
    Some(target)
}

pub fn refusal_message(lang: crate::report::Lang, why: &str) -> Option<String> {
    let ja = "nagiwrap-view: 隔離を確認できないため、CGI を実行しません（理由: {why}）。弱い設定では動作しません。";
    let en = "nagiwrap-view: does not run a CGI because its isolation could not be confirmed (reason: {why}). It never works with weaker settings.";
    if !matches!(
        why,
        "running_as_root"
            | "seccomp_not_in_effect"
            | "sandbox_failed"
            | "sandbox_build_failed"
            | "sockets_allowed"
            | "write_open_allowed"
            | "threads_before_sandbox"
            | "not_dumpable_failed"
            | "lock_unavailable"
            | "untrusted_nagios_dir"
            | "exec_setuid_present"
            | "manifest_invalid"
            | "auth_config_untrusted"
    ) {
        return None;
    }
    Some(match lang {
        crate::report::Lang::Ja => ja.replace("{why}", why),
        crate::report::Lang::En => en.replace("{why}", why),
    })
}

/// The environment given to a CGI (design `02` §5.2): a fixed set, never the
/// web request's headers.
/// The hidden test CGI is selected for a test configuration (or when the
/// test harness sets the variable for the view: the acceptance runs the
/// product's own unit and the probe must still be reachable). Nothing in a
/// production unit sets it.
fn test_cgi(configured: bool) -> bool {
    // the view's own variable (not the CGI's: setting that one would select
    // the probe for the view itself, before any dispatch)
    configured || std::env::var("NAGIWRAP_VIEW_TEST_CGI").as_deref() == Ok("1")
}

pub fn cgi_env(
    name: &str,
    query: &str,
    user: &str,
    server_name: &str,
    server_port: u16,
    cgi_config: &str,
) -> Vec<(String, String)> {
    cgi_env_with(
        test_cgi(false),
        name,
        query,
        user,
        server_name,
        server_port,
        cgi_config,
    )
}

fn cgi_env_with(
    probe: bool,
    name: &str,
    query: &str,
    user: &str,
    server_name: &str,
    server_port: u16,
    cgi_config: &str,
) -> Vec<(String, String)> {
    let mut e = vec![
        ("GATEWAY_INTERFACE".into(), "CGI/1.1".into()),
        // HEAD is passed as GET; the web drops the body
        ("REQUEST_METHOD".into(), "GET".into()),
        ("QUERY_STRING".into(), query.into()),
        ("REMOTE_USER".into(), user.into()),
        ("SCRIPT_NAME".into(), format!("/nagios/cgi-bin/{}", name)),
        ("SERVER_NAME".into(), server_name.into()),
        ("SERVER_PORT".into(), server_port.to_string()),
        ("HTTPS".into(), "on".into()),
        ("NAGIOS_CGI_CONFIG".into(), cgi_config.into()),
        ("LANG".into(), "C".into()),
        ("LC_ALL".into(), "C".into()),
    ];
    if probe {
        e.push(("NAGIWRAP_TEST_CGI".into(), "1".into()));
    }
    e
}

/// What the CGI wrote, split into a status, forwarded headers and a body, or
/// why it is refused. The header lines are checked one by one; only the
/// names in `allowed_names` are kept.
pub fn parse_output(
    raw: &[u8],
    allowed_names: &[&str],
) -> Result<(u16, Vec<Header>, Vec<u8>), &'static str> {
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = match sep {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => match raw.windows(2).position(|w| w == b"\n\n") {
            Some(i) => (&raw[..i], &raw[i + 2..]),
            None => return Err("no_header_end"),
        },
    };
    if head.len() > cgi::MAX_HEADER_BLOCK {
        return Err("header_too_large");
    }
    let text = std::str::from_utf8(head).map_err(|_| "header_not_utf8")?;
    let mut status = 200u16;
    let mut headers = Vec::new();
    let mut n = 0;
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        n += 1;
        if n > cgi::MAX_HEADERS {
            return Err("too_many_headers");
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("header_continuation");
        }
        let (k, v) = line.split_once(':').ok_or("header_malformed")?;
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("header_name");
        }
        if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("header_value");
        }
        if k == "status" {
            status = v
                .split_whitespace()
                .next()
                .and_then(|x| x.parse::<u16>().ok())
                .ok_or("status_malformed")?;
            continue;
        }
        if k == "set-cookie" {
            return Err("set_cookie");
        }
        if !allowed_names.contains(&k.as_str()) {
            continue;
        }
        headers.push(Header {
            name: k,
            value: v.to_string(),
        });
    }
    if !cgi::status_ok(status) {
        return Err("status_refused");
    }
    match headers.iter().find(|h| h.name == "content-type") {
        Some(h) if cgi::content_type_ok(&h.value) => {}
        Some(_) => return Err("content_type_refused"),
        None => return Err("content_type_missing"),
    }
    if let Some(h) = headers.iter().find(|h| h.name == "location") {
        if status >= 400 {
            return Err("location_with_error");
        }
        if !location_ok(&h.value) {
            return Err("location_refused");
        }
    }
    if let Some(h) = headers.iter().find(|h| h.name == "refresh") {
        if h.value.parse::<u32>().is_err() {
            return Err("refresh_refused");
        }
    }
    Ok((status, headers, body.to_vec()))
}

/// A redirect stays on this server: an absolute path on this host (not
/// `//host`, no backslash, no `@`). An absolute URL is refused; the Nagios
/// CGIs of the tested versions use paths. The web checks it again.
pub fn location_ok(v: &str) -> bool {
    v.starts_with('/') && !v.starts_with("//") && !v.contains('\\') && !v.contains('@')
}

/// Result of one check whether a process group still has members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupCheck {
    Gone,
    Exists,
    Failed,
}

/// Result of ending/confirming one CGI process group (Phase 4-6-R2,
/// P46R1-B01). Only `Gone` permits the next CGI to run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupOutcome {
    Gone,
    Timeout,
    CheckFailed,
}

impl GroupOutcome {
    fn code(self) -> &'static str {
        match self {
            GroupOutcome::Gone => "gone",
            GroupOutcome::Timeout => "timeout",
            GroupOutcome::CheckFailed => "check_failed",
        }
    }
}

fn pid_of(raw: u32) -> Option<rustix::process::Pid> {
    i32::try_from(raw)
        .ok()
        .and_then(rustix::process::Pid::from_raw)
}

/// Whether `pgid` still names a process group. Only ESRCH means gone; any
/// other error or an unreadable test hook is `Failed` (fail closed). The
/// test hook is reachable only with a test-mode configuration.
fn group_check(pgid: u32, hook: Option<&Path>) -> GroupCheck {
    if let Some(h) = hook {
        match std::fs::read(h) {
            Ok(b) => match std::str::from_utf8(&b).ok().map(str::trim) {
                Some("gone") => return GroupCheck::Gone,
                Some("exists") => return GroupCheck::Exists,
                Some("error") => return GroupCheck::Failed,
                Some("real") => {}
                _ => return GroupCheck::Failed,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return GroupCheck::Failed,
        }
    }
    let Some(pid) = pid_of(pgid) else {
        return GroupCheck::Failed;
    };
    match rustix::process::test_kill_process_group(pid) {
        Ok(()) => GroupCheck::Exists,
        Err(rustix::io::Errno::SRCH) => GroupCheck::Gone,
        Err(_) => GroupCheck::Failed,
    }
}

/// Poll the group check (no signals are sent here) until the deadline. A
/// missing group is the only success; a failed check stops at once; a
/// remaining group times out (fail closed).
fn confirm_group_gone_with(
    pgid: u32,
    deadline: Instant,
    mut check: impl FnMut(u32) -> GroupCheck,
    mut on_wait: impl FnMut(),
) -> GroupOutcome {
    loop {
        match check(pgid) {
            GroupCheck::Gone => return GroupOutcome::Gone,
            GroupCheck::Failed => return GroupOutcome::CheckFailed,
            GroupCheck::Exists => {
                if Instant::now() >= deadline {
                    return GroupOutcome::Timeout;
                }
                on_wait();
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn confirm_group_gone(
    pgid: u32,
    deadline: Instant,
    hook: Option<&Path>,
    mut on_wait: impl FnMut(),
) -> GroupOutcome {
    confirm_group_gone_with(pgid, deadline, |id| group_check(id, hook), &mut on_wait)
}

/// End one CGI process group and confirm it is gone (Phase 4-6-R2,
/// P46R1-B01). The supervisor's process group id is its own pid. SIGKILL is
/// sent once while the supervisor is still unreaped (a zombie holds its
/// pid, so the pgid cannot belong to another process group and no
/// unrelated process is signalled). After the supervisor is reaped only
/// the non-signalling existence check is repeated; a reused or surviving
/// group is never signalled and is reported as unconfirmed. The wait for
/// exit and the confirmation are bounded by GROUP_END_WAIT. Returns the
/// supervisor's exit status when it was reaped.
fn terminate_group(
    child: &mut std::process::Child,
    pgid: u32,
    hook: Option<&Path>,
    mut on_wait: impl FnMut(),
) -> (Option<std::process::ExitStatus>, GroupOutcome) {
    use rustix::process::{kill_process_group, waitid, WaitId, WaitIdOptions};
    let deadline = Instant::now() + GROUP_END_WAIT;
    let Some(pid) = pid_of(pgid) else {
        return (None, GroupOutcome::CheckFailed);
    };
    let opts = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let state = match waitid(WaitId::Pid(pid), opts) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(e) if e == rustix::io::Errno::CHILD => Err(()),
        Err(_) => return (None, GroupOutcome::CheckFailed),
    };
    match state {
        Err(()) => {
            // The child was already reaped by someone else: its pid may
            // already be reused, so nothing is signalled. Only the group
            // check can tell; no signal is sent.
            let outcome = confirm_group_gone(pgid, deadline, hook, &mut on_wait);
            (None, outcome)
        }
        Ok(exited) => {
            // The supervisor is either a zombie (exited) or still alive:
            // in both cases its pid is held, so the pgid is still ours.
            let _ = kill_process_group(pid, rustix::process::Signal::KILL);
            if !exited {
                loop {
                    match waitid(WaitId::Pid(pid), opts) {
                        Ok(Some(_)) => break,
                        Ok(None) => {
                            if Instant::now() >= deadline {
                                return (None, GroupOutcome::Timeout);
                            }
                            on_wait();
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return (None, GroupOutcome::CheckFailed),
                    }
                }
            }
            let status = match child.wait() {
                Ok(st) => st,
                Err(_) => return (None, GroupOutcome::CheckFailed),
            };
            // The supervisor is reaped; from here on only test_kill(pgid, 0)
            // (no signal) is used. A reused pgid is never signalled.
            let outcome = confirm_group_gone(pgid, deadline, hook, &mut on_wait);
            (Some(status), outcome)
        }
    }
}

/// State of the view's serialization admission lock (Phase 4-6-R2,
/// P46R1-B01). `held` means this view owns the exclusive flock on the
/// persistent lock file; `poisoned` records a pgid whose disappearance
/// could not be confirmed, during which the lock is kept held and no
/// further CGI is admitted by this view or any other (their flock waits).
#[derive(Debug, Default)]
struct GateState {
    held: bool,
    poisoned: Option<u32>,
}

/// The running view: the configuration and the log.
struct View {
    cfg: Config,
    log: Log,
    wd: std::sync::Mutex<Option<Watchdog>>,
    lock_path: String,
    lock_fd: std::os::fd::OwnedFd,
    gate: std::sync::Mutex<GateState>,
    lock_b_path: String,
    group_hook: Option<PathBuf>,
    manifest: Option<std::collections::HashMap<String, [u8; 32]>>,
}

impl View {
    /// One request: validate, run, answer.
    fn ping(&self) {
        if let Ok(mut g) = self.wd.lock() {
            if let Some(w) = g.as_mut() {
                w.ping(&self.log);
            }
        }
    }

    /// The configured lock path must still name the inode this view opened
    /// at start (a replaced lock file would split the lock between two
    /// inodes); mismatch refuses every CGI (fail closed).
    fn lock_path_matches(&self) -> bool {
        let Ok(fd) = rustix::fs::open(
            &self.lock_path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) else {
            return false;
        };
        let (Ok(a), Ok(b)) = (rustix::fs::fstat(&fd), rustix::fs::fstat(&self.lock_fd)) else {
            return false;
        };
        a.st_dev == b.st_dev && a.st_ino == b.st_ino
    }

    /// Release the admission lock only when it is safe: held by this view
    /// and no unconfirmed process group exists. On any doubt the lock stays
    /// held (fail closed).
    fn release_if_safe(&self) {
        if let Ok(mut g) = self.gate.lock() {
            if g.held
                && g.poisoned.is_none()
                && rustix::fs::flock(&self.lock_fd, rustix::fs::FlockOperation::Unlock).is_ok()
            {
                g.held = false;
            }
        }
    }

    /// If an earlier CGI's process group was unconfirmed, admit a new CGI
    /// only after a fresh non-signalling check proves the group is gone.
    /// The admission lock remains held across this check and until a later
    /// safe completion releases it.
    fn check_orphan_gate(&self) -> Result<(), &'static str> {
        let mut g = self.gate.lock().map_err(|_| "cgi_orphan_unconfirmed")?;
        if let Some(pgid) = g.poisoned {
            if group_check(pgid, self.group_hook.as_deref()) == GroupCheck::Gone {
                g.poisoned = None;
                if !g.held {
                    return Err("cgi_orphan_unconfirmed");
                }
            } else {
                return Err("cgi_orphan_unconfirmed");
            }
        }
        Ok(())
    }

    fn set_poison(&self, pgid: u32) {
        if let Ok(mut g) = self.gate.lock() {
            g.poisoned = Some(pgid);
            // the lock was taken before the supervisor was started
            g.held = true;
        }
    }

    /// Take the exclusive admission lock, bounded by the request deadline
    /// and by the web connection (client_gone) while keeping the watchdog
    /// notified. A lock held by another view or by a poisoned view makes
    /// this wait and then fail (timeout), never run a CGI concurrently.
    fn ensure_lock(
        &self,
        conn: &impl std::os::fd::AsFd,
        deadline: Instant,
    ) -> Result<(), &'static str> {
        use rustix::event::{poll, PollFd, PollFlags};
        use rustix::fs::{flock, FlockOperation};
        if !self.lock_path_matches() {
            return Err("lock_unavailable");
        }
        {
            let g = self.gate.lock().map_err(|_| "cgi_orphan_unconfirmed")?;
            if g.held {
                return Ok(());
            }
        }
        loop {
            match flock(&self.lock_fd, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    let mut g = self.gate.lock().map_err(|_| "cgi_orphan_unconfirmed")?;
                    if g.held || g.poisoned.is_some() {
                        let _ = flock(&self.lock_fd, FlockOperation::Unlock);
                        return Err("cgi_orphan_unconfirmed");
                    }
                    g.held = true;
                    return Ok(());
                }
                Err(e) if e == rustix::io::Errno::WOULDBLOCK => {}
                Err(_) => return Err("lock_unavailable"),
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("timeout");
            }
            let wait = (deadline - now).min(Duration::from_millis(100));
            let ts = rustix::time::Timespec {
                tv_sec: wait.as_secs() as i64,
                tv_nsec: wait.subsec_nanos() as i64,
            };
            let mut fds = [PollFd::new(conn, PollFlags::IN)];
            match poll(&mut fds, Some(&ts)) {
                Ok(0) => {}
                Ok(_) => {
                    if fds[0]
                        .revents()
                        .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                    {
                        let mut b = [0u8; 1];
                        match rustix::io::read(conn, &mut b) {
                            Ok(0) | Err(rustix::io::Errno::PIPE) => return Err("client_gone"),
                            Ok(_) => return Err("cgi_signal"),
                            Err(rustix::io::Errno::AGAIN) => {}
                            Err(_) => {}
                        }
                    }
                }
                Err(rustix::io::Errno::INTR) => {}
                Err(_) => return Err("cgi_signal"),
            }
            self.ping();
        }
    }

    fn handle(&self, req: &Request, out: &impl std::os::fd::AsFd) {
        let c = &cgi::ALLOWED[req.cgi];
        let query = match cgi::normalize_query(c, &req.query) {
            Ok(q) => q,
            Err(e) => {
                (self.log)(&format!(
                    "nagiwrap-view: event=request_refused cgi={} reason={}",
                    c.name, e
                ));
                let _ = write_all_fd(out, &cgi::encode_error(req.id, e), WRITE_WALL, || {});
                return;
            }
        };
        let r = self.run(req, c, &query, out);
        let msg = match r {
            Ok(a) => cgi::encode_answer(&a),
            Err(e) => {
                (self.log)(&format!(
                    "nagiwrap-view: event=cgi_failed cgi={} reason={}",
                    c.name, e
                ));
                cgi::encode_error(req.id, e)
            }
        };
        // a slow or gone web must not block the view: the write is bounded
        if !write_all_fd(out, &msg, WRITE_WALL, || self.ping()) {
            (self.log)("nagiwrap-view: event=answer_unsent");
        }
    }

    /// Run the CGI of the request and collect its answer.
    fn run(
        &self,
        req: &Request,
        c: &'static cgi::Cgi,
        query: &str,
        conn: &impl std::os::fd::AsFd,
    ) -> Result<Answer, &'static str> {
        let r = self.run_inner(req, c, query, conn);
        self.release_if_safe();
        r
    }

    fn run_inner(
        &self,
        req: &Request,
        c: &'static cgi::Cgi,
        query: &str,
        conn: &impl std::os::fd::AsFd,
    ) -> Result<Answer, &'static str> {
        // Phase 4-6-R2 (P46R1-B01): an unconfirmed earlier process group
        // keeps the admission lock held; no new CGI runs until a fresh
        // check proves that group gone.
        self.check_orphan_gate()?;
        // Phase 3-4-R3-B03 (config freshness): re-read the authorization
        // configuration for every request, so a change that disables
        // authentication (or removes the file) stops CGI execution at
        // once instead of being inherited from view start. The EL8-10
        // units bind the config directory, so rename updates are seen;
        // where only a stale inode is visible the check still fails
        // closed on a disabled/missing configuration.
        // R5-R1 (R3-B03): the authentication decision and the identity
        // stamp come from one held descriptor (`auth_config_stamp`), so
        // the checked content and the stamped identity cannot be two
        // different file states; the stamp includes ctime, which an
        // in-place rewrite cannot preserve (unlike mtime).
        // Phase 4-6-R1 (P46-B01): the runtime trust rule of cgi.cfg is
        // checked on the opened descriptor before the decision (owner,
        // group/other write, links, ACL, path) and again after the CGI.
        let test = self.cfg.test.is_some();
        let (stamp_before, auth_required) = auth_config_stamp(&self.cfg.nagios_cgi_cfg, test)?;
        if !auth_required {
            return Err("authentication_disabled");
        }
        let fd = self.open_cgi(c)?;
        let env = cgi_env_with(
            test_cgi(self.cfg.test.is_some()),
            c.name,
            query,
            &req.user,
            &self.cfg.server_names[0].authority(),
            self.cfg.https_port,
            &self.cfg.nagios_cgi_cfg,
        );
        let deadline = Instant::now() + cgi::CGI_WALL;
        self.ensure_lock(conn, deadline)?;
        let (out_r, out_w) = rustix::pipe::pipe().map_err(|_| "pipe")?;
        let (err_r, err_w) = rustix::pipe::pipe().map_err(|_| "pipe")?;
        // the helper is this binary: /proc/self/exe resolves to the inode
        // even when the install directory is hidden by the unit (no path is
        // opened again)
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.arg(CGI_EXEC_ARG)
            .arg(req.cgi.to_string())
            .arg(format!("{}/{}", self.cfg.nagios_cgi_dir, c.name))
            .arg(&self.lock_b_path)
            .env_clear()
            .envs(env)
            .stdin(std::process::Stdio::from(fd))
            .stdout(std::process::Stdio::from(out_w))
            .stderr(std::process::Stdio::from(err_w));
        // Phase 4-6-R2 (P46R1-B01): put the supervisor in its own process
        // group before spawn returns (the supervisor repeats setpgid as a
        // fail-closed check). Without this the view could try to end the
        // group before the supervisor had created it; SIGKILL would miss
        // the not-yet-existing group and the supervisor/CGI would survive.
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|_| "spawn")?;
        drop(cmd);
        let pgid = child.id();
        let remaining = deadline.saturating_duration_since(Instant::now());
        let (end, raw, err_len, group) = read_answer(
            &mut child,
            &out_r,
            &err_r,
            conn,
            remaining,
            self.group_hook.as_deref(),
            || self.ping(),
        );
        if err_len > 0 {
            (self.log)(&format!(
                "nagiwrap-view: cgi stderr dropped cgi={} bytes={}",
                c.name, err_len
            ));
        }
        if group != GroupOutcome::Gone {
            (self.log)(&format!(
                "nagiwrap-view: event=cgi_orphan_unconfirmed pgid={} reason={}",
                pgid,
                group.code()
            ));
            self.set_poison(pgid);
            return Err("cgi_orphan_unconfirmed");
        }
        // only a complete output of a CGI that ended with status 0 is used
        match end {
            End::Ok => {}
            End::Signal => return Err("cgi_signal"),
            End::Code(0) => {}
            End::Code(_) => return Err("cgi_exit_status"),
            End::Timeout => return Err("timeout"),
            End::TooLarge => return Err("too_large"),
            End::ClientGone => return Err("client_gone"),
        }
        match auth_config_stamp(&self.cfg.nagios_cgi_cfg, test) {
            Ok((stamp_after, _)) if stamp_after == stamp_before => {}
            Ok(_) => {
                (self.log)("nagiwrap-view: event=cgi_failed reason=config_changed_during_cgi");
                return Err("cgi_config_changed");
            }
            Err(e) => {
                (self.log)(&format!("nagiwrap-view: event=cgi_failed reason={}", e));
                return Err(e);
            }
        }
        let (status, headers, body) = parse_output(&raw, cgi::FORWARDED_HEADERS)?;
        Ok(Answer {
            id: req.id,
            status,
            headers,
            body,
        })
    }

    /// Open the fixed CGI executable of the table and check what the path's
    /// metadata cannot prove at exec time (held descriptor: the same inode is
    /// executed).
    fn open_cgi(&self, c: &cgi::Cgi) -> Result<std::os::fd::OwnedFd, &'static str> {
        let path = format!("{}/{}", self.cfg.nagios_cgi_dir, c.name);
        let test = self.cfg.test.is_some();
        // Phase 3-4-R3-B02: the directory entries themselves are proof
        // obligations. In production every visible name must be a known
        // CGI (the fixed table or a known disabled one), and every
        // allowed CGI must be present; an unexpected name (a future
        // package addition the unit does not hide) stops execution
        // instead of silently widening the executable set. Disabled
        // names may be absent (verified-copy layouts contain only the
        // 13) or present-but-hidden (inaccessible mountpoints).
        if !test {
            let known: std::collections::BTreeSet<&str> = cgi::ALLOWED
                .iter()
                .map(|x| x.name)
                .chain(cgi::DISABLED.iter().copied())
                .collect();
            let got: std::collections::BTreeSet<String> =
                match crate::safefs::list_dir(&self.cfg.nagios_cgi_dir, 64) {
                    Ok(v) => v.into_iter().collect(),
                    Err(_) => return Err("cgi_dir_unexpected"),
                };
            let subset_ok = got.iter().all(|n| known.contains(n.as_str()));
            let all_present = cgi::ALLOWED.iter().all(|x| got.contains(x.name));
            if !subset_ok || !all_present {
                return Err("cgi_dir_unexpected");
            }
        }
        let rule = crate::safefs::TreeRule {
            extra_owner: test.then(|| rustix::process::geteuid().as_raw()),
            file_forbidden: 0o022,
            single_link: true,
        };
        let fd =
            crate::safefs::open_path_file(&path, MAX_EXEC, &rule, !test).map_err(|_| "cgi_open")?;
        let st = rustix::fs::fstat(&fd).map_err(|_| "cgi_stat")?;
        let mode = st.st_mode as u32;
        if mode & 0o170000 != 0o100000 {
            return Err("cgi_not_regular");
        }
        if mode & 0o111 == 0 {
            return Err("cgi_not_executable");
        }
        if mode & 0o6000 != 0 {
            return Err("cgi_setuid");
        }
        // file capabilities: none
        let mut b = [0u8; 64];
        match rustix::fs::fgetxattr(&fd, "security.capability", &mut b) {
            Ok(n) if n > 0 => return Err("cgi_capability"),
            Ok(_) => return Err("cgi_capability"),
            Err(rustix::io::Errno::RANGE) => return Err("cgi_capability"),
            Err(_) => {}
        }
        // Phase 3-4-R4: when a manifest is configured, the executed copy
        // must hash to the manifest entry, and (when a source directory
        // is configured) the RPM source file must still hash to the same
        // entry — an RPM update that changes the source stops execution
        // here until apply refreshes the copies, instead of silently
        // continuing with a stale (possibly vulnerable) generation.
        if let Some(manifest) = &self.manifest {
            let want = manifest.get(c.name).ok_or("cgi_unverified")?;
            if hash_fd(&fd, MAX_EXEC).as_ref() != Some(want) {
                return Err("cgi_unverified");
            }
            if let Some(src_dir) = &self.cfg.nagios_cgi_source_dir {
                let src_path = format!("{}/{}", src_dir, c.name);
                if hash_source_file(&src_path).as_ref() != Some(want) {
                    return Err("cgi_unverified");
                }
            }
        }
        Ok(fd)
    }
}

/// SHA-256 of a held file's bytes (positioned reads; the descriptor's
/// offset does not move). `None` on any read failure or oversize.
fn hash_fd(fd: &std::os::fd::OwnedFd, max: u64) -> Option<[u8; 32]> {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    let mut off: u64 = 0;
    let mut buf = [0u8; 16384];
    loop {
        match rustix::io::pread(fd, &mut buf, off) {
            Ok(0) => break,
            Ok(k) => {
                off += k as u64;
                if off > max {
                    return None;
                }
                h.update(&buf[..k]);
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return None,
        }
    }
    let out = h.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    Some(digest)
}

/// Hash the RPM source file for the manifest comparison: walked component
/// by component without following symlinks, regular file with one link
/// owned by root. Anything else is `None` (the caller refuses).
fn hash_source_file(path: &str) -> Option<[u8; 32]> {
    let mut comps = path.split('/').filter(|c| !c.is_empty() && *c != ".");
    let mut cur = rustix::fs::open(
        "/",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let mut names: Vec<&str> = comps.by_ref().collect();
    let last = names.pop()?;
    if last == ".." || names.contains(&"..") {
        return None;
    }
    for c in names {
        cur = rustix::fs::openat(
            &cur,
            c,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .ok()?;
    }
    let fd = rustix::fs::openat(
        &cur,
        last,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .ok()?;
    let st = rustix::fs::fstat(&fd).ok()?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode as _) != rustix::fs::FileType::RegularFile
        || st.st_nlink != 1
        || st.st_uid != 0
    {
        return None;
    }
    hash_fd(&fd, MAX_EXEC)
}

/// Parse a verified-copy manifest: `<64 lowercase hex><space(s)><name>`
/// per line, names restricted to the CGI table. Strict: any malformed
/// line, duplicate or unknown name rejects the whole manifest.
fn parse_manifest(text: &str) -> Option<std::collections::HashMap<String, [u8; 32]>> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (hex, name) = line.split_once(' ')?;
        let name = name.trim();
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || !(cgi::ALLOWED.iter().any(|c| c.name == name) || cgi::DISABLED.contains(&name))
        {
            return None;
        }
        let mut digest = [0u8; 32];
        for i in 0..32 {
            digest[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        if map.insert(name.to_string(), digest).is_some() {
            return None;
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

/// Production startup scans (Phase 3-4-R3-B02): the visible Nagios config
/// directory must contain exactly the inventoried entries, and no file
/// under /usr/lib64 may be setuid/setgid or carry file capabilities
/// (either would give an exec'd program privileges the analysis in
/// design 23 §3 assumes absent). Failures refuse the view start.
fn startup_scans(cfg: &Config) -> Result<(), &'static str> {
    // /etc/nagios entries (parent of the configured cgi.cfg)
    let parent = cfg
        .nagios_cgi_cfg
        .rsplit_once('/')
        .map(|(p, _)| p)
        .unwrap_or("/");
    let expected: std::collections::BTreeSet<String> =
        ["cgi.cfg", "nagios.cfg", "objects", "passwd", "private"]
            .iter()
            .map(|s| s.to_string())
            .collect();
    // Subset semantics (the EL7 skeleton layout binds only the two
    // config files plus hidden mountpoints): every visible entry must
    // be known, and both config files must be present.
    let nagios_entries_ok = crate::safefs::list_dir(parent, 64).is_ok_and(|v| {
        let got: std::collections::BTreeSet<String> = v.into_iter().collect();
        got.iter().all(|n| expected.contains(n))
            && got.contains("cgi.cfg")
            && got.contains("nagios.cfg")
    });
    if !nagios_entries_ok {
        return Err("untrusted_nagios_dir");
    }
    // /usr/lib64 setuid/setgid/capability scan (iterative). Every error
    // fails closed: an entry that cannot be listed, opened or xattr-read
    // is treated as present-and-dangerous, never skipped (R4 audit §7).
    // Symlinks are followed for the check (their target is what exec
    // would run); a dangling symlink cannot be executed to anything and
    // is the only tolerated metadata failure. The scan is a startup
    // snapshot: files changed after it are the units' mount visibility
    // and the per-request CGI checks' problem, not this scan's.
    #[cfg(unix)]
    let (scan_euid, scan_egids) = {
        let euid = rustix::process::geteuid().as_raw();
        let mut egids = vec![rustix::process::getegid().as_raw()];
        // R5-R1 (R3-B02): a getgroups failure must fail closed, not shrink
        // the group set used to judge executability/searchability (that
        // would silently skip setuid/capability files executable through
        // a supplementary group, ACLs aside).
        match rustix::process::getgroups() {
            Ok(gs) => egids.extend(gs.iter().map(|g| g.as_raw())),
            Err(_) => return Err("exec_scan_unreadable"),
        }
        (euid, egids)
    };
    let mut stack = vec![std::path::PathBuf::from("/usr/lib64")];
    let mut seen_files = 0usize;
    while let Some(dir) = stack.pop() {
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                // An unreadable directory whose contents we also cannot
                // search (e.g. systemd's InaccessibleDirectories mask,
                // mode 000) is unreachable for this process and the CGI
                // child (same ids), so its subtree is skipped. A
                // searchable-but-unreadable directory stays fail-closed:
                // a known-name file inside could still be executed.
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(md) = std::fs::metadata(&dir) {
                        let mode = md.mode();
                        // Mode bits or an ACL grant: `access(2)` (real ids,
                        // the CGI child's ids) sees ACLs the mode bits hide.
                        let searchable = (md.uid() == scan_euid && mode & 0o100 != 0)
                            || (scan_egids.contains(&md.gid()) && mode & 0o010 != 0)
                            || mode & 0o001 != 0
                            || rustix::fs::access(&dir, rustix::fs::Access::EXEC_OK).is_ok();
                        if !searchable {
                            continue;
                        }
                    }
                }
                return Err("exec_scan_unreadable");
            }
        };
        for ent in rd {
            let ent = match ent {
                Ok(e) => e,
                Err(_) => return Err("exec_scan_unreadable"),
            };
            let path = ent.path();
            let Ok(ft) = ent.file_type() else {
                return Err("exec_scan_unreadable");
            };
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() || ft.is_symlink() {
                seen_files += 1;
                if seen_files > 65536 {
                    return Err("exec_scan_unreadable");
                }
                let md = match std::fs::metadata(&path) {
                    Ok(m) => m,
                    // R5-R1 (R3-B02): a symlink whose target cannot be
                    // reached *by this path in this namespace* executes
                    // nothing and is tolerated: dangling (ENOENT), search
                    // permission denied somewhere on the target path
                    // (EACCES — including targets the unit hides, e.g.
                    // /usr/lib64/bfd-plugins -> /usr/libexec on EL9),
                    // loops (ELOOP) and overlong names (ENAMETOOLONG).
                    // Every other error (I/O, resource exhaustion) fails
                    // closed instead of being treated as absent.
                    Err(e)
                        if ft.is_symlink()
                            && matches!(
                                e.raw_os_error(),
                                Some(
                                    libc::ENOENT | libc::EACCES | libc::ELOOP | libc::ENAMETOOLONG
                                )
                            ) =>
                    {
                        continue
                    }
                    Err(_) => return Err("exec_scan_unreadable"),
                };
                if !md.is_file() {
                    continue;
                }
                // Setuid/setgid bits and file capabilities only take
                // effect when this process (same uid/gids as the CGI
                // child) can execute the file. A stock symlink such as
                // EL7's dbus-daemon-launch-helper (02750 root:dbus, no
                // rights for us) is therefore skipped; anything
                // executable by us with privilege bits fails closed.
                #[cfg(unix)]
                let exec_for_us = {
                    use std::os::unix::fs::MetadataExt;
                    let mode = md.mode();
                    // R5-R1 (R3-B02): mode bits alone do not decide
                    // reachability — an access ACL can grant execute to
                    // this process (same real ids as the CGI child) while
                    // every mode execute bit is clear. `access(2)` sees
                    // ACLs, so either signal marks the file executable.
                    (md.uid() == scan_euid && mode & 0o100 != 0)
                        || (scan_egids.contains(&md.gid()) && mode & 0o010 != 0)
                        || mode & 0o001 != 0
                        || rustix::fs::access(&path, rustix::fs::Access::EXEC_OK).is_ok()
                };
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if md.mode() & 0o6000 != 0 && exec_for_us {
                        return Err("exec_setuid_present");
                    }
                }
                let fd = match rustix::fs::open(
                    &path,
                    rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(_) => {
                        // Unopenable (e.g. systemd's InaccessiblePaths
                        // masking of refused CGIs): the capability xattr
                        // cannot be read, but such a file also cannot be
                        // executed by this process unless an execute
                        // bit applies to us. Executable-by-us stays
                        // fail-closed.
                        #[cfg(unix)]
                        if exec_for_us {
                            return Err("exec_scan_unreadable");
                        }
                        continue;
                    }
                };
                let mut b = [0u8; 64];
                match rustix::fs::fgetxattr(&fd, "security.capability", &mut b) {
                    Ok(_) =>
                    {
                        #[cfg(unix)]
                        if exec_for_us {
                            return Err("exec_setuid_present");
                        }
                    }
                    Err(rustix::io::Errno::NODATA) => {}
                    Err(rustix::io::Errno::RANGE) =>
                    {
                        #[cfg(unix)]
                        if exec_for_us {
                            return Err("exec_setuid_present");
                        }
                    }
                    Err(_) =>
                    {
                        #[cfg(unix)]
                        if exec_for_us {
                            return Err("exec_scan_unreadable");
                        }
                    }
                }
            }
            // Other types (fifo/socket/device) cannot be executed as
            // programs here; they are not followed.
        }
    }
    // Spool and log directory entries (from the main Nagios config next
    // to cgi.cfg): the visible set must stay within the inventoried
    // names, so a future core/plugin file appearing there stops the
    // view instead of silently widening what a CGI can read.
    let main_cfg = format!("{}/nagios.cfg", parent);
    let text =
        crate::safefs::read_text(&main_cfg, 1024 * 1024).map_err(|_| "untrusted_main_cfg")?;
    let dir_of = |key: &str| -> Result<String, &'static str> {
        for line in text.lines() {
            let line = line.trim();
            if let Some(v) = line.strip_prefix(key) {
                let v = v.trim();
                return v
                    .rsplit_once('/')
                    .map(|(d, _)| {
                        if d.is_empty() {
                            "/".to_string()
                        } else {
                            d.to_string()
                        }
                    })
                    .ok_or("untrusted_main_cfg");
            }
        }
        Err("untrusted_main_cfg")
    };
    // The spool/log directories are owned by the nagios user, so the
    // strict root-owned-dir listing does not apply; a plain bounded
    // name listing with fail-closed errors serves the inventory
    // purpose here (the units already bind only these directories).
    fn entry_names(
        dir: &str,
        reason: &'static str,
    ) -> Result<std::collections::BTreeSet<String>, &'static str> {
        let rd = std::fs::read_dir(dir).map_err(|_| reason)?;
        let mut names = std::collections::BTreeSet::new();
        for ent in rd {
            let ent = ent.map_err(|_| reason)?;
            names.insert(ent.file_name().to_string_lossy().into_owned());
            if names.len() > 64 {
                return Err(reason);
            }
        }
        Ok(names)
    }
    let spool = dir_of("status_file=")?;
    let spool_got = entry_names(&spool, "untrusted_spool_dir")?;
    // Phase 4-2-EL7 (found at a CentOS 7 boot): Nagios removes status.dat
    // when it stops and writes it again after it starts, each time through
    // a temporary file made from `temp_file=` (mkstemp: the configured name
    // and six characters) in the same directory, then renamed. A view
    // started in either window (at boot, or while Nagios is stopped)
    // refused for good, and the web, which connects only before its
    // filters, answered 503 until it was restarted. Both are Nagios's own
    // names at their documented times; nothing else is added to the set
    // (objects.cache, written at every Nagios start and kept, still marks
    // the directory). status.dat's absence is Nagios's own "not running"
    // answer in the CGI.
    let temp_prefix = text.lines().find_map(|l| {
        let v = l.trim().strip_prefix("temp_file=")?.trim();
        let (d, b) = v.rsplit_once('/')?;
        (d == spool && !b.is_empty()).then(|| b.to_string())
    });
    if !spool_names_ok(&spool_got, temp_prefix.as_deref()) {
        return Err("untrusted_spool_dir");
    }
    let log_expect: std::collections::BTreeSet<String> = ["nagios.log", "archives"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let logdir = dir_of("log_file=")?;
    let log_got = entry_names(&logdir, "untrusted_log_dir")?;
    if !log_got.iter().all(|n| log_expect.contains(n)) || !log_got.contains("nagios.log") {
        return Err("untrusted_log_dir");
    }
    Ok(())
}

/// The names the Nagios spool directory may show to the view (startup
/// inventory): the inventoried set, plus Nagios's own temporary files made
/// from `temp_file=` when it is in that directory (the configured name and
/// six mkstemp characters); objects.cache must be there, status.dat may be
/// missing (Nagios removes it when it stops). Phase 4-2-EL7, design `19`
/// §11.
fn spool_names_ok(names: &std::collections::BTreeSet<String>, temp_prefix: Option<&str>) -> bool {
    const EXPECT: [&str; 6] = [
        "status.dat",
        "objects.cache",
        "retention.dat",
        "dead.letter",
        "cmd",
        "checkresults",
    ];
    let nagios_temp = |n: &str| {
        temp_prefix.is_some_and(|p| {
            n.strip_prefix(p)
                .is_some_and(|x| x.len() == 6 && x.bytes().all(|b| b.is_ascii_alphanumeric()))
        })
    };
    names
        .iter()
        .all(|n| EXPECT.contains(&n.as_str()) || nagios_temp(n))
        && names.contains("objects.cache")
}

/// Identity stamp of the authorization configuration file (device, inode,
/// mtime and ctime in ns, size). `None` when it cannot be stated. ctime is
/// included because it changes on every content or metadata change and
/// cannot be set back (utimensat sets mtime, never ctime), so a same-size
/// in-place rewrite that restores mtime still changes the stamp (R5-R1).
type ConfigStamp = (u64, u64, i64, i64, i64, i64, u64);

fn config_stamp_of(s: &crate::safefs::TrustStamp) -> ConfigStamp {
    (
        s.dev,
        s.ino,
        s.mtime,
        s.mtime_nsec,
        s.ctime,
        s.ctime_nsec,
        s.size,
    )
}

/// Read the authorization configuration once, under the runtime trust rule
/// (`safefs::read_trusted_config`: root-owned, not group/other-writable,
/// one link, no access ACL, trusted parent path, stable read), and return
/// its identity stamp together with the `use_authentication` decision
/// parsed from the same bytes (R5-R1, R3-B03; Phase 4-6-R1 P46-B01).
/// Failure to satisfy the trust rule is `cgi_config_untrusted`. The CGI
/// itself re-opens the path when it starts; the same check and stamp are
/// repeated after the run and any difference discards the answer.
fn auth_config_stamp(path: &str, test_mode: bool) -> Result<(ConfigStamp, bool), &'static str> {
    let f = crate::safefs::read_trusted_config(path, 1024 * 1024, test_mode)
        .map_err(|_| "cgi_config_untrusted")?;
    let text = String::from_utf8(f.bytes).map_err(|_| "cgi_config_untrusted")?;
    Ok((
        config_stamp_of(&f.stamp),
        authentication_required_text(&text),
    ))
}

/// Set a descriptor non-blocking.
fn nonblocking(fd: &impl std::os::fd::AsFd) -> bool {
    let cur = match rustix::fs::fcntl_getfl(fd) {
        Ok(f) => f,
        Err(_) => return false,
    };
    rustix::fs::fcntl_setfl(fd, cur | rustix::fs::OFlags::NONBLOCK).is_ok()
}

/// How a CGI run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Exit status 0 after a complete output.
    Ok,
    /// Ended without a code (a signal): never a success.
    Signal,
    /// Exited with a non-zero code: never a success.
    Code(i32),
    /// Past the wall-clock limit (the group was killed).
    Timeout,
    /// More output than the limit (the group was killed).
    TooLarge,
    /// The web went away (the connection ended): the group was killed.
    ClientGone,
}

/// Read the CGI's stdout and stderr until both end and the supervisor is
/// reaped, or the deadline passes, the output limit is exceeded, or the web
/// connection ends. Reads are non-blocking and only the ready descriptors
/// are read, so a pipe that stays silent never stops the supervision.
/// Phase 4-6-R2 (P46R1-B01): every ending goes through `terminate_group`, and
/// the returned `GroupOutcome` must be `Gone` before the admission lock is
/// released or the next CGI may run.
fn read_answer(
    child: &mut std::process::Child,
    out_r: &std::os::fd::OwnedFd,
    err_r: &std::os::fd::OwnedFd,
    conn: &impl std::os::fd::AsFd,
    limit: Duration,
    hook: Option<&Path>,
    mut ping: impl FnMut(),
) -> (End, Vec<u8>, u64, GroupOutcome) {
    use rustix::event::{poll, PollFd, PollFlags};
    use rustix::process::{waitid, WaitId, WaitIdOptions};
    let start = Instant::now();
    let pgid = child.id();
    let mut out = Vec::new();
    let mut err_len = 0u64;
    let mut out_open = true;
    let mut err_open = true;
    let mut done = false;
    let mut buf = [0u8; 16384];
    if !nonblocking(out_r) || !nonblocking(err_r) {
        let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
        return (End::Signal, out, err_len, outcome);
    }
    let mut limit_hit = false;
    // When the supervisor (Phase 3-4-R3) is gone but an executor/CGI still
    // holds a pipe open (it was killed individually, or orphaned), the
    // pipes will never EOF on their own: after a short drain grace the
    // whole group is ended instead of waiting for the wall-clock limit.
    let mut done_at: Option<Instant> = None;
    loop {
        if !done {
            let observed = match pid_of(pgid) {
                Some(pid) => waitid(
                    WaitId::Pid(pid),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG,
                ),
                None => Err(rustix::io::Errno::INVAL),
            };
            match observed {
                Ok(Some(_)) => {
                    // exited, not reaped: the zombie still pins pid/pgid
                    done = true;
                    done_at = Some(Instant::now());
                }
                Ok(None) => {}
                Err(e) if e == rustix::io::Errno::CHILD => {
                    // already reaped elsewhere: do not signal the id again
                    done = true;
                    done_at = Some(Instant::now());
                }
                Err(_) => {
                    let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                    return (End::Signal, out, err_len, outcome);
                }
            }
        }
        if done
            && (out_open || err_open)
            && done_at.is_some_and(|t| t.elapsed() > Duration::from_secs(1))
        {
            let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
            return (End::Signal, out, err_len, outcome);
        }
        // the child may exit before the pipes report EOF; drain what is there
        if !done || out_open || err_open {
            let left = limit.saturating_sub(start.elapsed());
            if left.is_zero() {
                let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                return (End::Timeout, out, err_len, outcome);
            }
            let wait = left.min(Duration::from_millis(100));
            let ts = rustix::time::Timespec {
                tv_sec: wait.as_secs() as i64,
                tv_nsec: wait.subsec_nanos() as i64,
            };
            // stdin of the view is the web's connection: readable means the
            // web went away (after the request line it sends nothing)
            let mut fds = [
                PollFd::new(
                    out_r,
                    if out_open {
                        PollFlags::IN
                    } else {
                        PollFlags::empty()
                    },
                ),
                PollFd::new(
                    err_r,
                    if err_open {
                        PollFlags::IN
                    } else {
                        PollFlags::empty()
                    },
                ),
                PollFd::new(conn, PollFlags::IN),
            ];
            match poll(&mut fds, Some(&ts)) {
                Ok(0) => {
                    ping();
                    continue;
                }
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => {
                    ping();
                    continue;
                }
                Err(_) => {
                    let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                    return (End::Signal, out, err_len, outcome);
                }
            }
            ping();
            if fds[2]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
            {
                let mut b = [0u8; 1];
                match rustix::io::read(conn, &mut b) {
                    Ok(0) | Err(rustix::io::Errno::PIPE) => {
                        let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                        return (End::ClientGone, out, err_len, outcome);
                    }
                    Ok(_) => {
                        // nothing is expected from the web while a CGI runs
                        let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                        return (End::Signal, out, err_len, outcome);
                    }
                    Err(rustix::io::Errno::AGAIN) => {}
                    Err(_) => {}
                }
            }
            if out_open && fds[0].revents() != PollFlags::empty() {
                loop {
                    match rustix::io::read(out_r, &mut buf) {
                        Ok(0) => {
                            out_open = false;
                            break;
                        }
                        Ok(k) => {
                            if out.len() + k > cgi::MAX_HEADER_BLOCK + cgi::MAX_BODY {
                                limit_hit = true;
                                break;
                            }
                            out.extend_from_slice(&buf[..k]);
                        }
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(_) => {
                            out_open = false;
                            break;
                        }
                    }
                }
            }
            if err_open && fds[1].revents() != PollFlags::empty() {
                loop {
                    match rustix::io::read(err_r, &mut buf) {
                        Ok(0) => {
                            err_open = false;
                            break;
                        }
                        Ok(k) => err_len += k as u64,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(rustix::io::Errno::AGAIN) => break,
                        Err(_) => {
                            err_open = false;
                            break;
                        }
                    }
                }
            }
            if limit_hit {
                let (_, outcome) = terminate_group(child, pgid, hook, &mut ping);
                return (End::TooLarge, out, err_len, outcome);
            }
            continue;
        }
        // done and both pipes closed: end the whole group, reap the
        // supervisor and confirm the group is gone. The SIGKILL is sent
        // while the supervisor is still unreaped (its pid pins the pgid).
        let (status, outcome) = terminate_group(child, pgid, hook, &mut ping);
        if outcome != GroupOutcome::Gone {
            return (End::Signal, out, err_len, outcome);
        }
        let Some(st) = status else {
            return (End::Signal, out, err_len, outcome);
        };
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if st.signal().is_some() {
                return (End::Signal, out, err_len, outcome);
            }
        }
        let end = match st.code() {
            Some(0) => End::Ok,
            Some(c) => End::Code(c),
            None => End::Signal,
        };
        return (end, out, err_len, outcome);
    }
}

/// Write all of `data` on the connection: partial writes, EINTR and EAGAIN are
/// handled, the deadline bounds a slow reader, and the watchdog is notified
/// while waiting. `true` when everything was written.
fn write_all_fd(
    out: &impl std::os::fd::AsFd,
    data: &[u8],
    limit: Duration,
    mut ping: impl FnMut(),
) -> bool {
    use rustix::event::{poll, PollFd, PollFlags};
    let start = Instant::now();
    let mut off = 0;
    while off < data.len() {
        match rustix::io::write(out, &data[off..]) {
            Ok(0) => return false,
            Ok(k) => {
                off += k;
                continue;
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(rustix::io::Errno::AGAIN) => {}
            Err(_) => return false,
        }
        let left = limit.saturating_sub(start.elapsed());
        if left.is_zero() {
            return false;
        }
        let wait = left.min(Duration::from_millis(100));
        let ts = rustix::time::Timespec {
            tv_sec: wait.as_secs() as i64,
            tv_nsec: wait.subsec_nanos() as i64,
        };
        let mut fds = [PollFd::new(out, PollFlags::OUT)];
        match poll(&mut fds, Some(&ts)) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return false,
        }
        ping();
    }
    true
}

/// Serve the web's requests until the connection ends.
fn serve(v: &View) -> i32 {
    use rustix::fd::AsFd;
    let input = rustix::stdio::stdin();
    // the connection is on stdin (systemd Accept=yes; StandardInput=socket):
    // a UNIX stream socket is bidirectional and stdout is the journal
    let output = rustix::stdio::stdin();
    let mut lb = Lines::with_max(cgi::MAX_REQUEST_LINE);
    let mut buf = [0u8; 4096];
    loop {
        v.ping();
        // a complete line already buffered is handled first: waiting for
        // more input before taking it would starve the buffer
        match lb.take() {
            Some(Err(())) => {
                (v.log)("nagiwrap-view: event=protocol_error reason=line_too_long");
                return EXIT_REFUSED;
            }
            Some(Ok(line)) => {
                let Some(req) = cgi::parse_request(&line) else {
                    (v.log)("nagiwrap-view: event=protocol_error reason=bad_request");
                    let _ = write_all_fd(
                        &output,
                        &cgi::encode_error(0, "bad_request"),
                        WRITE_WALL,
                        || {},
                    );
                    return EXIT_REFUSED;
                };
                v.handle(&req, &output);
                continue;
            }
            None => {}
        }
        // wait for input with a short timeout: the watchdog is notified
        // while the connection is idle (a blocked read would stop it)
        {
            let mut fds = [rustix::event::PollFd::new(
                &input,
                rustix::event::PollFlags::IN,
            )];
            let ts = rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 100_000_000,
            };
            match rustix::event::poll(&mut fds, Some(&ts)) {
                Ok(0) => continue,
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return 0,
            }
        }
        match rustix::io::read(input.as_fd(), &mut buf) {
            Ok(0) => return 0,
            Ok(n) => lb.push(&buf[..n]),
            Err(rustix::io::Errno::INTR | rustix::io::Errno::AGAIN) => {}
            Err(_) => return 0,
        }
    }
}

/// `nagiwrap __view --config FILE`.
pub fn view_main(args: &[String]) -> i32 {
    let lang = crate::env_lang(&|k| std::env::var(k).ok());
    let fail = |code: i32, why: &str| -> i32 {
        log_line(&format!("nagiwrap-view: event=start_failed reason={}", why));
        if let Some(m) = refusal_message(lang, why) {
            log_line(&m);
        }
        code
    };
    if rustix::process::geteuid().as_raw() == 0 {
        return fail(EXIT_REFUSED, "running_as_root");
    }
    let Ok(path) = config_arg(args) else {
        return fail(EXIT_START, "usage");
    };
    let cfg = match crate::web::config::load(&path) {
        Ok(c) => c,
        Err(_) => return fail(EXIT_START, "config"),
    };
    if not_dumpable().is_err() {
        return fail(EXIT_REFUSED, "not_dumpable_failed");
    }
    // the connection is non-blocking: every read and write of it is bounded
    // by poll and by the deadlines (a blocking write to a slow web would
    // stop the watchdog notification and the answer deadline)
    if !nonblocking(&rustix::stdio::stdin()) {
        return fail(EXIT_START, "nonblocking_failed");
    }
    match authentication_config(&cfg.nagios_cgi_cfg, cfg.test.is_some()) {
        Ok(true) => {}
        Ok(false) => return fail(EXIT_REFUSED, "authentication_disabled"),
        Err(why) => return fail(EXIT_REFUSED, why),
    }
    // Before the filters: create the CGI lock file if needed (R2-B01; after
    // the filters no file may be created). Without it no CGI can be
    // serialized across view instances, so the view refuses to start.
    let lock_path = effective_lock_path(&cfg);
    let lock_b_path = effective_lock_b_path(&cfg);
    if !create_lock_file(&lock_path) || !create_lock_file(&lock_b_path) {
        return fail(EXIT_REFUSED, "lock_unavailable");
    }
    // Phase 4-6-R2 (P46R1-B01): the view holds the exclusive admission
    // lock on the fixed ADMISSION_LOCK_FD and every supervisor/executor/CGI
    // inherits this read-only descriptor, so the lock survives a killed
    // view or supervisor and is released only after the group is confirmed
    // gone. The CGI child filter refuses to close, duplicate, unlock or
    // re-flag that descriptor.
    let lock_fd = match open_view_lock_fd(&lock_path) {
        Some(fd) => fd,
        None => return fail(EXIT_REFUSED, "lock_unavailable"),
    };
    let group_hook = if cfg.test.is_some() {
        std::env::var_os(TEST_GROUP_STATE_ENV).map(PathBuf::from)
    } else {
        None
    };
    // Production startup scans and manifest (skipped in test mode, whose
    // fixture directories legitimately differ).
    let mut manifest = None;
    if cfg.test.is_none() {
        if let Err(why) = startup_scans(&cfg) {
            return fail(EXIT_REFUSED, why);
        }
        if let Some(mpath) = &cfg.nagios_cgi_manifest {
            let loaded = crate::safefs::read_text_diag(mpath, 1024 * 1024)
                .ok()
                .filter(|(_, trust)| trust.verified())
                .and_then(|(text, _)| parse_manifest(&text));
            match loaded {
                Some(m) => manifest = Some(m),
                None => return fail(EXIT_REFUSED, "manifest_invalid"),
            }
        }
    }
    // before the filters: the notify socket is connected once (as for auth)
    let wd = match Watchdog::from_env() {
        Ok(w) => w,
        Err(why) => return fail(EXIT_START, why),
    };
    #[cfg(target_os = "linux")]
    {
        match crate::sandbox::parse_threads(
            &crate::safefs::read_text("/proc/self/status", 64 * 1024).unwrap_or_default(),
        ) {
            Some(1) => {}
            _ => return fail(EXIT_REFUSED, "threads_before_sandbox"),
        }
        if let Err(why) = crate::sandbox::apply(crate::sandbox::Role::View) {
            return fail(EXIT_REFUSED, why);
        }
        if let Err(why) = self_check() {
            return fail(EXIT_REFUSED, why);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if cfg.test.is_none() {
            return fail(EXIT_REFUSED, "sandbox_unsupported_platform");
        }
        log_line("nagiwrap-view: event=sandbox_skipped reason=test_mode_on_non_linux");
    }
    let log: Log = std::sync::Arc::new(|l: &str| log_line(l));
    let v = View {
        cfg,
        log,
        wd: std::sync::Mutex::new(wd),
        lock_path,
        lock_fd,
        gate: std::sync::Mutex::new(GateState::default()),
        lock_b_path,
        group_hook,
        manifest,
    };
    (v.log)("nagiwrap-view: event=started");
    serve(&v)
}

#[cfg(target_os = "linux")]
fn self_check() -> Result<(), &'static str> {
    // opened after the filters, with a plain read-only openat (the same
    // check the auth passes); `/proc/self` is a magic link a strict
    // path walker refuses
    let fd = match rustix::fs::openat(
        rustix::fs::CWD,
        "/proc/self/status",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return Err("process_status_unreadable"),
    };
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match rustix::io::pread(&fd, &mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Err("process_status_unreadable"),
        }
    }
    buf.truncate(n);
    let st = String::from_utf8(buf).unwrap_or_default();
    if crate::sandbox::parse_seccomp(&st) != Some(2) {
        return Err("seccomp_not_in_effect");
    }
    if !crate::sandbox::sockets_refused().iter().all(|(_, r)| *r) {
        return Err("sockets_allowed");
    }
    if !write_open_refused() {
        return Err("write_open_allowed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn write_open_refused() -> bool {
    use rustix::fs::{open, Mode, OFlags};
    matches!(
        open("/dev/null", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty()),
        Err(rustix::io::Errno::PERM)
    )
}

#[cfg(target_os = "linux")]
fn not_dumpable() -> Result<(), ()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| ())?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn not_dumpable() -> Result<(), ()> {
    Ok(())
}

/// Is Nagios configured to require authentication (`use_authentication` not
/// explicitly 0)? A missing or untrusted file or a missing key is refused:
/// the CGI's authorization is the only thing that limits what a logged-in
/// user sees, so the view does not run without it.
pub fn authentication_required(path: &str) -> bool {
    authentication_config(path, false).unwrap_or(false)
}

/// Phase 4-6-R1 (P46-B01): read `cgi.cfg` under the runtime trust rule and
/// decide from the same bytes; `Err` is the fixed refusal reason.
fn authentication_config(path: &str, test_mode: bool) -> Result<bool, &'static str> {
    let f = crate::safefs::read_trusted_config(path, 1024 * 1024, test_mode)
        .map_err(|_| "auth_config_untrusted")?;
    let text = String::from_utf8(f.bytes).map_err(|_| "auth_config_untrusted")?;
    Ok(authentication_required_text(&text))
}

/// The `use_authentication` decision over already-read configuration text
/// (shared by [`authentication_required`] and [`auth_config_stamp`], so
/// both judge exactly the same lines).
fn authentication_required_text(text: &str) -> bool {
    let mut seen = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == "use_authentication" {
                seen = true;
                if v.trim() == "0" {
                    return false;
                }
            }
        }
    }
    seen
}

/// `nagiwrap __cgi-exec <index> <cgi-path> <lock-b-path>`: the supervisor.
/// Phase 4-6-R2 (P46R1-B01): the admission lock (Lock A) is taken by the
/// view before this process starts and is inherited through this process
/// (and the executor/CGI) as a shared open file description; the view
/// releases it only after the whole process group is confirmed gone. This
/// supervisor makes its own process group, spawns the executor and waits
/// for it, then propagates the CGI's exact termination: the same exit code,
/// or the same signal (R2-B01). Any failure here means no CGI runs (fail
/// closed).
pub fn cgi_exec_main(args: &[String]) -> i32 {
    let Some(i) = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|i| *i < cgi::ALLOWED.len())
    else {
        return EXIT_START;
    };
    let Some(cgi_path) = args.get(1) else {
        return EXIT_START;
    };
    let Some(lock_b_path) = args.get(2) else {
        log_line("nagiwrap-view: event=lock_failed reason=no_path_b");
        return EXIT_START;
    };
    // The supervisor is the CGI's parent: make it non-dumpable (and coreless)
    // like the view itself, so a compromised CGI cannot read this process's
    // environment or descriptor table through /proc.
    if not_dumpable().is_err() {
        log_line("nagiwrap-view: event=lock_failed reason=not_dumpable");
        return EXIT_START;
    }
    // Its own process group (the executor inherits it): the view ends the
    // whole group, supervisor and CGI together. R5-R1 (R2-B01): a failure
    // here must not be ignored — without its own group the view's
    // group kill could miss the CGI, so fail closed (no CGI runs).
    if rustix::process::setpgid(None, None).is_err() {
        log_line("nagiwrap-view: event=lock_failed reason=setpgid");
        return EXIT_START;
    }
    // Spawn the executor by magic link, not current_exe(): the view's
    // seccomp filter forbids readlink, so resolving /proc/self/exe fails
    // here (the view itself spawns this supervisor the same way).
    #[cfg(target_os = "linux")]
    let exe = std::path::PathBuf::from("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(_) => {
            log_line("nagiwrap-view: event=executor_spawn_failed reason=current_exe");
            return EXIT_START;
        }
    };
    // The CGI file is on stdin (a real descriptor the view opened and
    // checked); the executor receives a duplicate as its stdin.
    let cgi_stdin = match rustix::io::dup(rustix::stdio::stdin()) {
        Ok(fd) => fd,
        Err(_) => {
            log_line("nagiwrap-view: event=executor_spawn_failed reason=dup_stdin");
            return EXIT_START;
        }
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg(CGI_RUN_ARG)
        .arg(i.to_string())
        .arg(cgi_path)
        .arg(std::process::id().to_string())
        .arg(lock_b_path)
        .stdin(std::process::Stdio::from(cgi_stdin));
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            log_line("nagiwrap-view: event=executor_spawn_failed");
            return EXIT_START;
        }
    };
    let status = match child.wait() {
        Ok(s) => s,
        Err(_) => return EXIT_START,
    };
    match status.code() {
        Some(code) => code,
        None => {
            // Terminated by a signal: die by the same signal so the view
            // sees the CGI's exact termination, never a success.
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                // Die by the same named signal (no unsafe conversion); an
                // unnamed signal still ends here non-zero, never success.
                let mapped = status
                    .signal()
                    .and_then(rustix::process::Signal::from_named_raw);
                if let Some(sig) = mapped {
                    if let Some(pid) = rustix::process::Pid::from_raw(std::process::id() as i32) {
                        let _ = rustix::process::kill_process(pid, sig);
                    }
                    loop {
                        std::thread::park();
                    }
                }
            }
            EXIT_START
        }
    }
}

/// `nagiwrap __cgi-run <index> <cgi-path>`: the executor, spawned by the
/// supervisor. The CGI file is on stdin (a real descriptor opened and
/// checked by the view). It is moved to [`CGI_FD`], stdin becomes
/// `/dev/null`, the stricter child filter is installed, and the held file
/// is exec'd through `/proc/self/fd` (no path is opened again).
pub fn cgi_run_main(args: &[String]) -> i32 {
    let Some(i) = args
        .first()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|i| *i < cgi::ALLOWED.len())
    else {
        return EXIT_START;
    };
    let c = &cgi::ALLOWED[i];
    // Die with the supervisor (R2-B01): if the supervisor process ends for
    // any reason, the kernel kills this executor/CGI instead of orphaning
    // it beyond the lock. The expected supervisor pid arrives as argv[2]
    // from the supervisor itself, so a supervisor that died before this
    // process even asked for its parent is still detected: our actual
    // parent must equal the expected pid both before and after arming
    // the parent-death signal (R3-B01).
    #[cfg(target_os = "linux")]
    {
        let expected: u32 = match args.get(2).and_then(|s| s.parse().ok()) {
            Some(v) if v > 1 => v,
            _ => return EXIT_START,
        };
        let want = rustix::process::Pid::from_raw(expected as i32);
        if want != rustix::process::getppid() {
            return EXIT_START;
        }
        if rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
            .is_err()
            || rustix::process::getppid() != want
        {
            return EXIT_START;
        }
    }
    // The second lock (R2-B01 completion, design 27 §2): held by this
    // executor and inherited across exec by the CGI, so it is released
    // only when the CGI task itself exits — never when the supervisor
    // dies first. Acquiring it blocks while a previous CGI still runs;
    // the view's wall-clock group kill bounds the wait. The descriptor
    // is close-on-exec until the last moment before execve (below), so
    // no other helper ever inherits it.
    let lock_b_fd = {
        let Some(lock_b_path) = args.get(3) else {
            log_line("nagiwrap-view: event=lock_failed reason=no_path_b");
            return EXIT_START;
        };
        let fd = match rustix::fs::open(
            lock_b_path,
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(_) => {
                log_line("nagiwrap-view: event=lock_failed reason=open_b");
                return EXIT_START;
            }
        };
        let trusted = rustix::fs::fstat(&fd).is_ok_and(|st| {
            st.st_nlink == 1
                && st.st_uid == rustix::process::geteuid().as_raw()
                && rustix::fs::FileType::from_raw_mode(st.st_mode as _)
                    == rustix::fs::FileType::RegularFile
        });
        if !trusted {
            log_line("nagiwrap-view: event=lock_failed reason=untrusted_b");
            return EXIT_START;
        }
        if rustix::fs::flock(&fd, rustix::fs::FlockOperation::LockExclusive).is_err() {
            log_line("nagiwrap-view: event=lock_failed reason=flock_b");
            return EXIT_START;
        }
        fd
    };
    let stdin = rustix::stdio::stdin();
    let nfd = match rustix::io::fcntl_dupfd_cloexec(stdin, CGI_FD) {
        Ok(fd) => fd,
        Err(_) => return EXIT_START,
    };
    match rustix::fs::open(
        "/dev/null",
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    ) {
        Ok(null) => {
            if rustix::stdio::dup2_stdin(&null).is_err() {
                return EXIT_START;
            }
        }
        Err(_) => return EXIT_START,
    }
    // No setpgid here: this executor stays in the supervisor's process
    // group, so the view's group kill ends supervisor, executor and CGI
    // together.
    // The CGI's resource limits (design `02` §5.5): no file may be written,
    // bounded memory, CPU and descriptors. Every limit is mandatory
    // (R3-NB05): if one cannot be set the CGI does not run.
    {
        use rustix::process::{setrlimit, Resource, Rlimit};
        let limits: [(Resource, u64); 6] = [
            (Resource::As, 512 * 1024 * 1024),
            (Resource::Cpu, 30),
            (Resource::Fsize, 0),
            (Resource::Nofile, 256),
            (Resource::Core, 0),
            (Resource::Nproc, 16),
        ];
        for (r, v) in limits {
            if setrlimit(
                r,
                Rlimit {
                    current: Some(v as _),
                    maximum: Some(v as _),
                },
            )
            .is_err()
            {
                log_line("nagiwrap-view: event=rlimit_failed");
                return EXIT_START;
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let progs = match crate::sandbox::child_programs() {
            Ok(p) => p,
            Err(_) => {
                log_line("nagiwrap-view: event=child_filter_failed reason=build");
                return EXIT_START;
            }
        };
        for p in &progs {
            if seccompiler::apply_filter(p).is_err() {
                log_line("nagiwrap-view: event=child_filter_failed reason=apply");
                return EXIT_START;
            }
        }
    }
    use std::os::unix::process::CommandExt;
    // A script (a shebang) is exec'd through its interpreter, which opens
    // the path again: its descriptor must survive the exec. The Nagios CGIs
    // are ELF binaries, so this is only for the synthetic test scripts.
    let mut magic = [0u8; 2];
    if matches!(rustix::io::pread(&nfd, &mut magic, 0), Ok(2) if &magic == b"#!") {
        // R5-R1: a script's descriptor must survive the exec; if clearing
        // FD_CLOEXEC fails the interpreter cannot open it — fail closed
        // rather than exec something other than what was checked.
        if rustix::io::fcntl_setfd(&nfd, rustix::io::FdFlags::empty()).is_err() {
            log_line("nagiwrap-view: event=exec_failed reason=setfd_cgi");
            return EXIT_START;
        }
    }
    // The second lock must survive the exec into the CGI (it is released
    // by the kernel when the CGI task exits, not before). R5-R1: if this
    // fails, the CGI would run without the second lock — fail closed.
    if rustix::io::fcntl_setfd(&lock_b_fd, rustix::io::FdFlags::empty()).is_err() {
        log_line("nagiwrap-view: event=lock_failed reason=setfd_b");
        return EXIT_START;
    }
    #[cfg(target_os = "linux")]
    let fd_path = format!("/proc/self/fd/{}", rustix::fd::AsRawFd::as_raw_fd(&nfd));
    // macOS refuses to exec /dev/fd/<n>: the test path is executed by name,
    // after its inode was compared with the held descriptor (production is
    // Linux and never opens the path again).
    #[cfg(not(target_os = "linux"))]
    let fd_path = {
        let Some(path) = args.get(1) else {
            return EXIT_START;
        };
        match (rustix::fs::stat(path), rustix::fs::fstat(&nfd)) {
            (Ok(a), Ok(b)) if a.st_dev == b.st_dev && a.st_ino == b.st_ino => path.clone(),
            _ => return EXIT_START,
        }
    };
    let mut cmd = std::process::Command::new(fd_path);
    cmd.arg0(c.name);
    let e = cmd.exec();
    log_line(&format!(
        "nagiwrap-view: event=exec_failed reason={}",
        e.raw_os_error().unwrap_or(0)
    ));
    EXIT_START
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spool_inventory_allows_only_nagios_own_transient_names() {
        let set = |v: &[&str]| {
            v.iter()
                .map(|s| s.to_string())
                .collect::<std::collections::BTreeSet<_>>()
        };
        let p = Some("nagios.tmp");
        assert!(spool_names_ok(
            &set(&["objects.cache", "status.dat", "cmd"]),
            p
        ));
        // at boot / while Nagios is stopped
        assert!(spool_names_ok(
            &set(&["objects.cache", "retention.dat", "cmd", "checkresults"]),
            p
        ));
        // during a status write
        assert!(spool_names_ok(
            &set(&["objects.cache", "status.dat", "nagios.tmpA1b2C3"]),
            p
        ));
        // refused: unknown names, near-miss temporaries, no marker
        assert!(!spool_names_ok(&set(&["objects.cache", "other.sock"]), p));
        assert!(!spool_names_ok(&set(&["objects.cache", "nagios.tmp"]), p));
        assert!(!spool_names_ok(
            &set(&["objects.cache", "nagios.tmpA1b2C3x"]),
            p
        ));
        assert!(!spool_names_ok(
            &set(&["objects.cache", "nagios.tmpA1b2-3"]),
            p
        ));
        assert!(!spool_names_ok(
            &set(&["objects.cache", "nagios.tmpA1b2C3"]),
            None
        ));
        assert!(!spool_names_ok(&set(&["status.dat"]), p));
    }

    #[test]
    fn manifest_parsing_is_strict() {
        let good = format!("{}  status.cgi\n", "ab".repeat(32));
        let m = parse_manifest(&good).expect("valid manifest");
        assert_eq!(m["status.cgi"], [0xab; 32]);
        // uppercase hex, duplicates, unknown names, path names: refused
        assert!(parse_manifest(&format!("{}  status.cgi\n", "AB".repeat(32))).is_none());
        let dup = format!("{0}  status.cgi\n{0}  status.cgi\n", "ab".repeat(32));
        assert!(parse_manifest(&dup).is_none());
        assert!(parse_manifest(&format!("{}  evil.cgi\n", "ab".repeat(32))).is_none());
        assert!(parse_manifest(&format!("{}  ../status.cgi\n", "ab".repeat(32))).is_none());
        assert!(parse_manifest("").is_none());
        assert!(parse_manifest("garbage\n").is_none());
    }

    #[test]
    fn env_is_the_fixed_set() {
        let e = cgi_env_with(
            false,
            "status.cgi",
            "host=all",
            "alice",
            "nagios.example.test",
            443,
            "/etc/nagios/cgi.cfg",
        );
        let names: Vec<&str> = e.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "GATEWAY_INTERFACE",
                "REQUEST_METHOD",
                "QUERY_STRING",
                "REMOTE_USER",
                "SCRIPT_NAME",
                "SERVER_NAME",
                "SERVER_PORT",
                "HTTPS",
                "NAGIOS_CGI_CONFIG",
                "LANG",
                "LC_ALL"
            ]
        );
        assert!(!names
            .iter()
            .any(|n| n.starts_with("HTTP_") || n.starts_with("CONTENT_")));
        assert!(e.contains(&(
            "SCRIPT_NAME".to_string(),
            "/nagios/cgi-bin/status.cgi".to_string()
        )));
        assert!(e.contains(&("REMOTE_USER".to_string(), "alice".to_string())));
    }

    #[test]
    fn the_test_cgi_is_named_only_when_asked() {
        let e = cgi_env_with(
            true,
            "status.cgi",
            "host=all",
            "alice",
            "nagios.example.test",
            443,
            "/etc/nagios/cgi.cfg",
        );
        assert_eq!(
            e.iter()
                .find(|(k, _)| k == "NAGIWRAP_TEST_CGI")
                .map(|(_, v)| v.as_str()),
            Some("1")
        );
    }

    #[test]
    fn output_parsing() {
        let a = b"Content-Type: text/html\r\nRefresh: 90\r\nSet-Cookie: x=y\r\n\r\n<html>";
        assert_eq!(parse_output(a, cgi::FORWARDED_HEADERS), Err("set_cookie"));
        let a = b"Content-Type: text/html\r\nX-Other: 1\r\n\r\n<html>";
        let (s, h, b) = parse_output(a, cgi::FORWARDED_HEADERS).unwrap();
        assert_eq!((s, h.len(), b), (200, 1, b"<html>".to_vec()));
        let a = b"Status: 404 Not Found\r\nContent-Type: text/plain\n\nx";
        assert_eq!(parse_output(a, cgi::FORWARDED_HEADERS).unwrap().0, 404);
        for (a, why) in [
            (&b"Content-Type: text/html\r\n\r\n"[..], None),
            (&b"X: 1\r\n\r\n"[..], Some("content_type_missing")),
            (
                &b"Content-Type: application/json\r\n\r\n"[..],
                Some("content_type_refused"),
            ),
            (
                &b"Content-Type: text/html\r\nStatus: 101 x\r\n\r\n"[..],
                Some("status_refused"),
            ),
            (
                &b"Content-Type: text/html\r\nLocation: http://evil/\r\n\r\n"[..],
                Some("location_refused"),
            ),
            (
                &b"Content-Type: text/html\r\nRefresh: 1; url=/x\r\n\r\n"[..],
                Some("refresh_refused"),
            ),
            (
                &b"Content-Type: text/html\r\nBad Name: x\r\n\r\n"[..],
                Some("header_name"),
            ),
            (
                &b"Content-Type: text/html\r\n folded\r\n\r\n"[..],
                Some("header_continuation"),
            ),
            (
                &b"Content-Type: text/html\r\nX: a\x01b\r\n\r\n"[..],
                Some("header_value"),
            ),
        ] {
            let r = parse_output(a, cgi::FORWARDED_HEADERS);
            match why {
                None => assert!(r.is_ok(), "{:?}", r),
                Some(w) => assert_eq!(r, Err(w), "{:?}", String::from_utf8_lossy(a)),
            }
        }
        // a header name that is not forwarded is dropped, not an error
        let a = b"Content-Type: text/html\r\nServer: x\r\n\r\n";
        assert_eq!(parse_output(a, cgi::FORWARDED_HEADERS).unwrap().1.len(), 1);
    }

    /// P3-4-NB01: a large answer is written completely to a slow reader
    /// (partial writes and EAGAIN are real here: the pipe is smaller than
    /// the answer).
    #[test]
    fn a_large_answer_reaches_a_slow_reader() {
        let (r, w) = rustix::pipe::pipe().unwrap();
        assert!(nonblocking(&w));
        let data = vec![b'x'; 1 << 20];
        let want = data.len();
        let t = std::thread::spawn(move || {
            let mut got = 0usize;
            let mut b = [0u8; 4096];
            loop {
                match rustix::io::read(&r, &mut b) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(_) => break,
                }
            }
            got
        });
        assert!(write_all_fd(&w, &data, Duration::from_secs(10), || {}));
        drop(w);
        assert_eq!(t.join().unwrap(), want);
    }

    /// P3-4-NB01: a reader that never reads is bounded by the deadline
    /// (the view never blocks for ever on its answer).
    #[test]
    fn a_write_that_cannot_finish_ends_at_the_deadline() {
        let (_r, w) = rustix::pipe::pipe().unwrap();
        assert!(nonblocking(&w));
        let data = vec![0u8; 1 << 20];
        let started = Instant::now();
        assert!(!write_all_fd(&w, &data, Duration::from_millis(200), || {}));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Phase 4-6-R2 (P46R1-B01): deterministic outcomes of the group
    /// check: gone, failed check, timeout at the deadline, and a check
    /// that turns to gone before the deadline.
    #[test]
    fn p46r2_group_confirmation_outcomes() {
        let now = Instant::now();
        assert_eq!(
            confirm_group_gone_with(1, now, |_| GroupCheck::Gone, || {}),
            GroupOutcome::Gone
        );
        assert_eq!(
            confirm_group_gone_with(1, now, |_| GroupCheck::Failed, || {}),
            GroupOutcome::CheckFailed
        );
        assert_eq!(
            confirm_group_gone_with(
                1,
                now - Duration::from_millis(1),
                |_| GroupCheck::Exists,
                || {}
            ),
            GroupOutcome::Timeout
        );
        let mut n = 0;
        let r = confirm_group_gone_with(
            1,
            Instant::now() + Duration::from_secs(1),
            |_| {
                n += 1;
                if n < 2 {
                    GroupCheck::Exists
                } else {
                    GroupCheck::Gone
                }
            },
            || {},
        );
        assert_eq!(r, GroupOutcome::Gone);
        assert_eq!(n, 2);
        assert_eq!(GroupOutcome::Timeout.code(), "timeout");
        assert_eq!(GroupOutcome::CheckFailed.code(), "check_failed");
    }

    #[test]
    fn locations_stay_local() {
        for ok in ["/nagios/", "/nagios/cgi-bin/status.cgi?host=all"] {
            assert!(location_ok(ok), "{}", ok);
        }
        for bad in [
            "http://evil/",
            "//evil/",
            "https://evil/",
            "https://nagios.example.test/x",
            "/a\\b",
            "/@evil",
            "nagios/",
        ] {
            assert!(!location_ok(bad), "{}", bad);
        }
    }
}
