//! Child processes without the caller's privileges (Phase 1b-R1, P1B-G01,
//! NB05; final remediation R1-B01; FINAL-B01).
//!
//! Run as root, `rpm -q` / `rpm -ql` / `rpm -V` open the rpmdb environment
//! files for writing and change them (BDB `__db.*` on EL7/EL8, SQLite
//! `-shm` on EL9/EL10; Phase 1b P1B-G01). A privileged Nagiwrap therefore
//! never runs `rpm` itself. It starts its own executable
//! (`/proc/self/exe`, not a path that could be replaced) as a child, and the
//! child gives up root itself before it runs anything else.
//!
//! The child's uid is [`UNPRIV_ID`], with no supplementary groups. The
//! password-check child has gid [`UNPRIV_ID`]; the rpm helper of a
//! privileged Nagiwrap has real gid [`UNPRIV_ID`] and effective, saved and
//! filesystem gid [`RPM_EGID`] (FINAL-B01, property 3). That no local
//! account lists these ids is checked, but it is **not** the basis of the
//! safety: an account in a network directory, or a bare numeric id, could
//! use the same numbers (R1-B01). The properties below hold even then.
//!
//! 1. **rpmdb cannot be changed.** Before `rpm` runs, the helper, already
//!    with the dropped ids, verifies with the kernel's own permission check
//!    (`access(W_OK)`, which also applies ACLs) that it can neither write
//!    the rpmdb directory (so it cannot create or remove a file there) nor
//!    any file in it, that every component of the path and every entry is
//!    owned by root, and that the directory is the one `rpm` itself uses
//!    (`rpm --eval %{_dbpath}`, then passed to `rpm` as `--dbpath`). Only
//!    root could change any of this afterwards. Otherwise it refuses.
//! 2. **Password hashes stay with the password-check child.** The child is
//!    made non-dumpable while it is still root, and again right after the
//!    drop (the kernel resets it when the uid changes), and the drop is
//!    refused when `fs.suid_dumpable` is 1. A non-dumpable process cannot be
//!    traced and its `/proc/<pid>/fd`, `mem` and `environ` belong to root, so
//!    another process with the same uid cannot read the hashes from its
//!    memory or from its stdin pipe. The hashes reach it only through that
//!    pipe (never arguments, environment, files or logs).
//! 3. **No other process with the same id.** While still root, the child
//!    reads the credentials of every task (`/proc/<pid>/task/<tid>/status`)
//!    and refuses when any real, effective, saved or filesystem uid or gid
//!    equals [`UNPRIV_ID`] or [`RPM_EGID`], or when the list cannot be read
//!    completely. This is defence in depth only: the list is not read
//!    atomically, so a process with that uid that keeps moving to new pids,
//!    or one started after the check, is not seen. What protects `rpm` from
//!    such a process is the following (FINAL-B01).
//!
//!    **`rpm` output cannot be falsified by a non-root process.** The rpm
//!    helper execs `rpm` (and `rpm --eval %{_dbpath}` before it) with real
//!    gid [`UNPRIV_ID`] and effective gid [`RPM_EGID`]. When the real and
//!    effective ids differ at `exec`, the kernel sets the new program's
//!    dumpable state to `fs.suid_dumpable` (0 or 2 here; 1 is refused)
//!    instead of "dumpable" (`setup_new_exec` / `begin_new_exec`, the same
//!    rule from EL7's 3.10 to current kernels). And `ptrace` (also
//!    `process_vm_readv`/`writev` and the `/proc/<pid>` memory, fd and
//!    environment files) needs the caller's real gid to equal the target's
//!    real, effective and saved gids, which no single gid does for split
//!    gids, unless the caller has `CAP_SYS_PTRACE` (root). So neither the
//!    same uid, nor either gid, nor another helper can trace or read `rpm`
//!    or its pipes; the dbpath it reports cannot be redirected. This needs
//!    no host setting, no SELinux, no Yama, no namespace and no new account.
//!    `no_new_privs` is not set for this child: with it, the kernel would
//!    set the effective gid to the real one at `exec` (the "no new
//!    privileges" downgrade), and the protection would be lost; the
//!    credential check refuses the combination. Without it, `rpm` could
//!    gain privileges only by executing a set-id program, which the fixed
//!    `rpm` commands (`--noscripts`, root-owned macro files, `HOME=/`) do
//!    not do. `rpm` runs in the C library's secure-execution mode
//!    (`AT_SECURE`), which ignores no variable of the fixed environment.
//!    A same-uid process can still signal the child or `rpm`. That affects
//!    availability only: `rpm -V` always gets an end-marker package name
//!    last and its output is used only when its final line is that name's
//!    "not installed" line, so an `rpm` stopped part way gives no shorter
//!    result; a killed or stopped `rpm` makes the item unverified through
//!    its exit status, the missing final line or the timeout.
//! 4. **Nothing inherited.** Only descriptors 0, 1 and 2; no capabilities;
//!    `no_new_privs` (except the split rpm helper, above); working directory
//!    `/`; environment `PATH`, `LANG`,
//!    `LC_ALL` and `HOME=/` (so `rpm` reads no per-user macro file and makes
//!    no account lookup for the dropped id); own session, no controlling
//!    terminal; killed when the parent dies, except `rpm` of the split rpm
//!    helper: the kernel always clears the parent-death signal at that
//!    secure `exec`, so an orphaned `rpm` finishes its read-only run, still
//!    protected, and its output is not used.
//! 5. **Fail closed, no fallback.** Any check that fails or cannot be made
//!    ends the child with [`EXIT_REFUSED`] before it runs anything; the
//!    caller reports the item as unverified ("privilege_drop_failed") and
//!    never runs `rpm` with its own privileges.
//! 6. **No network.** The checks read local files only (`/etc/passwd`,
//!    `/etc/group`, procfs); no name-service lookup is made for the id.
//!
//! The drop uses `setgroups` / `setresgid` / `setresuid` in a process that
//! is verified to have a single thread (the kernel applies them per thread),
//! and works on every target kernel (EL7's 3.10 included); no namespace is
//! needed. Several Nagiwrap processes at once: a child that sees another
//! one with the same id refuses (the item becomes unverified); two children
//! that check before either drops may both run (both are this program, and
//! by the rule above neither can trace the other's `rpm`).
//! The parent-death signal is tied to the thread that started the child:
//! children are started and waited for by the same thread.
//!
//! An ordinary user (euid not 0, no capability) runs the same child
//! without changing ids; it applies every check that does not depend on
//! root. Its `rpm` runs as that user, like the user's own `rpm`: it is as
//! trustworthy as the account that runs the scan (the user's own processes
//! could interfere with it), which is why a scan for decisions should run
//! as root or as a dedicated, uncompromised account. A process with
//! capabilities but a non-zero euid cannot drop them reliably here and does
//! not start the child at all.

use crate::host::{Cmd, Unavail};
use std::process::Command;

/// uid and gid of the child of a privileged Nagiwrap. See the module
/// comment for why sharing it with another account does not break the
/// safety properties.
pub const UNPRIV_ID: u32 = 2_147_483_646;

/// Effective, saved and filesystem gid of the rpm helper of a privileged
/// Nagiwrap (its real gid is [`UNPRIV_ID`]). Real and effective gid differ
/// on purpose (FINAL-B01): the kernel then keeps `rpm` non-dumpable across
/// its `exec`, and refuses `ptrace` and the `/proc/<pid>` memory, fd and
/// environment files to every process without `CAP_SYS_PTRACE`, including
/// processes with the same uid. See the module comment.
pub const RPM_EGID: u32 = 2_147_483_645;

/// Which child: the rpm helper (execs `rpm`) or the password-check child
/// (never execs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Rpm,
    PwCheck,
    /// Phase 4-6 (O02): the `db update` fetch child (never execs).
    Fetch,
}

/// Hidden first argument that turns the executable into the helper.
pub const HELPER_ARG: &str = "__nagiwrap-unpriv";
/// Hidden first argument of the password-check child (`auth`).
pub const PWCHECK_ARG: &str = "__nagiwrap-pwcheck";
/// Hidden first argument of the `db update` fetch child (Phase 4-6, O02).
pub const FETCH_ARG: &str = "__nagiwrap-fetch";
/// Exit code of a helper that refused to run anything. None of the fixed
/// rpm commands exits with it (their codes are 0, 1 or the number of
/// packages not installed, at most 15).
pub const EXIT_REFUSED: i32 = 125;

/// The executable started as the helper: this very program.
pub const SELF_EXE: &str = "/proc/self/exe";

const ENV: &[(&str, &str)] = &[
    ("HOME", "/"),
    ("PATH", "/usr/bin:/usr/sbin:/bin:/sbin"),
    ("LANG", "C"),
    ("LC_ALL", "C"),
];

/// Most entries accepted in the rpmdb directory.
#[cfg(target_os = "linux")]
const MAX_DB_ENTRIES: usize = 10_000;

/// Names of the commands the helper may run (closed set).
fn helper_name(cmd: Cmd) -> Option<&'static str> {
    match cmd {
        Cmd::RpmQuery => Some("rpm-q"),
        Cmd::RpmQueryModule => Some("rpm-qm"),
        Cmd::RpmVerify => Some("rpm-V"),
        Cmd::RpmQueryList => Some("rpm-ql"),
        Cmd::RpmEl7Package => Some("rpm-el7pkg"),
        Cmd::RpmEl8Package => Some("rpm-el8pkg"),
        Cmd::RpmEl9Package => Some("rpm-el9pkg"),
        _ => None,
    }
}

fn helper_cmd(name: &str) -> Option<Cmd> {
    [
        Cmd::RpmQuery,
        Cmd::RpmQueryModule,
        Cmd::RpmVerify,
        Cmd::RpmQueryList,
        Cmd::RpmEl7Package,
        Cmd::RpmEl8Package,
        Cmd::RpmEl9Package,
    ]
    .into_iter()
    .find(|c| helper_name(*c) == Some(name))
}

/// Does `/etc/passwd` (field 3) or `/etc/group` (field 3) list `id`, or
/// does a range of `/etc/subuid` / `/etc/subgid` contain it (its owner
/// could start processes with it at any time)? `Err` when passwd or group
/// cannot be read (missing subuid/subgid files are fine). Local files only:
/// no name-service lookup (defence in depth, not the basis of the safety).
#[cfg(target_os = "linux")]
fn id_assigned(id: u32) -> Result<bool, Unavail> {
    for f in ["/etc/passwd", "/etc/group"] {
        let t = crate::safefs::read_text(f, 16 * 1024 * 1024)?;
        for l in t.lines() {
            if l.split(':')
                .nth(2)
                .and_then(|n| n.trim().parse::<u32>().ok())
                == Some(id)
            {
                return Ok(true);
            }
        }
    }
    for f in ["/etc/subuid", "/etc/subgid"] {
        let t = match crate::safefs::read_text(f, 16 * 1024 * 1024) {
            Ok(t) => t,
            Err(Unavail::NotFound) => continue,
            Err(e) => return Err(e),
        };
        if t.lines().any(|l| sub_range_contains(l, id) != Some(false)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Does a `name:start:count` line of `/etc/subuid` or `/etc/subgid` cover
/// `id`? `Some(false)` for comments and empty lines; `None` for a line that
/// cannot be parsed (treated as covering it: fail closed).
pub fn sub_range_contains(line: &str, id: u32) -> Option<bool> {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') {
        return Some(false);
    }
    let mut it = l.split(':');
    let (_, start, count) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    let start: u64 = start.trim().parse().ok()?;
    let count: u64 = count.trim().parse().ok()?;
    let id = u64::from(id);
    Some(id >= start && id < start.saturating_add(count))
}

/// Does any `Uid:` or `Gid:` value of a `/proc/.../status` text equal `id`?
/// `None` when either line is missing or malformed.
pub fn status_uses_id(status: &str, id: u32) -> Option<bool> {
    let mut seen = (false, false);
    let mut hit = false;
    for l in status.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        if k == "Uid" || k == "Gid" {
            let vals: Option<Vec<u32>> = v.split_whitespace().map(|n| n.parse().ok()).collect();
            let vals = vals?;
            if vals.len() != 4 {
                return None;
            }
            hit |= vals.contains(&id);
            if k == "Uid" {
                seen.0 = true;
            } else {
                seen.1 = true;
            }
        }
    }
    (seen.0 && seen.1).then_some(hit)
}

/// Is `id` used by any task of any process (root's view of procfs)?
/// `Err` when the list cannot be read completely; a task that ends while
/// it is read is skipped.
#[cfg(target_os = "linux")]
fn id_in_use(id: u32) -> Result<bool, &'static str> {
    use crate::safefs::{list_dir, read_text};
    let gone = |e: &Unavail| matches!(e, Unavail::NotFound);
    for p in list_dir("/proc", 1_000_000).map_err(|_| "process list")? {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let tasks = match list_dir(&format!("/proc/{}/task", p), 1_000_000) {
            Ok(t) => t,
            Err(e) if gone(&e) => continue,
            Err(_) => return Err("task list"),
        };
        for t in tasks {
            let st = match read_text(&format!("/proc/{}/task/{}/status", p, t), 64 * 1024) {
                Ok(s) => s,
                Err(e) if gone(&e) => continue,
                Err(_) => return Err("task status"),
            };
            match status_uses_id(&st, id) {
                Some(true) => return Ok(true),
                Some(false) => {}
                None => return Err("task status format"),
            }
        }
    }
    Ok(false)
}

/// A command that starts `exe` as the child with `first` as its hidden
/// first argument, this process's pid (the parent the child expects) as the
/// second and `rest` after it. The child drops root itself (see the module
/// comment); a capable non-root caller is refused here. Environment cleared
/// to the fixed set, working directory `/`.
pub fn child_command(exe: &str, first: &str, rest: &[&str]) -> Result<Command, Unavail> {
    if crate::safefs::privileged() && !rustix::process::geteuid().is_root() {
        return Err(Unavail::PrivilegeDrop);
    }
    let mut c = Command::new(exe);
    c.arg(first)
        .arg(std::process::id().to_string())
        .args(rest)
        .env_clear()
        .current_dir("/");
    for (k, v) in ENV {
        c.env(k, v);
    }
    Ok(c)
}

/// The rpm helper command for `cmd` (only the rpm commands).
pub fn rpm_command(exe: &str, cmd: Cmd) -> Result<Command, Unavail> {
    let name = helper_name(cmd).ok_or(Unavail::PrivilegeDrop)?;
    child_command(exe, HELPER_ARG, &[name])
}

/// What the child found about itself (numbers only; no secrets).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Creds {
    pub uid: Vec<u32>,
    pub gid: Vec<u32>,
    pub groups: Vec<u32>,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    /// `None` on kernels without ambient capabilities.
    pub cap_amb: Option<u64>,
    pub cap_bnd: u64,
    pub no_new_privs: bool,
    pub extra_fds: usize,
    pub cwd_root: bool,
    pub env_keys: Vec<String>,
    /// The child leads its own session (after `setsid`).
    pub session_leader: bool,
    /// The child has no controlling terminal (`tty_nr` 0 in
    /// `/proc/self/stat`), so `TIOCSTI` into the caller's terminal is
    /// impossible.
    pub no_ctty: bool,
    /// The child is not dumpable (`PR_GET_DUMPABLE` 0).
    pub not_dumpable: bool,
    /// The child dropped root itself (it was started by root).
    pub dropped: bool,
    /// The child must have the split gids of the rpm helper (dropped by
    /// root, [`Role::Rpm`]): real [`UNPRIV_ID`], others [`RPM_EGID`], and no
    /// `no_new_privs` (which would undo the split at `exec`).
    pub split_gid: bool,
}

impl Creds {
    pub fn line(&self) -> String {
        let j = |v: &[u32]| v.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        format!(
            "uid={} gid={} groups={} capinh={:016x} capprm={:016x} capeff={:016x} capamb={} capbnd={:016x} nnp={} extra_fds={} cwd_root={} env={} sid={} noctty={} nodump={} dropped={} split_gid={}",
            j(&self.uid),
            j(&self.gid),
            j(&self.groups),
            self.cap_inh,
            self.cap_prm,
            self.cap_eff,
            self.cap_amb.map_or("absent".to_string(), |a| format!("{:016x}", a)),
            self.cap_bnd,
            u8::from(self.no_new_privs),
            self.extra_fds,
            self.cwd_root,
            self.env_keys.join(","),
            u8::from(self.session_leader),
            u8::from(self.no_ctty),
            u8::from(self.not_dumpable),
            u8::from(self.dropped),
            u8::from(self.split_gid)
        )
    }

    /// The rules of the module comment. `Err` names the first rule broken.
    pub fn check(&self) -> Result<(), &'static str> {
        let all_eq = |v: &[u32]| v.len() == 4 && v.iter().all(|x| *x == v[0]);
        if self.split_gid && !self.dropped {
            return Err("split gids without a drop");
        }
        if !all_eq(&self.uid) {
            return Err("uids differ");
        }
        if self.split_gid {
            // status order: real, effective, saved, filesystem
            if self.gid != [UNPRIV_ID, RPM_EGID, RPM_EGID, RPM_EGID] {
                return Err("split gids incomplete");
            }
        } else if !all_eq(&self.gid) {
            return Err("gids differ");
        }
        if self.uid[0] == 0 || self.gid.contains(&0) {
            return Err("uid or gid is 0");
        }
        if self.dropped
            && (self.uid[0] != UNPRIV_ID
                || (!self.split_gid && self.gid[0] != UNPRIV_ID)
                || !self.groups.is_empty())
        {
            return Err("dropped ids incomplete");
        }
        if self.cap_inh != 0
            || self.cap_prm != 0
            || self.cap_eff != 0
            || self.cap_amb.unwrap_or(0) != 0
        {
            return Err("capabilities present");
        }
        // no_new_privs: required, except for the split rpm helper, where it
        // would make the kernel set the effective gid to the real one at
        // exec and so lose the protection of rpm (it must then be absent).
        if self.split_gid && self.no_new_privs {
            return Err("no_new_privs would undo the split gids at exec");
        }
        if !self.split_gid && !self.no_new_privs {
            return Err("no_new_privs not set");
        }
        if self.extra_fds != 0 {
            return Err("inherited file descriptors");
        }
        if !self.cwd_root {
            return Err("working directory is not /");
        }
        if self
            .env_keys
            .iter()
            .any(|k| !ENV.iter().any(|(e, _)| e == k))
        {
            return Err("unexpected environment");
        }
        if !self.session_leader || !self.no_ctty {
            return Err("controlling terminal or session kept");
        }
        if !self.not_dumpable {
            return Err("dumpable");
        }
        Ok(())
    }
}

/// Parse `/proc/self/status` lines into `c`.
pub fn parse_status(text: &str, c: &mut Creds) -> Result<(), &'static str> {
    let nums =
        |v: &str| -> Option<Vec<u32>> { v.split_whitespace().map(|n| n.parse().ok()).collect() };
    let hex = |v: &str| u64::from_str_radix(v.trim(), 16).ok();
    let (mut seen_inh, mut seen_prm, mut seen_eff, mut seen_bnd) = (false, false, false, false);
    for l in text.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        match k {
            "Uid" => c.uid = nums(v).ok_or("Uid")?,
            "Gid" => c.gid = nums(v).ok_or("Gid")?,
            "Groups" => c.groups = nums(v).ok_or("Groups")?,
            "CapInh" => (c.cap_inh, seen_inh) = (hex(v).ok_or("CapInh")?, true),
            "CapPrm" => (c.cap_prm, seen_prm) = (hex(v).ok_or("CapPrm")?, true),
            "CapEff" => (c.cap_eff, seen_eff) = (hex(v).ok_or("CapEff")?, true),
            "CapAmb" => c.cap_amb = Some(hex(v).ok_or("CapAmb")?),
            "CapBnd" => (c.cap_bnd, seen_bnd) = (hex(v).ok_or("CapBnd")?, true),
            _ => {}
        }
    }
    if c.uid.is_empty() || c.gid.is_empty() || !(seen_inh && seen_prm && seen_eff && seen_bnd) {
        return Err("status incomplete");
    }
    Ok(())
}

/// `Threads:` of a `/proc/self/status` text.
pub fn parse_threads(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Threads:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Collect [`Creds`] of this process. Linux only.
#[cfg(target_os = "linux")]
pub fn own_creds() -> Result<Creds, &'static str> {
    let mut c = Creds::default();
    let st = crate::safefs::read_text("/proc/self/status", 64 * 1024).map_err(|_| "status")?;
    parse_status(&st, &mut c)?;
    // Cross-check the capability sets with capget.
    let caps = rustix::thread::capabilities(None).map_err(|_| "capget")?;
    if !caps.effective.is_empty() || !caps.permitted.is_empty() || !caps.inheritable.is_empty() {
        c.cap_eff |= 1 << 63;
    }
    c.no_new_privs = rustix::thread::no_new_privs().map_err(|_| "no_new_privs")?;
    // Every entry above 2 except the descriptor read_dir itself holds.
    let mut above2 = 0usize;
    for e in std::fs::read_dir("/proc/self/fd").map_err(|_| "fd list")? {
        let e = e.map_err(|_| "fd list")?;
        let n: u32 = e
            .file_name()
            .to_str()
            .and_then(|s| s.parse().ok())
            .ok_or("fd list")?;
        if n > 2 {
            above2 += 1;
        }
    }
    c.extra_fds = above2.saturating_sub(1);
    c.cwd_root = std::env::current_dir().is_ok_and(|d| d == std::path::Path::new("/"));
    c.env_keys = std::env::vars_os()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    c.env_keys.sort();
    let pid = rustix::process::getpid();
    c.session_leader = rustix::process::getsid(None).map_err(|_| "getsid")? == pid;
    let stat = crate::safefs::read_text("/proc/self/stat", 4096).map_err(|_| "stat")?;
    c.no_ctty = parse_tty_nr(&stat).ok_or("stat")? == 0;
    c.not_dumpable = rustix::process::dumpable_behavior().map_err(|_| "dumpable")?
        == rustix::process::DumpableBehavior::NotDumpable;
    Ok(c)
}

/// Field 7 (`tty_nr`) of `/proc/PID/stat`. The command name (field 2) is
/// in parentheses and may contain spaces, so parse after the last `)`.
pub fn parse_tty_nr(stat: &str) -> Option<i64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // rest: " state ppid pgrp session tty_nr ..."
    rest.split_whitespace().nth(4)?.parse().ok()
}

/// Kill a child on timeout: its whole process group first (a helper leads
/// its own session and group; other commands are started in a new group),
/// then the child itself, then reap it. Errors are ignored: the child may
/// already be gone.
pub fn kill_tree(child: &mut std::process::Child) {
    kill_group(child.id());
    let _ = child.kill();
    let _ = child.wait();
}

/// SIGKILL the process group `pgid` (errors ignored). Only for the group of
/// a child of this process: while that group has members its id cannot be
/// reused.
pub fn kill_group(pgid: u32) {
    if let Ok(id) = i32::try_from(pgid) {
        if let Some(pid) = rustix::process::Pid::from_raw(id) {
            let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
        }
    }
}

/// Wait for `child` until `deadline` (Phase 1b-R1 NB01). When it exits,
/// its process group is killed *before* it is reaped: the zombie still holds
/// the id, so the group id cannot name another process' group, and no
/// descendant is left holding the child's pipes (the caller's pipe threads
/// then finish). At the deadline, or on a wait error, the child and its group
/// are killed and reaped and the result is `None`. Never waits beyond
/// `deadline` plus the reaping of a killed process.
pub fn wait_until(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> Option<std::process::ExitStatus> {
    use rustix::process::{waitid, Pid, WaitId, WaitIdOptions};
    let Some(pid) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) else {
        kill_tree(child);
        return None;
    };
    let opts = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    loop {
        match waitid(WaitId::Pid(pid), opts) {
            Ok(Some(_)) => {
                kill_group(child.id());
                return child.wait().ok();
            }
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // No such child any more (for example reaped by the system
            // because SIGCHLD is ignored): its id may already belong to
            // someone else, so nothing is killed; the result is unknown.
            Err(e) if e == rustix::io::Errno::CHILD => return None,
            _ => {
                kill_tree(child);
                return None;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn own_creds() -> Result<Creds, &'static str> {
    Err("not supported on this platform")
}

/// The parent pid the child was told to expect (its second argument).
pub fn parse_parent(arg: &str) -> Option<u32> {
    if arg.is_empty() || arg.len() > 10 || !arg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    arg.parse().ok().filter(|p| *p > 1)
}

/// Give up root (Linux, single-threaded root process only): no
/// supplementary groups, then gid, then uid, all to [`UNPRIV_ID`].
#[cfg(target_os = "linux")]
fn drop_root(role: Role) -> Result<(), &'static str> {
    use rustix::process::{Gid, Uid};
    let st = crate::safefs::read_text("/proc/self/status", 64 * 1024).map_err(|_| "status")?;
    if parse_threads(&st) != Some(1) {
        return Err("not single-threaded");
    }
    // The kernel would make the child dumpable again after the uid change
    // if fs.suid_dumpable were 1 ("debug").
    let sd =
        crate::safefs::read_text("/proc/sys/fs/suid_dumpable", 64).map_err(|_| "suid_dumpable")?;
    if !matches!(sd.trim(), "0" | "2") {
        return Err("fs.suid_dumpable");
    }
    for id in [UNPRIV_ID, RPM_EGID] {
        if id_assigned(id).map_err(|_| "account files")? {
            return Err("id assigned locally");
        }
        if id_in_use(id)? {
            return Err("id in use by another process");
        }
    }
    let (u, g) = (Uid::from_raw(UNPRIV_ID), Gid::from_raw(UNPRIV_ID));
    // The rpm helper: real gid UNPRIV_ID, effective and saved RPM_EGID
    // (FINAL-B01); the password-check child: all UNPRIV_ID.
    let eg = match role {
        Role::Rpm => Gid::from_raw(RPM_EGID),
        Role::PwCheck | Role::Fetch => g,
    };
    rustix::thread::set_thread_groups(&[]).map_err(|_| "setgroups")?;
    rustix::thread::set_thread_res_gid(g, eg, eg).map_err(|_| "setresgid")?;
    rustix::thread::set_thread_res_uid(u, u, u).map_err(|_| "setresuid")?;
    Ok(())
}

/// Enter the child state; `parent` is the pid the parent passed. Leaves
/// the caller's session and terminal (`setsid`), becomes non-dumpable,
/// drops root when started by root, asks for SIGKILL when the parent dies
/// and checks that the parent is still the expected one (not merely "not
/// pid 1": a subreaper may have adopted it, R1-NB04), sets
/// `no_new_privs`, then collects and checks the credentials. Every child
/// calls this first and runs nothing when it fails.
pub fn enter_child(parent: &str, role: Role) -> Result<Creds, &'static str> {
    let expected = parse_parent(parent).ok_or("parent argument")?;
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{set_dumpable_behavior, DumpableBehavior};
        rustix::process::setsid().map_err(|_| "setsid")?;
        set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| "dumpable")?;
        let dropped = rustix::process::geteuid().is_root();
        if dropped {
            drop_root(role)?;
            // the uid change reset it to fs.suid_dumpable (0 or 2): make sure
            set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|_| "dumpable")?;
        } else if crate::safefs::privileged() {
            return Err("capabilities without root");
        }
        // After the credential change: the kernel clears the parent-death
        // signal when the effective or filesystem ids change.
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
            .map_err(|_| "pdeathsig")?;
        // The parent may have died before the request took effect; then
        // this process was adopted (by pid 1 or a subreaper).
        if rustix::process::getppid().map(|p| p.as_raw_nonzero().get() as u32) != Some(expected) {
            return Err("parent gone");
        }
        let split = dropped && role == Role::Rpm;
        if !split {
            rustix::thread::set_no_new_privs(true).map_err(|_| "set no_new_privs")?;
        }
        let mut c = own_creds()?;
        c.dropped = dropped;
        c.split_gid = split;
        c.check()?;
        Ok(c)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (expected, role);
        Err("not supported on this platform")
    }
}

/// Is a rpmdb check error a plain "permission denied" (or read-only
/// filesystem), i.e. the dropped ids cannot write?
#[cfg(target_os = "linux")]
fn denied(r: rustix::io::Result<()>) -> Result<(), &'static str> {
    use rustix::io::Errno;
    match r {
        Ok(()) => Err("writable by the helper"),
        Err(e) if e == Errno::ACCESS || e == Errno::ROFS || e == Errno::PERM => Ok(()),
        Err(_) => Err("write check failed"),
    }
}

/// R1-B01 (1.): check that this process (already without root) cannot
/// change the rpmdb directory `dir` or anything in it. Every directory from
/// `/` to it must be root-owned and not group/world-writable (strict path
/// rule), the directory and every entry must be owned by root, every entry
/// must be a regular file, and `access(W_OK)` (real ids, ACLs applied by
/// the kernel) must be denied for the directory and every entry. Returns
/// the canonical path. Refused for root (whose `access` always succeeds).
#[cfg(target_os = "linux")]
pub fn rpmdb_unwritable(dir: &str) -> Result<String, &'static str> {
    use rustix::fs::{accessat, openat, statat, Access, AtFlags, Mode, OFlags, CWD};
    if rustix::process::geteuid().is_root() || rustix::process::getuid().is_root() {
        return Err("must run without root");
    }
    if !dir.starts_with('/') || dir.len() > 4096 || dir.contains('\n') {
        return Err("rpmdb path");
    }
    let canon = std::fs::canonicalize(dir).map_err(|_| "rpmdb path")?;
    let canon = canon.to_str().ok_or("rpmdb path")?.to_string();
    // the whole chain, strictly (owner root, no group/other write, local FS)
    let names = crate::safefs::list_dir_opts(&canon, MAX_DB_ENTRIES, true, &mut |_| {})
        .map_err(|_| "rpmdb path not trusted")?;
    let fd = openat(
        CWD,
        canon.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "rpmdb open")?;
    let st = rustix::fs::fstat(&fd).map_err(|_| "rpmdb stat")?;
    if st.st_uid != 0 {
        return Err("rpmdb directory not owned by root");
    }
    for n in &names {
        let st = statat(&fd, n.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(|_| "rpmdb entry")?;
        if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
            return Err("rpmdb entry is not a regular file");
        }
        if st.st_uid != 0 {
            return Err("rpmdb entry not owned by root");
        }
    }
    // `access` checks with the real ids; `rpm` will open files with the
    // effective (filesystem) gid. With split gids (the rpm helper of a
    // privileged Nagiwrap) the check therefore runs with each of the two
    // gids as the real one; the split is restored afterwards (or refused).
    let unwritable = || -> Result<(), &'static str> {
        denied(accessat(&fd, ".", Access::WRITE_OK, AtFlags::empty()))?;
        for n in &names {
            // (no flag: faccessat2 does not exist on EL7; the entry was
            // just seen to be a regular file, and only root can replace it)
            denied(accessat(
                &fd,
                n.as_str(),
                Access::WRITE_OK,
                AtFlags::empty(),
            ))?;
        }
        Ok(())
    };
    unwritable()?;
    let (rg, eg) = (rustix::process::getgid(), rustix::process::getegid());
    if rg != eg {
        let swapped = rustix::thread::set_thread_res_gid(eg, eg, rg).map_err(|_| "setresgid");
        let r = swapped.and_then(|_| unwritable());
        rustix::thread::set_thread_res_gid(rg, eg, eg).map_err(|_| "setresgid restore")?;
        if (rustix::process::getgid(), rustix::process::getegid()) != (rg, eg) {
            return Err("setresgid restore");
        }
        // (the effective gid never changed; still, stay non-dumpable)
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(|_| "dumpable")?;
        r?;
    }
    Ok(canon)
}

#[cfg(not(target_os = "linux"))]
pub fn rpmdb_unwritable(_dir: &str) -> Result<String, &'static str> {
    Err("not supported on this platform")
}

/// The rpmdb directory `rpm` uses (`rpm --eval %{_dbpath}`, run by the
/// helper itself without root and with the fixed environment).
fn rpm_dbpath() -> Result<String, &'static str> {
    let (prog, _) = Cmd::RpmQuery.argv();
    let mut c = Command::new(prog);
    c.args(["--eval", "%{_dbpath}"])
        .env_clear()
        .current_dir("/")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for (k, v) in ENV {
        c.env(k, v);
    }
    use std::io::Read;
    let mut child = c
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map_err(|_| "rpm --eval")?;
    let mut out = Vec::new();
    let read = child
        .stdout
        .take()
        .ok_or("rpm --eval")?
        .take(4097)
        .read_to_end(&mut out);
    // Too much output: stop it. (In time, the caller bounds this whole
    // session and kills it at its timeout.)
    if read.is_err() || out.len() > 4096 {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| "rpm --eval")?;
    if read.is_err() || !status.success() || out.len() > 4096 {
        return Err("rpm --eval");
    }
    let s = String::from_utf8(out).map_err(|_| "rpm --eval")?;
    let p = s.trim_end_matches('\n');
    if p.is_empty() || p.contains('\n') || !p.starts_with('/') {
        return Err("rpm --eval");
    }
    Ok(p.to_string())
}

/// The rpmdb directory checked by [`rpmdb_unwritable`]: the one `rpm`
/// reports, or `path` (used only by the `db-check` diagnostic).
fn checked_dbpath(path: Option<&str>) -> Result<String, &'static str> {
    let p = match path {
        Some(p) => p.to_string(),
        None => rpm_dbpath()?,
    };
    rpmdb_unwritable(&p)
}

/// Entry point of the helper (`nagiwrap __nagiwrap-unpriv PARENT NAME`).
/// Never returns on success (replaced by rpm). `self-check` prints the
/// verified credentials instead and `db-check [DIR]` the result of the
/// rpmdb check (both used by the verification programs).
pub fn helper_main(args: &[String]) -> i32 {
    let Some(parent) = args.first() else {
        return EXIT_REFUSED;
    };
    let creds = match enter_child(parent, Role::Rpm) {
        Ok(c) => c,
        Err(_) => return EXIT_REFUSED,
    };
    match &args[1..] {
        [n] if n == "self-check" => {
            println!("{}", creds.line());
            0
        }
        [n] if n == "db-check" => db_check(None),
        [n, p] if n == "db-check" => db_check(Some(p)),
        [n] => {
            let Some(cmd) = helper_cmd(n) else {
                return EXIT_REFUSED;
            };
            let Ok(db) = checked_dbpath(None) else {
                return EXIT_REFUSED;
            };
            let (prog, argv) = cmd.argv();
            use std::os::unix::process::CommandExt;
            let mut c = Command::new(prog);
            if matches!(
                cmd,
                Cmd::RpmEl7Package | Cmd::RpmEl8Package | Cmd::RpmEl9Package
            ) {
                // the verifier program takes the rpmdb directory last
                c.args(&argv).arg(&db);
            } else {
                c.arg("--dbpath").arg(&db).args(&argv);
            }
            c.env_clear().current_dir("/");
            for (k, v) in ENV {
                c.env(k, v);
            }
            // exec only returns on failure.
            let _ = c.exec();
            EXIT_REFUSED
        }
        _ => EXIT_REFUSED,
    }
}

fn db_check(path: Option<&str>) -> i32 {
    match checked_dbpath(path) {
        Ok(_) => {
            println!("db-check ok");
            0
        }
        Err(r) => {
            println!("db-check refused: {}", r);
            EXIT_REFUSED
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Creds {
        Creds {
            uid: vec![UNPRIV_ID; 4],
            gid: vec![UNPRIV_ID; 4],
            groups: vec![],
            cap_bnd: 0x1ff_ffff_ffff,
            no_new_privs: true,
            cwd_root: true,
            env_keys: vec!["HOME".into(), "LANG".into(), "LC_ALL".into(), "PATH".into()],
            session_leader: true,
            no_ctty: true,
            not_dumpable: true,
            dropped: true,
            ..Creds::default()
        }
    }

    #[test]
    fn check_accepts_complete_drop() {
        assert_eq!(good().check(), Ok(()));
    }

    #[test]
    fn check_refuses_each_broken_rule() {
        type Breaker = Box<dyn Fn(&mut Creds)>;
        let cases: Vec<(&str, Breaker)> = vec![
            ("root uid", Box::new(|c| c.uid = vec![0; 4])),
            ("saved uid 0", Box::new(|c| c.uid[2] = 0)),
            ("root gid", Box::new(|c| c.gid = vec![0; 4])),
            ("fs gid differs", Box::new(|c| c.gid[3] = 5)),
            ("supplementary group", Box::new(|c| c.groups = vec![0])),
            ("dropped uid, other gid", Box::new(|c| c.gid = vec![100; 4])),
            ("inheritable cap", Box::new(|c| c.cap_inh = 1)),
            ("permitted cap", Box::new(|c| c.cap_prm = 1 << 21)),
            ("effective cap", Box::new(|c| c.cap_eff = 2)),
            ("ambient cap", Box::new(|c| c.cap_amb = Some(1))),
            ("no nnp", Box::new(|c| c.no_new_privs = false)),
            ("extra fd", Box::new(|c| c.extra_fds = 1)),
            ("cwd", Box::new(|c| c.cwd_root = false)),
            ("env", Box::new(|c| c.env_keys.push("LD_PRELOAD".into()))),
            ("short uid line", Box::new(|c| c.uid = vec![UNPRIV_ID; 3])),
            ("caller session", Box::new(|c| c.session_leader = false)),
            ("controlling tty", Box::new(|c| c.no_ctty = false)),
            ("dumpable", Box::new(|c| c.not_dumpable = false)),
            ("dropped to another id", Box::new(|c| c.uid = vec![1000; 4])),
        ];
        for (name, f) in cases {
            let mut c = good();
            f(&mut c);
            assert!(c.check().is_err(), "{} accepted", name);
        }
    }

    /// FINAL-B01: the rpm helper of a privileged Nagiwrap has split gids
    /// (real UNPRIV_ID, effective/saved/fs RPM_EGID) and no no_new_privs.
    fn good_rpm() -> Creds {
        Creds {
            gid: vec![UNPRIV_ID, RPM_EGID, RPM_EGID, RPM_EGID],
            no_new_privs: false,
            split_gid: true,
            ..good()
        }
    }

    #[test]
    fn check_accepts_split_rpm_helper() {
        assert_eq!(good_rpm().check(), Ok(()));
    }

    #[test]
    fn check_refuses_broken_split() {
        type Breaker = Box<dyn Fn(&mut Creds)>;
        let cases: Vec<(&str, Breaker)> = vec![
            // no_new_privs would set egid = gid at exec: protection lost
            ("nnp with split", Box::new(|c| c.no_new_privs = true)),
            (
                "gids equal (no split)",
                Box::new(|c| c.gid = vec![UNPRIV_ID; 4]),
            ),
            (
                "split reversed",
                Box::new(|c| c.gid = vec![RPM_EGID, UNPRIV_ID, UNPRIV_ID, UNPRIV_ID]),
            ),
            ("saved gid real", Box::new(|c| c.gid[2] = UNPRIV_ID)),
            ("fs gid real", Box::new(|c| c.gid[3] = UNPRIV_ID)),
            ("effective gid 0", Box::new(|c| c.gid[1] = 0)),
            ("real gid 0", Box::new(|c| c.gid[0] = 0)),
            ("split without drop", Box::new(|c| c.dropped = false)),
            (
                "supplementary group",
                Box::new(|c| c.groups = vec![RPM_EGID]),
            ),
            ("dumpable", Box::new(|c| c.not_dumpable = false)),
            ("uid differs", Box::new(|c| c.uid[1] = RPM_EGID)),
        ];
        for (name, f) in cases {
            let mut c = good_rpm();
            f(&mut c);
            assert!(c.check().is_err(), "{} accepted", name);
        }
        // the split is only accepted when it is expected
        let mut c = good();
        c.gid = vec![UNPRIV_ID, RPM_EGID, RPM_EGID, RPM_EGID];
        assert!(c.check().is_err(), "unexpected split accepted");
        // and the password-check child keeps no_new_privs
        let mut c = good();
        c.no_new_privs = false;
        assert!(c.check().is_err());
    }

    #[test]
    fn tty_nr_parsing() {
        let st = "1234 (a b) c) S 1 1234 1234 34817 1234 4194560 0";
        assert_eq!(parse_tty_nr(st), Some(34817));
        assert_eq!(parse_tty_nr("1 (x) S 0 1 1 0 -1"), Some(0));
        assert_eq!(parse_tty_nr("garbage"), None);
        assert_eq!(parse_tty_nr("1 (x) S 0"), None);
    }

    #[test]
    fn ordinary_user_keeps_own_groups() {
        let mut c = good();
        c.dropped = false;
        c.uid = vec![1000; 4];
        c.gid = vec![1000; 4];
        c.groups = vec![1000, 10];
        assert_eq!(c.check(), Ok(()));
    }

    #[test]
    fn status_parsing() {
        let t = "Name:\tx\nUid:\t5\t5\t5\t5\nGid:\t6\t6\t6\t6\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";
        let mut c = Creds::default();
        parse_status(t, &mut c).unwrap();
        assert_eq!(c.uid, vec![5; 4]);
        assert!(c.groups.is_empty());
        assert_eq!(c.cap_amb, Some(0));
        assert_eq!(c.cap_bnd, 0x1ff_ffff_ffff);
        // EL7 kernels without ambient capabilities: no CapAmb line.
        let mut c = Creds::default();
        parse_status(&t.replace("CapAmb:\t0000000000000000\n", ""), &mut c).unwrap();
        assert_eq!(c.cap_amb, None);
        // A missing capability line is an error, never "no capabilities".
        let mut c = Creds::default();
        assert!(parse_status(&t.replace("CapEff:\t0000000000000000\n", ""), &mut c).is_err());
    }

    #[test]
    fn id_in_status() {
        let t = "Name:\tx\nUid:\t5\t5\t5\t5\nGid:\t6\t6\t6\t6\n";
        assert_eq!(status_uses_id(t, 5), Some(true));
        assert_eq!(status_uses_id(t, 6), Some(true));
        assert_eq!(status_uses_id(t, 7), Some(false));
        // saved or filesystem id only
        let t2 = "Uid:\t1\t1\t9\t1\nGid:\t1\t1\t1\t8\n";
        assert_eq!(status_uses_id(t2, 9), Some(true));
        assert_eq!(status_uses_id(t2, 8), Some(true));
        // missing or malformed lines are not "unused"
        assert_eq!(status_uses_id("Uid:\t1\t1\t1\t1\n", 2), None);
        assert_eq!(status_uses_id("Uid:\t1\t1\nGid:\t1\t1\t1\t1\n", 2), None);
        assert_eq!(
            status_uses_id("Uid:\tx\t1\t1\t1\nGid:\t1\t1\t1\t1\n", 2),
            None
        );
    }

    #[test]
    fn subordinate_id_ranges() {
        let id = UNPRIV_ID;
        assert_eq!(sub_range_contains("", id), Some(false));
        assert_eq!(sub_range_contains("# c", id), Some(false));
        assert_eq!(sub_range_contains("u:100000:65536", id), Some(false));
        assert_eq!(sub_range_contains(&format!("u:{}:1", id), id), Some(true));
        assert_eq!(
            sub_range_contains(&format!("u:{}:2", id - 1), id),
            Some(true)
        );
        assert_eq!(
            sub_range_contains(&format!("u:{}:1", id - 1), id),
            Some(false)
        );
        assert_eq!(
            sub_range_contains("u:2000000000:4294967295", id),
            Some(true)
        );
        // unparsable: covers it (fail closed)
        assert_eq!(sub_range_contains("u:x:1", id), None);
        assert_eq!(sub_range_contains("u:1", id), None);
        assert_eq!(sub_range_contains("u:1:2:3", id), None);
    }

    #[test]
    fn parent_argument() {
        assert_eq!(parse_parent("1234"), Some(1234));
        assert_eq!(parse_parent("1"), None);
        assert_eq!(parse_parent("0"), None);
        assert_eq!(parse_parent(""), None);
        assert_eq!(parse_parent("-5"), None);
        assert_eq!(parse_parent("12a"), None);
        assert_eq!(parse_parent("99999999999"), None);
        assert_eq!(parse_threads("Name:\tx\nThreads:\t1\n"), Some(1));
        assert_eq!(parse_threads("Threads:\t3\n"), Some(3));
        assert_eq!(parse_threads("Name:\tx\n"), None);
    }

    #[test]
    fn helper_names_closed_set() {
        assert_eq!(helper_cmd("rpm-q"), Some(Cmd::RpmQuery));
        assert_eq!(helper_cmd("rpm-V"), Some(Cmd::RpmVerify));
        assert_eq!(helper_cmd("rpm-ql"), Some(Cmd::RpmQueryList));
        assert_eq!(helper_cmd("systemctl"), None);
        assert_eq!(helper_cmd("/usr/bin/env"), None);
        assert!(helper_name(Cmd::SsListen).is_none());
    }
}
