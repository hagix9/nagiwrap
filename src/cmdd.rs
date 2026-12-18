//! The cmd helper role (Phase 3-5, design `31` §7): the only process
//! that may write to the Nagios external command FIFO.
//!
//! `nagiwrap __cmd --config FILE` as the dedicated `nagiwrap-cmd` user
//! (never root, supplementary group `nagios` from the unit):
//!
//! 1. not root, not dumpable, no core files;
//! 2. take the listener (systemd socket activation) or bind `cmd_ipc`
//!    once, checked, before the filters;
//! 3. install the cmd seccomp filters ([`crate::sandbox::Role::Cmd`])
//!    while it is the only thread, then confirm from inside that
//!    sockets, child processes and read/write opens are refused;
//! 4. serve the web's one connection at a time: peer UID must be the web
//!    user's (`SO_PEERCRED`), every request is re-validated and the
//!    Nagios authorization is re-read from `cgi.cfg` / `objects.cache`
//!    (and `status.dat` for id-based deletions) immediately before a
//!    FIFO write. The typed command is built by [`crate::cmd`]; no
//!    request string, path or program ever reaches a syscall unchecked.
//!
//! It never opens a socket of its own after the filters, never runs a
//! program, never forks, and writes only to the one FIFO named by
//! `command_file` in the Nagios main configuration, after checking the
//! FIFO's type, owner, group and mode.

use crate::cmd::{self, CmdRequest, Scope};
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileTypeExt as _;
#[cfg(test)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(any(target_os = "linux", test))]
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const CMD_ARG: &str = "__cmd";

const EXIT_START: i32 = 1;
const EXIT_REFUSED: i32 = 2;

type Log = Arc<dyn Fn(&str) + Send + Sync>;

const MAX_MAIN_CFG: u64 = 1024 * 1024;
const MAX_CGI_CFG: u64 = 1024 * 1024;
const MAX_OBJECTS: u64 = 32 * 1024 * 1024;
const MAX_STATUS: u64 = 32 * 1024 * 1024;
const MAX_TZ: u64 = 1024 * 1024;
const FIFO_WAIT: Duration = Duration::from_secs(2);

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn now_epoch() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Pin `path` first, verify the pinned inode, and only then read —
/// never a blocking open of an unverified target (Phase 3-5-R1-R1
/// R1-B01). On Linux the pin is an `O_PATH` descriptor: it does not
/// open the target for reading, does not block on a FIFO without a
/// writer, and does not open a device at all. `fstat` of the pin must
/// show a bounded regular file with an accepted owner and no
/// group- or world-write bit; the file is then opened for reading through
/// `/proc/self/fd/<pin>` and the opened descriptor must match the
/// pin's device/inode and pass the same checks again, so a swap
/// between pinning and opening cannot redirect the read. On other
/// targets the pin is a non-blocking read-only open (the regular-file
/// check still precedes any read). `follow` allows the one root-owned
/// symlink case (`/etc/localtime`); otherwise a symlink is refused.
fn pin_read(
    path: &str,
    max: u64,
    follow: bool,
    root_only: bool,
    nagios_uid: Option<u32>,
    allow_group_write: bool,
) -> Option<Zeroizing<Vec<u8>>> {
    use rustix::fs::{fstat, openat, Mode, OFlags, CWD};
    #[cfg(target_os = "linux")]
    use std::os::fd::AsRawFd;
    let ok = |st: &rustix::fs::Stat| {
        rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::RegularFile
            && st.st_size >= 0
            && (st.st_size as u64) <= max
            && if allow_group_write {
                st.st_mode & 0o002 == 0
            } else {
                st.st_mode & 0o022 == 0
            }
            && if root_only {
                st.st_uid == 0
            } else {
                st.st_uid == 0 || st.st_uid == euid() || Some(st.st_uid) == nagios_uid
            }
    };
    #[cfg(target_os = "linux")]
    let pin_flags = {
        let mut fl = OFlags::PATH | OFlags::CLOEXEC;
        if !follow {
            fl |= OFlags::NOFOLLOW;
        }
        fl
    };
    #[cfg(not(target_os = "linux"))]
    let pin_flags = {
        let mut fl = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
        if !follow {
            fl |= OFlags::NOFOLLOW;
        }
        fl
    };
    let pin = openat(CWD, path, pin_flags, Mode::empty()).ok()?;
    let pst = fstat(&pin).ok()?;
    if !ok(&pst) {
        return None;
    }
    #[cfg(target_os = "linux")]
    let file = {
        let proc = format!("/proc/self/fd/{}", pin.as_raw_fd());
        let f = openat(
            CWD,
            proc.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let fst = fstat(&f).ok()?;
        if !same_identity(&pst, &fst) || !ok(&fst) {
            return None;
        }
        std::fs::File::from(f)
    };
    #[cfg(not(target_os = "linux"))]
    let file = std::fs::File::from(pin);
    let f = file;
    let mut buf = Zeroizing::new(Vec::with_capacity((pst.st_size as usize).min(4096)));
    f.take(max + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max {
        return None;
    }
    Some(buf)
}

/// Read a whole regular file with a size bound: final component not a
/// symlink (`O_NOFOLLOW`), owned by root, the Nagios user or ourselves,
/// and not writable by group or others (`cgi.cfg` itself uses the stricter
/// `safefs::read_trusted_config`). The target is pinned and verified
/// before any read (see [`pin_read`]), so a FIFO/device/socket/directory
/// swapped in at the path is refused without ever being opened for
/// reading and without blocking.
fn read_bounded(path: &str, max: u64, nagios_uid: Option<u32>) -> Option<Zeroizing<Vec<u8>>> {
    pin_read(path, max, false, false, nagios_uid, false)
}

fn read_text(path: &str, max: u64, nagios_uid: Option<u32>) -> Option<String> {
    let b = read_bounded(path, max, nagios_uid)?;
    String::from_utf8(b.to_vec()).ok()
}

/// Files that EPEL ships group-writable: `status.dat` (0664 nagios:nagios,
/// the Nagios group writes it; the cmd helper only uses it to resolve
/// comment/downtime IDs for deletion authorization) and EL7's
/// `nagios.cfg` (0664 root:root; only the path names are read from it).
/// The owner and type are still checked and it must never be
/// world-writable. The trust decision for cgi.cfg does not use this rule.
fn read_text_spool(path: &str, max: u64, nagios_uid: Option<u32>) -> Option<String> {
    let b = pin_read(path, max, false, false, nagios_uid, true)?;
    String::from_utf8(b.to_vec()).ok()
}

/// uid/gid of a Nagios user/group name (or a numeric id) from
/// `/etc/passwd` / `/etc/group`.
fn lookup_id(file: &str, name: &str) -> Option<u32> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit()) {
        return name.parse().ok();
    }
    let text = read_text(file, 1024 * 1024, None)?;
    for line in text.lines() {
        let mut it = line.split(':');
        if let (Some(n), Some(id)) = (it.next(), it.nth(1)) {
            if n == name {
                return id.parse().ok();
            }
        }
    }
    None
}

fn passwd_gid(uid: u32) -> Option<u32> {
    let text = read_text("/etc/passwd", 1024 * 1024, None)?;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 4 && f[2].parse::<u32>().ok() == Some(uid) {
            return f[3].parse().ok();
        }
    }
    None
}

/// The local zone from `/etc/localtime`. The cmd seccomp refuses
/// `readlinkat`, so the (root-owned) symlink in the root-owned `/etc`
/// is followed by the pin itself (O_PATH without NOFOLLOW on Linux):
/// the pinned inode must be a bounded root-owned regular file, and
/// the bytes are read only from the verified descriptor (see
/// [`pin_read`]) — a non-regular target is refused without ever
/// being opened for reading or blocking.
fn load_tz() -> Option<cmd::Tz> {
    let buf = pin_read("/etc/localtime", MAX_TZ, true, true, None, false)?;
    cmd::parse_tzif(&buf)
}

fn sanitize(s: &str) -> String {
    crate::parse::sanitize(s)
}

/// The audit target summary (never the comment text).
fn target_summary(r: &CmdRequest, sp: &cmd::Spec) -> String {
    match sp.scope {
        Scope::Host => sanitize(r.host.as_deref().unwrap_or("")),
        Scope::Service => format!(
            "{}/{}",
            sanitize(r.host.as_deref().unwrap_or("")),
            sanitize(r.service.as_deref().unwrap_or(""))
        ),
        Scope::HostGroup => sanitize(r.hostgroup.as_deref().unwrap_or("")),
        Scope::ServiceGroup => sanitize(r.servicegroup.as_deref().unwrap_or("")),
        Scope::DelComment => format!("com_id={}", r.com_id.unwrap_or(0)),
        Scope::DelDowntime => format!("down_id={}", r.down_id.unwrap_or(0)),
        Scope::System => "-".to_string(),
    }
}

/// Whether a `stat` result is the FIFO we expect: FIFO type, the Nagios
/// uid/gid, no special bits, not world-writable, group-writable (the
/// helper reaches it through the nagios group).
fn fifo_mode_ok(st: &rustix::fs::Stat, uid: u32, gid: u32) -> bool {
    rustix::fs::FileType::from_raw_mode(st.st_mode) == rustix::fs::FileType::Fifo
        && st.st_uid == uid
        && st.st_gid == gid
        && st.st_mode & 0o7000 == 0
        && st.st_mode & 0o002 == 0
        && st.st_mode & 0o020 != 0
}

/// Device/inode equality of two stat results (the identity a path name
/// pointed at when it was inspected).
fn same_identity(a: &rustix::fs::Stat, b: &rustix::fs::Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// Phase 3-5-R1 (R1-NB01), Phase 4-6-R1 (G25): a directory of the FIFO's
/// path must be on local disk or tmpfs (Linux), have no POSIX access ACL
/// (which could grant write/execute beyond the mode's group bits), be
/// owned as before, and if group-writable be writable only by the Nagios
/// group (EL7 ships `/var/spool/nagios/cmd` 2775 nagios:nagios; a
/// group-writable directory of another group is refused).
#[cfg(target_os = "linux")]
fn dir_runtime_ok(fd: &std::os::fd::OwnedFd) -> bool {
    let Ok(fs) = rustix::fs::fstatfs(fd) else {
        return false;
    };
    if !matches!(
        crate::safefs::fs_class_of_magic(fs.f_type as u64),
        crate::safefs::FsClass::Disk | crate::safefs::FsClass::Tmpfs
    ) {
        return false;
    }
    let mut buf = [0u8; 256];
    matches!(
        rustix::fs::fgetxattr(fd, "system.posix_acl_access", &mut buf),
        Err(rustix::io::Errno::NODATA) | Err(rustix::io::Errno::NOTSUP)
    )
}

#[cfg(not(target_os = "linux"))]
fn dir_runtime_ok(_fd: &std::os::fd::OwnedFd) -> bool {
    true
}

/// Walk to the parent directory of `command_file` descriptor by
/// descriptor (every component opened `O_NOFOLLOW` relative to the
/// previous directory descriptor, so a symlink or a swapped-in
/// component is refused instead of followed). Intermediate directories
/// must be root- or Nagios-owned and not world-writable; the final
/// parent must be Nagios-owned. A group-writable parent is accepted only
/// when its group is the Nagios group; ACLs and non-local filesystems are
/// refused (`dir_runtime_ok`). Returns the parent descriptor and the final
/// component name.
fn open_parent(
    command_file: &str,
    nagios_uid: u32,
    nagios_gid: u32,
) -> Result<(std::os::fd::OwnedFd, String), &'static str> {
    use rustix::fs::{openat, Mode, OFlags, CWD};
    use std::path::Component;
    let path = std::path::Path::new(command_file);
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('/'))
        .ok_or("fifo_refused")?
        .to_string();
    let parent = path.parent().ok_or("fifo_refused")?;
    if !parent.is_absolute() {
        return Err("fifo_refused");
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = openat(CWD, "/", flags, Mode::empty()).map_err(|_| "fifo_refused")?;
    if !dir_runtime_ok(&dir) {
        return Err("fifo_refused");
    }
    let comps: Vec<Component> = parent.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::RootDir => continue,
            Component::Normal(os) => {
                let next = openat(&dir, *os, flags, Mode::empty()).map_err(|e| {
                    if e == rustix::io::Errno::NOENT {
                        "fifo_missing"
                    } else {
                        "fifo_refused"
                    }
                })?;
                let st = rustix::fs::fstat(&next).map_err(|_| "fifo_refused")?;
                let last = idx + 1 == comps.len();
                let group_write_ok = st.st_mode & 0o020 == 0 || st.st_gid == nagios_gid;
                let ok = rustix::fs::FileType::from_raw_mode(st.st_mode)
                    == rustix::fs::FileType::Directory
                    && st.st_mode & 0o002 == 0
                    && group_write_ok
                    && dir_runtime_ok(&next)
                    && if last {
                        st.st_uid == nagios_uid
                    } else {
                        st.st_uid == 0 || st.st_uid == nagios_uid
                    };
                if !ok {
                    return Err("fifo_refused");
                }
                dir = next;
            }
            _ => return Err("fifo_refused"),
        }
    }
    Ok((dir, name))
}

/// Open the FIFO named `name` in `dir` after verifying it twice: the
/// no-follow stat of the name and `fstat` of the opened descriptor must
/// agree on device/inode, and the descriptor must pass the same
/// type/owner/mode checks. A swap between the stat and the open is
/// caught by the identity comparison; a swap after the open cannot
/// redirect this descriptor. The returned file is the only handle the
/// write path uses (the path is never reopened).
fn open_fifo_verified(
    dir: &std::os::fd::OwnedFd,
    name: &str,
    uid: u32,
    gid: u32,
) -> Result<std::fs::File, &'static str> {
    use rustix::fs::{openat, AtFlags, Mode, OFlags};
    let before = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|e| {
        if e == rustix::io::Errno::NOENT {
            "fifo_missing"
        } else {
            "fifo_refused"
        }
    })?;
    if !fifo_mode_ok(&before, uid, gid) {
        return Err("fifo_refused");
    }
    let fd = openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::NXIO {
            "fifo_no_reader"
        } else {
            "fifo_refused"
        }
    })?;
    let after = rustix::fs::fstat(&fd).map_err(|_| "fifo_refused")?;
    if !same_identity(&before, &after) || !fifo_mode_ok(&after, uid, gid) {
        return Err("fifo_refused");
    }
    Ok(std::fs::File::from(fd))
}

/// Write the built lines to the verified FIFO descriptor. Returns the
/// fixed result code word. A line whose wire size (with the trailing
/// newline) exceeds PIPE_BUF is refused before writing (never a
/// partial multi-writer interleave reported as success).
fn fifo_write(
    command_file: &str,
    nagios_uid: u32,
    nagios_gid: u32,
    lines: &[String],
) -> &'static str {
    let (dir, name) = match open_parent(command_file, nagios_uid, nagios_gid) {
        Ok(v) => v,
        Err(c) => return c,
    };
    let mut f = match open_fifo_verified(&dir, &name, nagios_uid, nagios_gid) {
        Ok(f) => f,
        Err(c) => return c,
    };
    let start = Instant::now();
    let mut written_any = false;
    for line in lines {
        if line.len() + 1 > 4096 {
            // PIPE_BUF atomicity bound (build_lines keeps lines <=
            // 4095; this is a defensive second check)
            return if written_any {
                "sent_unknown"
            } else {
                "internal"
            };
        }
        // the trailing newline belongs to the same write effort
        let mut owned: Vec<u8> = Vec::with_capacity(line.len() + 1);
        owned.extend_from_slice(line.as_bytes());
        owned.push(b'\n');
        let data: &[u8] = &owned;
        let mut off = 0usize;
        while off < data.len() {
            match f.write(&data[off..]) {
                Ok(0) => {
                    return if written_any || off > 0 {
                        "sent_unknown"
                    } else {
                        "fifo_timeout"
                    }
                }
                Ok(n) => {
                    off += n;
                    written_any = true;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if start.elapsed() >= FIFO_WAIT {
                        return if written_any {
                            "sent_unknown"
                        } else {
                            "fifo_timeout"
                        };
                    }
                    match poll_out(&f, Duration::from_millis(200)) {
                        true => {}
                        false => {
                            return if written_any {
                                "sent_unknown"
                            } else {
                                "fifo_timeout"
                            }
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return if written_any || off > 0 {
                        "sent_unknown"
                    } else {
                        "fifo_refused"
                    }
                }
            }
        }
    }
    "ok"
}

#[cfg(target_os = "linux")]
fn poll_out(f: &std::fs::File, timeout: Duration) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    let mut pfd = [PollFd::new(f, PollFlags::OUT)];
    let ts = Timespec {
        tv_sec: timeout.as_secs() as i64,
        tv_nsec: timeout.subsec_nanos() as i64,
    };
    loop {
        match poll(&mut pfd, Some(&ts)) {
            Ok(n) => return n > 0 && pfd[0].revents().contains(PollFlags::OUT),
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return false,
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn poll_out(_f: &std::fs::File, _timeout: Duration) -> bool {
    false
}

struct Cfg {
    cfg: crate::web::config::Config,
    peer_uid: u32,
}

fn audit(log: &Log, corr: &str, user: &str, typ: u16, target: &str, result: &str) {
    log(&format!(
        "nagiwrap-cmd: audit corr={} user={} typ={} target={} result={}",
        sanitize(corr),
        sanitize(user),
        typ,
        sanitize(target),
        result
    ));
}

/// One request: returns the IPC (code, arg).
fn process(cfg: &Cfg, req: &cmd::IpcRequest, log: &Log) -> (String, String) {
    let wcfg = &cfg.cfg;
    let pairs = match cmd::parse_pairs(req.pairs.as_bytes(), false) {
        Ok(p) => p,
        Err(_) => {
            audit(log, &req.corr, &req.user, req.typ, "-", "bad_request");
            return ("bad_request".into(), String::new());
        }
    };
    let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    // the envelope and the payload must agree about the operation + mode
    match get("cmd_typ") {
        Some(t) if t.parse::<u16>().ok() == Some(req.typ) => {}
        _ => {
            audit(log, &req.corr, &req.user, req.typ, "-", "bad_request");
            return ("bad_request".into(), String::new());
        }
    }
    let mod_ok = if req.commit {
        get("cmd_mod") == Some("2")
    } else {
        matches!(get("cmd_mod"), None | Some("1"))
    };
    if !mod_ok {
        audit(log, &req.corr, &req.user, req.typ, "-", "bad_request");
        return ("bad_request".into(), String::new());
    }
    let Some(sp) = cmd::spec_of(req.typ) else {
        audit(log, &req.corr, &req.user, req.typ, "-", "unsupported");
        return ("unsupported".into(), String::new());
    };
    let r = match cmd::request_from_pairs(&pairs, req.commit) {
        Ok(r) => r,
        Err(e) => {
            let code = if e == "unsupported_typ" {
                "unsupported"
            } else {
                "bad_request"
            };
            audit(log, &req.corr, &req.user, req.typ, "-", code);
            return (code.into(), String::new());
        }
    };
    let target = target_summary(&r, sp);
    // fresh configuration reads (authorization is decided here, now)
    // EL7 ships /etc/nagios/nagios.cfg 0664 root:root (only path names are read)
    let Some(main_text) = read_text_spool(&wcfg.nagios_main_cfg, MAX_MAIN_CFG, None) else {
        audit(log, &req.corr, &req.user, req.typ, &target, "config_main");
        return ("config_unavailable".into(), String::new());
    };
    let main = cmd::parse_main_cfg(&main_text);
    let Some(nagios_uid) = main
        .nagios_user
        .as_deref()
        .and_then(|n| lookup_id("/etc/passwd", n))
    else {
        audit(log, &req.corr, &req.user, req.typ, &target, "config_uid");
        return ("config_unavailable".into(), String::new());
    };
    let nagios_gid = main
        .nagios_group
        .as_deref()
        .and_then(|n| lookup_id("/etc/group", n))
        .or_else(|| passwd_gid(nagios_uid))
        .unwrap_or(u32::MAX);
    // Phase 4-6-R1 (P46-B01): the runtime authorization configuration is
    // read under the trust rule checked on the opened descriptor (root-owned,
    // not group/other-writable, one link, no access ACL, trusted parent path,
    // no symlink, stable read), not only world-write.
    let test_mode = wcfg.test.is_some();
    let Some(cgi_file) =
        crate::safefs::read_trusted_config(&wcfg.nagios_cgi_cfg, MAX_CGI_CFG, test_mode).ok()
    else {
        audit(
            log,
            &req.corr,
            &req.user,
            req.typ,
            &target,
            "config_untrusted",
        );
        return ("config_untrusted".into(), String::new());
    };
    let cgi_stamp = cgi_file.stamp;
    let Some(cgi_text) = String::from_utf8(cgi_file.bytes).ok() else {
        audit(
            log,
            &req.corr,
            &req.user,
            req.typ,
            &target,
            "config_untrusted",
        );
        return ("config_untrusted".into(), String::new());
    };
    let cgi = cmd::parse_cgi_cfg(&cgi_text);
    if !cgi.use_authentication {
        audit(log, &req.corr, &req.user, req.typ, &target, "auth_disabled");
        return ("auth_disabled".into(), String::new());
    }
    let Some(oc_path) = &main.object_cache_file else {
        audit(log, &req.corr, &req.user, req.typ, &target, "config_ocpath");
        return ("config_unavailable".into(), String::new());
    };
    let Some(oc_text) = read_text(oc_path, MAX_OBJECTS, Some(nagios_uid)) else {
        audit(log, &req.corr, &req.user, req.typ, &target, "config_oc");
        return ("config_unavailable".into(), String::new());
    };
    let objects = cmd::parse_objects(&oc_text);
    let auth = cmd::auth_info(&req.user, &cgi, &objects);
    if auth.read_only {
        audit(log, &req.corr, &req.user, req.typ, &target, "readonly");
        return ("readonly".into(), String::new());
    }
    // resolve the effective target for id-based deletions
    let (eff_host, eff_svc): (Option<String>, Option<String>) = match sp.scope {
        Scope::DelComment => {
            let need_status = main.status_file.clone();
            let Some(st_path) = need_status else {
                audit(
                    log,
                    &req.corr,
                    &req.user,
                    req.typ,
                    &target,
                    "config_statuspath",
                );
                return ("config_unavailable".into(), String::new());
            };
            let Some(st_text) = read_text_spool(&st_path, MAX_STATUS, Some(nagios_uid)) else {
                audit(log, &req.corr, &req.user, req.typ, &target, "config_status");
                return ("config_unavailable".into(), String::new());
            };
            let ids = cmd::parse_status_ids(&st_text);
            if sp.typ == 2 {
                match ids.host_comments.get(&r.com_id.unwrap_or(0)) {
                    Some(h) => (Some(h.clone()), None),
                    None => {
                        audit(
                            log,
                            &req.corr,
                            &req.user,
                            req.typ,
                            &target,
                            "unknown_target",
                        );
                        return ("unknown_target".into(), String::new());
                    }
                }
            } else {
                match ids.svc_comments.get(&r.com_id.unwrap_or(0)) {
                    Some((h, s)) => (Some(h.clone()), Some(s.clone())),
                    None => {
                        audit(
                            log,
                            &req.corr,
                            &req.user,
                            req.typ,
                            &target,
                            "unknown_target",
                        );
                        return ("unknown_target".into(), String::new());
                    }
                }
            }
        }
        Scope::DelDowntime => {
            let Some(st_path) = &main.status_file else {
                audit(
                    log,
                    &req.corr,
                    &req.user,
                    req.typ,
                    &target,
                    "config_statuspath",
                );
                return ("config_unavailable".into(), String::new());
            };
            let Some(st_text) = read_text_spool(st_path, MAX_STATUS, Some(nagios_uid)) else {
                audit(log, &req.corr, &req.user, req.typ, &target, "config_status");
                return ("config_unavailable".into(), String::new());
            };
            let ids = cmd::parse_status_ids(&st_text);
            if sp.typ == 78 {
                match ids.host_downtimes.get(&r.down_id.unwrap_or(0)) {
                    Some(h) => (Some(h.clone()), None),
                    None => {
                        audit(
                            log,
                            &req.corr,
                            &req.user,
                            req.typ,
                            &target,
                            "unknown_target",
                        );
                        return ("unknown_target".into(), String::new());
                    }
                }
            } else {
                match ids.svc_downtimes.get(&r.down_id.unwrap_or(0)) {
                    Some((h, s)) => (Some(h.clone()), Some(s.clone())),
                    None => {
                        audit(
                            log,
                            &req.corr,
                            &req.user,
                            req.typ,
                            &target,
                            "unknown_target",
                        );
                        return ("unknown_target".into(), String::new());
                    }
                }
            }
        }
        _ => (r.host.clone(), r.service.clone()),
    };
    let mut eff = r.clone();
    if eff_host.is_some() {
        eff.host = eff_host.clone();
    }
    if eff_svc.is_some() {
        eff.service = eff_svc.clone();
    }
    match cmd::target_exists(&eff, sp, &objects) {
        Ok(true) => {}
        Ok(false) => {
            audit(
                log,
                &req.corr,
                &req.user,
                req.typ,
                &target,
                "unknown_target",
            );
            return ("unknown_target".into(), String::new());
        }
        Err(_) => {
            audit(
                log,
                &req.corr,
                &req.user,
                req.typ,
                &target,
                "conflicting_definition",
            );
            return ("conflicting_definition".into(), String::new());
        }
    }
    let authorized = match sp.scope {
        Scope::Host => cmd::host_commands(
            eff.host.as_deref().unwrap_or(""),
            &req.user,
            &auth,
            &objects,
        ),
        Scope::Service => cmd::service_commands(
            eff.host.as_deref().unwrap_or(""),
            eff.service.as_deref().unwrap_or(""),
            &req.user,
            &auth,
            &objects,
        ),
        Scope::System => Ok(auth.system_commands),
        Scope::HostGroup => cmd::hostgroup_commands(
            r.hostgroup.as_deref().unwrap_or(""),
            &req.user,
            &auth,
            &objects,
        ),
        Scope::ServiceGroup => cmd::servicegroup_commands(
            r.servicegroup.as_deref().unwrap_or(""),
            &req.user,
            &auth,
            &objects,
        ),
        Scope::DelComment | Scope::DelDowntime => {
            if eff.service.is_some() || sp.typ == 4 || sp.typ == 79 {
                cmd::service_commands(
                    eff.host.as_deref().unwrap_or(""),
                    eff.service.as_deref().unwrap_or(""),
                    &req.user,
                    &auth,
                    &objects,
                )
            } else {
                cmd::host_commands(
                    eff.host.as_deref().unwrap_or(""),
                    &req.user,
                    &auth,
                    &objects,
                )
            }
        }
    };
    match authorized {
        Ok(true) => {}
        Ok(false) => {
            audit(log, &req.corr, &req.user, req.typ, &target, "denied");
            return ("denied".into(), String::new());
        }
        Err(_) => {
            audit(
                log,
                &req.corr,
                &req.user,
                req.typ,
                &target,
                "conflicting_definition",
            );
            return ("conflicting_definition".into(), String::new());
        }
    }
    // comment policy (CMT_ from cgi.cfg over the upstream default)
    let cmt_opt = cgi.cmt.get(sp.ext).copied().unwrap_or(sp.cmt_default);
    let data = r.com_data.as_deref().unwrap_or("");
    let author_in = r.com_author.as_deref().unwrap_or("");
    let locked_author = if cgi.lock_author_names {
        match cmd::unique_contact_alias(&req.user, &objects) {
            Some(a) if !a.is_empty() => a,
            _ => req.user.clone(),
        }
    } else {
        req.user.clone()
    };
    if req.commit {
        if cmt_opt == 0 && !data.is_empty() {
            audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
            return ("bad_request".into(), String::new());
        }
        if cmt_opt == 2 && data.is_empty() {
            audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
            return ("bad_request".into(), String::new());
        }
        if !data.is_empty() && !cgi.lock_author_names && author_in.is_empty() {
            audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
            return ("bad_request".into(), String::new());
        }
    }
    // times
    let Some(tz) = load_tz() else {
        audit(log, &req.corr, &req.user, req.typ, &target, "config_tz");
        return ("config_unavailable".into(), String::new());
    };
    let now = now_epoch();
    let conv =
        |s: &str| -> Option<i64> { cmd::parse_datetime_wall(s).and_then(|w| tz.wall_to_epoch(w)) };
    let start_wall = r.start_time.as_deref().unwrap_or("");
    let end_wall = r.end_time.as_deref().unwrap_or("");
    let start_ep = if start_wall.is_empty() {
        now
    } else {
        match conv(start_wall) {
            Some(v) => v,
            None => {
                audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
                return ("bad_request".into(), String::new());
            }
        }
    };
    let end_ep = if end_wall.is_empty() {
        start_ep + 7200
    } else {
        match conv(end_wall) {
            Some(v) => v,
            None => {
                audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
                return ("bad_request".into(), String::new());
            }
        }
    };
    if matches!(sp.typ, 55 | 56 | 84 | 85 | 86 | 121 | 122) && end_ep < start_ep {
        audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
        return ("bad_request".into(), String::new());
    }
    if !req.commit {
        let enc = crate::cgi::encode_value;
        let arg = format!(
            "cmt={}&lock={}&author={}&start={}&end={}",
            cmt_opt,
            if cgi.lock_author_names { 1 } else { 0 },
            enc(locked_author.as_bytes()),
            enc(cmd::format_wall(tz.epoch_to_wall(now).unwrap_or(now)).as_bytes()),
            enc(cmd::format_wall(tz.epoch_to_wall(now + 7200).unwrap_or(now + 7200)).as_bytes())
        );
        audit(log, &req.corr, &req.user, req.typ, &target, "check_ok");
        return ("ok".into(), arg);
    }
    if !main.check_external_commands {
        audit(
            log,
            &req.corr,
            &req.user,
            req.typ,
            &target,
            "external_disabled",
        );
        return ("external_disabled".into(), String::new());
    }
    let comment: Option<(String, String)> = if data.is_empty() {
        None
    } else {
        let a = if cgi.lock_author_names {
            locked_author.clone()
        } else {
            author_in.to_string()
        };
        Some((a, data.to_string()))
    };
    let lines = match cmd::build_lines(
        &r,
        sp,
        now,
        start_ep,
        end_ep,
        comment.as_ref().map(|(a, d)| (a.as_str(), d.as_str())),
    ) {
        Ok(l) => l,
        Err(_) => {
            audit(log, &req.corr, &req.user, req.typ, &target, "bad_request");
            return ("bad_request".into(), String::new());
        }
    };
    let Some(command_file) = &main.command_file else {
        audit(
            log,
            &req.corr,
            &req.user,
            req.typ,
            &target,
            "config_cmdfile",
        );
        return ("config_unavailable".into(), String::new());
    };
    // P46-B01: the authorization decision and the write must rest on the
    // same trusted cgi.cfg. Check the trust rule and identity again right
    // before the FIFO write; a change refuses the command (fail closed).
    match crate::safefs::read_trusted_config(&wcfg.nagios_cgi_cfg, MAX_CGI_CFG, test_mode) {
        Ok(after) if after.stamp == cgi_stamp => {}
        Ok(_) => {
            audit(
                log,
                &req.corr,
                &req.user,
                req.typ,
                &target,
                "config_changed",
            );
            return ("config_untrusted".into(), String::new());
        }
        Err(_) => {
            audit(
                log,
                &req.corr,
                &req.user,
                req.typ,
                &target,
                "config_untrusted",
            );
            return ("config_untrusted".into(), String::new());
        }
    }
    let code = fifo_write(command_file, nagios_uid, nagios_gid, &lines);
    audit(log, &req.corr, &req.user, req.typ, &target, code);
    (code.to_string(), String::new())
}

#[cfg(target_os = "linux")]
fn peer_ok(c: &UnixStream, expected: u32) -> bool {
    matches!(
        rustix::net::sockopt::socket_peercred(c),
        Ok(cred) if cred.uid.as_raw() == expected
    )
}

#[cfg(not(target_os = "linux"))]
fn peer_ok(_c: &UnixStream, _expected: u32) -> bool {
    true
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

#[cfg(target_os = "linux")]
fn read_status(fd: &std::os::fd::OwnedFd) -> Option<String> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match rustix::io::pread(fd, &mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return None,
        }
    }
    String::from_utf8(buf[..n].to_vec()).ok()
}

#[cfg(target_os = "linux")]
fn self_check(status_fd: &std::os::fd::OwnedFd, production: bool) -> Result<(), &'static str> {
    let text = read_status(status_fd).ok_or("process_status_unreadable")?;
    let st = crate::web::isolation::parse_status(&text).ok_or("process_status_unreadable")?;
    if euid() == 0 {
        return Err("running_as_root");
    }
    if st.cap_eff != 0 || st.cap_prm != 0 || (production && st.cap_bnd != 0) {
        return Err("capabilities_present");
    }
    if !st.no_new_privs {
        return Err("no_new_privileges_missing");
    }
    if crate::sandbox::parse_seccomp(&text) != Some(2) {
        return Err("seccomp_not_in_effect");
    }
    if !crate::sandbox::sockets_refused().iter().all(|(_, r)| *r) {
        return Err("sockets_allowed");
    }
    if !crate::host::process_creation_refused() {
        return Err("children_not_refused");
    }
    // a read/write open must be refused by the cmd filter
    let rdwr = rustix::fs::openat(
        rustix::fs::CWD,
        "/proc/self/status",
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    );
    if !matches!(rdwr, Err(rustix::io::Errno::PERM)) {
        return Err("write_open_allowed");
    }
    Ok(())
}

fn config_arg(args: &[String]) -> Result<String, ()> {
    match args {
        [] => Ok(crate::web::config::DEFAULT_PATH.to_string()),
        [k, v] if k == "--config" => Ok(v.clone()),
        _ => Err(()),
    }
}

/// Take the activated listener (fd from systemd) or bind `cmd_ipc`.
#[cfg(target_os = "linux")]
fn listener(cfg: &crate::web::config::Config) -> Result<UnixListener, &'static str> {
    let mut fds = listenfd::ListenFd::from_env();
    if let Ok(Some(l)) = fds.take_unix_listener(0) {
        return Ok(l);
    }
    // manual/test bind: the path must be absent or a stale socket owned
    // by us; the socket is then made 0660
    let path = std::path::Path::new(&cfg.cmd_ipc);
    if let Ok(md) = std::fs::symlink_metadata(path) {
        use std::os::unix::fs::MetadataExt;
        if !md.file_type().is_socket() || md.uid() != euid() {
            return Err("cmd_socket_path_refused");
        }
        std::fs::remove_file(path).map_err(|_| "cmd_socket_bind_failed")?;
    }
    let l = UnixListener::bind(path).map_err(|_| "cmd_socket_bind_failed")?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|_| "cmd_socket_mode_failed")?;
    Ok(l)
}

#[cfg(not(target_os = "linux"))]
fn listener(cfg: &crate::web::config::Config) -> Result<UnixListener, &'static str> {
    UnixListener::bind(&cfg.cmd_ipc).map_err(|_| "cmd_socket_bind_failed")
}

/// `nagiwrap __cmd --config FILE`. Exit 1 cannot start, 2 refused.
pub fn cmd_main(args: &[String]) -> i32 {
    let log: Log = Arc::new(|l: &str| {
        let _ = writeln!(std::io::stderr().lock(), "{}", l);
    });
    let fail = |code: i32, why: &str| -> i32 {
        log(&format!("nagiwrap-cmd: event=start_failed reason={}", why));
        code
    };
    if euid() == 0 {
        return fail(EXIT_REFUSED, "running_as_root");
    }
    let Ok(path) = config_arg(args) else {
        return fail(EXIT_START, "usage");
    };
    let wcfg = match crate::web::config::load(&path) {
        Ok(c) => c,
        Err(_) => return fail(EXIT_START, "config"),
    };
    let test = wcfg.test.is_some();
    let peer_uid = if test {
        euid()
    } else {
        match wcfg.web_uid {
            Some(u) if u != 0 => u,
            _ => return fail(EXIT_REFUSED, "cmd_peer_uid_missing"),
        }
    };
    if not_dumpable().is_err() {
        return fail(EXIT_REFUSED, "not_dumpable_failed");
    }
    let listener = match listener(&wcfg) {
        Ok(l) => l,
        Err(e) => return fail(EXIT_START, e),
    };
    #[cfg(target_os = "linux")]
    let status_fd = match rustix::fs::openat(
        rustix::fs::CWD,
        "/proc/self/status",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => Some(fd),
        Err(_) => return fail(EXIT_REFUSED, "process_status_unreadable"),
    };
    #[cfg(target_os = "linux")]
    {
        let fd = status_fd.as_ref().unwrap();
        match read_status(fd).and_then(|t| crate::sandbox::parse_threads(&t)) {
            Some(1) => {}
            _ => return fail(EXIT_REFUSED, "threads_before_sandbox"),
        }
        if let Err(why) = crate::sandbox::apply(crate::sandbox::Role::Cmd) {
            return fail(EXIT_REFUSED, why);
        }
        if let Err(why) = self_check(fd, !test) {
            return fail(EXIT_REFUSED, why);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !test {
            return fail(EXIT_REFUSED, "sandbox_unsupported_platform");
        }
        log("nagiwrap-cmd: event=sandbox_skipped reason=test_mode_on_non_linux");
    }
    #[cfg(target_os = "linux")]
    let _ = status_fd;
    let cfg = Cfg {
        cfg: wcfg,
        peer_uid,
    };
    log("nagiwrap-cmd: event=started");
    serve(&listener, &cfg, &log);
    EXIT_START
}

/// Most connections the helper holds at once (the web holds two: one in
/// use, one spare).
const MAX_CONNS: usize = 4;

/// Phase 4-2-EL7-R1 (NB01): the longest an answer may take to be written
/// (a client that does not read its answers is dropped).
const ANSWER_WRITE_WALL: std::time::Duration = std::time::Duration::from_secs(1);

/// One held connection and its unparsed input.
struct Conn {
    s: UnixStream,
    lb: crate::cgi::Lines,
}

/// Phase 4-2-EL7 (found on CentOS 7, common code): serve every held
/// connection from the one thread. The web connects twice (a spare for a
/// check after a transport failure) and sends on the connection it chose;
/// a helper serving one connection until it closed left a request on the
/// other unread until the first closed — a check timed out, and a commit
/// could reach the FIFO long after the web had answered "not known"
/// (design `19` §10). Requests are still handled one at a time, in the
/// order the poll reports them (the web also serializes them).
fn serve(listener: &UnixListener, cfg: &Cfg, log: &Log) {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut conns: Vec<Conn> = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let ready: Vec<bool> = {
            let mut fds = Vec::with_capacity(conns.len() + 1);
            fds.push(PollFd::new(listener, PollFlags::IN));
            for c in &conns {
                fds.push(PollFd::new(&c.s, PollFlags::IN));
            }
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
            fds.iter().map(|f| !f.revents().is_empty()).collect()
        };
        // the held connections first (requests already sent), then a new one
        let mut gone = Vec::new();
        for (i, c) in conns.iter_mut().enumerate() {
            if !ready[i + 1] {
                continue;
            }
            match c.s.read(&mut buf) {
                Ok(0) => {
                    gone.push(i);
                    continue;
                }
                Ok(n) => c.lb.push(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    gone.push(i);
                    continue;
                }
            }
            if !answer_lines(c, cfg, log) {
                gone.push(i);
            }
        }
        for i in gone.into_iter().rev() {
            conns.remove(i);
        }
        if ready[0] {
            match listener.accept() {
                Ok((c, _)) if !peer_ok(&c, cfg.peer_uid) => {
                    log("nagiwrap-cmd: event=peer_refused");
                }
                Ok(_) if conns.len() >= MAX_CONNS => {
                    log("nagiwrap-cmd: event=connection_refused reason=too_many");
                }
                // R1 (NB01): an answer that cannot be written within the
                // bound drops that connection (the web then reports the
                // result as not known) instead of stopping every other one
                Ok((c, _)) if c.set_write_timeout(Some(ANSWER_WRITE_WALL)).is_err() => {}
                Ok((c, _)) => conns.push(Conn {
                    s: c,
                    lb: crate::cgi::Lines::with_max(cmd::MAX_IPC_LINE),
                }),
                Err(_) => {}
            }
        }
    }
}

/// Answer every complete request line of a connection; `false`: the
/// connection is to be closed (a malformed line, or the answer could not
/// be written).
fn answer_lines(c: &mut Conn, cfg: &Cfg, log: &Log) -> bool {
    loop {
        match c.lb.take() {
            Some(Ok(line)) => {
                let Some(req) = cmd::parse_ipc_request(&line) else {
                    return false;
                };
                let (code, arg) = process(cfg, &req, log);
                let resp = cmd::encode_ipc_response(req.id, &code, &arg);
                if c.s.write_all(resp.as_bytes()).is_err() {
                    return false;
                }
            }
            Some(Err(_)) => return false,
            None => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phase 4-2-EL7 (design `19` §10): a request on the connection made
    /// second is answered while the first stays open (the web holds two
    /// and may use either); before, it waited until the first closed.
    #[test]
    fn every_held_connection_is_served() {
        use std::io::{BufRead, BufReader};
        let dir = tmpdir("serve");
        let path = format!("{dir}/cmd.sock");
        let l = UnixListener::bind(&path).unwrap();
        let cfg = Cfg {
            cfg: crate::web::config::parse("server_names = nagios.example.test\n", false).unwrap(),
            peer_uid: rustix::process::getuid().as_raw(),
        };
        let log: Log = Arc::new(|_: &str| {});
        std::thread::spawn(move || serve(&l, &cfg, &log));
        let a = UnixStream::connect(&path).unwrap();
        let mut b = UnixStream::connect(&path).unwrap();
        for s in [&a, &b] {
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        }
        // a request the helper refuses without reading any file: the
        // envelope's type disagrees with the payload's
        let req = cmd::encode_ipc_request(7, false, "c1", "u", 1, "cmd_typ=2&host=h");
        b.write_all(req.as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(&b).read_line(&mut line).unwrap();
        assert!(
            line.contains("bad_request"),
            "second connection answered: {line:?}"
        );
        let mut a2 = a.try_clone().unwrap();
        let req = cmd::encode_ipc_request(8, false, "c2", "u", 1, "cmd_typ=2&host=h");
        a2.write_all(req.as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(&a).read_line(&mut line).unwrap();
        assert!(
            line.contains("bad_request"),
            "first connection answered: {line:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    /// Phase 4-2-EL7-R1 (NB01): a connection holding half a request, one
    /// that sent a request and went away, and one that never reads its
    /// answers stop no other connection from being served.
    #[test]
    fn a_stalled_or_gone_client_stops_no_other() {
        use std::io::{BufRead, BufReader};
        let dir = tmpdir("stall");
        let path = format!("{dir}/cmd.sock");
        let l = UnixListener::bind(&path).unwrap();
        let cfg = Cfg {
            cfg: crate::web::config::parse("server_names = nagios.example.test\n", false).unwrap(),
            peer_uid: rustix::process::getuid().as_raw(),
        };
        let log: Log = Arc::new(|_: &str| {});
        std::thread::spawn(move || serve(&l, &cfg, &log));
        let req = |id| cmd::encode_ipc_request(id, false, "c", "u", 1, "cmd_typ=2&host=h");
        // half a request, held
        let mut half = UnixStream::connect(&path).unwrap();
        let r = req(1);
        half.write_all(&r.as_bytes()[..r.len() / 2]).unwrap();
        // a request, then gone
        let mut gone = UnixStream::connect(&path).unwrap();
        gone.write_all(req(2).as_bytes()).unwrap();
        drop(gone);
        // a client sending requests and never reading the answers
        let mut flood = UnixStream::connect(&path).unwrap();
        flood
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let f = std::thread::spawn(move || {
            let line = req(3);
            for _ in 0..200_000 {
                if flood.write_all(line.as_bytes()).is_err() {
                    return;
                }
            }
        });
        std::thread::sleep(Duration::from_millis(500));
        let b = UnixStream::connect(&path).unwrap();
        b.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let start = std::time::Instant::now();
        (&b).write_all(req(4).as_bytes()).unwrap();
        let mut line = String::new();
        BufReader::new(&b).read_line(&mut line).unwrap();
        assert!(
            line.starts_with("R 4 ") && line.contains("bad_request"),
            "{line:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(8));
        let _ = f.join();
        drop(half);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn audit_summary_has_no_comment() {
        let r = CmdRequest {
            typ: 33,
            host: Some("host-a".into()),
            com_data: Some("secret comment".into()),
            ..Default::default()
        };
        let s = target_summary(&r, cmd::spec_of(33).unwrap());
        assert_eq!(s, "host-a");
        assert!(!s.contains("secret"));
    }

    // ---- P35-B02: FIFO identity and permission verification ----

    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};

    fn tmpdir(tag: &str) -> String {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, AtomicOrdering::SeqCst);
        let d = std::env::temp_dir().join(format!(
            "nagiwrap-cmdd-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&d).unwrap();
        d.to_string_lossy().into_owned()
    }

    fn ids(dir: &str) -> (u32, u32) {
        let md = std::fs::metadata(dir).unwrap();
        (md.uid(), md.gid())
    }

    fn mkfifo(path: &str, mode: u32) {
        let st = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(st.success());
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Open the read end first (non-blocking, so it succeeds before any
    /// writer) and read one line with WouldBlock retries: the writer
    /// then never races the reader's open.
    fn reader(path: String) -> std::thread::JoinHandle<String> {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let mut b = [0u8; 1];
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                match f.read(&mut b) {
                    Ok(0) => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(_) => {
                        out.push(b[0]);
                        if b[0] == b'\n' {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&out).into_owned()
        })
    }

    #[test]
    fn fifo_normal_write_and_regeneration() {
        let dir = tmpdir("normal");
        let (uid, gid) = ids(&dir);
        let path = format!("{dir}/nagios.cmd");
        mkfifo(&path, 0o660);
        let rd = reader(path.clone());
        assert_eq!(
            fifo_write(&path, uid, gid, &["[1] TEST_CMD;ok".to_string()]),
            "ok"
        );
        assert_eq!(rd.join().unwrap(), "[1] TEST_CMD;ok\n");
        // a legitimately regenerated FIFO (new inode) is accepted again
        std::fs::remove_file(&path).unwrap();
        mkfifo(&path, 0o660);
        let rd = reader(path.clone());
        assert_eq!(
            fifo_write(&path, uid, gid, &["[2] TEST_CMD;again".to_string()]),
            "ok"
        );
        assert_eq!(rd.join().unwrap(), "[2] TEST_CMD;again\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_refusals_write_nothing() {
        let dir = tmpdir("refuse");
        let (uid, gid) = ids(&dir);
        let path = format!("{dir}/nagios.cmd");
        let line = || vec!["[1] TEST_CMD;x".to_string()];
        // missing
        assert_eq!(fifo_write(&path, uid, gid, &line()), "fifo_missing");
        // regular file
        std::fs::write(&path, b"keep me").unwrap();
        assert_eq!(fifo_write(&path, uid, gid, &line()), "fifo_refused");
        assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
        std::fs::remove_file(&path).unwrap();
        // symlink to a real FIFO
        let real = format!("{dir}/real.fifo");
        mkfifo(&real, 0o660);
        std::os::unix::fs::symlink(&real, &path).unwrap();
        assert_eq!(fifo_write(&path, uid, gid, &line()), "fifo_refused");
        std::fs::remove_file(&path).unwrap();
        // wrong owner / group
        mkfifo(&path, 0o660);
        assert_eq!(fifo_write(&path, uid + 1, gid, &line()), "fifo_refused");
        assert_eq!(fifo_write(&path, uid, gid + 1, &line()), "fifo_refused");
        // world-writable, no group write, special bit
        for mode in [0o666, 0o640, 0o2660] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                fifo_write(&path, uid, gid, &line()),
                "fifo_refused",
                "mode {:o}",
                mode
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_identity_mismatch_is_detected() {
        let dir = tmpdir("ident");
        let path1 = format!("{dir}/one.cmd");
        let path2 = format!("{dir}/two.cmd");
        mkfifo(&path1, 0o660);
        mkfifo(&path2, 0o660);
        let stat = |p: &str| {
            rustix::fs::statat(rustix::fs::CWD, p, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap()
        };
        let st1 = stat(&path1);
        let st2 = stat(&path2);
        assert!(same_identity(&st1, &st1));
        assert!(
            !same_identity(&st1, &st2),
            "two different FIFOs have different identities (a swapped-in \
             FIFO is caught by the comparison in open_fifo_verified)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_parent_symlink_is_refused() {
        let dir = tmpdir("plink");
        let (uid, gid) = ids(&dir);
        let real = format!("{dir}/real");
        std::fs::create_dir(&real).unwrap();
        mkfifo(&format!("{real}/nagios.cmd"), 0o660);
        let link = format!("{dir}/link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            fifo_write(
                &format!("{link}/nagios.cmd"),
                uid,
                gid,
                &["[1] T;x".to_string()]
            ),
            "fifo_refused"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fifo_partial_multiline_is_unknown_not_ok() {
        let dir = tmpdir("partial");
        let (uid, gid) = ids(&dir);
        let path = format!("{dir}/nagios.cmd");
        mkfifo(&path, 0o660);
        // reader consumes exactly one line, then closes the FIFO; the
        // read end is opened (non-blocking) before the writer starts
        let mut rf = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let rd = std::thread::spawn(move || {
            let f = &mut rf;
            let mut b = [0u8; 1];
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                match f.read(&mut b) {
                    Ok(0) => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(_) if b[0] == b'\n' => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let lines: Vec<String> = (0..24)
            .map(|i| format!("[{}] TEST_CMD;{}", i, "x".repeat(4000)))
            .collect();
        assert_eq!(fifo_write(&path, uid, gid, &lines), "sent_unknown");
        let _ = rd.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- R1-B01: pinned, verified reads (no blocking open) ----

    fn timed_read(path: &str, max: u64) -> (Duration, Option<Zeroizing<Vec<u8>>>) {
        let t = std::time::Instant::now();
        let r = read_bounded(path, max, None);
        (t.elapsed(), r)
    }

    #[test]
    fn pin_read_normal_empty_and_oversize() {
        let dir = tmpdir("pin");
        let path = format!("{dir}/cfg");
        std::fs::write(&path, b"hello world").unwrap();
        let (_, r) = timed_read(&path, 1024);
        assert_eq!(r.map(|b| b.to_vec()), Some(b"hello world".to_vec()));
        assert!(timed_read(&path, 4).1.is_none(), "over the bound");
        std::fs::write(&path, b"").unwrap();
        let (_, r) = timed_read(&path, 1024);
        assert_eq!(r.map(|b| b.len()), Some(0));
        // world-writable and group-writable regular files are refused
        std::fs::write(&path, b"x").unwrap();
        for m in [0o666, 0o664, 0o646] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            assert!(timed_read(&path, 1024).1.is_none(), "{m:04o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Phase 4-6-R1 (P46-B01 / G25 R1-NB01): configuration reads reject
    /// group write while the Nagios state file (0664 by design) is read
    /// only through the spool rule; a group-writable FIFO parent is
    /// accepted only with the Nagios group's gid, and its ACL/type checks
    /// stay fail closed.
    #[cfg(target_os = "linux")]
    #[test]
    fn p46r1_parent_acl_is_refused() {
        // The POSIX ACL is written directly as an xattr (no external
        // program is spawned: the product source spawns nothing in cmdd).
        let dir = tmpdir("p46r1acl");
        let (uid, gid) = ids(&dir);
        let parent = format!("{dir}/cmd");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let mut acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 7u16, u32::MAX), // ACL_USER_OBJ
            (0x02, 7, 65534),          // ACL_USER nobody
            (0x04, 0, u32::MAX),       // ACL_GROUP_OBJ
            (0x10, 7, u32::MAX),       // ACL_MASK
            (0x20, 0, u32::MAX),       // ACL_OTHER
        ] {
            acl.extend_from_slice(&tag.to_le_bytes());
            acl.extend_from_slice(&perm.to_le_bytes());
            acl.extend_from_slice(&id.to_le_bytes());
        }
        if rustix::fs::setxattr(
            &parent,
            "system.posix_acl_access",
            &acl,
            rustix::fs::XattrFlags::empty(),
        )
        .is_err()
        {
            println!("POSIX ACL xattr is not supported here: left to the VM harness");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let p = format!("{parent}/nagios.cmd");
        assert!(open_parent(&p, uid, gid).is_err(), "an ACL grants write");
        rustix::fs::removexattr(&parent, "system.posix_acl_access").unwrap();
        assert!(open_parent(&p, uid, gid).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn p46r1_cfg_and_parent_modes() {
        let dir = tmpdir("p46r1modes");
        let (uid, gid) = ids(&dir);
        let cfg = format!("{dir}/cfg");
        std::fs::write(&cfg, b"x=1\n").unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(
            read_text(&cfg, 1024, Some(uid)).is_none(),
            "cfg group-write"
        );
        assert!(read_text_spool(&cfg, 1024, Some(uid)).is_some());
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(
            read_text_spool(&cfg, 1024, Some(uid)).is_none(),
            "spool world-write"
        );
        // a final FIFO parent 0770 owned by us: accepted with our own gid
        // (the Nagios group), refused as another group
        let parent = format!("{dir}/cmd");
        std::fs::create_dir(&parent).unwrap();
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        let p = format!("{parent}/nagios.cmd");
        assert!(open_parent(&p, uid, gid).is_ok());
        assert!(open_parent(&p, uid, gid.wrapping_add(1)).is_err());
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(open_parent(&p, uid, gid).is_err(), "world-write refused");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_read_symlink_refused_follow_allowed() {
        let dir = tmpdir("pinsym");
        let real = format!("{dir}/real");
        std::fs::write(&real, b"data").unwrap();
        let link = format!("{dir}/link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(read_bounded(&link, 1024, None).is_none());
        // the /etc/localtime shape: follow the root-owned symlink
        let (uid, _) = ids(&dir);
        let _ = uid;
        let r = pin_read(&link, 1024, true, false, None, false);
        assert_eq!(r.map(|b| b.to_vec()), Some(b"data".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_read_fifo_without_writer_refused_fast() {
        let dir = tmpdir("pinfifo");
        let path = format!("{dir}/nagios.cmd");
        mkfifo(&path, 0o660);
        let (el, r) = timed_read(&path, 1024);
        assert!(r.is_none());
        assert!(el < Duration::from_secs(2), "took {:?}", el);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_read_fifo_with_writer_refused_without_reading() {
        let dir = tmpdir("pinfifow");
        let path = format!("{dir}/nagios.cmd");
        mkfifo(&path, 0o660);
        // O_RDWR on a FIFO succeeds without a peer and acts as both ends
        let held = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let (el, r) = timed_read(&path, 1024);
        assert!(r.is_none());
        assert!(el < Duration::from_secs(2), "took {:?}", el);
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_read_dir_socket_device_refused() {
        let dir = tmpdir("pintypes");
        assert!(read_bounded(&dir, 1024, None).is_none(), "directory");
        let sock_path = format!("{dir}/s.sock");
        let _l = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        assert!(read_bounded(&sock_path, 1024, None).is_none(), "socket");
        assert!(read_bounded("/dev/null", 1024, None).is_none(), "device");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_read_restores_after_fifo_replaced_by_file() {
        let dir = tmpdir("pinrestore");
        let path = format!("{dir}/cfg");
        mkfifo(&path, 0o660);
        assert!(read_bounded(&path, 1024, None).is_none());
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"restored").unwrap();
        let (_, r) = timed_read(&path, 1024);
        assert_eq!(r.map(|b| b.to_vec()), Some(b"restored".to_vec()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pin_survives_path_swap_linux() {
        // the mechanism pin_read relies on: an O_PATH pin keeps naming
        // the original inode after the path is replaced
        use rustix::fs::{openat, Mode, OFlags, CWD};
        use std::os::fd::AsRawFd;
        let dir = tmpdir("pinswap");
        let path = format!("{dir}/cfg");
        std::fs::write(&path, b"ORIGINAL").unwrap();
        let pin = openat(
            CWD,
            path.as_str(),
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        // replace the directory entry with a different inode (created
        // while the original exists, so the inode cannot be reused)
        let other = format!("{dir}/replacement");
        std::fs::write(&other, b"REPLACED-CONTENT").unwrap();
        std::fs::rename(&other, &path).unwrap();
        let proc = format!("/proc/self/fd/{}", pin.as_raw_fd());
        let mut f = std::fs::File::from(
            openat(
                CWD,
                proc.as_str(),
                OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .unwrap(),
        );
        let mut s = String::new();
        f.read_to_string(&mut s).unwrap();
        assert_eq!(s, "ORIGINAL");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
