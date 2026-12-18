//! Path resolution and file operations that cannot be redirected through
//! symlinks or swapped path components (P1a-B03, P1a-NB08, P1B-R1).
//!
//! Every path is walked one component at a time from a directory file
//! descriptor (`openat` with `O_NOFOLLOW | O_DIRECTORY`), so a component
//! replaced after it was checked cannot move the walk elsewhere: the next
//! step starts from the descriptor that was actually opened, not from a
//! path string. This works on every kernel Nagiwrap targets (`openat` and
//! `O_NOFOLLOW` predate EL7's 3.10 kernel; `openat2`/`RESOLVE_*` is not
//! used because EL7 lacks it). The system calls come from `rustix`, which
//! keeps the crate free of `unsafe`.
//!
//! Two policies:
//! - [`Policy::NoSymlinks`] (export output): any symlink in the path is
//!   refused, and a directory writable by others without the sticky bit is
//!   refused.
//! - [`Policy::Trusted`] (reading host state): a symlink is followed only
//!   when nobody but root could have created it, i.e. the symlink is owned
//!   by root and lies in a root-owned directory that is not group- or
//!   world-writable (for example `/etc/os-release`, `/var/run`,
//!   `/proc/self`). Any other symlink is refused ("symlink_not_followed").
//!
//! When the process is privileged ([`privileged`]: euid 0 or any effective
//! or permitted capability), both policies are strict (Phase 1b-R1, NB08 and
//! N3): every directory from `/` to the file (for a relative path: from `/`
//! to the working directory, then on to the file) must be owned by root and
//! not group- or world-writable. The sticky bit does not make a directory
//! trusted. A directory on procfs is accepted for reading (its entries are
//! made by the kernel, not by the owner of `/proc/<pid>`). The group write
//! bit is read from the mode, which for a file with a POSIX ACL is the ACL
//! mask, the upper bound of every named-user and named-group entry. Any
//! other directory is refused ("untrusted_path"; the item becomes
//! unverified). Hard links and bind mounts into such a path can only be
//! made by root.
//!
//! **Filesystem allowlist** (strict mode only, Phase 1b-R1 R1-B02). Every
//! directory walked, every directory listed and every file read must be on
//! a filesystem type that is allowed for that use; anything else,
//! including a filesystem type not in the table and an `fstatfs` that
//! fails, is refused ("untrusted_path"). Owner, mode and ACL checks are
//! only meaningful where this kernel itself enforces them on local
//! storage, which is what the table admits. Network and user-space
//! filesystems (NFS, CIFS/SMB, FUSE, 9p, Ceph, ...) are therefore refused
//! because they are not listed, not because of a deny list: their owner
//! and mode come from a server or a user-space daemon.
//!
//! | class | filesystems (magic) | walk / list / read | export | why |
//! |---|---|---|---|---|
//! | disk | XFS (`0x58465342`), ext2/ext3/ext4 (`0xEF53`) | yes | yes | the root and data filesystems of EL7-EL10 |
//! | tmpfs | tmpfs (`0x01021994`) | yes | yes | `/run` (`/var/run`): PID files, sockets |
//! | procfs | proc (`0x9fa0`) | yes, world-readable files only | no | process, network and kernel facts |
//! | kernel, read-only use | sysfs (`0x62656572`), selinuxfs (`0xf97cff8c`) | yes, world-readable files only | no | `/sys/fs/selinux/enforce` |
//!
//! On procfs and the kernel filesystems only world-readable files are read
//! (not, for example, `/proc/kmsg`, whose read consumes kernel messages),
//! and the pinned file must be on the same filesystem as its directory, so
//! the rule applies to what is actually opened. Exporting into procfs or
//! the kernel filesystems is refused for every user. Adding a filesystem
//! (for example Btrfs) is a deliberate change of [`fs_class_of_magic`] and
//! this table, with the reason, never a fallback. An ordinary user is not
//! restricted by this table (the kernel's permissions protect it). The
//! filesystem check does not make a path safe on its own: the owner,
//! write-bit, ACL, symlink, `O_PATH` and inode checks all still apply.
//!
//! Reading a regular file never opens anything but that regular file
//! (P1a-R1-V07). On Linux the last component is pinned with `O_PATH |
//! O_NOFOLLOW` (no open side effect: a FIFO or a device is not opened),
//! checked with `fstat`, and only then re-opened through `/proc/self/fd/<n>`
//! of a verified procfs. The re-open reaches exactly the pinned inode,
//! whatever the name refers to by then; device and inode are compared
//! again. Without a usable procfs the read is refused, never done another
//! way. A directory is only ever opened with `O_DIRECTORY`, which the kernel
//! refuses for anything but a directory before opening it.

use crate::host::{Kind, Meta, PathTrust, StoreFile, StoreTrust, Unavail};
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, CWD};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::sync::OnceLock;

const MAX_PATH: usize = 4096;
const MAX_LINKS: usize = 16;
const MAX_STEPS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Trusted,
    NoSymlinks,
}

/// Points between the checks of a read, for deterministic race tests:
/// a test hook may change the file system at each point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The path was resolved and the last component checked with `lstat`;
    /// nothing has been opened yet.
    Resolved,
    /// (Linux) the last component is pinned with `O_PATH` and checked;
    /// it has not been opened for reading yet.
    Pinned,
    /// The file is open and its size and times were taken; nothing has
    /// been read yet (a change from here on is seen by
    /// [`read_text_stable`]).
    Opened,
}

/// Does this process have more than an ordinary user's access: euid 0, or
/// (Linux) any effective or permitted capability? When the capabilities
/// cannot be read, the process is treated as privileged (the stricter
/// rules apply).
pub fn privileged() -> bool {
    static P: OnceLock<bool> = OnceLock::new();
    *P.get_or_init(|| {
        if rustix::process::geteuid().is_root() {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            match rustix::thread::capabilities(None) {
                Ok(c) => !c.effective.is_empty() || !c.permitted.is_empty(),
                Err(_) => true,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    })
}

fn map_errno(e: rustix::io::Errno) -> Unavail {
    // ESRCH: a procfs entry of a process that ended while it was read
    // (the process is gone, like a file that was removed).
    if e == rustix::io::Errno::NOENT || e == rustix::io::Errno::SRCH {
        Unavail::NotFound
    } else if e == rustix::io::Errno::ACCESS || e == rustix::io::Errno::PERM {
        Unavail::PermissionDenied
    } else if e == rustix::io::Errno::LOOP {
        Unavail::Symlink
    } else if e == rustix::io::Errno::NOTDIR {
        Unavail::NotRegular
    } else {
        Unavail::Io(std::io::Error::from(e).kind().to_string())
    }
}

fn kind_of_mode(mode: u32) -> Kind {
    match FileType::from_raw_mode(mode as _) {
        FileType::RegularFile => Kind::File,
        FileType::Directory => Kind::Dir,
        FileType::Symlink => Kind::Symlink,
        FileType::Fifo => Kind::Fifo,
        FileType::Socket => Kind::Socket,
        FileType::CharacterDevice => Kind::CharDev,
        FileType::BlockDevice => Kind::BlockDev,
        _ => Kind::Other,
    }
}

/// `st_mode` as u32 (u16 on macOS, u32 on Linux).
#[allow(clippy::unnecessary_cast)]
fn mode_of(st: &Stat) -> u32 {
    st.st_mode as u32
}

fn meta_of(st: &Stat) -> Meta {
    let mode = mode_of(st);
    Meta {
        kind: kind_of_mode(mode),
        mode: mode & 0o7777,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size as u64,
    }
}

fn open_dir(at: impl AsFd, name: &str) -> Result<OwnedFd, Unavail> {
    rustix::fs::openat(
        at,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_errno)
}

/// Only root could have created this symlink: it is owned by root and its
/// directory is root-owned and not writable by group or others.
fn trusted_link(dir: &OwnedFd, link: &Stat) -> bool {
    let Ok(d) = rustix::fs::fstat(dir) else {
        return false;
    };
    link.st_uid == 0 && d.st_uid == 0 && mode_of(&d) & 0o022 == 0
}

/// Is this directory on procfs (Linux)?
#[cfg(target_os = "linux")]
fn on_procfs(fd: &OwnedFd) -> bool {
    rustix::fs::fstatfs(fd).is_ok_and(|s| s.f_type == rustix::fs::PROC_SUPER_MAGIC)
}

/// Filesystem classes of the allowlist (see the module comment).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsClass {
    /// XFS, ext2/3/4.
    Disk,
    /// tmpfs.
    Tmpfs,
    /// procfs.
    Proc,
    /// sysfs, selinuxfs: read-only use.
    KernelRo,
    /// Anything else: never trusted in strict mode.
    Other,
}

/// What a path is used for (the allowlist differs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsUse {
    /// Walking, listing and reading host state.
    Read,
    /// Walking to and creating the export file.
    Export,
}

/// The allowlist: filesystem class of an `f_type` magic. Only the types
/// listed here are ever trusted (R1-B02).
pub fn fs_class_of_magic(magic: u64) -> FsClass {
    // f_type is a signed word on some targets; compare its low 32 bits.
    match magic & 0xFFFF_FFFF {
        0x5846_5342 => FsClass::Disk, // XFS
        0xEF53 => FsClass::Disk,      // ext2, ext3, ext4
        0x0102_1994 => FsClass::Tmpfs,
        0x9FA0 => FsClass::Proc,
        0x6265_6572 => FsClass::KernelRo, // sysfs
        0xF97C_FF8C => FsClass::KernelRo, // selinuxfs
        _ => FsClass::Other,
    }
}

/// May a filesystem of class `c` be used for `u` in strict mode?
pub fn fs_allowed(c: FsClass, u: FsUse) -> bool {
    match u {
        FsUse::Read => matches!(
            c,
            FsClass::Disk | FsClass::Tmpfs | FsClass::Proc | FsClass::KernelRo
        ),
        FsUse::Export => matches!(c, FsClass::Disk | FsClass::Tmpfs),
    }
}

/// Is a file of class `c` with mode `mode` readable in strict mode? On
/// procfs and the kernel filesystems only world-readable files.
pub fn fs_read_ok(c: FsClass, mode: u32) -> bool {
    fs_allowed(c, FsUse::Read)
        && (!matches!(c, FsClass::Proc | FsClass::KernelRo) || mode & 0o004 != 0)
}

/// Filesystem class of an open descriptor; `None` when `fstatfs` fails.
#[cfg(target_os = "linux")]
fn fs_class(fd: &impl AsFd) -> Option<FsClass> {
    rustix::fs::fstatfs(fd)
        .ok()
        .map(|s| fs_class_of_magic(s.f_type as u64))
}
/// Development hosts other than Linux (not a supported target): treated
/// as a local disk, so that the other rules can be tested there.
#[cfg(not(target_os = "linux"))]
fn fs_class(_fd: &impl AsFd) -> Option<FsClass> {
    Some(FsClass::Disk)
}

/// Strict rule for a privileged process: the directory is on a filesystem
/// allowed for `use_` (the allowlist; an unknown type or a failed
/// `fstatfs` is refused), owned by root and not group- or world-writable
/// (the sticky bit does not help). A procfs directory is accepted for
/// reading whatever its owner (its entries are made by the kernel).
fn dir_trusted(dir: &OwnedFd, use_: FsUse) -> Result<(), Unavail> {
    let st = rustix::fs::fstat(dir).map_err(map_errno)?;
    let class = fs_class(dir).ok_or(Unavail::Untrusted)?;
    if !fs_allowed(class, use_) {
        return Err(Unavail::Untrusted);
    }
    if class == FsClass::Proc {
        return Ok(());
    }
    if st.st_uid == 0 && mode_of(&st) & 0o022 == 0 {
        Ok(())
    } else {
        Err(Unavail::Untrusted)
    }
}

/// Strict rule for a relative path: the working directory and every
/// directory above it up to `/` must be trusted.
fn chain_trusted(start: &OwnedFd, use_: FsUse) -> Result<(), Unavail> {
    let root = rustix::fs::stat("/").map_err(map_errno)?;
    let mut cur = open_dir(start, ".")?;
    for _ in 0..MAX_STEPS {
        dir_trusted(&cur, use_)?;
        let st = rustix::fs::fstat(&cur).map_err(map_errno)?;
        if st.st_dev == root.st_dev && st.st_ino == root.st_ino {
            return Ok(());
        }
        cur = open_dir(&cur, "..")?;
    }
    Err(Unavail::Parse("path too deep".into()))
}

fn check_path(path: &str) -> Result<(), Unavail> {
    if path.is_empty() || path.len() > MAX_PATH || path.contains('\0') {
        return Err(Unavail::Parse("invalid path".into()));
    }
    Ok(())
}

fn components(s: &str) -> impl DoubleEndedIterator<Item = String> + '_ {
    s.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(str::to_string)
}

fn dir_ok_for_write(dir: &OwnedFd) -> Result<(), Unavail> {
    let st = rustix::fs::fstat(dir).map_err(map_errno)?;
    let m = mode_of(&st);
    // Every directory on the way: no world write without the sticky bit.
    // The directory that will hold the file is checked more strictly in
    // the file-creation function below (no group write, owner = us or root).
    if m & 0o002 != 0 && m & 0o1000 == 0 {
        return Err(Unavail::Parse(
            "a directory in the output path is world-writable without the sticky bit".into(),
        ));
    }
    Ok(())
}

/// Walk to the directory that holds the last component of `path`.
/// Returns that directory's descriptor and the last component's name.
/// With `follow_last`, a trusted symlink as the last component is resolved
/// too (an untrusted one is returned as is, and the caller's `O_NOFOLLOW`
/// open refuses it).
pub fn resolve(
    path: &str,
    policy: Policy,
    follow_last: bool,
) -> Result<(OwnedFd, String), Unavail> {
    resolve_opts(path, policy, follow_last, privileged())
}

/// [`resolve`] with the strict rule given (`strict`: every directory must
/// be root-owned and not group/world-writable; see the module comment).
pub fn resolve_opts(
    path: &str,
    policy: Policy,
    follow_last: bool,
    strict: bool,
) -> Result<(OwnedFd, String), Unavail> {
    let w = if strict { Walk::Strict } else { Walk::Lenient };
    walk(path, policy, follow_last, w, false).map(|(d, n, _)| (d, n))
}

/// How the directories of a walk are checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Walk {
    /// Ordinary user: only the policy's own rule; whether every directory
    /// also met the strict rule is recorded (the [`PathTrust`]).
    Lenient,
    /// Privileged: every directory must meet the strict rule.
    Strict,
    /// Privileged, diagnostic files only ([`read_text_diag`]): every
    /// directory must meet the strict rule, except that the directory
    /// holding the last component may instead be root-owned, group-writable
    /// and not world-writable ([`dir_relaxable`]). Such a directory must be
    /// the last one entered: nothing is walked from it (no subdirectory,
    /// no `..`, no symlink: [`trusted_link`] refuses links in it).
    StrictRelaxParent,
}

/// The relaxed rule of [`Walk::StrictRelaxParent`] for the directory that
/// holds the file: on local disk or tmpfs, owned by root, not writable by
/// others (group write allowed, whatever the group: gid 0 is not trusted
/// for that reason, the path is reported as unverified instead).
fn dir_relaxable(dir: &OwnedFd) -> bool {
    let Ok(st) = rustix::fs::fstat(dir) else {
        return false;
    };
    matches!(fs_class(dir), Some(FsClass::Disk | FsClass::Tmpfs))
        && st.st_uid == 0
        && mode_of(&st) & 0o002 == 0
}

/// Walk to the directory that holds the last component (see [`resolve`]),
/// with the trust of the path: [`PathTrust::Verified`] when every directory
/// met the strict rule.
///
/// `diag`: a missing intermediate component after a directory that did not
/// meet the strict rule is an untrusted path, not an absent file: somebody
/// other than root may have moved it away (AT-R1 re-review B1-R).
fn walk(
    path: &str,
    policy: Policy,
    follow_last: bool,
    w: Walk,
    diag: bool,
) -> Result<(OwnedFd, String, PathTrust), Unavail> {
    // every directory so far met the strict rule
    let strict_ok = std::cell::Cell::new(true);
    match walk_in(path, policy, follow_last, w, &strict_ok) {
        Err(Unavail::NotFound) if diag && !strict_ok.get() => Err(Unavail::Untrusted),
        r => r,
    }
}

fn walk_in(
    path: &str,
    policy: Policy,
    follow_last: bool,
    w: Walk,
    strict_ok: &std::cell::Cell<bool>,
) -> Result<(OwnedFd, String, PathTrust), Unavail> {
    check_path(path)?;
    let use_ = if policy == Policy::Trusted {
        FsUse::Read
    } else {
        FsUse::Export
    };
    // (StrictRelaxParent) a directory passed only the relaxed rule: it must
    // be the last directory of the walk
    let relaxed = std::cell::Cell::new(false);
    let check = |d: &OwnedFd| -> Result<(), Unavail> {
        match w {
            Walk::Strict => dir_trusted(d, use_),
            Walk::StrictRelaxParent => {
                if relaxed.get() {
                    // something is walked from the relaxed directory
                    return Err(Unavail::Untrusted);
                }
                match dir_trusted(d, use_) {
                    Ok(()) => Ok(()),
                    Err(Unavail::Untrusted) if use_ == FsUse::Read && dir_relaxable(d) => {
                        relaxed.set(true);
                        strict_ok.set(false);
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            Walk::Lenient => {
                if policy == Policy::Trusted {
                    strict_ok.set(strict_ok.get() && dir_trusted(d, use_).is_ok());
                }
                if policy == Policy::NoSymlinks {
                    dir_ok_for_write(d)
                } else {
                    Ok(())
                }
            }
        }
    };
    let absolute = path.starts_with('/');
    let mut cur = open_dir(CWD, if absolute { "/" } else { "." })?;
    if !absolute && w != Walk::Lenient {
        // the working directory and everything above it: strict
        chain_trusted(&cur, use_)?;
    } else if !absolute {
        if policy == Policy::Trusted {
            strict_ok.set(strict_ok.get() && chain_trusted(&cur, use_).is_ok());
        }
        check(&cur)?;
    } else {
        check(&cur)?;
    }
    let mut queue: VecDeque<String> = components(path).collect();
    let (mut links, mut steps) = (0usize, 0usize);
    loop {
        steps += 1;
        if steps > MAX_STEPS {
            return Err(Unavail::Parse("path too deep".into()));
        }
        let comp = queue
            .pop_front()
            .ok_or_else(|| Unavail::Parse("path has no file name".into()))?;
        let last = queue.is_empty();
        if comp == ".." {
            if last {
                return Err(Unavail::Parse("path ends with ..".into()));
            }
            cur = open_dir(&cur, "..")?;
            check(&cur)?;
            continue;
        }
        let st = match rustix::fs::statat(&cur, comp.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => st,
            Err(e) if last && e == rustix::io::Errno::NOENT => {
                return done(cur, comp, strict_ok.get())
            }
            Err(e) => return Err(map_errno(e)),
        };
        let kind = kind_of_mode(mode_of(&st));
        if kind == Kind::Symlink {
            if last && !follow_last {
                return done(cur, comp, strict_ok.get());
            }
            if policy == Policy::NoSymlinks || !trusted_link(&cur, &st) {
                if last {
                    // the caller's O_NOFOLLOW open reports it
                    return done(cur, comp, strict_ok.get());
                }
                return Err(Unavail::Symlink);
            }
            links += 1;
            if links > MAX_LINKS {
                return Err(Unavail::Symlink);
            }
            let target =
                rustix::fs::readlinkat(&cur, comp.as_str(), Vec::new()).map_err(map_errno)?;
            let target = target
                .to_str()
                .map_err(|_| Unavail::Parse("symlink target".into()))?
                .to_string();
            check_path(&target)?;
            if target.starts_with('/') {
                cur = open_dir(CWD, "/")?;
                check(&cur)?;
            }
            for c in components(&target).rev() {
                queue.push_front(c);
            }
            continue;
        }
        if last {
            return done(cur, comp, strict_ok.get());
        }
        if kind != Kind::Dir {
            return Err(Unavail::NotRegular);
        }
        cur = open_dir(&cur, comp.as_str())?;
        check(&cur)?;
    }
}

fn done(
    cur: OwnedFd,
    comp: String,
    strict_ok: bool,
) -> Result<(OwnedFd, String, PathTrust), Unavail> {
    let t = if strict_ok {
        PathTrust::Verified
    } else {
        PathTrust::Unverified
    };
    Ok((cur, comp, t))
}

/// `lstat` of the last component; intermediate trusted symlinks followed.
/// Strict for a privileged process like every read (nothing is opened).
pub fn lstat(path: &str) -> Result<Meta, Unavail> {
    let (dir, name) = resolve(path, Policy::Trusted, false)?;
    rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
        .map(|st| meta_of(&st))
        .map_err(map_errno)
}

/// Read a regular file of at most `max` bytes. FIFOs, sockets, devices
/// and directories are never opened (P1a-R1-V07: see the module comment).
pub fn read_text(path: &str, max: u64) -> Result<String, Unavail> {
    read_text_opts(path, max, privileged(), &mut |_| {})
}

/// [`read_text`] with the strict rule given and a hook called at each
/// [`Stage`] (tests only change the file system there).
pub fn read_text_opts(
    path: &str,
    max: u64,
    strict: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<String, Unavail> {
    let (dir, name) = resolve_opts(path, Policy::Trusted, true, strict)?;
    read_at(&dir, &name, max, strict, false, false, hook)
}

/// [`read_text`] for an input file that must not change while it is read
/// (the `assess` input, AT-NB05): the size and the modification and change
/// times of the opened file are compared before and after the read, and
/// the number of bytes read must equal the size. A change that keeps all
/// of them (same size, same times) cannot be detected this way; the input
/// is untrusted data either way and its authenticity is not verified.
pub fn read_text_stable(path: &str, max: u64) -> Result<String, Unavail> {
    read_text_stable_opts(path, max, privileged(), &mut |_| {})
}

/// [`read_text_stable`] with the strict rule given and a [`Stage`] hook.
pub fn read_text_stable_opts(
    path: &str,
    max: u64,
    strict: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<String, Unavail> {
    let (dir, name) = resolve_opts(path, Policy::Trusted, true, strict)?;
    read_at(&dir, &name, max, strict, false, true, hook)
}

/// Read a file that decides trust (the CA bundle of `db update`, Owner
/// ruling P2-2-O02): everything of [`read_text`] (path walk, no FIFOs or
/// devices, size cap, procfs re-open and inode check on Linux), and the
/// opened file must be owned by root (an ordinary user: root or the user
/// itself) and not writable by group or others. For a privileged process
/// the strict path rule applies as well (every directory root-owned and not
/// writable by others; only root-owned symlinks in such directories are
/// followed), and the file must be on local disk or tmpfs. A file that
/// others could change is refused ([`Unavail::Untrusted`]), never used.
pub fn read_owned_text(path: &str, max: u64) -> Result<String, Unavail> {
    read_owned_text_opts(path, max, privileged())
}

/// [`read_owned_text`] with the strict rule given.
pub fn read_owned_text_opts(path: &str, max: u64, strict: bool) -> Result<String, Unavail> {
    let (dir, name) = resolve_opts(path, Policy::Trusted, true, strict)?;
    let pre =
        rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    check_regular(&pre, max)?;
    let class = if strict {
        match fs_class(&dir) {
            Some(c @ (FsClass::Disk | FsClass::Tmpfs)) => Some(c),
            _ => return Err(Unavail::Untrusted),
        }
    } else {
        None
    };
    let fd = open_regular(&dir, &name, max, class, false, &mut |_| {})?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    let euid = rustix::process::geteuid().as_raw();
    let owner_ok = st.st_uid == 0 || (!strict && st.st_uid == euid);
    if !owner_ok || mode_of(&st) & 0o022 != 0 {
        return Err(Unavail::Untrusted);
    }
    let mut buf = Vec::new();
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Unavail::Io(e.kind().to_string()))?;
    if buf.len() as u64 > max {
        return Err(Unavail::TooLarge);
    }
    String::from_utf8(buf).map_err(|_| Unavail::Parse("not UTF-8".into()))
}

/// `lstat` with the trust of the path ([`PathTrust`]), for the Nagios
/// diagnostic files and their directories (AT-B01). The walk is that of
/// [`read_text_diag`]; nothing is opened.
pub fn lstat_diag(path: &str) -> Result<(Meta, PathTrust), Unavail> {
    let w = if privileged() {
        Walk::StrictRelaxParent
    } else {
        Walk::Lenient
    };
    let (dir, name, trust) = walk(path, Policy::Trusted, false, w, true)?;
    rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
        .map(|st| (meta_of(&st), trust))
        .map_err(map_errno)
        .map_err(|e| absent_is_unknown(e, trust))
}

/// "Not found" in a directory that others than root can change is not an
/// answer (somebody may have moved the file away for the moment): it is
/// reported as an untrusted path, never as absent (AT-R1 review B1).
fn absent_is_unknown(e: Unavail, trust: PathTrust) -> Unavail {
    if e == Unavail::NotFound && trust == PathTrust::Unverified {
        Unavail::Untrusted
    } else {
        e
    }
}

/// Read one of the Nagios diagnostic files (nagios.cfg, cgi.cfg, the
/// htpasswd file named by Apache) with the trust of its path (Phase
/// 1b-AT-R1, AT-B01). Only for those files: their callers in `facts` never
/// pass any other path, and a path that is only [`PathTrust::Unverified`]
/// never supports a safe judgment.
///
/// - Ordinary user: read as [`read_text`] does (the kernel's permissions
///   protect); the trust records whether every directory also met the
///   strict rule.
/// - Privileged: the strict rule, except that the directory holding the
///   file may be root-owned, group-writable and not world-writable (EPEL7
///   ships `/etc/nagios` as `drwxrwxr-x root:root`). Then the path is
///   [`PathTrust::Unverified`] and the file itself must be a regular file
///   owned by root with exactly one link, not readable by root alone
///   (`o+r`, or `g+r` of a group other than root's without an access ACL),
///   on local disk or tmpfs, checked on the pinned inode and again on the
///   opened one. A member of the
///   group can create, rename and remove names in that directory; with
///   these checks it cannot make root read a file of its own (owner), a
///   hard link to a file elsewhere (link count; whatever
///   `fs.protected_hardlinks` says), a symlink (refused in such a
///   directory), a FIFO or device (`O_PATH` pin) or a file mounted over the
///   name (device). It can still rename into that directory a root-owned
///   single-link file from another directory of the same filesystem that
///   it can write; such a file is read only when someone other than root
///   could read it anyway (Phase 4-6, AT-R1-B01: a root-only file is
///   refused there before it is read, and the item is unverified). Nothing read through an unverified path supports
///   a safe judgment. A missing file in such a directory is reported as an
///   untrusted path, never as absent.
///   Everything else of [`read_text`] still applies (size cap, procfs
///   re-open, inode comparison, filesystem allowlist).
///
/// For both: the result is [`PathTrust::Verified`] only when the file
/// itself, too, is one that only root can change (owned by root, not
/// writable by group or others, one link; Phase 4-6, AT-R1-NB01). A file
/// that others can change is read (as before) but its content never
/// supports a safe judgment.
pub fn read_text_diag(path: &str, max: u64) -> Result<(String, PathTrust), Unavail> {
    read_text_diag_opts(path, max, privileged(), &mut |_| {})
}

/// [`read_text_diag`] with the strict rule given and a [`Stage`] hook.
pub fn read_text_diag_opts(
    path: &str,
    max: u64,
    strict: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<(String, PathTrust), Unavail> {
    let w = if strict {
        Walk::StrictRelaxParent
    } else {
        Walk::Lenient
    };
    let (dir, name, trust) = walk(path, Policy::Trusted, true, w, true)?;
    let relaxed = strict && trust == PathTrust::Unverified;
    let (buf, st) = read_at_bytes_st(&dir, &name, max, strict, relaxed, false, hook)
        .map_err(|e| absent_is_unknown(e, trust))?;
    // Phase 4-6 (AT-R1-NB01): the path alone does not make the content
    // trusted; the file itself must be one that only root can change
    let trust = if trust == PathTrust::Verified && file_root_only_writable(&st) {
        PathTrust::Verified
    } else {
        PathTrust::Unverified
    };
    Ok((String::from_utf8_lossy(&buf).into_owned(), trust))
}

/// Phase 4-6 (AT-R1-NB01): a file whose content only root can change:
/// owned by root, not writable by group or others (with a POSIX ACL the
/// group bits are the mask, the bound of every named entry), exactly one
/// link (another name elsewhere could be changed through). Checked on the
/// opened file.
fn file_root_only_writable(st: &Stat) -> bool {
    st.st_uid == 0 && mode_of(st) & 0o022 == 0 && st.st_nlink == 1
}

/// Phase 4-6-R1 (P46-B01): the identity and content stamp of a file read
/// with [`read_trusted_config`]: device, inode, size and modification and
/// change times in nanoseconds. ctime is included because a rewrite in
/// place, even one that restores mtime, cannot preserve it without the
/// coarser clock granularity (and never by an unprivileged process).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustStamp {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl TrustStamp {
    #[allow(clippy::unnecessary_cast)] // stat field widths differ by platform
    fn of(st: &Stat) -> Self {
        TrustStamp {
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
            size: st.st_size as u64,
            mtime: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec as i64,
            ctime: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec as i64,
        }
    }
}

/// A file read with [`read_trusted_config`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedConfig {
    pub bytes: Vec<u8>,
    pub stamp: TrustStamp,
}

/// Phase 4-6-R1 (P46-B01): read an authorization configuration file
/// (`cgi.cfg`) for a runtime decision under a trust rule checked on the
/// opened descriptor:
///
/// - no symlink anywhere in the path (`strict`; `allow_self` is test mode
///   only and still refuses a final symlink through `O_NOFOLLOW`);
/// - every directory on the path is root-owned, not group- or world-writable
///   and on local disk or tmpfs (`strict`; a test fixture is owned by the
///   test user);
/// - a regular file at most `max` bytes, owned by root (or the test user in
///   test mode), not writable by group or others, exactly one link;
/// - no POSIX access ACL (`fgetxattr` on the opened descriptor), and
/// - unchanged across the read (device/inode pinned through `/proc/self/fd`,
///   size, mtime and ctime compared before and after).
///
/// The returned stamp is used to verify the same trusted state again before
/// a decision is acted on (an external command write, or the end of a CGI).
pub fn read_trusted_config(
    path: &str,
    max: u64,
    allow_self: bool,
) -> Result<TrustedConfig, Unavail> {
    read_trusted_config_opts(path, max, allow_self, &mut |_| {})
}

/// [`read_trusted_config`] with a [`Stage`] hook for deterministic tests.
pub fn read_trusted_config_opts(
    path: &str,
    max: u64,
    allow_self: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<TrustedConfig, Unavail> {
    check_path(path)?;
    if !path.starts_with('/') {
        return Err(Unavail::Parse("the path must be absolute".into()));
    }
    let strict = !allow_self;
    let (dir, name) = resolve_opts(
        path,
        if strict {
            Policy::NoSymlinks
        } else {
            Policy::Trusted
        },
        false,
        strict,
    )?;
    let class = if strict {
        let c = fs_class(&dir).ok_or(Unavail::Untrusted)?;
        if !matches!(c, FsClass::Disk | FsClass::Tmpfs) {
            return Err(Unavail::Untrusted);
        }
        Some(c)
    } else {
        None
    };
    let pre =
        rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    check_regular(&pre, max)?;
    hook(Stage::Resolved);
    let fd = open_regular(&dir, &name, max, class, false, hook)?;
    let before = rustix::fs::fstat(&fd).map_err(map_errno)?;
    hook(Stage::Opened);
    let euid = rustix::process::geteuid().as_raw();
    let owned = |st: &Stat| -> bool {
        (st.st_uid == 0 || (allow_self && st.st_uid == euid))
            && mode_of(st) & 0o022 == 0
            && st.st_nlink == 1
    };
    if !owned(&before) || !no_access_acl(&fd) {
        return Err(Unavail::Untrusted);
    }
    let mut f = File::from(fd);
    let mut buf = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Unavail::Io(e.kind().to_string()))?;
    if buf.len() as u64 > max {
        return Err(Unavail::TooLarge);
    }
    let after = rustix::fs::fstat(&f).map_err(map_errno)?;
    if !owned(&after)
        || !no_access_acl(&f)
        || !same_content_stamp(&before, &after)
        || buf.len() as u64 != after.st_size as u64
    {
        return Err(Unavail::Changed);
    }
    Ok(TrustedConfig {
        bytes: buf,
        stamp: TrustStamp::of(&after),
    })
}

/// No POSIX access ACL on the opened file: only `ENODATA` / `ENOTSUP` mean
/// absent; an ACL that exists (or cannot be read) refuses. Other platforms
/// have no such xattr in this product's tests (the rule is for Linux).
#[cfg(target_os = "linux")]
fn no_access_acl(fd: &impl AsFd) -> bool {
    let mut buf = [0u8; 256];
    matches!(
        rustix::fs::fgetxattr(fd, "system.posix_acl_access", &mut buf),
        Err(rustix::io::Errno::NODATA) | Err(rustix::io::Errno::NOTSUP)
    )
}

#[cfg(not(target_os = "linux"))]
fn no_access_acl(_fd: &impl AsFd) -> bool {
    true
}

/// Read `name` in `dir` (already walked). `relaxed`: the directory passed
/// only the relaxed rule, so the file must be root's with one link.
fn read_at(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
    relaxed: bool,
    stable: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<String, Unavail> {
    read_at_bytes(dir, name, max, strict, relaxed, stable, hook)
        .map(|buf| String::from_utf8_lossy(&buf).into_owned())
}

/// [`read_at`] returning the exact bytes read (no UTF-8 conversion).
fn read_at_bytes(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
    relaxed: bool,
    stable: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<Vec<u8>, Unavail> {
    read_at_bytes_st(dir, name, max, strict, relaxed, stable, hook).map(|(b, _)| b)
}

/// [`read_at_bytes`] with the status of the opened file (taken before the
/// read).
fn read_at_bytes_st(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
    relaxed: bool,
    stable: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<(Vec<u8>, Stat), Unavail> {
    let pre = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    check_regular(&pre, max)?;
    // A privileged process reads only the world-readable files of procfs
    // and the kernel filesystems: files such as /proc/kmsg (0400) have side
    // effects when read (R1-B02; checked again on the pinned file).
    let class = if strict {
        let c = fs_class(dir).ok_or(Unavail::Untrusted)?;
        if !fs_read_ok(c, mode_of(&pre)) {
            return Err(Unavail::Untrusted);
        }
        Some(c)
    } else {
        None
    };
    hook(Stage::Resolved);
    let fd = open_regular(dir, name, max, class, relaxed, hook)?;
    let before = rustix::fs::fstat(&fd).map_err(map_errno)?;
    hook(Stage::Opened);
    let mut f = File::from(fd);
    let mut buf = Vec::new();
    (&mut f)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Unavail::Io(e.kind().to_string()))?;
    if buf.len() as u64 > max {
        return Err(Unavail::TooLarge);
    }
    if stable {
        let after = rustix::fs::fstat(&f).map_err(map_errno)?;
        if !same_content_stamp(&before, &after) || buf.len() as u64 != after.st_size as u64 {
            return Err(Unavail::Changed);
        }
    }
    Ok((buf, before))
}

/// SHA-256 (lower-case hex) of the exact bytes of a regular file (Phase
/// 4-1-R2, R1-NB04): the walk, file-type and size rules of [`read_text`]
/// (no symlink at the end, no FIFO/socket/device opened, at most `max`
/// bytes) and the stability rule of [`read_text_stable`] (size, mtime and
/// ctime unchanged across the read, every byte read). Binary content is
/// hashed as is — never through a lossy UTF-8 conversion, which would map
/// different files to one hash. Any failure is an error (the caller treats
/// it as "cannot confirm"); nothing of the content is returned.
pub fn sha256_file(path: &str, max: u64) -> Result<String, Unavail> {
    sha256_file_opts(path, max, privileged())
}

/// [`sha256_file`] with the strict rule given.
pub fn sha256_file_opts(path: &str, max: u64, strict: bool) -> Result<String, Unavail> {
    use sha2::Digest as _;
    let (dir, name) = resolve_opts(path, Policy::Trusted, true, strict)?;
    let buf = read_at_bytes(&dir, &name, max, strict, false, true, &mut |_| {})?;
    Ok(crate::authproto::hex_encode(&sha2::Sha256::digest(&buf)))
}

/// Size, modification time and change time are the same in both.
fn same_content_stamp(a: &Stat, b: &Stat) -> bool {
    a.st_size == b.st_size
        && a.st_mtime == b.st_mtime
        && a.st_mtime_nsec == b.st_mtime_nsec
        && a.st_ctime == b.st_ctime
        && a.st_ctime_nsec == b.st_ctime_nsec
}

/// The file rule of a relaxed directory ([`read_text_diag`]): owned by
/// root, exactly one link, on local disk or tmpfs, and not readable by
/// root alone ([`not_root_only`]).
fn relaxed_file_ok(st: &Stat, class: Option<FsClass>) -> bool {
    st.st_uid == 0
        && st.st_nlink == 1
        && not_root_only(st)
        && matches!(class, Some(FsClass::Disk | FsClass::Tmpfs))
}

/// Phase 4-6 (AT-R1-B01): a file in a relaxed directory is read with
/// privilege only when its mode already lets someone other than root read
/// it: every user (`o+r`), or a group other than root's (`g+r`, gid not 0).
/// A member of the directory's group can rename into that directory a
/// root-owned single-link file of the same filesystem; a file readable by
/// root alone (`0600`, or `0640` of group root, for example) is then refused
/// before anything is read, so nothing that was root's alone reaches the
/// diagnostics (its text, counts, formats or values). EPEL's Nagios ships
/// its htpasswd file as `0640 root:apache` (a reader other than root): it
/// stays readable. With a POSIX access ACL the group bits are the ACL mask,
/// not the owning group's own entry, so there only `o+r` counts
/// ([`relaxed_acl_ok`], checked on the opened file).
fn not_root_only(st: &Stat) -> bool {
    let m = mode_of(st);
    m & 0o004 != 0 || (m & 0o040 != 0 && st.st_gid != 0)
}

/// The ACL part of [`not_root_only`] on the opened file: when the file is
/// readable through its group bits only, it must have no access ACL (an
/// ACL that cannot be read is refused).
#[cfg(target_os = "linux")]
fn relaxed_acl_ok(fd: &OwnedFd, st: &Stat) -> bool {
    if mode_of(st) & 0o004 != 0 {
        return true;
    }
    let mut buf = [0u8; 256];
    matches!(
        rustix::fs::fgetxattr(fd, "system.posix_acl_access", &mut buf),
        Err(rustix::io::Errno::NODATA) | Err(rustix::io::Errno::NOTSUP)
    )
}

fn check_regular(st: &Stat, max: u64) -> Result<(), Unavail> {
    match kind_of_mode(mode_of(st)) {
        Kind::File => {}
        Kind::Symlink => return Err(Unavail::Symlink),
        _ => return Err(Unavail::NotRegular),
    }
    if st.st_size as u64 > max {
        return Err(Unavail::TooLarge);
    }
    Ok(())
}

/// `/proc/self/fd` of a verified procfs: `/proc` is the root of a procfs
/// mount (filesystem magic and inode 1), and `self` and `fd` are on procfs.
#[cfg(target_os = "linux")]
fn proc_self_fd() -> Result<OwnedFd, Unavail> {
    let bad = || Unavail::Io("procfs not available".into());
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let proc_dir = rustix::fs::openat(CWD, "/proc", flags | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|_| bad())?;
    let st = rustix::fs::fstat(&proc_dir).map_err(|_| bad())?;
    if !on_procfs(&proc_dir) || st.st_ino != 1 {
        return Err(bad());
    }
    // `self` is the kernel's link to this process's directory.
    let self_dir =
        rustix::fs::openat(&proc_dir, "self", flags, Mode::empty()).map_err(|_| bad())?;
    let fd_dir = rustix::fs::openat(&self_dir, "fd", flags | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|_| bad())?;
    if !on_procfs(&self_dir) || !on_procfs(&fd_dir) {
        return Err(bad());
    }
    Ok(fd_dir)
}

/// Open `name` in `dir` for reading, only if it is a regular file of at
/// most `max` bytes (Linux: pinned with `O_PATH`, then re-opened through
/// procfs; see the module comment).
#[cfg(target_os = "linux")]
fn open_regular(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    class: Option<FsClass>,
    relaxed: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<OwnedFd, Unavail> {
    use std::os::fd::AsRawFd;
    let pin = rustix::fs::openat(
        dir,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_errno)?;
    let pinned = rustix::fs::fstat(&pin).map_err(map_errno)?;
    check_regular(&pinned, max)?;
    // Strict (`class` = the directory's filesystem class): the pinned file
    // is on that same filesystem (not a file mounted over the name) and
    // readable under the allowlist rule, before it is opened. `fstat` of
    // an `O_PATH` descriptor works on EL7's kernel; `fstatfs` of one does
    // not on every kernel, hence the device comparison.
    if let Some(c) = class {
        let d = rustix::fs::fstat(dir).map_err(map_errno)?;
        if pinned.st_dev != d.st_dev || !fs_read_ok(c, mode_of(&pinned)) {
            return Err(Unavail::Untrusted);
        }
    }
    if relaxed && !relaxed_file_ok(&pinned, class) {
        return Err(Unavail::Untrusted);
    }
    hook(Stage::Pinned);
    let fd_dir = proc_self_fd()?;
    let fd = rustix::fs::openat(
        &fd_dir,
        pin.as_raw_fd().to_string().as_str(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(map_errno)?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    if kind_of_mode(mode_of(&st)) != Kind::File
        || st.st_dev != pinned.st_dev
        || st.st_ino != pinned.st_ino
    {
        return Err(Unavail::NotRegular);
    }
    check_regular(&st, max)?;
    // and the opened file itself, before anything is read
    if class.is_some() && !fs_class(&fd).is_some_and(|c| fs_read_ok(c, mode_of(&st))) {
        return Err(Unavail::Untrusted);
    }
    if relaxed && (!relaxed_file_ok(&st, fs_class(&fd)) || !relaxed_acl_ok(&fd, &st)) {
        return Err(Unavail::Untrusted);
    }
    Ok(fd)
}

/// Development hosts other than Linux (not a supported target): `O_PATH`
/// does not exist; the type is checked before `open`, `O_NONBLOCK` keeps
/// a swapped-in FIFO from blocking, and `fstat` re-checks after `open`.
#[cfg(not(target_os = "linux"))]
fn open_regular(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    class: Option<FsClass>,
    relaxed: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<OwnedFd, Unavail> {
    hook(Stage::Pinned);
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(map_errno)?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    check_regular(&st, max)?;
    if relaxed && !relaxed_file_ok(&st, class) {
        return Err(Unavail::Untrusted);
    }
    Ok(fd)
}

/// Entry names of a directory, sorted, at most `max` entries.
pub fn list_dir(path: &str, max: usize) -> Result<Vec<String>, Unavail> {
    list_dir_opts(path, max, privileged(), &mut |_| {})
}

/// [`list_dir`] with the strict rule given and a hook at [`Stage::Resolved`].
/// The directory is opened with `O_DIRECTORY`: if the name was swapped for
/// anything but a directory, the kernel refuses before opening it.
pub fn list_dir_opts(
    path: &str,
    max: usize,
    strict: bool,
    hook: &mut dyn FnMut(Stage),
) -> Result<Vec<String>, Unavail> {
    let (dir, name) = resolve_opts(path, Policy::Trusted, true, strict)?;
    // Report an untrusted symlink as such on every kernel (with
    // O_DIRECTORY, macOS answers ENOTDIR where Linux answers ELOOP).
    let pre =
        rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    match kind_of_mode(mode_of(&pre)) {
        Kind::Dir => {}
        Kind::Symlink => return Err(Unavail::Symlink),
        _ => return Err(Unavail::NotRegular),
    }
    hook(Stage::Resolved);
    let fd = open_dir(&dir, name.as_str())?;
    if strict {
        // The listed names are only as trustworthy as the directory.
        dir_trusted(&fd, FsUse::Read)?;
    }
    let d = Dir::read_from(&fd).map_err(map_errno)?;
    let mut v = Vec::new();
    for ent in d {
        let ent = ent.map_err(map_errno)?;
        let n = ent.file_name().to_string_lossy().into_owned();
        if n == "." || n == ".." {
            continue;
        }
        if v.len() >= max {
            return Err(Unavail::TooLarge);
        }
        v.push(n);
    }
    v.sort();
    Ok(v)
}

/// Why creating the export file failed. Never contains file contents.
#[derive(Debug, PartialEq, Eq)]
pub enum CreateError {
    /// The path itself is unusable (symlink, unsafe directory, invalid).
    Path(String),
    /// The path already exists (file, symlink, FIFO, socket, device...).
    Exists,
    /// `open` failed.
    Create(String),
    /// Writing failed. The output is never a usable diagnostics file.
    /// - `left_behind`: a file is still at the output path (it could not
    ///   be removed safely, or removing it failed).
    /// - `emptied`: emptying our file was confirmed (truncate succeeded,
    ///   the size is 0 and sync succeeded). When false, a file left behind
    ///   may still hold partial data.
    /// - `cleanup`: what failed during the cleanup (empty when nothing did).
    Write {
        kind: String,
        left_behind: bool,
        emptied: bool,
        cleanup: String,
    },
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CreateError::Path(r) => write!(f, "unsafe or invalid output path: {}", r),
            CreateError::Exists => write!(f, "output path already exists (never overwritten)"),
            CreateError::Create(k) => write!(f, "cannot create output file: {}", k),
            CreateError::Write {
                kind,
                left_behind: false,
                ..
            } => {
                write!(
                    f,
                    "cannot write output file: {} (the partial file was removed)",
                    kind
                )
            }
            CreateError::Write {
                kind,
                left_behind: true,
                emptied,
                cleanup,
            } => {
                if *emptied {
                    write!(
                        f,
                        "cannot write output file: {} (an empty file was left at the output path{}; it is NOT a diagnostics file: do not use or transfer it; remove it manually)",
                        kind,
                        if cleanup.is_empty() { String::new() } else { format!(": {}", cleanup) }
                    )?;
                } else {
                    write!(
                        f,
                        "cannot write output file: {} (a file was left at the output path and could not be confirmed empty ({}); it may hold partial data and is NOT a valid diagnostics file: do not use or transfer it; remove it manually)",
                        kind, cleanup
                    )?;
                }
                // The name may have been taken over: what is at the path now
                // is not necessarily the file nagiwrap created (review NB-2).
                if cleanup.contains("not exclusively ours") {
                    write!(
                        f,
                        " [the output directory or name could be changed by others: check that the file at the path is the one nagiwrap created before removing it]"
                    )?;
                }
                Ok(())
            }
        }
    }
}

fn path_reason(e: Unavail) -> CreateError {
    match e {
        Unavail::Symlink => CreateError::Path("the path contains a symlink (not followed)".into()),
        Unavail::NotFound => CreateError::Path("a directory in the path does not exist".into()),
        Unavail::PermissionDenied => CreateError::Path("permission denied".into()),
        Unavail::NotRegular => CreateError::Path("a path component is not a directory".into()),
        Unavail::Parse(r) => CreateError::Path(r),
        Unavail::Untrusted => CreateError::Path(
            "a directory in the path is not owned by root or is writable by group or others (run as root, nagiwrap writes only below root-owned directories that nobody else can change; /tmp and home directories are refused)".into(),
        ),
        other => CreateError::Path(other.code().into()),
    }
}

/// Is `dir` acceptable as the local DB directory (`dbstore`)? A directory
/// on a filesystem allowed for writing (strict: the allowlist; never procfs
/// or a kernel filesystem), owned by root (an ordinary user: root or that
/// user) and not group- or world-writable (the sticky bit does not help).
/// Only checks; opens and changes nothing.
pub fn db_dir_ok(dir: &OwnedFd, strict: bool) -> Result<(), String> {
    match fs_class(dir) {
        Some(FsClass::Proc | FsClass::KernelRo) => {
            return Err("the DB directory is on procfs or a kernel filesystem".into())
        }
        Some(c) if strict && !fs_allowed(c, FsUse::Export) => {
            return Err("the DB directory is on a filesystem that is not allowed".into())
        }
        None if strict => return Err("the DB directory filesystem cannot be identified".into()),
        _ => {}
    }
    let st = rustix::fs::fstat(dir).map_err(|e| map_errno(e).code().to_string())?;
    if kind_of_mode(mode_of(&st)) != Kind::Dir {
        return Err("the DB path is not a directory".into());
    }
    let euid = rustix::process::geteuid().as_raw();
    let owner_ok = st.st_uid == 0 || (!strict && st.st_uid == euid);
    if !owner_ok {
        return Err("the DB directory is not owned by root".into());
    }
    if mode_of(&st) & 0o022 != 0 {
        return Err("the DB directory is writable by group or others".into());
    }
    Ok(())
}

/// Filesystem rule for the DB store (strict: the allowlist for writing;
/// never procfs or a kernel filesystem). Returns the class to check the
/// pinned file against.
fn db_fs_class(dir: &OwnedFd, strict: bool) -> Result<Option<FsClass>, Unavail> {
    match fs_class(dir) {
        Some(FsClass::Proc | FsClass::KernelRo) => Err(Unavail::Untrusted),
        Some(c) if strict && !fs_allowed(c, FsUse::Export) => Err(Unavail::Untrusted),
        None if strict => Err(Unavail::Untrusted),
        c if strict => Ok(c),
        _ => Ok(None),
    }
}

/// A file of the DB area read through a pinned descriptor.
pub struct Pinned {
    pub text: String,
    pub meta: Meta,
    pub nlink: u64,
}

/// Read the regular file `name` of the already opened directory `dir`
/// (DB area, P2-1-B04): pinned first (Linux: `O_PATH | O_NOFOLLOW`, so a
/// FIFO, socket, device or symlink is refused without being opened),
/// re-opened as exactly that inode, and its attributes taken from the
/// opened descriptor. Strict UTF-8.
pub fn read_pinned_at(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
) -> Result<Pinned, Unavail> {
    let class = db_fs_class(dir, strict)?;
    let fd = open_regular(dir, name, max, class, false, &mut |_| {})?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    let mut buf = Vec::new();
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Unavail::Io(e.kind().to_string()))?;
    if buf.len() as u64 > max {
        return Err(Unavail::TooLarge);
    }
    let text = String::from_utf8(buf).map_err(|_| Unavail::Io("not UTF-8".into()))?;
    Ok(Pinned {
        text,
        meta: meta_of(&st),
        nlink: st.st_nlink as u64,
    })
}

/// Open the existing regular file `name` of `dir` read-only (the DB lock
/// file: `flock` needs no write access) without opening anything else:
/// pinned and checked first as in [`read_pinned_at`]. Returns the
/// descriptor, its attributes and link count.
pub fn open_existing_at(
    dir: &OwnedFd,
    name: &str,
    strict: bool,
) -> Result<(OwnedFd, Meta, u64), Unavail> {
    open_pinned_at(dir, name, 4096, strict)
}

/// [`open_existing_at`] for a file of at most `max` bytes (the ledger
/// re-sync of Phase 4-1-R2 opens the ledger file read-only to `fsync`
/// it; nothing is read or changed).
pub fn open_pinned_at(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
) -> Result<(OwnedFd, Meta, u64), Unavail> {
    let class = db_fs_class(dir, strict)?;
    let fd = open_regular(dir, name, max, class, false, &mut |_| {})?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    Ok((fd, meta_of(&st), st.st_nlink as u64))
}

/// Read the DB store file `name` of the directory `dir_path` (scan,
/// assess, db status, db verify; read-only). The directory is reached
/// with no symlink at all (strict: every directory from `/` root-owned and
/// not group- or world-writable) and opened with `O_DIRECTORY |
/// O_NOFOLLOW`; the file is read with [`read_pinned_at`]. The trust rule
/// is [`db_store_trust`], applied by the caller to the returned attributes
/// of the opened directory and file.
pub fn read_db_store(
    dir_path: &str,
    name: &str,
    max: u64,
    strict: bool,
) -> Result<StoreFile, Unavail> {
    check_path(dir_path)?;
    let path = dir_path.trim_end_matches('/');
    let dfd = if path.is_empty() {
        open_dir(CWD, "/")?
    } else {
        let (parent, last) = resolve_opts(path, Policy::NoSymlinks, false, strict)?;
        if last.is_empty() || last == "." || last == ".." {
            return Err(Unavail::Untrusted);
        }
        open_dir(&parent, &last)?
    };
    let dir = meta_of(&rustix::fs::fstat(&dfd).map_err(map_errno)?);
    let p = read_pinned_at(&dfd, name, max, strict)?;
    Ok(StoreFile {
        text: p.text,
        dir,
        file: p.meta,
        nlink: p.nlink,
        euid: rustix::process::geteuid().as_raw(),
        strict,
    })
}

/// The trust rule of the DB store (P2-1-B01), on the attributes of the
/// opened directory and file. Both must be of the right type and not
/// group- or world-writable, the file must have exactly one link (no hard
/// link from elsewhere), and the owners must be:
/// - strict (privileged reader or writer): root, both. A store an
///   ordinary user owns or can change is never trusted by root;
/// - otherwise: root or the reader, each. Such a store is trusted only at
///   an ordinary user's level ([`StoreTrust::User`]), even when root owns
///   it, because the path was not checked with the strict rules.
pub fn db_store_trust(
    dir: &Meta,
    file: &Meta,
    nlink: u64,
    euid: u32,
    strict: bool,
) -> Result<StoreTrust, &'static str> {
    if dir.kind != Kind::Dir || file.kind != Kind::File {
        return Err("the DB store is not a regular file in a directory");
    }
    if nlink != 1 {
        return Err("the DB store file has more than one link");
    }
    if (dir.mode | file.mode) & 0o022 != 0 {
        return Err("the DB directory or store file is writable by group or others");
    }
    if strict {
        if dir.uid == 0 && file.uid == 0 {
            Ok(StoreTrust::Root)
        } else {
            Err("the DB directory or store file is not owned by root")
        }
    } else if [dir.uid, file.uid].iter().all(|u| *u == 0 || *u == euid) {
        Ok(StoreTrust::User)
    } else {
        Err("the DB directory or store file is owned by another user")
    }
}

// ------------------------------------------------------------- web files

/// What a file read by the web role, or loaded as TLS material, must be
/// (Phase 3-2, P3-1-B02 / B04). Every rule of [`read_tree_file`] applies
/// on top of these: no symlink anywhere, no FIFO, socket, device or
/// directory ever opened (Linux: pinned with `O_PATH` first), the same
/// inode from the check to the read, and the content unchanged during the
/// read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TreeRule {
    /// Owners accepted for every directory walked and for the file, besides
    /// root (uid 0). `None`: root only.
    pub extra_owner: Option<u32>,
    /// Permission bits that must be clear on the file (for example 0o022:
    /// nobody but the owner may write; 0o037 for a private key that its
    /// group may only read).
    pub file_forbidden: u32,
    /// Exactly one link (a hard link elsewhere could be changed through
    /// the other name, and a hard link to a file outside the tree would
    /// serve it).
    pub single_link: bool,
}

impl TreeRule {
    fn owner_ok(&self, uid: u32) -> bool {
        uid == 0 || self.extra_owner == Some(uid)
    }
}

/// A file read with [`read_tree_file`].
#[derive(Debug)]
pub struct TreeFile {
    pub bytes: Vec<u8>,
    pub meta: Meta,
    pub dev: u64,
    pub ino: u64,
}

fn tree_component_ok(c: &str) -> bool {
    !c.is_empty()
        && c != "."
        && c != ".."
        && c.len() <= 255
        && !c.bytes().any(|b| b == b'/' || b == 0)
}

fn tree_dir_ok(dir: &OwnedFd, rule: &TreeRule) -> Result<(), Unavail> {
    let st = rustix::fs::fstat(dir).map_err(map_errno)?;
    if !rule.owner_ok(st.st_uid) || mode_of(&st) & 0o022 != 0 {
        return Err(Unavail::Untrusted);
    }
    Ok(())
}

fn tree_file_ok(st: &Stat, max: u64, rule: &TreeRule) -> Result<(), Unavail> {
    check_regular(st, max)?;
    if !rule.owner_ok(st.st_uid) || mode_of(st) & rule.file_forbidden != 0 {
        return Err(Unavail::Untrusted);
    }
    if rule.single_link && st.st_nlink != 1 {
        return Err(Unavail::Untrusted);
    }
    Ok(())
}

/// Open the directory `path` for use as the root of [`read_tree_file`]:
/// no symlink on the way (with `strict`, every directory from `/` owned by
/// root and not writable by others), opened with `O_DIRECTORY |
/// O_NOFOLLOW`, and the directory itself must meet `rule`.
pub fn open_tree_root(path: &str, rule: &TreeRule, strict: bool) -> Result<OwnedFd, Unavail> {
    check_path(path)?;
    if !path.starts_with('/') {
        return Err(Unavail::Parse("the path must be absolute".into()));
    }
    let trimmed = path.trim_end_matches('/');
    let fd = if trimmed.is_empty() {
        rustix::fs::openat(
            CWD,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?
    } else {
        let (dir, name) = resolve_opts(trimmed, Policy::NoSymlinks, false, strict)?;
        if !tree_component_ok(&name) {
            return Err(Unavail::Parse("invalid path".into()));
        }
        open_dir(&dir, &name)?
    };
    tree_dir_ok(&fd, rule)?;
    Ok(fd)
}

/// Size of the regular file at `comps` under `root` (the checks of
/// [`read_tree_file`] up to, but not including, opening the file).
pub fn stat_tree_file(
    root: &OwnedFd,
    comps: &[&str],
    max: u64,
    rule: &TreeRule,
) -> Result<u64, Unavail> {
    let (dir, name) = walk_tree(root, comps, rule)?;
    let st = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    tree_file_ok(&st, max, rule)?;
    Ok(st.st_size as u64)
}

fn walk_tree<'a>(
    root: &OwnedFd,
    comps: &[&'a str],
    rule: &TreeRule,
) -> Result<(OwnedFd, &'a str), Unavail> {
    let Some((last, dirs)) = comps.split_last() else {
        return Err(Unavail::Parse("empty path".into()));
    };
    if comps.len() > 32 || !comps.iter().all(|c| tree_component_ok(c)) {
        return Err(Unavail::Parse("invalid path".into()));
    }
    tree_dir_ok(root, rule)?;
    let mut cur = open_dir(root, ".")?;
    for c in dirs {
        cur = open_dir(&cur, c)?;
        tree_dir_ok(&cur, rule)?;
    }
    Ok((cur, last))
}

/// Read the regular file `comps` (path components, no `/`) under the
/// directory `root`, for the web role's static files and the TLS
/// generations (P3-1-B02 / B04). Every directory is opened from the
/// previous descriptor with `O_DIRECTORY | O_NOFOLLOW` (a component
/// replaced by a symlink is refused, never followed) and must meet `rule`;
/// the file is checked with `lstat`, then (Linux) pinned with `O_PATH |
/// O_NOFOLLOW` and checked again before it is opened through procfs, so a
/// FIFO, socket or device is never opened and a file swapped in after the
/// check is refused (device and inode compared). After the read the size
/// and the modification and change times must be unchanged and the bytes
/// read must equal the size ([`Unavail::Changed`] otherwise).
pub fn read_tree_file(
    root: &OwnedFd,
    comps: &[&str],
    max: u64,
    rule: &TreeRule,
    hook: &mut dyn FnMut(Stage),
) -> Result<TreeFile, Unavail> {
    let (dir, name) = walk_tree(root, comps, rule)?;
    let pre = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    tree_file_ok(&pre, max, rule)?;
    hook(Stage::Resolved);
    let fd = open_regular(&dir, name, max, None, false, hook)?;
    let before = rustix::fs::fstat(&fd).map_err(map_errno)?;
    tree_file_ok(&before, max, rule)?;
    if before.st_dev != pre.st_dev || before.st_ino != pre.st_ino {
        return Err(Unavail::Changed);
    }
    hook(Stage::Opened);
    let mut f = File::from(fd);
    // A fixed buffer of the expected size plus one byte: it never grows,
    // so a file that grows while it is read costs no more memory than its
    // size before the read (P3-2-R1, P3-2-B01). The extra byte detects the
    // growth.
    let size = (before.st_size as u64).min(max);
    let mut buf = vec![0u8; size as usize + 1];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Unavail::Io(e.kind().to_string())),
        }
    }
    if n as u64 > max {
        return Err(Unavail::TooLarge);
    }
    let after = rustix::fs::fstat(&f).map_err(map_errno)?;
    if !same_content_stamp(&before, &after) || n as u64 != after.st_size as u64 || n as u64 != size
    {
        return Err(Unavail::Changed);
    }
    buf.truncate(n);
    Ok(TreeFile {
        bytes: buf,
        meta: meta_of(&after),
        dev: after.st_dev as u64,
        ino: after.st_ino as u64,
    })
}

/// [`read_tree_file`] for a file named by an absolute path (TLS source
/// files given by the administrator): the directory holding it is reached
/// with no symlink on the way (strict: every directory from `/` owned by
/// root and not writable by others) and must meet `rule`.
pub fn read_path_file(
    path: &str,
    max: u64,
    rule: &TreeRule,
    strict: bool,
) -> Result<TreeFile, Unavail> {
    check_path(path)?;
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(Unavail::Parse(
            "the path must be an absolute file path".into(),
        ));
    }
    let (dir, name) = resolve_opts(path, Policy::NoSymlinks, false, strict)?;
    read_tree_file(&dir, &[name.as_str()], max, rule, &mut |_| {})
}

/// [`read_path_file`]'s checks, but the opened descriptor is returned
/// instead of the content (Phase 3-3: the auth role opens the passwd file
/// once, before its filters forbid every `open`, and reads it again
/// through the descriptor with [`read_held`] for each request).
pub fn open_path_file(
    path: &str,
    max: u64,
    rule: &TreeRule,
    strict: bool,
) -> Result<OwnedFd, Unavail> {
    check_path(path)?;
    if !path.starts_with('/') || path.ends_with('/') {
        return Err(Unavail::Parse(
            "the path must be an absolute file path".into(),
        ));
    }
    let (dir, name) = resolve_opts(path, Policy::NoSymlinks, false, strict)?;
    let (dir, name) = walk_tree(&dir, &[name.as_str()], rule)?;
    let pre = rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
    tree_file_ok(&pre, max, rule)?;
    let fd = open_regular(&dir, name, max, None, false, &mut |_| {})?;
    let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
    tree_file_ok(&st, max, rule)?;
    if st.st_dev != pre.st_dev || st.st_ino != pre.st_ino {
        return Err(Unavail::Changed);
    }
    Ok(fd)
}

/// Why a held file could not be read with [`read_held`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Held {
    /// The file has no name any more (`st_nlink` 0): it was deleted or
    /// replaced (an atomic `rename` over it). The holder must open the
    /// path again (the auth role restarts for that).
    Gone,
    /// Owner, permissions, link count or type no longer meet the rule.
    Untrusted,
    /// Larger than allowed.
    TooLarge,
    /// The content changed while it was read.
    Changed,
    Io,
}

impl Held {
    pub fn code(self) -> &'static str {
        match self {
            Held::Gone => "gone",
            Held::Untrusted => "untrusted",
            Held::TooLarge => "too_large",
            Held::Changed => "changed",
            Held::Io => "io",
        }
    }
}

/// Read the whole file behind a descriptor opened with [`open_path_file`]
/// (positioned reads, so the descriptor's offset does not matter and two
/// threads may read at once). The rule is checked on the descriptor before
/// and after; the size, modification and change times must not change
/// during the read. The result never reflects a file that was replaced:
/// a descriptor whose file lost its name gives [`Held::Gone`].
pub fn read_held(fd: &OwnedFd, max: u64, rule: &TreeRule) -> Result<Vec<u8>, Held> {
    read_held_stat(fd, max, rule).map(|(b, _)| b)
}

/// [`read_held`], also returning the descriptor's metadata after the read
/// (the read is consistent with it: size, modification and change times
/// were the same before and after).
pub fn read_held_stat(fd: &OwnedFd, max: u64, rule: &TreeRule) -> Result<(Vec<u8>, Stat), Held> {
    let check = |st: &Stat| -> Result<(), Held> {
        if st.st_nlink == 0 {
            return Err(Held::Gone);
        }
        match tree_file_ok(st, max, rule) {
            Ok(()) => Ok(()),
            Err(Unavail::TooLarge) => Err(Held::TooLarge),
            Err(_) => Err(Held::Untrusted),
        }
    };
    let before = rustix::fs::fstat(fd).map_err(|_| Held::Io)?;
    check(&before)?;
    let size = (before.st_size as u64).min(max) as usize;
    let mut buf = vec![0u8; size + 1];
    let mut n = 0;
    while n < buf.len() {
        match rustix::io::pread(fd, &mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return Err(Held::Io),
        }
    }
    let after = rustix::fs::fstat(fd).map_err(|_| Held::Io)?;
    check(&after)?;
    if !same_content_stamp(&before, &after)
        || before.st_ino != after.st_ino
        || n != size
        || n as u64 != after.st_size as u64
    {
        buf.iter_mut().for_each(|b| *b = 0);
        return Err(Held::Changed);
    }
    buf.truncate(n);
    Ok((buf, after))
}

/// Does `path`, resolved now, name the file whose metadata is `held`
/// (Phase 3-3-R1, P3-3-B02)? Every component is looked up with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` (no descriptor is opened, so the auth
/// role can do it after its filters): each directory must be a directory,
/// not a symlink, and with `strict` meet the rule of [`open_path_file`]
/// (owned by root or the rule's extra owner, not writable by group or
/// others); the last component must be a regular file with the device and
/// inode of `held`. A directory renamed or replaced anywhere above the
/// file, a symlink put in its place, a mount over the path or a new file
/// renamed over it all give [`Held::Gone`] (the holder must open the path
/// again); a directory that is no longer trusted gives
/// [`Held::Untrusted`]. Checked before and after each read by the auth
/// role, so the content it uses is that of the file the path names.
pub fn path_names_held(path: &str, held: &Stat, rule: &TreeRule, strict: bool) -> Result<(), Held> {
    if !path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        return Err(Held::Untrusted);
    }
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    if comps.is_empty() || comps.len() > 32 || comps.iter().any(|c| *c == "." || *c == "..") {
        return Err(Held::Untrusted);
    }
    let look = |p: &str| match rustix::fs::statat(CWD, p, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(st),
        Err(rustix::io::Errno::NOENT) | Err(rustix::io::Errno::NOTDIR) => Err(Held::Gone),
        Err(_) => Err(Held::Io),
    };
    let dir_ok = |st: &Stat| -> Result<(), Held> {
        if FileType::from_raw_mode(st.st_mode as _) != FileType::Directory {
            return Err(Held::Gone);
        }
        if strict && (!rule.owner_ok(st.st_uid) || mode_of(st) & 0o022 != 0) {
            return Err(Held::Untrusted);
        }
        Ok(())
    };
    dir_ok(&look("/")?)?;
    let mut cur = String::new();
    for (i, c) in comps.iter().enumerate() {
        cur.push('/');
        cur.push_str(c);
        let st = look(&cur)?;
        if i + 1 < comps.len() {
            dir_ok(&st)?;
        } else if FileType::from_raw_mode(st.st_mode as _) != FileType::RegularFile
            || st.st_dev != held.st_dev
            || st.st_ino != held.st_ino
        {
            return Err(Held::Gone);
        }
    }
    Ok(())
}

/// One path observed through descriptors (Phase 4-2, P42-G03): type,
/// owner, mode, device/inode and link count of the object itself, the
/// SHA-256 of a regular file's exact bytes and a symlink's target.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub meta: Meta,
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub sha256: Option<String>,
    pub link_target: Option<String>,
    /// The inode change time in nanoseconds since the epoch (Phase
    /// 4-2-R2, P42-R1-B01): part of a symlink's creation evidence. `0`
    /// where it is not available (fixture hosts).
    pub ctime_ns: i64,
}

/// The inode change time of `st` in nanoseconds since the epoch.
#[allow(clippy::unnecessary_cast)]
pub fn ctime_ns(st: &Stat) -> i64 {
    (st.st_ctime as i64)
        .saturating_mul(1_000_000_000)
        .saturating_add(st.st_ctime_nsec as i64)
}

/// The identity of the object at `(dir, name)` did not stay the same
/// while it was observed.
fn changed() -> Unavail {
    Unavail::Io("the object changed while it was observed".into())
}

#[allow(clippy::unnecessary_cast)]
fn dev_ino(st: &Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

/// Observe `path` without following any symlink (P42-G03). The parent
/// directory is reached with no symlink in the path (strict: every
/// directory root-owned and not group/world-writable, on an allowed
/// filesystem); everything is then taken through descriptors of that one
/// object:
///
/// - a regular file is pinned (`O_PATH`), re-opened, checked to be the
///   same device/inode as first seen, hashed, and checked again after
///   the read (same inode, size, mtime and ctime); a file with more than
///   one link is refused (a hard link may be reached by another name);
/// - a directory is opened `O_DIRECTORY | O_NOFOLLOW` and compared;
/// - a symlink's target is read and the link re-checked afterwards;
/// - FIFOs, sockets and devices are reported by type only (never opened).
///
/// `Ok(None)`: the path (or a directory above it) does not exist. Any
/// change seen between the steps, and any other failure, is an error,
/// which callers treat as "cannot confirm".
pub fn observe_entry(path: &str, max: u64, strict: bool) -> Result<Option<Entry>, Unavail> {
    let (dir, name) = match resolve_opts(path, Policy::NoSymlinks, false, strict) {
        Ok(x) => x,
        Err(Unavail::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    observe_at(&dir, &name, max, strict)
}

/// [`observe_entry`] of `name` in an already opened directory.
pub fn observe_at(
    dir: &OwnedFd,
    name: &str,
    max: u64,
    strict: bool,
) -> Result<Option<Entry>, Unavail> {
    use sha2::Digest as _;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(Unavail::Parse("invalid name".into()));
    }
    let st0 = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(map_errno(e)),
    };
    let kind = kind_of_mode(mode_of(&st0));
    let mut sha256 = None;
    let mut link_target = None;
    let st = match kind {
        Kind::File => {
            if st0.st_nlink != 1 {
                return Err(Unavail::Untrusted);
            }
            let class = if strict {
                Some(fs_class(dir).ok_or(Unavail::Untrusted)?)
            } else {
                None
            };
            let fd = open_regular(dir, name, max, class, false, &mut |_| {})?;
            let before = rustix::fs::fstat(&fd).map_err(map_errno)?;
            if dev_ino(&before) != dev_ino(&st0) || before.st_nlink != 1 {
                return Err(changed());
            }
            let mut buf = Vec::new();
            let dup = fd
                .try_clone()
                .map_err(|e| Unavail::Io(e.kind().to_string()))?;
            File::from(dup)
                .take(max + 1)
                .read_to_end(&mut buf)
                .map_err(|e| Unavail::Io(e.kind().to_string()))?;
            if buf.len() as u64 > max {
                return Err(Unavail::TooLarge);
            }
            let after = rustix::fs::fstat(&fd).map_err(map_errno)?;
            if dev_ino(&after) != dev_ino(&before)
                || !same_content_stamp(&before, &after)
                || buf.len() as u64 != after.st_size as u64
                || after.st_nlink != 1
            {
                return Err(changed());
            }
            sha256 = Some(crate::authproto::hex_encode(&sha2::Sha256::digest(&buf)));
            after
        }
        Kind::Dir => {
            let fd = open_dir(dir, name)?;
            let st = rustix::fs::fstat(&fd).map_err(map_errno)?;
            if dev_ino(&st) != dev_ino(&st0) {
                return Err(changed());
            }
            st
        }
        Kind::Symlink => {
            let t = rustix::fs::readlinkat(dir, name, Vec::new()).map_err(map_errno)?;
            let t = t
                .to_str()
                .map_err(|_| Unavail::Parse("symlink target".into()))?
                .to_string();
            let st1 =
                rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
            if dev_ino(&st1) != dev_ino(&st0) || !same_content_stamp(&st0, &st1) {
                return Err(changed());
            }
            link_target = Some(t);
            st1
        }
        _ => st0,
    };
    let (dev, ino) = dev_ino(&st);
    Ok(Some(Entry {
        meta: meta_of(&st),
        dev,
        ino,
        nlink: st.st_nlink as u64,
        sha256,
        link_target,
        ctime_ns: ctime_ns(&st),
    }))
}

/// Whether SSSD has any configuration right now (Phase 4-2-R2,
/// P42-R1-B02; see `Host::sssd_configured`). `/etc` is reached with the
/// path rules; `/etc/sssd` itself is opened without following a link
/// and may belong to the `sssd` account (EL8 to EL10 ship it `sssd:sssd
/// 0700`): only its entries' existence is read, never a file's content,
/// so its owner is not required to be root — but it must not be
/// writable by group or others. A link or anything unexpected at
/// `/etc/sssd`: an error.
pub fn sssd_configured(strict: bool) -> Result<bool, Unavail> {
    sssd_configured_at("/etc/sssd", strict)
}

/// [`sssd_configured`] for the SSSD directory at `path` (tests use a
/// temporary directory, with `strict = false`).
pub fn sssd_configured_at(path: &str, strict: bool) -> Result<bool, Unavail> {
    let (etc, name) = resolve_opts(path, Policy::NoSymlinks, false, strict)?;
    let st = match rustix::fs::statat(&etc, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Err(e) => return Err(map_errno(e)),
    };
    if kind_of_mode(mode_of(&st)) != Kind::Dir {
        return Err(Unavail::Untrusted);
    }
    let d = open_dir(&etc, &name)?;
    let st1 = rustix::fs::fstat(&d).map_err(map_errno)?;
    if dev_ino(&st1) != dev_ino(&st) || mode_of(&st1) & 0o022 != 0 {
        return Err(Unavail::Untrusted);
    }
    match rustix::fs::statat(&d, "sssd.conf", AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => {}
        Ok(_) => return Ok(true),
        Err(e) => return Err(map_errno(e)),
    }
    let cst = match rustix::fs::statat(&d, "conf.d", AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        Ok(st) => st,
        Err(e) => return Err(map_errno(e)),
    };
    if kind_of_mode(mode_of(&cst)) != Kind::Dir {
        return Ok(true);
    }
    // Phase 4-2-R3 (P42-R2-NB02): `conf.d` is opened without following a
    // link (`open_dir`: O_NOFOLLOW|O_DIRECTORY), must be the directory
    // just observed (same device/inode before and after the open), not
    // writable by group or others, and still the same directory, under
    // the same `/etc/sssd`, after it was read; anything else cannot be
    // confirmed (refused, never guessed as "no configuration").
    let c = open_dir(&d, "conf.d")?;
    let cst1 = rustix::fs::fstat(&c).map_err(map_errno)?;
    if dev_ino(&cst1) != dev_ino(&cst) || mode_of(&cst1) & 0o022 != 0 {
        return Err(Unavail::Untrusted);
    }
    let mut any = false;
    for e in Dir::read_from(&c).map_err(map_errno)? {
        let e = e.map_err(map_errno)?;
        let n = e.file_name().to_bytes();
        if n != b"." && n != b".." {
            any = true;
            break;
        }
    }
    let replaced = |dir: &OwnedFd, name: &str, was: &rustix::fs::Stat| match rustix::fs::statat(
        dir,
        name,
        AtFlags::SYMLINK_NOFOLLOW,
    ) {
        Ok(now) => dev_ino(&now) != dev_ino(was) || mode_of(&now) & 0o022 != 0,
        Err(_) => true,
    };
    if replaced(&d, "conf.d", &cst) || replaced(&etc, name.as_str(), &st) {
        return Err(Unavail::Untrusted);
    }
    Ok(any)
}

/// Create a new file and write `bytes` (see [`create_new_with`]).
pub fn create_new(path: &str, bytes: &[u8]) -> Result<(), CreateError> {
    create_new_with(path, bytes, |f, b| {
        f.write_all(b).and_then(|_| f.sync_all())
    })
}

/// Create `path` as a new regular file (mode 0600 or narrower after umask)
/// and write `bytes` with `write`.
///
/// - No symlink anywhere in the path is followed; a world-writable
///   directory without the sticky bit is refused.
/// - `O_CREAT | O_EXCL | O_NOFOLLOW`: an existing path of any type
///   (including a FIFO, socket, device or dangling symlink) is refused and
///   left untouched.
/// - On a write failure the file we created is truncated to zero through
///   our own descriptor (it can never touch another inode) and synced, then
///   removed only if the directory cannot be changed by anyone but us
///   (owned by our uid, not group/world-writable) and the name still refers
///   to our inode. Every step is checked (R1-B01): a file left behind is
///   reported as empty only when that was confirmed, otherwise as possibly
///   holding partial data (which may even be well-formed JSON; `assess`
///   cannot tell a failed write from a good file). Either way it must not
///   be used.
pub fn create_new_with(
    path: &str,
    bytes: &[u8],
    write: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
) -> Result<(), CreateError> {
    create_new_with_cleanup(path, bytes, write, &mut RealCleanup)
}

/// [`create_new_with`] with the cleanup steps given (fault injection in
/// tests; production uses [`RealCleanup`]).
pub fn create_new_with_cleanup(
    path: &str,
    bytes: &[u8],
    write: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    cleanup: &mut dyn Cleanup,
) -> Result<(), CreateError> {
    create_new_opts(path, bytes, write, cleanup, privileged())
}

/// [`create_new_with_cleanup`] with the strict rule given. Strict (a
/// privileged process, P1a-R1-N3): every directory from `/` to the output
/// directory must be owned by root and not group- or world-writable, so no
/// other user can rename, replace or remove anything on the way, before or
/// after the file is created. `/tmp`, `/var/tmp`, home directories and
/// other shared or user-owned directories are refused.
pub fn create_new_opts(
    path: &str,
    bytes: &[u8],
    write: impl FnOnce(&mut File, &[u8]) -> std::io::Result<()>,
    cleanup: &mut dyn Cleanup,
    strict: bool,
) -> Result<(), CreateError> {
    if path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..") || path == "." {
        return Err(CreateError::Path("the path does not name a file".into()));
    }
    let (dir, name) = resolve_opts(path, Policy::NoSymlinks, false, strict).map_err(path_reason)?;
    // The directory that will hold the file must belong to us or to root:
    // its owner could otherwise replace the file after it is written.
    // Group members of a group-writable directory could rename or replace
    // the file too, unless the sticky bit is set (P1a-R1 review V-03).
    // Never into procfs or a kernel filesystem, for any user; in strict
    // mode only into an allowlisted filesystem (checked by the walk too).
    match fs_class(&dir) {
        Some(FsClass::Proc | FsClass::KernelRo) => {
            return Err(CreateError::Path(
                "the output directory is on procfs or a kernel filesystem".into(),
            ))
        }
        Some(c) if strict && !fs_allowed(c, FsUse::Export) => {
            return Err(path_reason(Unavail::Untrusted))
        }
        None if strict => return Err(path_reason(Unavail::Untrusted)),
        _ => {}
    }
    let euid = rustix::process::geteuid().as_raw();
    match rustix::fs::fstat(&dir) {
        Ok(d) if d.st_uid != euid && d.st_uid != 0 => {
            return Err(CreateError::Path(
                "the output directory belongs to another user".into(),
            ))
        }
        Ok(d) if mode_of(&d) & 0o022 != 0 && mode_of(&d) & 0o1000 == 0 => {
            return Err(CreateError::Path(
                "the output directory is group- or world-writable without the sticky bit".into(),
            ))
        }
        Ok(_) => {}
        Err(e) => return Err(path_reason(map_errno(e))),
    }
    let fd = rustix::fs::openat(
        &dir,
        name.as_str(),
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::CLOEXEC
            | OFlags::NOCTTY,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::EXIST {
            CreateError::Exists
        } else {
            CreateError::Create(std::io::Error::from(e).kind().to_string())
        }
    })?;
    let ours = rustix::fs::fstat(&fd)
        .map_err(|e| CreateError::Create(std::io::Error::from(e).kind().to_string()))?;
    let mut f = File::from(fd);
    let r = if kind_of_mode(mode_of(&ours)) != Kind::File || ours.st_nlink != 1 {
        Err(std::io::Error::other(
            "created file is not a fresh regular file",
        ))
    } else {
        write(&mut f, bytes)
    };
    let Err(e) = r else {
        return Ok(());
    };
    let kind = e.kind().to_string();
    // Empty our own file through our own descriptor (never another inode).
    // Each step is checked: an unconfirmed step means the content of a file
    // left behind is not known (P1a-R1 audit R1-B01).
    let mut failed: Vec<&str> = Vec::new();
    let truncated = match cleanup.truncate(&f) {
        Ok(()) => {
            rustix::fs::fstat(&f).is_ok_and(|st| st.st_size == 0) || {
                failed.push("size not 0 after truncate");
                false
            }
        }
        Err(_) => {
            failed.push("truncate failed");
            false
        }
    };
    let synced = match cleanup.sync(&f) {
        Ok(()) => true,
        Err(_) => {
            failed.push("sync failed");
            false
        }
    };
    let emptied = truncated && synced;
    let removable = rustix::fs::fstat(&dir)
        .is_ok_and(|d| d.st_uid == ours.st_uid && mode_of(&d) & 0o022 == 0)
        && rustix::fs::statat(&dir, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|now| now.st_dev == ours.st_dev && now.st_ino == ours.st_ino);
    let removed = if !removable {
        failed.push("not removed: the directory or the name is not exclusively ours");
        false
    } else {
        match cleanup.unlink(&dir, name.as_str()) {
            Ok(()) => true,
            Err(_) => {
                failed.push("remove failed");
                false
            }
        }
    };
    Err(CreateError::Write {
        kind,
        left_behind: !removed,
        emptied,
        cleanup: failed.join(", "),
    })
}

/// The cleanup steps after a failed write, separated so that tests can
/// inject failures without a real disk fault. Only the real
/// implementation touches the filesystem, and only through our own
/// descriptor (`truncate`, `sync`) or the verified name in our directory
/// (`unlink`, called only after the inode check).
pub trait Cleanup {
    fn truncate(&mut self, f: &File) -> std::io::Result<()> {
        f.set_len(0)
    }
    fn sync(&mut self, f: &File) -> std::io::Result<()> {
        f.sync_all()
    }
    fn unlink(&mut self, dir: &OwnedFd, name: &str) -> std::io::Result<()> {
        rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(std::io::Error::from)
    }
}

/// The real cleanup.
pub struct RealCleanup;
impl Cleanup for RealCleanup {}
