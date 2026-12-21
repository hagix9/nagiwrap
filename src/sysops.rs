//! The changes of the formal operations (Phase 4-2, design
//! `docs/phase4/07`): the only code that creates or removes the formal
//! layout's files, directories and links, adds or deletes the dedicated
//! accounts and starts or stops units. `install` decides *what*; this
//! module only performs one primitive at a time, and every primitive
//! refuses rather than guesses:
//!
//! - the directory that holds the object is reached with no symlink in
//!   the path, every directory on the way root-owned and not group- or
//!   world-writable, on an allowed filesystem (`safefs`, strict);
//! - creation never replaces anything and uses no temporary name
//!   (Phase 4-2-R1, P42-B04): a directory with `mkdirat`, a file with
//!   `O_CREAT|O_EXCL|O_NOFOLLOW` at its final name, a link with
//!   `symlinkat`. Creation is split in two so the engine can persist the
//!   new object's device/inode (its creation evidence, P42-B01) before
//!   anything else happens to it: `create_*` makes the empty object
//!   (0700 / 0600, root) and returns its identity; `finish_*` reopens it
//!   without following links, requires the same identity and the fresh
//!   state, then writes the content, sets owner and mode on the
//!   descriptor and `fsync`s the object and its directory;
//! - removal first observes the object through descriptors and compares
//!   it with what the ledger recorded (type, owner, group, mode, hash or
//!   link target, and the creation inode when one is recorded), re-checks
//!   device/inode right before `unlinkat`, and removes only that one name
//!   (a directory only when empty). Nothing is removed recursively, by
//!   prefix or by pattern;
//! - threat model of the removal (P42-NB02): the parent directory is held
//!   as a descriptor reached without symlinks through root-owned
//!   directories nobody else can write, so only root can change its
//!   entries. Between the last device/inode check and `unlinkat` another
//!   root process could still swap the name; Linux has no "unlink this
//!   inode" call. That window is not closed and is not claimed to be:
//!   a root actor racing the operation is outside what any check here can
//!   exclude;
//! - Phase 4-2-R3 (P42-R2-B01): nothing inside a managed directory is
//!   removed for its name or attributes alone. The lock files are
//!   ledger-registered assets (created by apply with their evidence); the
//!   TLS store removes only what its own record names with the identity
//!   it had when the store made it (`web::tls`); the runtime directories
//!   are systemd's (removed by systemd when the units stop) and never
//!   removed here.
//!
//! The trait exists so the engine and its failure paths can be tested
//! without root; [`RealSys`] is the production implementation.

use crate::host::{Admin, CmdOut, Unavail};
use crate::ledger::Snapshot;
use rustix::fs::{AtFlags, Mode, OFlags};
use std::io::Write;
use std::os::fd::OwnedFd;

/// Largest file the operations observe or write (the binary included).
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// The changes and the publication probe. Reads of the host go through
/// [`crate::host::Host`].
pub trait Sys {
    /// Create an empty directory (root, 0700) at a name that does not
    /// exist; its device/inode.
    fn new_dir(&self, path: &str) -> Result<(u64, u64), String>;
    /// Give the directory created by [`Sys::new_dir`] (the same
    /// device/inode, still empty and fresh) its group and mode.
    fn finish_dir(&self, path: &str, id: (u64, u64), gid: u32, mode: u32) -> Result<(), String>;
    /// Create an empty file (root, 0600) at a name that does not exist
    /// (`O_EXCL`, no symlink followed); its device/inode.
    fn new_file(&self, path: &str) -> Result<(u64, u64), String>;
    /// Fill the file created by [`Sys::new_file`] (the same
    /// device/inode, still empty, one link) with `bytes` and give it its
    /// owner (`uid`, Phase 4-2-R3), group and mode.
    #[allow(clippy::too_many_arguments)]
    fn finish_file(
        &self,
        path: &str,
        id: (u64, u64),
        bytes: &[u8],
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> Result<(), String>;
    /// Create a symlink `path` -> `target` (`symlinkat`: never replacing
    /// anything) and return its identity — device, inode and inode change
    /// time — observed without following it, with the target read back
    /// (Phase 4-2-R2, P42-R1-B01: the link's creation evidence).
    fn new_link(&self, path: &str, target: &str) -> Result<(u64, u64, i64), String>;
    /// Remove the symlink at `path` only if it is the very link of that
    /// identity (device, inode, change time), root's and pointing to
    /// `target`, re-checked right before `unlinkat` (already absent:
    /// `Ok`). Anything else is left in place.
    fn remove_link(&self, path: &str, target: &str, id: (u64, u64, i64)) -> Result<(), String>;
    /// Remove the object at `expected.path` if it is exactly what
    /// `expected` describes and, when `id` is given, the very object of
    /// that device/inode (already absent: `Ok`).
    fn remove(&self, expected: &Snapshot, id: Option<(u64, u64)>) -> Result<(), String>;
    /// Remove from the TLS generation store what its record shows the
    /// store made (`web::tls::clear_store`); its lock files are left
    /// (ledger assets).
    fn clear_tls_store(&self, path: &str) -> Result<(), String>;
    /// Phase 4-2-R3: whether the TLS store holds only what its record
    /// shows the store made and its lock files (read-only, for the plan:
    /// `web::tls::check_store`).
    fn check_tls_store(&self, path: &str) -> Result<(), String>;
    /// Phase 4-2-R3: whether a lock file is held right now (a
    /// non-blocking exclusive `flock` on it, released at once; absent:
    /// `false`).
    fn lock_in_use(&self, path: &str) -> Result<bool, String>;
    /// Run one of the fixed administrative commands.
    fn admin(&self, a: &Admin) -> Result<CmdOut, String>;
    /// The bytes of the running executable.
    fn self_binary(&self) -> Result<Vec<u8>, String>;
    /// The publication probe (`pubcheck::verify`): failures, empty when
    /// verified.
    fn probe(&self, host: &str, fingerprint: &str) -> Vec<String>;
    /// Phase 1 coexistence: `pubcheck::verify_ports` for the selected
    /// ports. The default keeps existing test doubles dedicated-only.
    fn probe_ports(
        &self,
        host: &str,
        fingerprint: &str,
        https_port: u16,
        http_port: Option<u16>,
    ) -> Vec<String> {
        if https_port == 443 && http_port == Some(80) {
            self.probe(host, fingerprint)
        } else {
            vec!["the selected coexistence port probe is not available".into()]
        }
    }
    /// Phase 1 coexistence: read the SELinux type of `path` (the third
    /// field of its context) when SELinux is enforcing. `Ok(None)` means
    /// SELinux is not enforcing on this system (or this is a fixture that
    /// does not model it); an error means the label could not be confirmed
    /// and a caller must not proceed with a replacement.
    fn selinux_context_type(&self, _path: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
    /// Phase 1 coexistence: old Apache `/nagios/` and CGI route is denied
    /// (404/403) on the given Apache listener.
    fn legacy_route_disabled(&self, port: u16, tls: bool, v6: bool) -> Result<(), String> {
        let r = self.auth_probe(port, tls, v6);
        if r.starts_with("status 404") || r.starts_with("status 403") {
            Ok(())
        } else {
            Err(format!("the old Nagios route on port {port} is not denied"))
        }
    }
    /// The leaf fingerprint of the TLS generation in use.
    fn tls_fingerprint(&self, tls_dir: &str) -> Result<String, String>;
    /// The unauthenticated answer of the Nagios CGI over loopback
    /// (`pubcheck::auth_probe`).
    fn auth_probe(&self, port: u16, tls: bool, v6: bool) -> String;
    /// Wait between two observations of a state that settles (a started
    /// unit, its listeners). A fixture world settles at once and need
    /// not wait (Phase 4-2-R2, R1-NB06: the waits of the failure-path
    /// tests were real sleeps).
    fn pause(&self, d: std::time::Duration) {
        std::thread::sleep(d);
    }
    /// Phase 4-2-EL7: build the view root's skeleton (`el7::build_root`).
    fn el7_root_build(&self) -> Result<(), String> {
        Err("the EL7 view root is not supported here".into())
    }
    /// Phase 4-2-EL7: the view root holds only its skeleton; mounted below
    /// it only at the mount points of Nagiwrap's mount units (read-only,
    /// for the plan of an uninstall that stops them first:
    /// `el7::check_root_mounted`).
    fn el7_root_check(&self) -> Result<(), String> {
        Err("the EL7 view root is not supported here".into())
    }
    /// Phase 4-2-EL7: remove the skeleton (`el7::clear_root`).
    fn el7_root_clear(&self) -> Result<(), String> {
        Err("the EL7 view root is not supported here".into())
    }
    /// Phase 4-2-EL7: fill the store of verified copies (`el7::write_store`).
    fn el7_store_write(&self, _plan: &crate::el7::CopyPlan) -> Result<(), String> {
        Err("the EL7 store is not supported here".into())
    }
    /// Phase 4-2-EL7: the store holds only what its record shows.
    fn el7_store_check(&self) -> Result<(), String> {
        Err("the EL7 store is not supported here".into())
    }
    /// Phase 4-2-EL7: remove what the store's record shows.
    fn el7_store_clear(&self) -> Result<(), String> {
        Err("the EL7 store is not supported here".into())
    }
    /// Phase 4-2-EL7: the mount points at or below the view root.
    fn el7_mounts(&self) -> Result<Vec<String>, String> {
        Err("the mount table is not supported here".into())
    }
    /// Phase 4-2-EL7-R1 (P42-EL7-B04): run status.cgi once through the
    /// view helper's socket and judge the answer (`pubcheck::view_probe`).
    fn view_probe(&self) -> Result<(), String> {
        Err("the view helper cannot be checked here".into())
    }
    /// Phase 4-2-EL7-R1 (P42-EL7-B02): the mounts at or below the view
    /// root, each shown to be one of Nagiwrap's mount units
    /// (`el7::own_mounts`); an error for any other.
    fn el7_own_mounts(&self) -> Result<Vec<String>, String> {
        Err("the mount table is not supported here".into())
    }
    /// Phase 4-2-EL7 (Owner decision): set a directory's mode, only while
    /// it still has the owner, group and mode `from`; apply records the
    /// directory's identity first and a restoration acts only on that very
    /// directory (R1, NB02: `el7::set_dir_mode`).
    fn set_dir_mode(
        &self,
        _path: &str,
        _uid: u32,
        _gid: u32,
        _from: u32,
        _to: u32,
        _restore: bool,
    ) -> Result<(), String> {
        Err("not supported here".into())
    }
    /// Phase 4-2-EL7-R1 (NB02): whether the mode of the Nagios
    /// configuration directory would be put back (`el7::conf_restorable`).
    fn conf_restorable(&self, _path: &str, _uid: u32, _gid: u32, _now: u32, _before: u32) -> bool {
        false
    }
    /// Phase 4-3-R1 (P43-A03): the mode change of the Nagios configuration
    /// directory on EL8 to EL10, its identity recorded through `record`
    /// before the change (`el7::set_conf_mode`).
    #[allow(clippy::too_many_arguments)]
    fn set_conf_mode(
        &self,
        _path: &str,
        _uid: u32,
        _gid: u32,
        _from: u32,
        _to: u32,
        _expect: Option<(u64, u64)>,
        _record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        Err("not supported here".into())
    }
    /// Phase 4-3-R1 (P43-A01): remove the verified copies, keeping the store
    /// and the view root's record (`el7::clear_copies`).
    fn el7_copies_clear(&self) -> Result<(), String> {
        Err("the EL7 store is not supported here".into())
    }
    /// Phase 4-3-R2 (P43R1-B02): the mode change of an RPM CGI on EL8 to
    /// EL10, its identity recorded through `record` before the change and,
    /// when `digest` is given, its content compared with it through the
    /// same descriptor (`el7::set_file_mode`).
    #[allow(clippy::too_many_arguments)]
    fn set_file_mode(
        &self,
        _path: &str,
        _uid: u32,
        _gid: u32,
        _from: u32,
        _to: u32,
        _expect: Option<(u64, u64)>,
        _digest: Option<&str>,
        _record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        Err("not supported here".into())
    }
    /// Phase 4-3-R2 (P43R1-B01): rename the file `temp` (the very object
    /// `temp_id`, just written) over `path` while `path` is still the object
    /// `old_id` (checked right before the rename; anything else is left in
    /// place).
    fn replace_file(
        &self,
        _temp: &str,
        _temp_id: (u64, u64),
        _path: &str,
        _old_id: (u64, u64),
    ) -> Result<(), String> {
        Err("not supported here".into())
    }
    /// Phase 4-3-R2 (P43R1-B01): every process whose executable is a
    /// `nagiwrap` binary at the installed path (also through the EL7 view
    /// root, also one deleted since): (pid, device, inode) of the executable
    /// it runs, whether that file was deleted (replaced) since). Phase 4-4-A
    /// (P43R2-N01): a Nagiwrap process that cannot be confirmed is an error.
    fn installed_binary_processes(&self) -> Result<Vec<(u32, u64, u64, bool)>, String> {
        Ok(Vec::new())
    }
}

/// The production implementation (root only: the strict path rules).
pub struct RealSys;

fn e(x: rustix::io::Errno) -> String {
    std::io::Error::from(x).kind().to_string()
}

fn parent_of(path: &str) -> Result<(OwnedFd, String), String> {
    let (dir, name) =
        crate::safefs::resolve_opts(path, crate::safefs::Policy::NoSymlinks, false, true)
            .map_err(|u| format!("{path}: {}", u.code()))?;
    if name.is_empty() || name == "." || name == ".." {
        return Err(format!("{path}: not a valid name"));
    }
    Ok((dir, name))
}

#[allow(clippy::unnecessary_cast)]
fn id_of(st: &rustix::fs::Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

/// The identity of the symlink `name` in `parent` (device, inode, change
/// time) when it is a symlink owned by the caller (root) whose target is
/// exactly `target`, unchanged while it was read; `None` otherwise.
fn link_id(parent: &OwnedFd, name: &str, target: &str) -> Option<(u64, u64, i64)> {
    let st0 = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    #[allow(clippy::unnecessary_cast)]
    let is_link = (st0.st_mode as u32) & 0o170000 == 0o120000;
    if !is_link || st0.st_uid != rustix::process::geteuid().as_raw() {
        return None;
    }
    let t = rustix::fs::readlinkat(parent, name, Vec::new()).ok()?;
    if t.to_bytes() != target.as_bytes() {
        return None;
    }
    let st1 = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    let id = |s: &rustix::fs::Stat| (id_of(s).0, id_of(s).1, crate::safefs::ctime_ns(s));
    (id(&st0) == id(&st1)).then(|| id(&st1))
}

/// Does an observed entry match a recorded snapshot exactly?
pub fn entry_matches(want: &Snapshot, got: &crate::safefs::Entry) -> bool {
    want.exists
        && want.kind.as_deref() == Some(got.meta.kind.code())
        && want.uid == Some(got.meta.uid)
        && want.gid == Some(got.meta.gid)
        && want.mode == Some(got.meta.mode)
        && want.sha256 == got.sha256
        && want.link_target == got.link_target
}

impl Sys for RealSys {
    fn new_dir(&self, path: &str) -> Result<(u64, u64), String> {
        let (parent, name) = parent_of(path)?;
        rustix::fs::mkdirat(&parent, name.as_str(), Mode::from_raw_mode(0o700))
            .map_err(|x| format!("{path}: cannot create: {}", e(x)))?;
        let st = rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|x| format!("{path}: {}", e(x)))?;
        rustix::fs::fsync(&parent).map_err(|x| format!("{path}: directory sync: {}", e(x)))?;
        Ok(id_of(&st))
    }

    fn finish_dir(&self, path: &str, id: (u64, u64), gid: u32, mode: u32) -> Result<(), String> {
        let (parent, name) = parent_of(path)?;
        let fd = rustix::fs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|x| format!("{path}: cannot open: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(|x| format!("{path}: {}", e(x)))?;
        #[allow(clippy::unnecessary_cast)]
        let fresh = id_of(&st) == id
            && st.st_uid == rustix::process::geteuid().as_raw()
            && (st.st_mode as u32) & 0o7777 == 0o700
            && st.st_nlink == 2;
        if !fresh {
            return Err(format!(
                "{path}: not the directory just created; left in place"
            ));
        }
        rustix::fs::fchown(
            &fd,
            Some(rustix::fs::Uid::ROOT),
            Some(rustix::fs::Gid::from_raw(gid)),
        )
        .and_then(|_| rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode as _)))
        .and_then(|_| rustix::fs::fsync(&fd))
        .and_then(|_| rustix::fs::fsync(&parent))
        .map_err(|x| format!("{path}: cannot prepare: {}", e(x)))
    }

    fn new_file(&self, path: &str) -> Result<(u64, u64), String> {
        let (parent, name) = parent_of(path)?;
        let fd = rustix::fs::openat(
            &parent,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|x| format!("{path}: cannot create: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(|x| format!("{path}: {}", e(x)))?;
        rustix::fs::fsync(&fd)
            .and_then(|_| rustix::fs::fsync(&parent))
            .map_err(|x| format!("{path}: sync: {}", e(x)))?;
        Ok(id_of(&st))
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
        if bytes.len() as u64 > MAX_FILE {
            return Err(format!("{path}: too large"));
        }
        let (parent, name) = parent_of(path)?;
        // O_NONBLOCK: a FIFO put at the name never blocks the open
        let fd = rustix::fs::openat(
            &parent,
            name.as_str(),
            OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|x| format!("{path}: cannot open: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(|x| format!("{path}: {}", e(x)))?;
        #[allow(clippy::unnecessary_cast)]
        let fresh = id_of(&st) == id
            && (st.st_mode as u32) & 0o170000 == 0o100000
            && (st.st_mode as u32) & 0o7777 == 0o600
            && st.st_uid == rustix::process::geteuid().as_raw()
            && st.st_nlink == 1
            && st.st_size == 0;
        if !fresh {
            return Err(format!("{path}: not the file just created; left in place"));
        }
        let mut f = std::fs::File::from(fd);
        f.write_all(bytes)
            .map_err(|x| format!("{path}: write failed: {}", x.kind()))?;
        rustix::fs::fchown(
            &f,
            Some(rustix::fs::Uid::from_raw(uid)),
            Some(rustix::fs::Gid::from_raw(gid)),
        )
        .and_then(|_| rustix::fs::fchmod(&f, Mode::from_raw_mode(mode as _)))
        .and_then(|_| rustix::fs::fsync(&f))
        .and_then(|_| rustix::fs::fsync(&parent))
        .map_err(|x| format!("{path}: cannot prepare: {}", e(x)))
    }

    fn new_link(&self, path: &str, target: &str) -> Result<(u64, u64, i64), String> {
        let (parent, name) = parent_of(path)?;
        rustix::fs::symlinkat(target, &parent, name.as_str())
            .map_err(|x| format!("{path}: cannot create the link: {}", e(x)))?;
        let id = link_id(&parent, &name, target)
            .ok_or_else(|| format!("{path}: not the link just created; left in place"))?;
        rustix::fs::fsync(&parent).map_err(|x| format!("{path}: directory sync: {}", e(x)))?;
        Ok(id)
    }

    fn remove_link(&self, path: &str, target: &str, id: (u64, u64, i64)) -> Result<(), String> {
        let (parent, name) = match parent_of(path) {
            Ok(x) => x,
            Err(_) if matches!(crate::safefs::observe_entry(path, MAX_FILE, true), Ok(None)) => {
                return Ok(())
            }
            Err(x) => return Err(x),
        };
        match rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(()),
            Err(x) => return Err(format!("{path}: cannot confirm: {}", e(x))),
            Ok(_) => {}
        }
        if link_id(&parent, &name, target) != Some(id) {
            return Err(format!("{path}: not the link Nagiwrap made; left in place"));
        }
        // the same object right before the removal
        let st = rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|x| format!("{path}: {}", e(x)))?;
        if (id_of(&st).0, id_of(&st).1, crate::safefs::ctime_ns(&st)) != id {
            return Err(format!("{path}: changed; left in place"));
        }
        rustix::fs::unlinkat(&parent, name.as_str(), AtFlags::empty())
            .map_err(|x| format!("{path}: cannot remove: {}", e(x)))?;
        rustix::fs::fsync(&parent).map_err(|x| format!("{path}: directory sync: {}", e(x)))
    }

    fn remove(&self, expected: &Snapshot, id: Option<(u64, u64)>) -> Result<(), String> {
        let path = expected.path.as_str();
        let (parent, name) = match parent_of(path) {
            Ok(x) => x,
            Err(_) if matches!(crate::safefs::observe_entry(path, MAX_FILE, true), Ok(None)) => {
                return Ok(())
            }
            Err(x) => return Err(x),
        };
        let got = match crate::safefs::observe_at(&parent, &name, MAX_FILE, true) {
            Ok(None) => return Ok(()),
            Ok(Some(g)) => g,
            Err(u) => return Err(format!("{path}: cannot confirm: {}", u.code())),
        };
        if !entry_matches(expected, &got) || id.is_some_and(|i| i != (got.dev, got.ino)) {
            return Err(format!("{path}: not as recorded; left in place"));
        }
        // the same object right before the removal
        let st = rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|x| format!("{path}: {}", e(x)))?;
        if id_of(&st) != (got.dev, got.ino) {
            return Err(format!("{path}: changed; left in place"));
        }
        let flags = if got.meta.kind == crate::host::Kind::Dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        rustix::fs::unlinkat(&parent, name.as_str(), flags)
            .map_err(|x| format!("{path}: cannot remove: {}", e(x)))?;
        rustix::fs::fsync(&parent).map_err(|x| format!("{path}: directory sync: {}", e(x)))
    }

    fn clear_tls_store(&self, path: &str) -> Result<(), String> {
        crate::web::tls::clear_store(path).map_err(|x| format!("{path}: {x}"))
    }

    fn el7_root_build(&self) -> Result<(), String> {
        crate::el7::build_root(crate::deploy::EL7_ROOT, crate::deploy::EL7_STORE)
    }
    fn el7_root_check(&self) -> Result<(), String> {
        crate::el7::check_root_mounted(crate::deploy::EL7_ROOT, crate::deploy::EL7_STORE, 0)
    }
    fn el7_root_clear(&self) -> Result<(), String> {
        crate::el7::clear_root(crate::deploy::EL7_ROOT, crate::deploy::EL7_STORE, 0)
    }
    fn el7_store_write(&self, plan: &crate::el7::CopyPlan) -> Result<(), String> {
        crate::el7::write_store(crate::deploy::EL7_STORE, plan)
    }
    fn el7_store_check(&self) -> Result<(), String> {
        crate::el7::check_store(crate::deploy::EL7_STORE, 0)
    }
    fn el7_store_clear(&self) -> Result<(), String> {
        crate::el7::clear_store(crate::deploy::EL7_STORE, 0)
    }
    fn el7_mounts(&self) -> Result<Vec<String>, String> {
        crate::el7::mounts_under(crate::deploy::EL7_ROOT)
    }
    fn el7_own_mounts(&self) -> Result<Vec<String>, String> {
        crate::el7::own_mounts(crate::deploy::EL7_ROOT)
    }
    fn view_probe(&self) -> Result<(), String> {
        crate::pubcheck::view_probe(&format!("{}/view.sock", crate::deploy::RUN_DIR))
    }
    fn set_dir_mode(
        &self,
        path: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        restore: bool,
    ) -> Result<(), String> {
        crate::el7::set_dir_mode(path, crate::deploy::EL7_STORE, uid, gid, from, to, restore)
    }
    fn conf_restorable(&self, path: &str, uid: u32, gid: u32, now: u32, before: u32) -> bool {
        crate::el7::conf_restorable(path, crate::deploy::EL7_STORE, uid, gid, now, before)
    }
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
        crate::el7::set_conf_mode(path, uid, gid, from, to, expect, record)
    }
    fn el7_copies_clear(&self) -> Result<(), String> {
        crate::el7::clear_copies(crate::deploy::EL7_STORE, 0)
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
        crate::el7::set_file_mode(path, uid, gid, from, to, expect, digest, record)
    }
    fn replace_file(
        &self,
        temp: &str,
        temp_id: (u64, u64),
        path: &str,
        old_id: (u64, u64),
    ) -> Result<(), String> {
        let (tparent, tname) = parent_of(temp)?;
        let (parent, name) = parent_of(path)?;
        let tst = rustix::fs::statat(&tparent, tname.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|x| format!("{temp}: {}", e(x)))?;
        let st = rustix::fs::statat(&parent, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|x| format!("{path}: {}", e(x)))?;
        let pst = rustix::fs::fstat(&parent).map_err(|x| format!("{path}: {}", e(x)))?;
        let tpst = rustix::fs::fstat(&tparent).map_err(|x| format!("{temp}: {}", e(x)))?;
        #[allow(clippy::unnecessary_cast)]
        let regular = |s: &rustix::fs::Stat| (s.st_mode as u32) & 0o170000 == 0o100000;
        if id_of(&pst) != id_of(&tpst) {
            return Err(format!("{temp}: not beside {path}"));
        }
        if id_of(&tst) != temp_id || !regular(&tst) || tst.st_nlink != 1 {
            return Err(format!("{temp}: not the file just written; left in place"));
        }
        if id_of(&st) != old_id || !regular(&st) {
            return Err(format!(
                "{path}: not the file Nagiwrap recorded (changed by somebody else); left in place"
            ));
        }
        rustix::fs::renameat(&tparent, tname.as_str(), &parent, name.as_str())
            .map_err(|x| format!("{path}: cannot replace: {}", e(x)))?;
        rustix::fs::fsync(&parent).map_err(|x| format!("{path}: directory sync: {}", e(x)))
    }
    fn installed_binary_processes(&self) -> Result<Vec<(u32, u64, u64, bool)>, String> {
        installed_binary_processes()
    }
    fn check_tls_store(&self, path: &str) -> Result<(), String> {
        crate::web::tls::check_store(path).map_err(|x| format!("{path}: {x}"))
    }

    fn lock_in_use(&self, path: &str) -> Result<bool, String> {
        let (parent, name) = parent_of(path)?;
        // O_NONBLOCK: a FIFO put at the name never blocks the open
        let fd = match rustix::fs::openat(
            &parent,
            name.as_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(false),
            Err(x) => return Err(format!("{path}: {}", e(x))),
        };
        match rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                let _ = rustix::fs::flock(&fd, rustix::fs::FlockOperation::Unlock);
                Ok(false)
            }
            Err(rustix::io::Errno::WOULDBLOCK) => Ok(true),
            Err(x) => Err(format!("{path}: cannot test the lock: {}", e(x))),
        }
    }

    fn admin(&self, a: &Admin) -> Result<CmdOut, String> {
        crate::host::run_admin(a).map_err(|u| u.code().to_string())
    }

    fn self_binary(&self) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let f = std::fs::File::open("/proc/self/exe").map_err(|x| x.kind().to_string())?;
        let m = f.metadata().map_err(|x| x.kind().to_string())?;
        if !m.is_file() || m.len() > MAX_FILE {
            return Err("the running executable is not a usable file".into());
        }
        let mut b = Vec::new();
        f.take(MAX_FILE + 1)
            .read_to_end(&mut b)
            .map_err(|x| x.kind().to_string())?;
        if b.len() as u64 != m.len() {
            return Err("the running executable changed while it was read".into());
        }
        Ok(b)
    }

    fn probe(&self, host: &str, fingerprint: &str) -> Vec<String> {
        crate::pubcheck::verify(host, fingerprint)
    }
    fn probe_ports(
        &self,
        host: &str,
        fingerprint: &str,
        https_port: u16,
        http_port: Option<u16>,
    ) -> Vec<String> {
        crate::pubcheck::verify_ports(host, fingerprint, https_port, http_port)
    }
    fn legacy_route_disabled(&self, port: u16, tls: bool, v6: bool) -> Result<(), String> {
        crate::pubcheck::legacy_route_disabled(port, tls, v6)
    }
    fn selinux_context_type(&self, path: &str) -> Result<Option<String>, String> {
        let enforce_path = "/sys/fs/selinux/enforce";
        let enforce = match std::fs::read_to_string(enforce_path) {
            Ok(v) => v,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(format!(
                    "{path}: the SELinux state cannot be confirmed; the label is unconfirmed"
                ))
            }
        };
        if enforce.trim() != "1" {
            return Ok(None);
        }
        // The SELinux context of a file is stored in its `security.selinux`
        // extended attribute; read it without following symlinks and
        // without spawning a helper process.
        let mut buf = [0u8; 512];
        let n = match rustix::fs::lgetxattr(path, "security.selinux", &mut buf) {
            Ok(n) => n,
            Err(_) => return Err(format!("{path}: SELinux label cannot be read")),
        };
        let bytes = &buf[..n];
        let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
        let context = String::from_utf8_lossy(bytes).trim().to_string();
        let ty = context.split(':').nth(2).unwrap_or("");
        if ty.is_empty() || context.contains('?') {
            return Err(format!("{path}: SELinux label is not available"));
        }
        Ok(Some(ty.to_string()))
    }

    fn tls_fingerprint(&self, tls_dir: &str) -> Result<String, String> {
        crate::web::tls::read_current(tls_dir, None)
            .map(|c| c.fingerprint)
            .map_err(|x| x.code().to_string())
    }

    fn auth_probe(&self, port: u16, tls: bool, v6: bool) -> String {
        crate::pubcheck::auth_probe(port, tls, v6)
    }
}

/// `Unavail` as a short code (for the operation's messages).
pub fn code(u: &Unavail) -> String {
    u.code().to_string()
}

/// Phase 4-3-R2 (P43R1-B01): every process whose executable is a `nagiwrap`
/// binary at the installed path, seen from the host (`/proc/PID/exe`: the
/// path the kernel shows, ` (deleted)` when it was replaced since; through
/// the EL7 view root's bind mount the path carries the root's prefix):
/// (pid, device, inode of the executable it runs — the `stat` of that link,
/// which follows to the very file mapped, deleted or not —, deleted).
///
/// Phase 4-4-A (P43R2-N01): a process that ended meanwhile (or a kernel
/// thread, which has no executable) is left out. A process whose executable
/// cannot be read for another reason is not left out silently: when it
/// belongs to one of Nagiwrap's units (its cgroup), or its unit cannot be
/// read either, the answer is an error ("cannot be confirmed", never "no
/// earlier version runs"); another program's process is not Nagiwrap's
/// concern and is left out. `/proc` that cannot be read is an error.
pub fn installed_binary_processes() -> Result<Vec<(u32, u64, u64, bool)>, String> {
    let mut out = Vec::new();
    let mut unconfirmed = Vec::new();
    for pid in crate::procipc::pids()? {
        let link = format!("/proc/{pid}/exe");
        let unreadable =
            |why: String, unconfirmed: &mut Vec<String>| match crate::procipc::unit_of(pid) {
                Ok(Some(u)) if u.starts_with("nagiwrap-") => {
                    unconfirmed.push(format!("pid {pid} ({u}): {why}"))
                }
                Ok(_) => {}
                Err(e) => unconfirmed.push(format!("pid {pid}: {why}; {e}")),
            };
        let target = match std::fs::read_link(&link) {
            Ok(t) => t,
            Err(x) if crate::procipc::gone(&x) => continue,
            Err(x) => {
                unreadable(
                    format!("its executable cannot be read ({})", x.kind()),
                    &mut unconfirmed,
                );
                continue;
            }
        };
        let t = target.to_string_lossy();
        let deleted = t.ends_with(" (deleted)");
        let t = t.strip_suffix(" (deleted)").unwrap_or(&t);
        let installed = t == crate::deploy::BINARY
            || t == format!("{}{}", crate::deploy::EL7_ROOT, crate::deploy::BINARY);
        if !installed {
            continue;
        }
        let st = match rustix::fs::stat(link.as_str()) {
            Ok(st) => st,
            Err(rustix::io::Errno::NOENT) | Err(rustix::io::Errno::SRCH) => continue,
            Err(x) => {
                unconfirmed.push(format!(
                    "pid {pid}: the executable it runs cannot be identified ({})",
                    e(x)
                ));
                continue;
            }
        };
        out.push((pid, id_of(&st).0, id_of(&st).1, deleted));
    }
    if !unconfirmed.is_empty() {
        return Err(format!(
            "the executable of a Nagiwrap process cannot be confirmed ({})",
            unconfirmed.join("; ")
        ));
    }
    Ok(out)
}
