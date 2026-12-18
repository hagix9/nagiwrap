//! The local DB store: the only code that writes the DB area, called only
//! by `db import` (explicit CLI). `scan`, `assess`, `db status` and
//! `db verify` never call it: they only read.
//!
//! Layout of the DB directory (default `/var/lib/nagiwrap/db`):
//!
//! | file | content |
//! |---|---|
//! | `db.store` | the verified bundle in use and its rollback protection state, in one file (`dbsig::encode_store`) |
//! | `lock` | `flock` target: one import at a time (0600) |
//! | `.db.store.tmp` | the next store while it is written (removed on failure) |
//!
//! **Single commit point (P2-1-B02).** The DB and the state that protects
//! it are one file, replaced by one `rename`: a reader sees the old pair or
//! the new pair, never one of each. An import verifies the whole signature
//! chain, the document and the time before anything is written (with no
//! trust anchor or a bad signature nothing is created). The new store is
//! written to `.db.store.tmp` (`O_CREAT | O_EXCL | O_NOFOLLOW`, mode 0644),
//! `fsync`ed and renamed over `db.store`; then the directory is `fsync`ed.
//!
//! - Failure before the rename (write error, disk full, `fsync`, crash):
//!   `db.store` is the old one, valid with its own state; the temporary
//!   file is removed (or by the next import, which holds the lock).
//! - The rename is the commit. A failure of the directory `fsync` after it
//!   is reported as "result not certain" (exit 70), never as success: the
//!   rename may not survive a power loss. Both possible stores are
//!   complete, consistent pairs; the next `db status` shows which one is in
//!   use and importing the same file again completes it. Nothing ever goes
//!   back to an older store by itself.
//! - What a power loss can do depends on the filesystem honouring `fsync`
//!   and `rename` (XFS and ext4 on EL7-EL10, the filesystems the strict
//!   rules allow). This is the design guarantee; it was exercised here by
//!   failure injection at each step, not by cutting power.
//!
//! **Trust (P2-1-B01, B04).** The directory is reached with `safefs` (no
//! symlink on the way; for a privileged process every directory up to `/`
//! root-owned and not writable by others), must belong to root (an
//! ordinary user: root or that user) and not be group- or world-writable.
//! Existing files are only opened after they were pinned and checked
//! (`safefs::read_pinned_at`, `safefs::open_existing_at`: no FIFO,
//! socket, device, directory or symlink is opened); new files are created
//! with `O_EXCL`. The store must pass `safefs::db_store_trust` like at
//! every read. Missing directories (at most three levels) are created with
//! mode 0755. The store is 0644: its contents are not secret (signed public
//! data and serials); what matters is that only root can change it.

use crate::dbsig::{
    self, AnyBundle, Bundle, RevocationBundle, TimeCheck, TrustAnchors, TrustState, VerifyError,
    STORE,
};
use crate::host::Unavail;
use crate::safefs::{self, Policy};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;

const LOCK: &str = "lock";
const MAX_CREATE_LEVELS: usize = 3;

/// Points of an import at which tests may inject a failure (the hook
/// returns an error) or a crash (the hook panics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The temporary store file is about to be created.
    BeforeWrite,
    /// The temporary store file is written, not yet synced.
    BeforeSync,
    /// The temporary store file is written and synced, not renamed.
    BeforeRename,
    /// The store was renamed into place (committed); the directory is about
    /// to be synced. An error here stands for a failed directory `fsync`.
    BeforeDirSync,
    /// Committed and the directory synced.
    AfterCommit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Imported {
    pub serial: u64,
    pub previous_serial: Option<u64>,
    /// The same bundle was already in use: nothing was written.
    pub unchanged: bool,
    pub expires_at: i64,
    pub signing_epoch: u64,
    pub failed_sources: Vec<String>,
}

/// Result of importing a revocation-only bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationsImported {
    pub seq: u64,
    pub previous_seq: Option<u64>,
    /// The same list was already in force: nothing was written.
    pub unchanged: bool,
    pub revoked_epochs: Vec<u64>,
    pub min_valid_epoch: u64,
    /// The DB in use (if any) is signed by a key that is revoked now: it is
    /// no longer used for judgments.
    pub current_db_revoked: bool,
    pub has_db: bool,
}

/// Result of `db import` for either kind of bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Db(Imported),
    Revocations(RevocationsImported),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    /// The bundle was refused; nothing was written.
    Rejected(VerifyError),
    /// The DB area could not be used or written. `kept`: the DB in use is
    /// known to be unchanged; otherwise the result is not certain (the new
    /// store was committed but its durability was not confirmed).
    Io { detail: String, kept: bool },
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ImportError::Rejected(e) => write!(f, "rejected: {}", e),
            ImportError::Io { detail, kept } => write!(
                f,
                "{} ({})",
                detail,
                if *kept {
                    "the DB in use was not changed"
                } else {
                    "the result is not certain: the new DB may or may not be in use; run `nagiwrap db status`, then import the same file again"
                }
            ),
        }
    }
}

fn io(detail: impl Into<String>) -> ImportError {
    ImportError::Io {
        detail: detail.into(),
        kept: true,
    }
}

fn errno_text(e: rustix::io::Errno) -> String {
    std::io::Error::from(e).kind().to_string()
}

/// Verify a bundle for import against `state` and the clock. An import
/// accepts only a DB that is usable now.
pub fn check(
    bundle: &Bundle,
    anchors: &TrustAnchors,
    state: &TrustState,
    now: i64,
) -> Result<dbsig::Verified, VerifyError> {
    let v = dbsig::verify(bundle, anchors, state)?;
    match dbsig::time_check(&v, state.last_import_at, now) {
        TimeCheck::Ok => Ok(v),
        TimeCheck::Anomaly => Err(VerifyError::new(
            "time_anomaly",
            "the host clock is before the DB or signing key start time or the last import (nagiwrap never changes the clock)",
        )),
        TimeCheck::DbExpired => Err(VerifyError::new("db_expired", "the DB has expired")),
        TimeCheck::KeyExpired => Err(VerifyError::new(
            "signing_key_expired",
            "the DB signing key has expired",
        )),
    }
}

/// Import a bundle (see the module comment).
pub fn import(
    dir: &str,
    text: &str,
    anchors: &TrustAnchors,
    now: i64,
) -> Result<Imported, ImportError> {
    import_with(dir, text, anchors, now, safefs::privileged(), &mut |_| {
        Ok(())
    })
}

/// [`import`] with the strict rule given and a fault-injection hook (a DB
/// bundle only).
pub fn import_with(
    dir: &str,
    text: &str,
    anchors: &TrustAnchors,
    now: i64,
    strict: bool,
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<Imported, ImportError> {
    let bundle = Bundle::parse(text)
        .map_err(|e| ImportError::Rejected(VerifyError::new("malformed_bundle", e)))?;
    import_db(dir, &bundle, text, anchors, now, strict, hook)
}

/// Import either kind of bundle (`db import`).
pub fn import_any(
    dir: &str,
    text: &str,
    anchors: &TrustAnchors,
    now: i64,
) -> Result<Outcome, ImportError> {
    import_any_with(dir, text, anchors, now, safefs::privileged(), &mut |_| {
        Ok(())
    })
}

/// [`import_any`] with the strict rule given and a fault-injection hook.
pub fn import_any_with(
    dir: &str,
    text: &str,
    anchors: &TrustAnchors,
    now: i64,
    strict: bool,
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<Outcome, ImportError> {
    match AnyBundle::parse(text)
        .map_err(|e| ImportError::Rejected(VerifyError::new("malformed_bundle", e)))?
    {
        AnyBundle::Db(b) => import_db(dir, &b, text, anchors, now, strict, hook).map(Outcome::Db),
        AnyBundle::Revocations(r) => {
            import_revocations(dir, &r, anchors, now, strict, hook).map(Outcome::Revocations)
        }
    }
}

/// The store in place: its state and bundle text (`None`: no store yet).
/// A store that cannot be read, trusted, parsed or bound to its state is
/// never imported over: that would start the rollback protection over
/// (P2-1-R1-NB01: the same binding rule as every reader).
fn read_store(dfd: &OwnedFd, strict: bool) -> Result<(TrustState, Option<String>), ImportError> {
    let rej = |code: &'static str, d: String| ImportError::Rejected(VerifyError::new(code, d));
    match safefs::read_pinned_at(dfd, STORE, dbsig::MAX_STORE, strict) {
        Err(Unavail::NotFound) => Ok((TrustState::default(), None)),
        Err(e) => Err(rej(
            "store_unreadable",
            format!("the DB in use cannot be read ({})", e.code()),
        )),
        Ok(p) => {
            let euid = rustix::process::geteuid().as_raw();
            let dmeta = dir_meta(dfd)?;
            if let Err(why) = safefs::db_store_trust(&dmeta, &p.meta, p.nlink, euid, strict) {
                return Err(rej("db_files_not_trusted", why.to_string()));
            }
            let (st, cur) = dbsig::parse_store(&p.text)
                .map_err(|e| rej("store_invalid", format!("the DB in use is damaged ({})", e)))?;
            dbsig::store_binding(&st, cur).map_err(|e| {
                rej(
                    "store_invalid",
                    format!("the DB in use is damaged ({})", e.detail),
                )
            })?;
            let cur = cur.to_string();
            Ok((st, Some(cur)))
        }
    }
}

fn import_db(
    dir: &str,
    bundle: &Bundle,
    text: &str,
    anchors: &TrustAnchors,
    now: i64,
    strict: bool,
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<Imported, ImportError> {
    // Everything that does not depend on the local state is checked
    // before the DB area is touched (no directory is created for a bundle
    // that cannot be accepted).
    check(bundle, anchors, &TrustState::default(), now).map_err(ImportError::Rejected)?;
    let dfd = open_dir(dir, strict, MAX_CREATE_LEVELS)?;
    let _lock = lock(&dfd, strict)?;
    let (state, current) = read_store(&dfd, strict)?;
    let v = check(bundle, anchors, &state, now).map_err(ImportError::Rejected)?;
    let previous_serial = state.current.as_ref().map(|c| c.serial);
    let mut next = dbsig::next_state(&state, &v, now).map_err(ImportError::Rejected)?;
    let same_state = {
        let mut a = next.clone();
        a.last_import_at = state.last_import_at;
        a == state
    };
    let same_current = current.as_deref() == Some(text);
    let out = Imported {
        serial: v.doc.serial,
        previous_serial,
        unchanged: same_state && same_current,
        expires_at: v.doc.expires_at,
        signing_epoch: v.cert.epoch,
        failed_sources: v.doc.failed_sources(),
    };
    if out.unchanged {
        // The same store is already in place, but an earlier import may
        // have stopped after its `rename` and before the directory was
        // synced (reported as uncertain, with this command as the next
        // step). The store's contents were synced before that rename, so
        // syncing the directory now makes it durable; a failure is
        // reported as uncertain again, never as success.
        hook(Step::BeforeDirSync).map_err(|e| uncertain(e.kind().to_string()))?;
        rustix::fs::fsync(&dfd).map_err(|e| uncertain(errno_text(e)))?;
        return Ok(out);
    }
    if same_state {
        next.last_import_at = state.last_import_at;
    }
    commit(&dfd, dbsig::encode_store(&next, text).as_bytes(), hook)?;
    Ok(out)
}

/// Apply a revocation-only bundle (`01` §6.2): the revocation part of the
/// state changes in the same single commit; the DB in use stays in the
/// store (a DB of a revoked key is then refused by every reader). Works
/// with no DB at all: the result is a revocation-only store.
fn import_revocations(
    dir: &str,
    rb: &RevocationBundle,
    anchors: &TrustAnchors,
    now: i64,
    strict: bool,
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<RevocationsImported, ImportError> {
    dbsig::verify_revocations(rb, anchors, &TrustState::default(), now)
        .map_err(ImportError::Rejected)?;
    let dfd = open_dir(dir, strict, MAX_CREATE_LEVELS)?;
    let _lock = lock(&dfd, strict)?;
    let (state, current) = read_store(&dfd, strict)?;
    let v = dbsig::verify_revocations(rb, anchors, &state, now).map_err(ImportError::Rejected)?;
    let next = dbsig::next_state_revocations(&state, &v, now).map_err(ImportError::Rejected)?;
    let current_db_revoked = state
        .current
        .as_ref()
        .is_some_and(|c| v.revoked_epochs.contains(&c.epoch) || c.epoch < v.min_valid_epoch);
    let out = RevocationsImported {
        seq: v.revocations.seq,
        previous_seq: state.revocation_seq,
        unchanged: v.already,
        revoked_epochs: v.revoked_epochs.iter().copied().collect(),
        min_valid_epoch: v.min_valid_epoch,
        current_db_revoked,
        has_db: state.current.is_some(),
    };
    if out.unchanged {
        hook(Step::BeforeDirSync).map_err(|e| uncertain(e.kind().to_string()))?;
        rustix::fs::fsync(&dfd).map_err(|e| uncertain(errno_text(e)))?;
        return Ok(out);
    }
    commit(
        &dfd,
        dbsig::encode_store(&next, current.as_deref().unwrap_or("")).as_bytes(),
        hook,
    )?;
    Ok(out)
}

/// A failure after the new store is in place: the result is not certain.
fn uncertain(e: String) -> ImportError {
    ImportError::Io {
        detail: format!(
            "the new DB was put in place but could not be made durable ({})",
            e
        ),
        kept: false,
    }
}

fn dir_meta(dfd: &OwnedFd) -> Result<crate::host::Meta, ImportError> {
    let st = rustix::fs::fstat(dfd).map_err(|e| io(errno_text(e)))?;
    #[allow(clippy::unnecessary_cast)]
    let mode = st.st_mode as u32;
    Ok(crate::host::Meta {
        kind: crate::host::Kind::Dir,
        mode: mode & 0o7777,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size as u64,
    })
}

/// Open the DB directory, creating missing directories (at most `levels`).
fn open_dir(dir: &str, strict: bool, levels: usize) -> Result<OwnedFd, ImportError> {
    if dir.is_empty() || dir.ends_with("/.") || dir.ends_with("/..") || dir == "." || dir == ".." {
        return Err(io("the DB directory path is not valid"));
    }
    let path = dir.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let (parent, name) = match safefs::resolve_opts(path, Policy::NoSymlinks, false, strict) {
        Ok(x) => x,
        Err(crate::host::Unavail::NotFound) if levels > 0 => {
            let up = match path.rsplit_once('/') {
                Some(("", _)) | None => {
                    return Err(io("a directory of the DB path does not exist"))
                }
                Some((up, _)) => up,
            };
            drop(open_dir(up, strict, levels - 1)?);
            safefs::resolve_opts(path, Policy::NoSymlinks, false, strict)
                .map_err(|e| io(format!("DB directory path: {}", e.code())))?
        }
        Err(e) => return Err(io(format!("DB directory path: {}", e.code()))),
    };
    if name.is_empty() || name == "." || name == ".." {
        return Err(io("the DB directory path is not valid"));
    }
    let created = match rustix::fs::mkdirat(&parent, name.as_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(e) => {
            return Err(io(format!(
                "cannot create the DB directory: {}",
                errno_text(e)
            )))
        }
    };
    let fd = rustix::fs::openat(
        &parent,
        name.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io(format!("cannot open the DB directory: {}", errno_text(e))))?;
    if created {
        // umask may have narrowed it; ordinary users must be able to read
        // the (public, signed) DB.
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| {
            io(format!(
                "cannot set the DB directory mode: {}",
                errno_text(e)
            ))
        })?;
        // Make the new directory itself and its entry in the parent
        // durable before anything is written into it (P2-1-R1-NB02): a
        // power loss must not leave a committed store in a directory
        // whose own entry was never written.
        rustix::fs::fsync(&fd)
            .and_then(|_| rustix::fs::fsync(&parent))
            .map_err(|e| {
                io(format!(
                    "cannot sync the new DB directory: {}",
                    errno_text(e)
                ))
            })?;
    }
    safefs::db_dir_ok(&fd, strict).map_err(io)?;
    Ok(fd)
}

struct Lock(#[allow(dead_code)] OwnedFd);

/// Take the import lock. A new lock file is created with `O_EXCL` (always a
/// fresh regular file); an existing one is opened only after it was pinned
/// and checked (P2-1-B04): a regular file with one link, owned by root (an
/// ordinary user: root or that user), not group- or world-writable.
fn lock(dfd: &OwnedFd, strict: bool) -> Result<Lock, ImportError> {
    let euid = rustix::process::geteuid().as_raw();
    let fd = match rustix::fs::openat(
        dfd,
        LOCK,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::EXIST) => {
            let (fd, m, nlink) = safefs::open_existing_at(dfd, LOCK, strict).map_err(|e| {
                io(format!(
                    "the DB lock file is not a regular file ({})",
                    e.code()
                ))
            })?;
            let owner_ok = m.uid == 0 || (!strict && m.uid == euid);
            if nlink != 1 || !owner_ok || m.mode & 0o022 != 0 {
                return Err(io(
                    "the DB lock file is not a regular file of root or this user with one link",
                ));
            }
            fd
        }
        Err(e) => {
            return Err(io(format!(
                "cannot create the DB lock file: {}",
                errno_text(e)
            )))
        }
    };
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock(fd)),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(io("another `db import` is running")),
        Err(e) => Err(io(format!("cannot lock the DB: {}", errno_text(e)))),
    }
}

/// Write the new store and commit it with one `rename` (see the module
/// comment for what each failure leaves behind).
fn commit(
    dfd: &OwnedFd,
    bytes: &[u8],
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<(), ImportError> {
    let tmp = format!(".{}.tmp", STORE);
    let fail = |what: &str, e: String| io(format!("cannot write the DB: {}: {}", what, e));
    hook(Step::BeforeWrite).map_err(|e| fail("write", e.kind().to_string()))?;
    // A temporary file left by a crashed import (we hold the lock). Only
    // the name is removed; nothing is opened.
    match rustix::fs::unlinkat(dfd, tmp.as_str(), AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(fail("remove stale temporary file", errno_text(e))),
    }
    let fd = rustix::fs::openat(
        dfd,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|e| fail("create", errno_text(e)))?;
    let r = (|| -> Result<(), String> {
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o644)).map_err(errno_text)?;
        let st = rustix::fs::fstat(&fd).map_err(errno_text)?;
        if st.st_nlink != 1 {
            return Err("temporary file is not fresh".into());
        }
        let mut f = File::from(fd);
        f.write_all(bytes).map_err(|e| e.kind().to_string())?;
        hook(Step::BeforeSync).map_err(|e| e.kind().to_string())?;
        f.sync_all().map_err(|e| e.kind().to_string())?;
        hook(Step::BeforeRename).map_err(|e| e.kind().to_string())?;
        rustix::fs::renameat(dfd, tmp.as_str(), dfd, STORE).map_err(errno_text)
    })();
    if let Err(e) = r {
        let _ = rustix::fs::unlinkat(dfd, tmp.as_str(), AtFlags::empty());
        return Err(fail("write", e));
    }
    // Committed. From here a failure makes the result uncertain.
    hook(Step::BeforeDirSync).map_err(|e| uncertain(e.kind().to_string()))?;
    rustix::fs::fsync(dfd).map_err(|e| uncertain(errno_text(e)))?;
    hook(Step::AfterCommit).map_err(|e| uncertain(e.kind().to_string()))?;
    Ok(())
}
