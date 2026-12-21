//! The change ledger and transaction foundation (Phase 4-1, hardened in
//! Phase 4-1-R1; design `docs/phase4/01` and `docs/phase4/03`): the
//! durable record that lets a later `apply` / `rollback` / `uninstall`
//! undo exactly what Nagiwrap changed — and nothing else.
//!
//! Schema 2 separates the *introduction baseline* (the pre-introduction
//! systemd/file/account/group state, established by the first apply of a
//! cycle and never overwritten by later transactions of that cycle) from
//! the *current transaction* (the in-flight operation). Both live in the
//! one atomically-replaced `ledger.json`, so a crash can never leave a
//! new transaction paired with a lost baseline (P41-B03). Schema 1
//! records are refused, never converted (P41-B05).
//!
//! Safety rules (mirroring the DB store, `dbstore`):
//!
//! - the ledger directory is resolved without symlinks and checked
//!   (`safefs::db_dir_ok`); the file is read pinned (O_PATH first, so a
//!   FIFO/device/socket swapped in at the path is refused without being
//!   opened), size-bounded, and its owner/mode/link-count are checked;
//! - reads and writes both run the same semantic validation
//!   (`validate_ledger`): required fields, no unknown fields, no
//!   duplicate JSON keys (strict `sjson`), op/phase and step-state
//!   consistency, ranges and lengths (P41-B05);
//! - writes go to a fresh unique temporary file (O_EXCL, 0600), are
//!   synced, renamed over `ledger.json`, and the directory is synced.
//!   A failure before the rename leaves the old record; a failure after
//!   it is *uncertain*. A `Txn` whose persistence failed is poisoned:
//!   no further transition is accepted through it, and its in-memory
//!   record never advances past a failed pre-rename save (P41-B05);
//! - one transaction at a time under an `flock` (the kernel releases it
//!   when the holder dies, so a stale lock file alone never blocks);
//! - a failed or interrupted transaction blocks a new one. Only a
//!   `preparing` record with every step still planned may be superseded,
//!   because the executor persists `mark_applying` before its first
//!   external change (P41-B01);
//! - transitions are strict (P41-B02): preparation cannot complete
//!   directly, steps complete only in flight, completion requires every
//!   step done and explicit external-verification evidence.
//!
//! Phase 4-1-R2 (design `docs/phase4/05`) adds, in schema 3:
//!
//! - the *managed-asset register* (`managed`): every unit, socket,
//!   drop-in, file, directory, account and group Nagiwrap created or took
//!   over, with its pre-creation state, origin (created / pre-existing),
//!   the attributes Nagiwrap established and its management state. It is
//!   carried unchanged into every later transaction of the cycle; an
//!   entry is released only by an uninstall that observed the asset gone
//!   (created) or back at its pre-introduction state (pre-existing), and a
//!   save that would drop or rewrite an entry is refused (P41-R1-B01);
//! - an explicit start table (`start_decision`): every derived state ×
//!   operation is begin, no-op, refused or recovery-required. Rollback
//!   ends in `rolled_back` (publication restored, managed assets kept,
//!   baseline kept); only a verified uninstall that released every asset
//!   ends in `removed`, the one state that closes a cycle (P41-R1-B02);
//! - a cross-process start contract: `begin` takes the lock, re-syncs the
//!   ledger file and directory (so a rename whose directory sync failed
//!   in an earlier process is made durable before it is trusted), re-reads
//!   and validates the record, reconciles it with reality through the
//!   caller's [`Reality`], and only then consults the start table; any
//!   step that cannot be confirmed refuses the start (P41-R1-B03);
//! - completion is verified by the ledger itself through [`Reality`]
//!   (no caller-asserted "verified" flag), and a failed or unconfirmed
//!   final verification is recordable as a failure kind even when every
//!   step is done (R1-NB01/NB02).
//!
//! Phase 4-2 (design `docs/phase4/07`) adds, in schema 4:
//!
//! - the *asset intent* of each step (`steps[].asset`): the asset a step
//!   creates or removes is fixed when the transaction begins and is
//!   persisted with the step's pre-change state before any external
//!   change (P42-G01). An apply is complete only when every asset its
//!   steps intended is registered (or, for a publication link, observed
//!   present); `record_asset` accepts only an asset its step intended;
//! - the symlink target in snapshots (`link_target`) and the `link`
//!   asset type (enable/mask links of the publication path; never in the
//!   register: their presence follows the phase);
//! - recovery through the ordinary operations: a failed or interrupted
//!   apply or rollback can be followed by `rollback` or `uninstall`, a
//!   failed or interrupted uninstall by `uninstall`. An asset that the
//!   failed apply intended to create (absent before, persisted) and that
//!   exists now is registered as created by that apply when the recovery
//!   begins (*adoption*); nothing without such an intent is ever adopted.
//!
//! Phase 4-2-R1 (design `docs/phase4/09`) adds, in schema 5:
//!
//! - *creation evidence* (`steps[].proof`, `managed[].proof`): an intent
//!   alone never proves that Nagiwrap created an object (P42-B01). A step
//!   that creates something is recorded `started` before the change; the
//!   identity of what it created is persisted as soon as it exists — the
//!   device/inode of a file or directory (created with `O_EXCL` /
//!   `mkdirat` at its name, never replacing anything), or for an account
//!   an unpredictable per-transaction token that `useradd` writes into the
//!   account's comment field atomically with the account. Content and
//!   attribute equality are never used as evidence of who created it;
//! - adoption at the start of a recovery registers an object as
//!   Nagiwrap's only with that evidence. An object at an intended name
//!   whose step was never started is a third party's (never registered,
//!   never removed). One that may have been created in the short window
//!   before its evidence was persisted is registered `unconfirmed`: it is
//!   never removed or changed by Nagiwrap, it is reported, and no
//!   recovery that would leave it is recorded as complete;
//! - the pre-introduction publication path in the baseline: the
//!   listeners on ports 80/443 and the unauthenticated response of the
//!   Nagios CGI on each of them (P42-B03), which `rollback` and
//!   `uninstall` must find again before they record completion.
//!
//! This module executes no external operation: callers record each step
//! before/after they perform it (`install` drives it).

use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;

pub const SCHEMA: u32 = 6;
/// The previous schema, still read (Phase 4-2-R2): it differs only in
/// carrying no link evidence, so its links are read as unconfirmed
/// (never promoted to Nagiwrap's). New dedicated records keep schema 6.
pub const SCHEMA_PREV: u32 = 5;
/// Phase 1 coexistence schema. A record using this schema carries the
/// mode and the coexistence record (Apache Nagios configuration backup,
/// placeholder and listen ports). Existing schema 5/6 records are read
/// unchanged as dedicated records.
pub const SCHEMA_COEXIST: u32 = 7;
pub const FILE: &str = "ledger.json";
const LOCK: &str = "ledger.lock";
const MAX_LEDGER: u64 = 1024 * 1024;
const MAX_STEPS: usize = 256;
const MAX_UNITS: usize = 256;
const MAX_ASSETS: usize = 256;
const MAX_ACCOUNTS: usize = 256;
const MAX_TEMP_TRIES: usize = 8;
const MAX_LISTENERS: usize = 64;
/// Timestamps are seconds; 2100-01-01 keeps out-of-range values out.
const MAX_TIME: i64 = 4_102_444_800;

/// Where the ledger lives on a production host (created by apply in
/// Phase 4-2; read-only commands never create it).
pub const DEFAULT_DIR: &str = "/var/lib/nagiwrap";

/// Fault-injection points for tests (the hook returns an error).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    BeforeWrite,
    MidWrite,
    BeforeSync,
    BeforeRename,
    BeforeDirSync,
    AfterCommit,
    /// The start-time re-sync of `begin` (P41-R1-B03).
    Resync,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerError {
    /// A fixed-word refusal (locked, incomplete transaction, bad
    /// transition, poisoned transaction…).
    Refused(String),
    /// The stored record is corrupt or from an unknown schema.
    Corrupt(String),
    /// I/O failure. `committed` is true when the rename already happened
    /// (the result is uncertain, never a success); `stage` names where
    /// it failed — `write`, `sync`, `rename`, `dir_sync` or
    /// `after_commit` (P41-B05).
    Io {
        detail: String,
        committed: bool,
        stage: &'static str,
    },
    /// Completion was not recorded: the ledger's own verification through
    /// [`Reality`] found a mismatch (`VerificationFailed`) or could not
    /// confirm the result (`VerificationUnknown`). The transaction stays
    /// in flight; the caller may record it with [`Txn::fail`]
    /// (R1-NB01/NB02). Never a success.
    Unverified(FailureKind),
}

impl LedgerError {
    fn refused(s: &str) -> LedgerError {
        LedgerError::Refused(s.to_string())
    }
    fn io(s: String) -> LedgerError {
        LedgerError::Io {
            detail: s,
            committed: false,
            stage: "write",
        }
    }
    fn io_stage(s: String, stage: &'static str) -> LedgerError {
        LedgerError::Io {
            detail: s,
            committed: false,
            stage,
        }
    }
    fn uncertain(s: String, stage: &'static str) -> LedgerError {
        LedgerError::Io {
            detail: s,
            committed: true,
            stage,
        }
    }
    /// The fixed word for logs/output (never a secret or a path value
    /// beyond the fixed file names).
    pub fn code(&self) -> &'static str {
        match self {
            LedgerError::Refused(_) => "refused",
            LedgerError::Corrupt(_) => "corrupt",
            LedgerError::Io {
                committed: true, ..
            } => "uncertain",
            LedgerError::Io {
                committed: false, ..
            } => "io_failed",
            LedgerError::Unverified(k) => k.as_str(),
        }
    }
    /// The persistence stage of an `Io` error (`""` for refused/corrupt).
    pub fn stage(&self) -> &'static str {
        match self {
            LedgerError::Io { stage, .. } => stage,
            _ => "",
        }
    }
    /// Whether the rename already happened (result uncertain).
    pub fn committed(&self) -> bool {
        matches!(
            self,
            LedgerError::Io {
                committed: true,
                ..
            }
        )
    }
    pub fn detail(&self) -> &str {
        match self {
            LedgerError::Refused(s) | LedgerError::Corrupt(s) => s,
            LedgerError::Io { detail, .. } => detail,
            LedgerError::Unverified(_) => "the completion could not be verified",
        }
    }
}

/// The operation a transaction records its intent for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Apply,
    Rollback,
    Uninstall,
}

impl Op {
    pub fn as_str(&self) -> &'static str {
        match self {
            Op::Apply => "apply",
            Op::Rollback => "rollback",
            Op::Uninstall => "uninstall",
        }
    }
}

/// Transaction phases, persisted before the work they describe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Recorded before any external change; may be superseded only
    /// while every step is still planned (the executor persists
    /// `mark_applying` before its first external change).
    Preparing,
    /// External changes are being executed (not yet verified).
    Applying,
    /// Verified complete (apply finished).
    Applied,
    /// Removal (rollback/uninstall) is being executed.
    Removing,
    /// Rollback verified complete: the publication path is restored, the
    /// managed assets remain (still registered) and the baseline is kept
    /// (P41-R1-B02). Not the end of the cycle.
    RolledBack,
    /// Uninstall verified complete: every managed asset released. The
    /// only state that ends an introduction cycle.
    Removed,
    /// Stopped with a recorded reason; no automatic rollback happened.
    /// Blocks a new transaction until an explicit recovery decision.
    Failed,
}

impl Phase {
    pub fn as_str(&self) -> &'static str {
        match self {
            Phase::Preparing => "preparing",
            Phase::Applying => "applying",
            Phase::Applied => "applied",
            Phase::Removing => "removing",
            Phase::RolledBack => "rolled_back",
            Phase::Removed => "removed",
            Phase::Failed => "failed",
        }
    }
    /// A phase that means work may be half-done: a new transaction is
    /// refused and recovery by an explicit administrator decision is
    /// needed (Phase 4-2).
    pub fn is_incomplete(&self) -> bool {
        matches!(self, Phase::Applying | Phase::Removing)
    }
    /// The in-flight phase of an operation.
    fn in_flight(op: Op) -> Phase {
        match op {
            Op::Apply => Phase::Applying,
            Op::Rollback | Op::Uninstall => Phase::Removing,
        }
    }
    /// The verified-complete phase of an operation.
    pub fn done(op: Op) -> Phase {
        match op {
            Op::Apply => Phase::Applied,
            Op::Rollback => Phase::RolledBack,
            Op::Uninstall => Phase::Removed,
        }
    }
    fn parse(s: &str) -> Option<Phase> {
        Some(match s {
            "preparing" => Phase::Preparing,
            "applying" => Phase::Applying,
            "applied" => Phase::Applied,
            "removing" => Phase::Removing,
            "rolled_back" => Phase::RolledBack,
            "removed" => Phase::Removed,
            "failed" => Phase::Failed,
            _ => return None,
        })
    }
}

/// Why a transaction stopped (fixed vocabulary, R1-NB02). Recorded in a
/// `failed` record; no automatic rollback follows any of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// Stopped before every step ran (no step failed).
    Aborted,
    /// A step failed or its outcome is unknown.
    ExecutionFailed,
    /// Every step ran; the final verification found a mismatch.
    VerificationFailed,
    /// Every step ran; the final verification could not be confirmed.
    VerificationUnknown,
    /// Every step ran; the publication path does not match.
    PublicationMismatch,
    /// Rollback/uninstall could not restore the pre-introduction state.
    RestoreIncomplete,
    /// A save's durability became uncertain.
    PersistenceUncertain,
}

impl FailureKind {
    pub const ALL: [FailureKind; 7] = [
        FailureKind::Aborted,
        FailureKind::ExecutionFailed,
        FailureKind::VerificationFailed,
        FailureKind::VerificationUnknown,
        FailureKind::PublicationMismatch,
        FailureKind::RestoreIncomplete,
        FailureKind::PersistenceUncertain,
    ];
    pub fn as_str(&self) -> &'static str {
        match self {
            FailureKind::Aborted => "aborted",
            FailureKind::ExecutionFailed => "execution_failed",
            FailureKind::VerificationFailed => "verification_failed",
            FailureKind::VerificationUnknown => "verification_unknown",
            FailureKind::PublicationMismatch => "publication_mismatch",
            FailureKind::RestoreIncomplete => "restore_incomplete",
            FailureKind::PersistenceUncertain => "persistence_uncertain",
        }
    }
    fn parse(s: &str) -> Option<FailureKind> {
        FailureKind::ALL.into_iter().find(|k| k.as_str() == s)
    }
    /// Kinds that describe a finished execution (every step done).
    fn needs_all_done(&self) -> bool {
        matches!(
            self,
            FailureKind::VerificationFailed
                | FailureKind::VerificationUnknown
                | FailureKind::PublicationMismatch
        )
    }
    /// Kinds that describe an unfinished execution.
    fn needs_not_all_done(&self) -> bool {
        matches!(self, FailureKind::Aborted | FailureKind::ExecutionFailed)
    }
}

/// The type of a managed asset (P41-R1-B01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssetType {
    Unit,
    Socket,
    Dropin,
    File,
    Directory,
    User,
    Group,
    /// A symlink of the publication path (enable or mask link). Only in
    /// step intents and the baseline, never in the register.
    Link,
}

impl AssetType {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssetType::Unit => "unit",
            AssetType::Socket => "socket",
            AssetType::Dropin => "dropin",
            AssetType::File => "file",
            AssetType::Directory => "directory",
            AssetType::User => "user",
            AssetType::Group => "group",
            AssetType::Link => "link",
        }
    }
    pub fn parse(s: &str) -> Option<AssetType> {
        [
            AssetType::Unit,
            AssetType::Socket,
            AssetType::Dropin,
            AssetType::File,
            AssetType::Directory,
            AssetType::User,
            AssetType::Group,
            AssetType::Link,
        ]
        .into_iter()
        .find(|t| t.as_str() == s)
    }
    /// Accounts are identified by name, everything else by path.
    pub fn is_account(&self) -> bool {
        matches!(self, AssetType::User | AssetType::Group)
    }
    /// The snapshot kind a path asset of this type must have.
    /// Phase 4-3-R2: a regular file of the layout (a unit or socket file,
    /// a drop-in, any other file): what a refresh may replace.
    pub fn is_file_like(&self) -> bool {
        matches!(
            self,
            AssetType::Unit | AssetType::Socket | AssetType::Dropin | AssetType::File
        )
    }

    pub fn snapshot_kind(&self) -> &'static str {
        match self {
            AssetType::Directory => "directory",
            AssetType::Link => "symlink",
            _ => "file",
        }
    }
}

/// Whether Nagiwrap created the asset or took over an existing one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Absent before Nagiwrap created it: uninstall removes it.
    Created,
    /// Existed before introduction: never a deletion target; uninstall
    /// returns it to its recorded pre-introduction state.
    Preexisting,
}

impl Origin {
    pub fn as_str(&self) -> &'static str {
        match self {
            Origin::Created => "created",
            Origin::Preexisting => "preexisting",
        }
    }
}

/// Management state of a registered asset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetState {
    /// Nagiwrap manages it (present in the state recorded in `expected`).
    Managed,
    /// An uninstall observed it removed (created) or restored
    /// (pre-existing). Only inside an uninstall transaction.
    Released,
    /// Schema 5 (P42-B01): an object at a name an interrupted apply
    /// intended, that the apply may have created before its creation
    /// evidence was persisted. Nagiwrap cannot prove it is its own: it is
    /// never removed or changed, it is reported, and it blocks a verified
    /// removal until it is gone (then an uninstall releases the entry).
    Unconfirmed,
}

impl AssetState {
    pub fn as_str(&self) -> &'static str {
        match self {
            AssetState::Managed => "managed",
            AssetState::Released => "released",
            AssetState::Unconfirmed => "unconfirmed",
        }
    }
}

/// Creation evidence (schema 5, P42-B01): what identifies an object as
/// the one a step created. Never derived from content or attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// The device and inode of the file or directory the step created at
    /// its name (`O_EXCL` / `mkdirat`: never an existing object),
    /// persisted right after it existed and before it was filled.
    Inode { dev: u64, ino: u64 },
    /// A per-transaction random token, fixed in the plan before the
    /// account exists and written by `useradd` into the account's
    /// comment field in the same operation that creates the account (and,
    /// with `-U`, its private group).
    Token(u64),
    /// Schema 6 (Phase 4-2-R2, P42-R1-B01): the device, inode and inode
    /// change time of the symlink a step created at its name (creating a
    /// symlink never replaces anything), observed without following it right
    /// after it existed and persisted before anything else. A link
    /// carries no content of its own, so the change time is part of the
    /// evidence: an inode number freed by a removal and reused for a new
    /// link has a later change time. The link target is never evidence.
    Link { dev: u64, ino: u64, ctime_ns: i64 },
}

/// Where the creation evidence of a publication link stands in a record
/// (schema 6, P42-R1-B01), see [`link_evidence`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkEvidence {
    /// The record says Nagiwrap made the link at that name with this
    /// identity and has not removed it.
    Proven(Proof),
    /// A step of the record may have created a link at that name, but
    /// its identity was never persisted (an interruption right after
    /// the symlink was created, or a record of schema 5): never removed or changed.
    Unconfirmed,
    /// The record gives Nagiwrap no link at that name.
    None,
}

/// The creation evidence the record `l` holds for the publication link
/// at `path` (schema 6). An apply transaction: its link step — not
/// started: none; started or done with persisted evidence: proven;
/// started without it: unconfirmed. A rollback or uninstall: the
/// evidence its unlink step carried over from the record it followed —
/// proven while that step is not done, none once the link was removed
/// (a link found later at that name is not Nagiwrap's).
pub fn link_evidence(l: &Ledger, path: &str) -> LinkEvidence {
    let Some(s) = l.steps.iter().find(|s| {
        s.asset
            .as_ref()
            .is_some_and(|a| a.asset_type == AssetType::Link && a.target == path)
    }) else {
        return LinkEvidence::None;
    };
    match (l.op, s.state, s.proof) {
        // Phase 4-3-R1: a planned apply step carries evidence only when it
        // keeps a link the record it follows proves (checked when the
        // transaction began, see `Store::begin_planned`)
        (Op::Apply, StepState::Planned, None) => LinkEvidence::None,
        (Op::Apply, _, Some(p @ Proof::Link { .. })) => LinkEvidence::Proven(p),
        (Op::Apply, _, _) => LinkEvidence::Unconfirmed,
        (_, StepState::Done, _) => LinkEvidence::None,
        (_, _, Some(p @ Proof::Link { .. })) => LinkEvidence::Proven(p),
        // a schema 5 unlink step carried no evidence
        (_, _, _) => LinkEvidence::Unconfirmed,
    }
}

/// Phase 4-3-R1 (P43-A01): the id of the first step of an apply in the
/// applied state (a refresh): only the protection the installation needs
/// now (a mask the record lacks, the EL7 verified copies of the package
/// installed now, the group write of `/etc/nagios`), never a new baseline.
pub const REFRESH_STEP: &str = "refresh";

/// Whether the record is a refresh (its first step).
pub fn is_refresh(l: &Ledger) -> bool {
    l.op == Op::Apply && l.steps.first().is_some_and(|s| s.id == REFRESH_STEP)
}

/// Phase 4-3-R1 (P43-A03): the evidence of the configuration directory's
/// mode change on EL8 to EL10 — the device and inode of the very directory
/// a step changed (observed through the descriptor the change is made with,
/// persisted before the change) and its state before (owner, group, mode).
/// An apply's (or refresh's) change, or one carried over by a later
/// transaction; a restoration's evidence until the restoration is done.
pub fn conf_record(l: &Ledger, dir: &str) -> Option<(u64, u64, Snapshot)> {
    // Phase 4-3-R2 (P43R1-B02): also an RPM CGI (a file) on EL8 to EL10
    let s = l.steps.iter().find(|s| {
        s.asset.as_ref().is_some_and(|a| {
            matches!(a.asset_type, AssetType::Directory | AssetType::File) && a.target == dir
        })
    })?;
    if l.op != Op::Apply && s.state == StepState::Done {
        return None;
    }
    match (s.proof, &s.before) {
        (Some(Proof::Inode { dev, ino }), Some(b)) if b.exists => Some((dev, ino, b.clone())),
        _ => None,
    }
}

/// Phase 4-3-R1 (P43-A02): whether the record has any step for the link at
/// `path` (a record made before a mask was part of apply has none).
pub fn has_link_step(l: &Ledger, path: &str) -> bool {
    l.steps.iter().any(|s| {
        s.asset
            .as_ref()
            .is_some_and(|a| a.asset_type == AssetType::Link && a.target == path)
    })
}

/// The objects whose mode Nagiwrap may change, with evidence in the change
/// ledger (Owner decisions): the Nagios configuration directory (Phase
/// 4-3-R1) and, on EL8 to EL10, the RPM CGI directory and CGIs (Phase
/// 4-3-R2, P43R1-B02), and the CGI configuration (Phase 4-6, every OS).
/// Evidence, never registered assets.
pub fn is_mode_target(t: AssetType, target: &str) -> bool {
    match t {
        AssetType::Directory => {
            target == crate::deploy::NAGIOS_CONF_DIR || target == crate::el7::CGI_SRC_DIR
        }
        AssetType::File => {
            target == crate::el7::CGI_CFG
                || (target != crate::el7::CGI_SRC_DIR
                    && crate::el7::rpm_cgi_paths().iter().any(|p| p == target))
        }
        _ => false,
    }
}

/// Phase 4-3-R2 (P43R1-B01): the name a refresh writes a new version of a
/// managed file under (beside it, created with `O_EXCL`) before renaming it
/// over the file.
pub const UPDATE_TEMP_SUFFIX: &str = ".nagiwrap-new";

/// Phase 4-3-R2 (P43R1-B01): the object an interrupted refresh wrote to
/// replace the managed file at `path` (the device and inode its replace step
/// persisted before writing), while the register still holds the file it
/// replaces. That object is Nagiwrap's: at the file's name once renamed, at
/// the temporary name before. Only from a failed or interrupted refresh.
pub fn update_evidence(o: &Ledger, path: &str) -> Option<(u64, u64)> {
    if !(is_refresh(o) && matches!(o.phase, Phase::Failed | Phase::Applying)) {
        return None;
    }
    let m = o.managed.iter().find(|m| {
        m.asset_type.is_file_like()
            && m.target == path
            && m.state == AssetState::Managed
            && m.origin == Origin::Created
    })?;
    let s = o.steps.iter().find(|s| {
        s.state != StepState::Planned
            && s.asset
                .as_ref()
                .is_some_and(|a| a.asset_type == m.asset_type && a.target == path)
    })?;
    match s.proof {
        Some(Proof::Inode { dev, ino })
            if s.before.as_ref() == m.expected.as_ref() && m.proof != s.proof =>
        {
            Some((dev, ino))
        }
        _ => None,
    }
}

/// Phase 4-3-R2 (P43R1-B01): whether the register entry `b` may replace
/// `a` within the refresh `n`: a file Nagiwrap created, rewritten by a done
/// step of this refresh whose evidence is `b`'s and which replaced exactly
/// the object `a` records. Nothing else of the entry changes.
fn rewritten(a: &ManagedAsset, b: &ManagedAsset, n: &Ledger) -> bool {
    let refresh = is_refresh(n)
        || (n.op == Op::Apply
            && n.mode == crate::deploy::Mode::Coexist
            && (a.target == crate::deploy::WEB_CONF
                || a.target == crate::deploy::BINARY
                || a.target == "/etc/systemd/system/nagiwrap-web.socket"));
    refresh
        && a.asset_type.is_file_like()
        && b.asset_type == a.asset_type
        && a.target == b.target
        && a.origin == Origin::Created
        && b.origin == Origin::Created
        && a.before == b.before
        && a.uid == b.uid
        && a.gid == b.gid
        && a.state == AssetState::Managed
        && b.state == AssetState::Managed
        && b.released_txn.is_none()
        && b.recorded_txn == n.txn_id
        && b.proof.is_some()
        && b.proof != a.proof
        && n.steps.iter().any(|s| {
            s.state == StepState::Done
                && s.asset.as_ref().map(StepAsset::key) == Some(a.key())
                && s.proof == b.proof
                && s.before.as_ref() == a.expected.as_ref()
        })
}

/// The comment (GECOS) of a dedicated account that carries `token`.
pub fn account_comment(token: u64) -> String {
    format!("Nagiwrap {token:016x}")
}

/// The token of an account comment made by [`account_comment`].
pub fn comment_token(gecos: &str) -> Option<u64> {
    let h = gecos.strip_prefix("Nagiwrap ")?;
    if h.len() != 16 || !h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u64::from_str_radix(h, 16).ok()
}

/// A fresh random token for an account step (schema 5).
pub fn new_token() -> Option<u64> {
    random_hex16().and_then(|h| u64::from_str_radix(&h, 16).ok())
}

/// One entry of the managed-asset register (P41-R1-B01). Metadata and
/// hashes only — never contents, keys, passwords or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedAsset {
    pub asset_type: AssetType,
    /// Absolute path (path assets) or account/group name (accounts).
    pub target: String,
    pub origin: Origin,
    /// Path assets: the state before Nagiwrap touched it (recorded in the
    /// creating step's `before`, persisted before execution). `exists`
    /// is false exactly for `Created`. Accounts: `None` (the baseline
    /// holds the pre-introduction state).
    pub before: Option<Snapshot>,
    /// Path assets: the state Nagiwrap established (observed by the
    /// ledger itself when the asset was registered). Accounts: `None`.
    pub expected: Option<Snapshot>,
    /// Accounts: the ids observed when registered.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub state: AssetState,
    /// The transaction that registered the asset.
    pub recorded_txn: String,
    /// The uninstall transaction that released it (`Released` only).
    pub released_txn: Option<String>,
    /// Schema 5: the creation evidence (created assets; `None` for a
    /// pre-existing one and for an `Unconfirmed` entry).
    pub proof: Option<Proof>,
}

impl ManagedAsset {
    /// The register key: the path, or `user:NAME` / `group:NAME`.
    pub fn key(&self) -> String {
        asset_key(self.asset_type, &self.target)
    }
    /// Whether the identifying fields (everything but the state and the
    /// releasing transaction) are equal.
    pub fn identity_eq(&self, o: &ManagedAsset) -> bool {
        self.asset_type == o.asset_type
            && self.target == o.target
            && self.origin == o.origin
            && self.before == o.before
            && self.expected == o.expected
            && self.uid == o.uid
            && self.gid == o.gid
            && self.recorded_txn == o.recorded_txn
            && self.proof == o.proof
    }
}

/// The register key of an asset: the path, or `user:NAME` / `group:NAME`.
pub fn asset_key(t: AssetType, target: &str) -> String {
    if t.is_account() {
        format!("{}:{}", t.as_str(), target)
    } else {
        target.to_string()
    }
}

/// What the ledger observed at a path (through [`Reality`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Observed {
    Absent,
    Present(Snapshot),
    /// Could not be confirmed (permission, I/O, untrusted path…). Never
    /// read as absent or as matching.
    Unknown,
}

/// What the ledger observed of an account or group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountObserved {
    Absent,
    /// `tag`: the token of a Nagiwrap account comment (users; schema 5).
    Present {
        uid: Option<u32>,
        gid: Option<u32>,
        tag: Option<u64>,
    },
    Unknown,
}

/// Whether Nagiwrap-managed assets exist outside any ledger record
/// (R1-NB03). A failure to look is `Unknown`, never `Absent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetPresence {
    Absent,
    Present,
    Unknown,
}

impl AssetPresence {
    pub fn code(&self) -> &'static str {
        match self {
            AssetPresence::Absent => "absent",
            AssetPresence::Present => "present",
            AssetPresence::Unknown => "unknown",
        }
    }
}

/// The ledger's read-only view of reality. The production
/// implementation (`HostReality` in the crate root) re-reads systemd,
/// the files and the account databases on every call; tests use
/// fixtures. The ledger never accepts a caller's word for any of these
/// facts (R1-NB01).
pub trait Reality {
    /// Ledger-vs-reality: every registered asset in its recorded state,
    /// the recorded units, and no unregistered Nagiwrap asset.
    fn reconcile(&self, ledger: &Ledger) -> ReconcileStatus;
    /// Without a ledger: are Nagiwrap assets present?
    fn unrecorded_assets(&self) -> AssetPresence;
    fn observe_path(&self, path: &str) -> Observed;
    /// The observation together with the device/inode of the very object
    /// observed (one observation; schema 5). `None`: not established.
    fn observe_path_id(&self, path: &str) -> (Observed, Option<(u64, u64)>) {
        (self.observe_path(path), None)
    }
    /// The identity (device, inode, inode change time) of the symlink at
    /// `path`, observed without following it (schema 6). `None`: absent,
    /// not a symlink, or not established — never a match.
    fn observe_link_id(&self, path: &str) -> Option<(u64, u64, i64)> {
        let _ = path;
        None
    }
    fn observe_account(&self, kind: AssetType, name: &str) -> AccountObserved;
    /// Final verification of a completion candidate (the terminal record
    /// about to be written): everything of `reconcile` plus whatever the
    /// operation must additionally prove (Phase 4-2: the publication
    /// path). Only `Match` lets the completion be recorded.
    fn verify_completion(&self, candidate: &Ledger) -> ReconcileStatus;
}

/// The outcome of the start table (P41-R1-B02).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartDecision {
    /// A new transaction may begin.
    Begin,
    /// Nothing to do, confirmed against reality; no transaction and no
    /// ledger write.
    NoOp,
    /// Not a valid operation in this state (or the state cannot be
    /// confirmed, or another transaction is running).
    Refuse,
    /// An explicit recovery decision is needed first (not implemented
    /// yet; no automatic recovery).
    RecoveryRequired,
}

impl StartDecision {
    pub fn code(&self) -> &'static str {
        match self {
            StartDecision::Begin => "begin",
            StartDecision::NoOp => "no_op",
            StartDecision::Refuse => "refuse",
            StartDecision::RecoveryRequired => "recovery_required",
        }
    }
}

/// A snapshot of one asset (file or directory) before/after a step.
/// Only metadata and a hash — never file contents or secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub path: String,
    pub exists: bool,
    pub kind: Option<String>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
    pub sha256: Option<String>,
    /// The target of a symlink (`readlinkat`), exactly for kind
    /// `symlink` (schema 4).
    pub link_target: Option<String>,
}

impl Snapshot {
    /// The snapshot of an absent path.
    pub fn absent(path: &str) -> Snapshot {
        Snapshot {
            path: path.to_string(),
            exists: false,
            kind: None,
            uid: None,
            gid: None,
            mode: None,
            sha256: None,
            link_target: None,
        }
    }
}

/// One systemd unit's state at a point in time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitSnap {
    pub id: String,
    pub load_state: String,
    pub active_state: String,
    pub unit_file_state: String,
}

/// One account or group at a point in time (baseline only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSnap {
    pub name: String,
    /// `user` or `group`.
    pub kind: String,
    pub exists: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

/// The pre-introduction baseline of one introduction cycle: the state
/// Nagiwrap must be able to return to. Established by the first apply
/// of the cycle, carried unchanged through every later transaction of
/// the cycle (including interrupted and failed rollback/uninstall), and
/// replaced only by a fresh cycle after a verified removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    pub baseline_id: String,
    /// The transaction that established the baseline.
    pub established_txn: String,
    pub established_at: i64,
    /// Unit states before introduction.
    pub units_before: Vec<UnitSnap>,
    /// Existing files/directories before introduction (assets Nagiwrap
    /// did not create; a step's `before` distinguishes them from
    /// Nagiwrap-created assets).
    pub assets: Vec<Snapshot>,
    /// Existing accounts/groups before introduction.
    pub accounts: Vec<AccountSnap>,
    /// Schema 5 (P42-B03): the listeners on ports 80 and 443 before
    /// introduction (empty: nothing listened).
    pub listeners: Vec<ListenSnap>,
    /// Schema 5 (P42-B03): the unauthenticated response of the Nagios
    /// CGI on each listener that could be reached over loopback.
    pub auth: Vec<AuthSnap>,
}

/// One listener on port 80 or 443 (`ss -ltnp`): local address as `ss`
/// prints it, port and process name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListenSnap {
    pub addr: String,
    pub port: u16,
    pub process: String,
}

/// The unauthenticated response of the Nagios CGI on one port before
/// introduction (`pubcheck::auth_probe`): status code, whether a
/// `WWW-Authenticate` challenge came with it and, over TLS, the leaf
/// certificate fingerprint — or the error class.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthSnap {
    pub port: u16,
    pub tls: bool,
    pub result: String,
}

/// Caller-supplied baseline assets/accounts for a fresh cycle. The
/// baseline units come from `begin`'s `units_before`. A seed is refused
/// while a baseline is already established (P41-B03).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaselineSeed {
    pub assets: Vec<Snapshot>,
    pub accounts: Vec<AccountSnap>,
    pub listeners: Vec<ListenSnap>,
    pub auth: Vec<AuthSnap>,
}

/// Step lifecycle inside a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepState {
    Planned,
    /// Schema 5: the step's external change may have begun (persisted
    /// right before it).
    Started,
    Done,
    Failed,
    /// Outcome unknown (e.g. the step's own commit was uncertain).
    Unknown,
}

/// The asset a step creates or removes (schema 4, P42-G01): fixed when
/// the transaction begins, persisted before any external change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepAsset {
    pub asset_type: AssetType,
    /// Absolute path, or the account/group name.
    pub target: String,
}

impl StepAsset {
    pub fn key(&self) -> String {
        asset_key(self.asset_type, &self.target)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepRecord {
    pub id: String,
    pub title: String,
    pub state: StepState,
    pub before: Option<Snapshot>,
    pub after: Option<Snapshot>,
    /// The asset this step creates or removes, if any (schema 4).
    pub asset: Option<StepAsset>,
    /// Schema 5: the creation evidence of what the step created (an
    /// account step carries its token from the plan; a path step gets the
    /// inode once the object exists).
    pub proof: Option<Proof>,
}

impl StepRecord {
    /// Whether this step creates its asset (no asset before the step).
    /// A pre-existing asset (`before.exists`) is modified, never
    /// treated as Nagiwrap-created, and is therefore never a deletion
    /// target of uninstall solely from this record.
    pub fn creates_asset(&self) -> bool {
        matches!(&self.before, Some(s) if !s.exists)
    }
}

/// Phase 1 coexistence: what one coexist cycle recorded about the stock
/// Apache Nagios configuration and the selected listen ports. Only
/// metadata and hashes (never file contents; the original bytes live in
/// the Nagiwrap-managed backup file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoexistRecord {
    pub spec: crate::deploy::CoexistSpec,
    pub original: Snapshot,
    pub placeholder: Snapshot,
    pub backup: Snapshot,
}

/// The persisted ledger (schema 3): current transaction, baseline and
/// managed-asset register.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ledger {
    pub schema: u32,
    pub txn_id: String,
    pub op: Op,
    pub phase: Phase,
    pub created_at: i64,
    pub updated_at: i64,
    pub previous_txn: Option<String>,
    /// The introduction baseline (always present).
    pub baseline: Baseline,
    /// The managed-asset register of the cycle (P41-R1-B01).
    pub managed: Vec<ManagedAsset>,
    pub steps: Vec<StepRecord>,
    pub units_before: Vec<UnitSnap>,
    pub units_after: Vec<UnitSnap>,
    /// Why a `failed` transaction stopped (fixed vocabulary).
    pub failure: Option<FailureKind>,
    /// Phase 1 coexistence mode (schema 7; schema 5/6 = Dedicated).
    pub mode: crate::deploy::Mode,
    /// Phase 1 coexistence record (present exactly in schema 7).
    pub coexist: Option<CoexistRecord>,
}

/// The lock-file state, probed without creating anything (P41-NB04).
/// `Unknown` is never treated as "not held".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockState {
    NoLockFile,
    NotHeld,
    Held,
    Unknown,
    Invalid,
}

impl LockState {
    pub fn code(&self) -> &'static str {
        match self {
            LockState::NoLockFile => "none",
            LockState::NotHeld => "not_held",
            LockState::Held => "held",
            LockState::Unknown => "unknown",
            LockState::Invalid => "invalid",
        }
    }
}

/// Ledger-vs-reality reconciliation (P41-B04): three outcomes, never a
/// bool that collapses "cannot confirm" into "matches".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileStatus {
    Match,
    Drift,
    Unknown,
}

impl ReconcileStatus {
    pub fn code(&self) -> &'static str {
        match self {
            ReconcileStatus::Match => "match",
            ReconcileStatus::Drift => "drift",
            ReconcileStatus::Unknown => "unknown",
        }
    }
}

/// Installation state derived for plan/status/guide and for the start
/// table (design `01` §4, `05` §2). One derivation ([`derive_state`])
/// serves every caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallState {
    /// No ledger and no Nagiwrap asset (confirmed).
    NotInstalled,
    /// A recorded, not yet executed transaction (every step planned).
    Preparing,
    /// Apply is running (lock held).
    Applying,
    /// Introduced and verified; reality matches.
    Applied,
    /// Rollback is running (lock held).
    RollingBack,
    /// Publication path restored, managed assets remain (rollback done).
    RolledBack,
    /// Uninstall is running (lock held).
    Uninstalling,
    /// Fully removed (uninstall verified, every asset released).
    Removed,
    /// A transaction stopped with a recorded failure.
    Failed,
    /// An in-flight transaction whose process is gone (interrupted):
    /// an explicit recovery decision is needed.
    Interrupted,
    /// The ledger, the lock, reality or the asset scan cannot be
    /// confirmed.
    Unknown,
    /// The ledger and reality diverge.
    DriftDetected,
    /// No ledger, but Nagiwrap-managed assets remain.
    OrphanedAssets,
}

impl InstallState {
    pub const ALL: [InstallState; 13] = [
        InstallState::NotInstalled,
        InstallState::Preparing,
        InstallState::Applying,
        InstallState::Applied,
        InstallState::RollingBack,
        InstallState::RolledBack,
        InstallState::Uninstalling,
        InstallState::Removed,
        InstallState::Failed,
        InstallState::Interrupted,
        InstallState::Unknown,
        InstallState::DriftDetected,
        InstallState::OrphanedAssets,
    ];
    pub fn code(&self) -> &'static str {
        match self {
            InstallState::NotInstalled => "not_installed",
            InstallState::Preparing => "preparing",
            InstallState::Applying => "applying",
            InstallState::Applied => "applied",
            InstallState::RollingBack => "rolling_back",
            InstallState::RolledBack => "rolled_back",
            InstallState::Uninstalling => "uninstalling",
            InstallState::Removed => "removed",
            InstallState::Failed => "failed",
            InstallState::Interrupted => "interrupted",
            InstallState::Unknown => "unknown",
            InstallState::DriftDetected => "drift_detected",
            InstallState::OrphanedAssets => "orphaned_assets",
        }
    }
    /// States that need an explicit recovery decision.
    pub fn needs_recovery(&self) -> bool {
        matches!(
            self,
            InstallState::Failed
                | InstallState::Interrupted
                | InstallState::DriftDetected
                | InstallState::OrphanedAssets
        )
    }
}

/// Everything the state derivation looks at.
#[derive(Clone, Copy, Debug)]
pub struct StateInputs<'a> {
    pub ledger: Option<&'a Ledger>,
    /// The ledger exists but could not be read or validated.
    pub ledger_unreadable: bool,
    /// The lock as seen by the deriving process (`begin` derives under
    /// its own lock and passes `NotHeld`: nobody else is running).
    pub lock: LockState,
    pub reconcile: ReconcileStatus,
    /// Nagiwrap assets without a ledger (consulted only without one).
    pub unrecorded: AssetPresence,
}

/// The single state derivation of plan, status, guide and `begin`
/// (P41-R1-B02, R1-NB03). "Cannot confirm" never becomes a success.
pub fn derive_state(i: &StateInputs<'_>) -> InstallState {
    if i.ledger_unreadable {
        return InstallState::Unknown;
    }
    let Some(l) = i.ledger else {
        return match i.unrecorded {
            AssetPresence::Absent => InstallState::NotInstalled,
            AssetPresence::Present => InstallState::OrphanedAssets,
            AssetPresence::Unknown => InstallState::Unknown,
        };
    };
    let settled = |ok: InstallState| match i.reconcile {
        ReconcileStatus::Match => ok,
        ReconcileStatus::Drift => InstallState::DriftDetected,
        ReconcileStatus::Unknown => InstallState::Unknown,
    };
    match l.phase {
        Phase::Preparing => settled(InstallState::Preparing),
        Phase::Applied => settled(InstallState::Applied),
        Phase::RolledBack => settled(InstallState::RolledBack),
        Phase::Removed => settled(InstallState::Removed),
        Phase::Failed => InstallState::Failed,
        Phase::Applying | Phase::Removing => match i.lock {
            LockState::Held => match (l.phase, l.op) {
                (Phase::Applying, _) => InstallState::Applying,
                (_, Op::Rollback) => InstallState::RollingBack,
                _ => InstallState::Uninstalling,
            },
            LockState::NotHeld | LockState::NoLockFile => InstallState::Interrupted,
            // never read an unconfirmed or invalid lock as "not held"
            LockState::Unknown | LockState::Invalid => InstallState::Unknown,
        },
    }
}

/// The start table (P41-R1-B02, schema 4 recovery): for every derived
/// state and operation, begin / no-op / refuse / recovery-required.
/// `recorded_op` is the operation of the recorded transaction (a
/// `preparing` one may be superseded only by the same operation; a
/// failed or interrupted one decides which recovery may begin).
///
/// | state | apply | rollback | uninstall |
/// |---|---|---|---|
/// | not_installed | begin (new baseline) | no-op | no-op |
/// | preparing (op X) | begin if X=apply, else refuse | begin if X=rollback, else refuse | begin if X=uninstall, else refuse |
/// | applying / rolling_back / uninstalling | refuse (running) | refuse | refuse |
/// | applied | no-op | begin | begin |
/// | rolled_back | begin (same baseline/assets) | no-op | begin |
/// | removed | begin (new cycle) | no-op | no-op |
/// | failed / interrupted (op apply or rollback) | recovery | begin | begin |
/// | failed / interrupted (op uninstall) | recovery | recovery | begin |
/// | drift_detected (op apply: a completed apply) | recovery | begin | begin |
/// | drift_detected (other) / orphaned_assets | recovery | recovery | recovery |
///
/// Phase 4-2-R2: under drift a rollback or uninstall of a completed apply
/// may start: its planner checks every asset it would touch against the
/// record (files and directories as recorded, links by the identity
/// Nagiwrap recorded) and refuses the whole operation before any change
/// when one is not; what is gone is skipped. Without this, a link a third
/// party replaced (never Nagiwrap's again, whatever its target) would leave
/// no operation that can end the installation. Phase 4-2-R3 (Owner
/// decision 6.1): only a *completed* apply — the recorded operation apply
/// in phase `applied`. Drift over an apply recorded in any other phase
/// (for example `preparing`, stopped before its first change) is never a
/// completed apply and needs the recovery path.
/// | unknown | refuse | refuse | refuse |
///
/// `recorded`: the operation and phase of the recorded transaction.
pub fn start_decision(state: InstallState, op: Op, recorded: Option<(Op, Phase)>) -> StartDecision {
    start_decision_refresh(state, op, recorded, false)
}

/// [`start_decision`] with whether the recorded transaction is a refresh
/// (Phase 4-3-R1, P43-A01): an apply in the applied state begins (its plan
/// is empty, a no-op, when nothing is needed), an apply of a completed
/// apply under drift begins (its planner checks every asset against the
/// record first and refuses before any change unless only what a refresh
/// repairs differs), and a failed or interrupted refresh is resumed by an
/// apply (it only replaces what it replaces; Apache stays masked).
pub fn start_decision_refresh(
    state: InstallState,
    op: Op,
    recorded: Option<(Op, Phase)>,
    refresh: bool,
) -> StartDecision {
    use InstallState as S;
    use StartDecision as D;
    let recorded_op = recorded.map(|r| r.0);
    match (state, op) {
        (S::NotInstalled, Op::Apply) => D::Begin,
        (S::NotInstalled, _) => D::NoOp,
        (S::Preparing, _) => {
            if recorded_op == Some(op) {
                D::Begin
            } else {
                D::Refuse
            }
        }
        // recovery through the ordinary operations (schema 4)
        (S::Failed | S::Interrupted, Op::Uninstall) if recorded_op.is_some() => D::Begin,
        (S::Failed | S::Interrupted, Op::Rollback)
            if matches!(recorded_op, Some(Op::Apply | Op::Rollback)) =>
        {
            D::Begin
        }
        (S::Failed | S::Interrupted, Op::Apply) if refresh && recorded_op == Some(Op::Apply) => {
            D::Begin
        }
        (S::Applying | S::RollingBack | S::Uninstalling, _) => D::Refuse,
        (S::Applied, Op::Apply) => D::Begin,
        (S::Applied, _) => D::Begin,
        (S::RolledBack, Op::Rollback) => D::NoOp,
        (S::RolledBack, _) => D::Begin,
        (S::Removed, Op::Apply) => D::Begin,
        (S::Removed, _) => D::NoOp,
        (S::DriftDetected, Op::Apply | Op::Rollback | Op::Uninstall)
            if recorded == Some((Op::Apply, Phase::Applied)) =>
        {
            D::Begin
        }
        (S::Failed | S::Interrupted | S::DriftDetected | S::OrphanedAssets, _) => {
            D::RecoveryRequired
        }
        (S::Unknown, _) => D::Refuse,
    }
}

/// What `begin` started.
pub enum Start<'a> {
    Txn(Box<Txn<'a>>),
    /// Confirmed no-op in the given state: nothing was written.
    NoOp(InstallState),
}

impl<'a> Start<'a> {
    pub fn into_txn(self) -> Option<Txn<'a>> {
        match self {
            Start::Txn(t) => Some(*t),
            Start::NoOp(_) => None,
        }
    }
    pub fn no_op(&self) -> Option<InstallState> {
        match self {
            Start::NoOp(s) => Some(*s),
            Start::Txn(_) => None,
        }
    }
}

fn random_hex16() -> Option<String> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    ring::rand::SystemRandom::new().fill(&mut b).ok()?;
    Some(crate::authproto::hex_encode(&b))
}

// ------------------------------------------------------------ validation

fn valid_hex16(s: &str) -> bool {
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_title(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

fn valid_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || !s.starts_with('/') || s.chars().any(char::is_control) {
        return false;
    }
    if s.len() > 1 && s.ends_with('/') {
        return false;
    }
    if s.contains("//") {
        return false;
    }
    s.split('/')
        .all(|c| c.is_empty() || (c != "." && c != ".."))
}

fn valid_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const SNAPSHOT_KINDS: &[&str] = &[
    "file",
    "directory",
    "symlink",
    "fifo",
    "socket",
    "char_device",
    "block_device",
    "other",
];

fn valid_snapshot(s: &Snapshot) -> Result<(), String> {
    if !valid_path(&s.path) {
        return Err("snapshot path is not valid".into());
    }
    if !s.exists {
        if s.kind.is_some()
            || s.uid.is_some()
            || s.gid.is_some()
            || s.mode.is_some()
            || s.sha256.is_some()
            || s.link_target.is_some()
        {
            return Err("a non-existent snapshot carries attributes".into());
        }
        return Ok(());
    }
    // schema 4: a symlink carries its target, nothing else does
    match (s.kind.as_deref(), &s.link_target) {
        (Some("symlink"), Some(t)) if valid_path(t) => {}
        (Some("symlink"), _) => return Err("a symlink snapshot lacks a valid target".into()),
        (_, Some(_)) => return Err("only a symlink snapshot carries a target".into()),
        _ => {}
    }
    match &s.kind {
        Some(k) if SNAPSHOT_KINDS.contains(&k.as_str()) => {}
        _ => return Err("snapshot kind is not valid".into()),
    }
    if s.uid.is_none() || s.gid.is_none() || s.mode.is_none() {
        return Err("an existing snapshot lacks attributes".into());
    }
    if s.uid.unwrap() > 2_147_483_647 || s.gid.unwrap() > 2_147_483_647 {
        return Err("snapshot owner is out of range".into());
    }
    if s.mode.unwrap() > 0o7777 {
        return Err("snapshot mode is out of range".into());
    }
    if let Some(h) = &s.sha256 {
        if !valid_sha256(h) {
            return Err("snapshot sha256 is not valid".into());
        }
    }
    Ok(())
}

/// A local address as `ss` prints it (`*`, `0.0.0.0`, `[::]`, `[::1]`,
/// `192.0.2.5`, `[fe80::1%eth0]`).
fn valid_listen_addr(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b':' | b'[' | b']' | b'*' | b'%' | b'-' | b'_')
        })
}

fn valid_proc(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'(' | b')' | b'/')
        })
}

fn valid_auth_result(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 120
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b':' | b'-' | b'_' | b'.'))
}

fn valid_unit_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\')
}

fn valid_state_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn valid_unit(u: &UnitSnap) -> Result<(), String> {
    if !valid_unit_id(&u.id) {
        return Err("unit id is not valid".into());
    }
    if !valid_state_token(&u.load_state)
        || !valid_state_token(&u.active_state)
        || !valid_state_token(&u.unit_file_state)
    {
        return Err("unit state is not valid".into());
    }
    Ok(())
}

fn valid_units(us: &[UnitSnap], what: &str) -> Result<(), String> {
    if us.len() > MAX_UNITS {
        return Err(format!("{what} has too many units"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for u in us {
        valid_unit(u)?;
        if !seen.insert(u.id.clone()) {
            return Err("duplicate unit id".into());
        }
    }
    Ok(())
}

fn valid_account_name(s: &str) -> bool {
    // Lower-case account names (the accounts Nagiwrap manages are
    // lowercase); the kernel limit is 32 bytes.
    !s.is_empty()
        && s.len() <= 32
        && s.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || b == b'_'
                || b == b'-'
                || (i == 0 && b == b'_')
        })
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
}

fn valid_account(a: &AccountSnap) -> Result<(), String> {
    if !valid_account_name(&a.name) || !matches!(a.kind.as_str(), "user" | "group") {
        return Err("account snapshot is not valid".into());
    }
    if !a.exists && (a.uid.is_some() || a.gid.is_some()) {
        return Err("a non-existent account carries ids".into());
    }
    if a.exists && (a.uid.is_none() || a.gid.is_none()) {
        return Err("an existing account lacks ids".into());
    }
    if a.uid.is_some_and(|u| u > 2_147_483_647) || a.gid.is_some_and(|g| g > 2_147_483_647) {
        return Err("account id is out of range".into());
    }
    Ok(())
}

/// One register entry on its own and against the baseline (P41-R1-B01).
fn valid_managed(a: &ManagedAsset, b: &Baseline) -> Result<(), String> {
    if !valid_hex16(&a.recorded_txn) {
        return Err("managed asset transaction id is not valid".into());
    }
    match (a.state, &a.released_txn) {
        (AssetState::Managed | AssetState::Unconfirmed, None) => {}
        (AssetState::Released, Some(t)) if valid_hex16(t) => {}
        _ => return Err("managed asset release record is not consistent".into()),
    }
    // schema 5: what Nagiwrap created carries its evidence; an
    // unconfirmed entry never does (that is what makes it unconfirmed)
    let unconfirmed = a.state == AssetState::Unconfirmed
        || (a.state == AssetState::Released && a.origin == Origin::Created && a.proof.is_none());
    match (a.origin, a.proof) {
        (Origin::Preexisting, None) => {}
        (Origin::Created, None) if unconfirmed => {}
        (Origin::Created, Some(Proof::Token(_))) if a.asset_type.is_account() => {}
        (Origin::Created, Some(Proof::Inode { .. })) if !a.asset_type.is_account() => {}
        _ => return Err("managed asset evidence is not consistent".into()),
    }
    if a.asset_type.is_account() {
        if !valid_account_name(&a.target) || a.before.is_some() || a.expected.is_some() {
            return Err("managed account entry is not valid".into());
        }
        let ids_ok = match a.asset_type {
            AssetType::User => a.uid.is_some() && a.gid.is_some(),
            _ => a.uid.is_none() && a.gid.is_some(),
        };
        if !ids_ok
            || a.uid.is_some_and(|u| u > 2_147_483_647)
            || a.gid.is_some_and(|g| g > 2_147_483_647)
        {
            return Err("managed account ids are not valid".into());
        }
        // the pre-introduction state of an account is in the baseline
        let Some(base) = b
            .accounts
            .iter()
            .find(|x| x.kind == a.asset_type.as_str() && x.name == a.target)
        else {
            return Err("managed account has no baseline record".into());
        };
        match a.origin {
            Origin::Created if !base.exists => {}
            Origin::Preexisting
                if base.exists
                    && base.gid == a.gid
                    && (a.asset_type == AssetType::Group || base.uid == a.uid) => {}
            _ => return Err("managed account origin contradicts the baseline".into()),
        }
        return Ok(());
    }
    if a.asset_type == AssetType::Link {
        // publication links follow the phase; never registered
        return Err("a publication link is never a managed asset".into());
    }
    if !valid_path(&a.target) || a.uid.is_some() || a.gid.is_some() {
        return Err("managed path entry is not valid".into());
    }
    let name_ok = match a.asset_type {
        // Phase 4-2-EL7: the mount units of the view root
        AssetType::Unit => {
            a.target.ends_with(".service")
                || a.target.ends_with(".timer")
                || a.target.ends_with(".mount")
        }
        AssetType::Socket => a.target.ends_with(".socket"),
        AssetType::Dropin => {
            a.target.ends_with(".conf")
                && a.target
                    .rsplit('/')
                    .nth(1)
                    .is_some_and(|d| d.ends_with(".d"))
        }
        _ => true,
    };
    if !name_ok {
        return Err("managed asset path does not fit its type".into());
    }
    let (Some(before), Some(expected)) = (&a.before, &a.expected) else {
        return Err("managed path entry lacks its before/expected state".into());
    };
    valid_snapshot(before)?;
    valid_snapshot(expected)?;
    if before.path != a.target || expected.path != a.target {
        return Err("managed asset snapshots name another path".into());
    }
    // an unconfirmed entry records what was found there (of any kind)
    if !expected.exists
        || (!unconfirmed && expected.kind.as_deref() != Some(a.asset_type.snapshot_kind()))
    {
        return Err("managed asset expected state is not valid".into());
    }
    match a.origin {
        Origin::Created if !before.exists => {}
        Origin::Preexisting if before.exists && before.kind == expected.kind => {}
        _ => return Err("managed asset origin contradicts its before state".into()),
    }
    // never treat a pre-existing asset as Nagiwrap-created (and v.v.)
    if let Some(base) = b.assets.iter().find(|x| x.path == a.target) {
        if base.exists != before.exists {
            return Err("managed asset origin contradicts the baseline".into());
        }
    }
    Ok(())
}

/// A step's intended asset (schema 4): a path asset names the path of
/// the step's persisted pre-change state; an account carries none (the
/// baseline holds it).
fn valid_step_asset(s: &StepRecord, a: &StepAsset) -> Result<(), String> {
    if a.asset_type.is_account() {
        if !valid_account_name(&a.target) || s.before.is_some() || s.after.is_some() {
            return Err("an account step is not valid".into());
        }
        return Ok(());
    }
    if !valid_path(&a.target) {
        return Err("a step asset path is not valid".into());
    }
    match &s.before {
        Some(b) if b.path == a.target => Ok(()),
        _ => Err("a path step lacks its pre-change state".into()),
    }
}

fn valid_time(t: i64) -> bool {
    (0..=MAX_TIME).contains(&t)
}

/// Semantic validation shared by the read and write paths (P41-B05).
/// Returns a fixed-word reason; callers map it to `Corrupt` (stored
/// record) or `Refused` (a record we are about to write).
pub fn validate_ledger(l: &Ledger) -> Result<(), String> {
    if !matches!(l.schema, SCHEMA | SCHEMA_PREV | SCHEMA_COEXIST) {
        return Err("unknown ledger schema".into());
    }
    match l.schema {
        SCHEMA_COEXIST => {
            if l.mode != crate::deploy::Mode::Coexist || l.coexist.is_none() {
                return Err("a schema 7 record needs the coexistence mode and record".into());
            }
            let Some(c) = &l.coexist else {
                return Err("coexistence record missing".into());
            };
            if !c.spec.valid()
                || c.spec.https_port == 80
                || c.spec.https_port == 443
                || c.spec.http_port.is_some_and(|p| p == 80 || p == 443)
            {
                return Err("coexistence listen ports are not valid".into());
            }
            for s in [&c.original, &c.placeholder, &c.backup] {
                valid_snapshot(s)?;
                if !s.exists || s.kind.as_deref() != Some("file") {
                    return Err("coexistence snapshot is not an existing file".into());
                }
            }
            if c.original.path != crate::deploy::NAGIOS_APACHE_CONF
                || c.placeholder.path != crate::deploy::NAGIOS_APACHE_CONF
                || c.backup.path != crate::deploy::APACHE_CONF_BACKUP
                || c.original.sha256 == c.placeholder.sha256
            {
                return Err("coexistence snapshots name invalid paths".into());
            }
        }
        _ => {
            if l.mode != crate::deploy::Mode::Dedicated || l.coexist.is_some() {
                return Err(
                    "a schema 5/6 record must be dedicated without coexistence data".into(),
                );
            }
        }
    }
    if !valid_hex16(&l.txn_id) {
        return Err("transaction id is not valid".into());
    }
    if let Some(p) = &l.previous_txn {
        if !valid_hex16(p) || p == &l.txn_id {
            return Err("previous transaction id is not valid".into());
        }
    }
    if !valid_time(l.created_at) || !valid_time(l.updated_at) || l.updated_at < l.created_at {
        return Err("ledger timestamps are out of range".into());
    }
    // Operation/phase consistency (P41-B02, P41-R1-B02: rollback ends in
    // rolled_back, only uninstall ends in removed).
    let consistent = matches!(
        (l.op, l.phase),
        (
            Op::Apply,
            Phase::Preparing | Phase::Applying | Phase::Applied | Phase::Failed
        ) | (
            Op::Rollback,
            Phase::Preparing | Phase::Removing | Phase::RolledBack | Phase::Failed
        ) | (
            Op::Uninstall,
            Phase::Preparing | Phase::Removing | Phase::Removed | Phase::Failed
        )
    );
    if !consistent {
        return Err("operation and phase contradict each other".into());
    }
    // Baseline (P41-B03).
    let b = &l.baseline;
    if !valid_hex16(&b.baseline_id) || !valid_hex16(&b.established_txn) {
        return Err("baseline ids are not valid".into());
    }
    if !valid_time(b.established_at) || b.established_at > l.created_at {
        return Err("baseline time is out of range".into());
    }
    valid_units(&b.units_before, "baseline units")?;
    if b.assets.len() > MAX_ASSETS {
        return Err("baseline has too many assets".into());
    }
    let mut asset_paths = std::collections::BTreeSet::new();
    for a in &b.assets {
        valid_snapshot(a)?;
        if !asset_paths.insert(a.path.clone()) {
            return Err("duplicate baseline asset path".into());
        }
    }
    if b.accounts.len() > MAX_ACCOUNTS {
        return Err("baseline has too many accounts".into());
    }
    if b.listeners.len() > MAX_LISTENERS || b.auth.len() > MAX_LISTENERS {
        return Err("baseline has too many listeners".into());
    }
    for x in &b.listeners {
        let port_ok = x.port == 80
            || x.port == 443
            || (l.schema == SCHEMA_COEXIST && x.port != 0 && x.port != 80 && x.port != 443);
        if !valid_listen_addr(&x.addr) || !port_ok || !valid_proc(&x.process) {
            return Err("a baseline listener is not valid".into());
        }
    }
    for x in &b.auth {
        let port_ok = x.port == 80
            || x.port == 443
            || (l.schema == SCHEMA_COEXIST && x.port != 0 && x.port != 80 && x.port != 443);
        if !port_ok || !valid_auth_result(&x.result) {
            return Err("a baseline authentication probe is not valid".into());
        }
    }
    let mut account_names = std::collections::BTreeSet::new();
    for a in &b.accounts {
        valid_account(a)?;
        if !account_names.insert((a.kind.clone(), a.name.clone())) {
            return Err("duplicate baseline account".into());
        }
    }
    // Managed-asset register (P41-R1-B01).
    if l.managed.len() > MAX_ASSETS {
        return Err("too many managed assets".into());
    }
    let mut keys = std::collections::BTreeSet::new();
    for a in &l.managed {
        valid_managed(a, b)?;
        if !keys.insert(a.key()) {
            return Err("duplicate managed asset".into());
        }
        if a.state == AssetState::Released {
            // only an uninstall releases assets; a later uninstall that
            // resumes a failed or interrupted one carries them (schema 4)
            if l.op != Op::Uninstall {
                return Err("a managed asset is released outside an uninstall".into());
            }
        }
        if a.recorded_txn == l.txn_id && l.op != Op::Apply {
            return Err("a managed asset is registered outside an apply".into());
        }
        if l.phase == Phase::Preparing
            && (a.recorded_txn == l.txn_id || a.released_txn.as_deref() == Some(l.txn_id.as_str()))
        {
            return Err("a preparing transaction changed the register".into());
        }
    }
    if l.phase == Phase::Removed && l.managed.iter().any(|a| a.state != AssetState::Released) {
        return Err("a removed record still holds managed assets".into());
    }
    // Steps.
    if l.steps.is_empty() || l.steps.len() > MAX_STEPS {
        return Err("step count is out of range".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut asset_keys = std::collections::BTreeSet::new();
    for s in &l.steps {
        if !valid_id(&s.id) || !valid_title(&s.title) {
            return Err("step id or title is not valid".into());
        }
        if !seen.insert(s.id.clone()) {
            return Err("duplicate step id".into());
        }
        if let Some(sn) = &s.before {
            valid_snapshot(sn)?;
        }
        if let Some(sn) = &s.after {
            valid_snapshot(sn)?;
        }
        if matches!(s.state, StepState::Planned | StepState::Started) && s.after.is_some() {
            return Err("a planned step carries an after snapshot".into());
        }
        match (s.proof, &s.asset) {
            (None, _) => {}
            (Some(Proof::Token(_)), Some(a)) if a.asset_type == AssetType::User => {}
            (Some(Proof::Inode { .. }), Some(a))
                if !a.asset_type.is_account() && a.asset_type != AssetType::Link => {}
            // Phase 1 coexistence: the temporary file of the Apache
            // configuration replacement/restoration has an inode evidence
            // without being a registered asset.
            (Some(Proof::Inode { .. }), None)
                if l.schema == SCHEMA_COEXIST
                    && (s.id.starts_with("apache-conf-") || s.id == "apache-config-test") => {}
            (Some(Proof::Link { .. }), Some(a))
                if a.asset_type == AssetType::Link
                    && matches!(l.schema, SCHEMA | SCHEMA_COEXIST) => {}
            _ => return Err("a step's evidence does not fit its asset".into()),
        }
        if let Some(a) = &s.asset {
            valid_step_asset(s, a)?;
            if !asset_keys.insert(a.key()) {
                return Err("two steps intend the same asset".into());
            }
        }
    }
    valid_units(&l.units_before, "units_before")?;
    valid_units(&l.units_after, "units_after")?;
    // Phase/step/failure consistency.
    let any_not_done = l.steps.iter().any(|s| s.state != StepState::Done);
    match l.phase {
        Phase::Preparing => {
            if l.steps.iter().any(|s| s.state != StepState::Planned) {
                return Err("a preparing transaction has executed steps".into());
            }
            if l.failure.is_some() || !l.units_after.is_empty() {
                return Err("a preparing transaction carries a result".into());
            }
        }
        Phase::Applying | Phase::Removing => {
            if l.failure.is_some() || !l.units_after.is_empty() {
                return Err("an in-flight transaction carries a result".into());
            }
        }
        Phase::Applied | Phase::RolledBack | Phase::Removed => {
            if any_not_done {
                return Err("a completed transaction has unfinished steps".into());
            }
            if l.failure.is_some() {
                return Err("a completed transaction carries a failure".into());
            }
        }
        Phase::Failed => {
            // R1-NB02: a finished execution can still fail its final
            // verification; the kind says which (never a success).
            let Some(k) = l.failure else {
                return Err("a failed transaction lacks a failure kind".into());
            };
            if k.needs_all_done() && any_not_done {
                return Err("a verification failure needs every step done".into());
            }
            if k.needs_not_all_done() && !any_not_done {
                return Err("an execution failure needs an unfinished step".into());
            }
            if k == FailureKind::RestoreIncomplete && l.op == Op::Apply {
                return Err("an apply cannot fail as restore_incomplete".into());
            }
            if !l.units_after.is_empty() {
                return Err("a failed transaction carries after units".into());
            }
        }
    }
    Ok(())
}

/// Whether `new` may replace `old` on disk (P41-R1-B01). Every write
/// goes through this: a record that would drop, rewrite or resurrect a
/// managed-asset entry, swap the baseline outside a verified removal, or
/// rewrite a transaction's identity is refused before anything is
/// written. Returns a fixed-word reason.
pub fn check_succession(old: Option<&Ledger>, new: &Ledger) -> Result<(), String> {
    let Some(o) = old else {
        // the very first record of a store: a fresh cycle
        if new.previous_txn.is_some()
            || !new.managed.is_empty()
            || new.baseline.established_txn != new.txn_id
            || new.phase != Phase::Preparing
        {
            return Err("a first record must be a fresh preparing cycle".into());
        }
        return Ok(());
    };
    if o.txn_id == new.txn_id {
        // a transition of the same transaction
        let same_steps = o.steps.len() == new.steps.len()
            && o.steps.iter().zip(&new.steps).all(|(a, b)| {
                a.id == b.id
                    && a.title == b.title
                    && a.before == b.before
                    && a.asset == b.asset
                    // evidence is written once: a token from the plan, an
                    // inode once the object exists (schema 5)
                    && (a.proof == b.proof
                        || (a.proof.is_none()
                            && matches!(b.proof, Some(Proof::Inode { .. } | Proof::Link { .. }))
                            && a.state == StepState::Started))
            });
        if o.op != new.op
            || o.created_at != new.created_at
            || o.previous_txn != new.previous_txn
            || o.baseline != new.baseline
            || o.units_before != new.units_before
            || o.mode != new.mode
            || o.coexist != new.coexist
            || !same_steps
        {
            return Err("a transition rewrites the transaction identity".into());
        }
        let ok_phase = o.phase == new.phase
            || matches!(
                (o.phase, new.phase),
                (
                    Phase::Preparing,
                    Phase::Applying | Phase::Removing | Phase::Failed
                ) | (
                    Phase::Applying | Phase::Removing,
                    Phase::Applied | Phase::RolledBack | Phase::Removed | Phase::Failed
                )
            );
        if !ok_phase {
            return Err("the phase transition is not allowed".into());
        }
        return managed_succession(o, new);
    }
    // a new transaction replaces the old record
    if new.previous_txn.as_deref() != Some(o.txn_id.as_str()) || new.phase != Phase::Preparing {
        return Err("a new transaction must name the record it replaces".into());
    }
    if new.baseline.baseline_id != o.baseline.baseline_id {
        // a new cycle only after a verified, fully released uninstall
        if !(o.op == Op::Uninstall && o.phase == Phase::Removed)
            || o.managed.iter().any(|a| a.state != AssetState::Released)
            || !new.managed.is_empty()
            || new.baseline.established_txn != new.txn_id
        {
            return Err("the baseline may be replaced only after a verified removal".into());
        }
        return Ok(());
    }
    if new.baseline != o.baseline {
        return Err("a new transaction must carry the baseline unchanged".into());
    }
    // Phase 1 coexistence: a dedicated rollback may be followed by a
    // coexist apply; otherwise the mode and ports are fixed for the cycle.
    if new.mode != o.mode
        && !(o.phase == Phase::RolledBack
            && o.mode == crate::deploy::Mode::Dedicated
            && new.mode == crate::deploy::Mode::Coexist
            && new.op == Op::Apply)
    {
        return Err("only apply after a dedicated rollback may change the mode".into());
    }
    if o.mode == crate::deploy::Mode::Coexist && new.mode == crate::deploy::Mode::Coexist {
        let a = o.coexist.as_ref().map(|c| c.spec);
        let b = new.coexist.as_ref().map(|c| c.spec);
        if a != b {
            return Err("coexistence ports cannot change within a cycle".into());
        }
        if new.coexist != o.coexist
            && !(o.op == Op::Apply && o.phase == Phase::RolledBack && new.op == Op::Apply)
        {
            return Err("the coexistence record cannot be rewritten here".into());
        }
    }
    // schema 4: a failed or interrupted transaction is followed only by
    // the recovery the start table allows
    let recovery = matches!(o.phase, Phase::Failed | Phase::Applying | Phase::Removing);
    if recovery {
        let allowed = match o.op {
            Op::Uninstall => new.op == Op::Uninstall,
            // Phase 4-3-R1 (P43-A01): a failed or interrupted refresh is
            // resumed by another refresh (never by a first apply)
            Op::Apply if is_refresh(o) => new.op != Op::Apply || is_refresh(new),
            _ => new.op != Op::Apply,
        };
        if !allowed {
            return Err("this operation cannot follow a failed or interrupted transaction".into());
        }
    } else if !matches!(
        o.phase,
        Phase::Preparing | Phase::Applied | Phase::RolledBack
    ) {
        return Err("the recorded transaction cannot be replaced".into());
    }
    // the register is carried unchanged; a recovery may only append the
    // assets the failed apply intended to create (adoption)
    let n = o.managed.len();
    if new.managed.len() < n || new.managed[..n] != o.managed[..] {
        return Err("a new transaction must carry the register unchanged".into());
    }
    for b in &new.managed[n..] {
        if !(recovery && adoptable(o, b)) {
            return Err("a new transaction may only adopt intended assets".into());
        }
    }
    Ok(())
}

/// The step of `o` that intends `key`.
fn step_for<'a>(o: &'a Ledger, key: &str) -> Option<&'a StepRecord> {
    o.steps
        .iter()
        .find(|s| s.asset.as_ref().is_some_and(|a| a.key() == key))
}

/// Whether `b` may be appended to the register by the recovery that
/// follows the failed or interrupted apply `o` (schema 5, P42-B01): an
/// asset one of `o`'s *started* steps intended, absent before the
/// introduction, registered either as `Managed` with exactly the
/// evidence that step persisted (a group: its user's token) or as
/// `Unconfirmed` (no evidence). An intent alone never qualifies.
fn adoptable(o: &Ledger, b: &ManagedAsset) -> bool {
    if o.op != Op::Apply
        || b.origin != Origin::Created
        || b.recorded_txn != o.txn_id
        || b.released_txn.is_some()
        || o.managed.iter().any(|a| a.key() == b.key())
    {
        return false;
    }
    let Some(step) = step_for(o, &b.key()) else {
        return false;
    };
    let proof = if b.asset_type.is_account() {
        let absent_before = o
            .baseline
            .accounts
            .iter()
            .any(|x| x.kind == b.asset_type.as_str() && x.name == b.target && !x.exists);
        // a group is created by its user's `useradd -U`
        let Some(us) = step_for(o, &asset_key(AssetType::User, &b.target)) else {
            return false;
        };
        if !absent_before || us.state == StepState::Planned {
            return false;
        }
        us.proof
    } else {
        if step.state == StepState::Planned
            || !matches!(&step.before, Some(sb) if !sb.exists)
            || step.before != b.before
        {
            return false;
        }
        step.proof
    };
    match b.state {
        AssetState::Managed => b.proof.is_some() && b.proof == proof,
        AssetState::Unconfirmed => b.proof.is_none(),
        AssetState::Released => false,
    }
}

/// Adoption at the start of a recovery (schema 5, P42-B01). For every
/// asset the failed or interrupted apply `o` intended to create that is
/// not registered:
///
/// - its step was never started: whatever is at that name now is not
///   Nagiwrap's (never registered, never removed; reported as drift);
/// - the object carries the step's evidence (the same inode; for an
///   account the token `useradd` wrote, for a group the private group of
///   that very account): registered `Managed`;
/// - the object exists but the evidence is missing because the process
///   stopped between creating it and persisting the evidence (a
///   directory or file right after `mkdirat` / `O_EXCL`, a group whose
///   account was not written): registered `Unconfirmed` — reported, never
///   removed;
/// - anything else (another object at the name, an account without the
///   token): not Nagiwrap's.
///
/// An object that cannot be observed refuses the start (nothing written).
fn adopt(o: &Ledger, reality: &dyn Reality) -> Result<Vec<ManagedAsset>, LedgerError> {
    let mut out = Vec::new();
    let entry = |a: &StepAsset,
                 state: AssetState,
                 before: Option<Snapshot>,
                 expected: Option<Snapshot>,
                 uid: Option<u32>,
                 gid: Option<u32>,
                 proof: Option<Proof>| ManagedAsset {
        asset_type: a.asset_type,
        target: a.target.clone(),
        origin: Origin::Created,
        before,
        expected,
        uid,
        gid,
        state,
        recorded_txn: o.txn_id.clone(),
        released_txn: None,
        proof,
    };
    for s in &o.steps {
        let Some(a) = &s.asset else { continue };
        if a.asset_type == AssetType::Link || o.managed.iter().any(|m| m.key() == a.key()) {
            continue;
        }
        let unknown = || {
            Err(LedgerError::refused(
                "an intended asset cannot be confirmed",
            ))
        };
        let adopted = if a.asset_type.is_account() {
            let absent_before = o
                .baseline
                .accounts
                .iter()
                .any(|x| x.kind == a.asset_type.as_str() && x.name == a.target && !x.exists);
            let Some(us) = step_for(o, &asset_key(AssetType::User, &a.target)) else {
                continue;
            };
            if !absent_before || us.state == StepState::Planned {
                continue;
            }
            let token = match us.proof {
                Some(Proof::Token(t)) => Some(t),
                _ => None,
            };
            let user = reality.observe_account(AssetType::User, &a.target);
            if a.asset_type == AssetType::User {
                match user {
                    AccountObserved::Absent => continue,
                    AccountObserved::Unknown => return unknown(),
                    AccountObserved::Present { uid, gid, tag } => {
                        if token.is_none() || tag != token {
                            // not the account this step created
                            continue;
                        }
                        entry(a, AssetState::Managed, None, None, uid, gid, us.proof)
                    }
                }
            } else {
                match reality.observe_account(AssetType::Group, &a.target) {
                    AccountObserved::Absent => continue,
                    AccountObserved::Unknown => return unknown(),
                    AccountObserved::Present { gid, .. } => match user {
                        AccountObserved::Unknown => return unknown(),
                        AccountObserved::Present { gid: ug, tag, .. }
                            if token.is_some() && tag == token && ug == gid =>
                        {
                            entry(a, AssetState::Managed, None, None, None, gid, us.proof)
                        }
                        _ => entry(a, AssetState::Unconfirmed, None, None, None, gid, None),
                    },
                }
            }
        } else {
            let Some(before) = s.before.clone().filter(|b| !b.exists) else {
                continue;
            };
            if s.state == StepState::Planned {
                continue;
            }
            match reality.observe_path_id(&a.target) {
                (Observed::Absent, _) => continue,
                (Observed::Unknown, _) => return unknown(),
                (Observed::Present(got), id) => match (s.proof, id) {
                    (Some(Proof::Inode { dev, ino }), Some(x)) if x == (dev, ino) => {
                        if got.kind.as_deref() != Some(a.asset_type.snapshot_kind()) {
                            return unknown();
                        }
                        entry(
                            a,
                            AssetState::Managed,
                            Some(before),
                            Some(got),
                            None,
                            None,
                            s.proof,
                        )
                    }
                    // the evidence names another object: Nagiwrap's is
                    // gone and this one is somebody else's
                    (Some(Proof::Inode { .. }), Some(_)) => continue,
                    _ => entry(
                        a,
                        AssetState::Unconfirmed,
                        Some(before),
                        Some(got),
                        None,
                        None,
                        None,
                    ),
                },
            }
        };
        valid_managed(&adopted, &o.baseline).map_err(|e| LedgerError::refused(&e))?;
        out.push(adopted);
    }
    Ok(out)
}

/// Register succession inside one transaction: nothing dropped, no
/// identity rewritten, `managed -> released` only by this uninstall,
/// new entries only by this apply.
fn managed_succession(o: &Ledger, n: &Ledger) -> Result<(), String> {
    for a in &o.managed {
        let Some(b) = n.managed.iter().find(|b| b.key() == a.key()) else {
            return Err("an update would drop a managed asset".into());
        };
        if !a.identity_eq(b) && !rewritten(a, b, n) {
            return Err("an update would rewrite a managed asset".into());
        }
        let ok = match (a.state, b.state) {
            (AssetState::Managed, AssetState::Managed)
            | (AssetState::Unconfirmed, AssetState::Unconfirmed) => true,
            (AssetState::Managed | AssetState::Unconfirmed, AssetState::Released) => {
                n.op == Op::Uninstall && b.released_txn.as_deref() == Some(n.txn_id.as_str())
            }
            (AssetState::Released, AssetState::Released) => a.released_txn == b.released_txn,
            _ => false,
        };
        if !ok {
            return Err("an update would change a managed asset's state".into());
        }
    }
    for b in &n.managed {
        if !o.managed.iter().any(|a| a.key() == b.key())
            && (b.state != AssetState::Managed || b.recorded_txn != n.txn_id || n.op != Op::Apply)
        {
            return Err("a managed asset may be added only by this apply".into());
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ store

/// The ledger store: an opened, verified directory.
pub struct Store {
    dir: OwnedFd,
    strict: bool,
    hook: Option<(Step, u64)>,
    save_no: std::cell::Cell<u64>,
}

struct Lock(#[allow(dead_code)] OwnedFd);

impl Store {
    /// Open an existing ledger directory for reading (creates nothing).
    pub fn open_existing(dir: &str, strict: bool) -> Result<Store, LedgerError> {
        let (parent, name) =
            crate::safefs::resolve_opts(dir, crate::safefs::Policy::NoSymlinks, false, strict)
                .map_err(|e| LedgerError::io(format!("ledger directory: {}", e.code())))?;
        if name.is_empty() || name == "." || name == ".." {
            return Err(LedgerError::refused("ledger directory path is not valid"));
        }
        let dfd = rustix::fs::openat(
            &parent,
            name.as_str(),
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|e| {
            LedgerError::io(format!(
                "cannot open the ledger directory: {}",
                errno_text(e)
            ))
        })?;
        crate::safefs::db_dir_ok(&dfd, strict).map_err(LedgerError::io)?;
        Ok(Store {
            dir: dfd,
            strict,
            hook: None,
            save_no: std::cell::Cell::new(0),
        })
    }

    /// Open (creating the leaf directory if needed) for a transaction.
    pub fn open_or_create(dir: &str, strict: bool) -> Result<Store, LedgerError> {
        use rustix::fs::{openat, Mode, OFlags};
        match Store::open_existing(dir, strict) {
            Ok(s) => return Ok(s),
            Err(LedgerError::Io { .. }) => {}
            Err(e) => return Err(e),
        }
        // create the leaf under its verified parent (one level)
        let path = dir.trim_end_matches('/');
        let (parent, name) = match path.rsplit_once('/') {
            Some((up, name)) if !up.is_empty() && !name.is_empty() => {
                (up.to_string(), name.to_string())
            }
            _ => return Err(LedgerError::refused("ledger directory path is not valid")),
        };
        let (gpfd, pname) =
            crate::safefs::resolve_opts(&parent, crate::safefs::Policy::NoSymlinks, false, strict)
                .map_err(|e| LedgerError::io(format!("ledger parent directory: {}", e.code())))?;
        let pfd = openat(
            &gpfd,
            pname.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            LedgerError::io(format!(
                "cannot open the ledger parent directory: {}",
                errno_text(e)
            ))
        })?;
        match openat(
            &pfd,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => {
                crate::safefs::db_dir_ok(&fd, strict).map_err(LedgerError::io)?;
                return Ok(Store {
                    dir: fd,
                    strict,
                    hook: None,
                    save_no: std::cell::Cell::new(0),
                });
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(e) => {
                return Err(LedgerError::io(format!(
                    "cannot open the ledger directory: {}",
                    errno_text(e)
                )))
            }
        }
        // 0755 like the diagnostic DB store that shares this directory:
        // the ledger files themselves are 0600, and the dedicated service
        // users must traverse it to reach the TLS store and the view
        // directory below it (a 0700 directory stops the web at start).
        rustix::fs::mkdirat(&pfd, name.as_str(), Mode::from_raw_mode(0o755)).map_err(|e| {
            LedgerError::io(format!(
                "cannot create the ledger directory: {}",
                errno_text(e)
            ))
        })?;
        let fd = openat(
            &pfd,
            name.as_str(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            LedgerError::io(format!(
                "cannot open the ledger directory: {}",
                errno_text(e)
            ))
        })?;
        // the umask may have narrowed the new directory
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(|e| {
            LedgerError::io(format!(
                "cannot set the ledger directory mode: {}",
                errno_text(e)
            ))
        })?;
        rustix::fs::fsync(&fd)
            .and_then(|_| rustix::fs::fsync(&pfd))
            .map_err(|e| {
                LedgerError::io(format!(
                    "cannot sync the new ledger directory: {}",
                    errno_text(e)
                ))
            })?;
        crate::safefs::db_dir_ok(&fd, strict).map_err(LedgerError::io)?;
        Ok(Store {
            dir: fd,
            strict,
            hook: None,
            save_no: std::cell::Cell::new(0),
        })
    }

    /// Tests: inject a failure at a save step of the first save.
    pub fn with_fault(mut self, step: Step) -> Store {
        self.hook = Some((step, 1));
        self
    }

    /// Tests: inject a failure at a save step of the `n`-th save (the
    /// begin save is 1), so a fault can land mid-transaction.
    pub fn with_fault_on_save(mut self, step: Step, n: u64) -> Store {
        self.hook = Some((step, n));
        self
    }

    fn fault_active(&self, step: Step) -> bool {
        // the re-sync happens before any save of `begin`: not counted
        matches!(self.hook, Some((s, n)) if s == step && (step == Step::Resync || self.save_no.get() == n))
    }

    fn fire(&self, step: Step, stage: &'static str) -> Result<(), LedgerError> {
        if self.fault_active(step) {
            return Err(LedgerError::io_stage(
                format!("injected fault at {:?}", step),
                stage,
            ));
        }
        Ok(())
    }

    fn fire_uncertain(&self, step: Step, stage: &'static str) -> Result<(), LedgerError> {
        if self.fault_active(step) {
            return Err(LedgerError::uncertain(
                format!("injected fault at {:?}", step),
                stage,
            ));
        }
        Ok(())
    }

    /// Load the ledger (`None` when no transaction was ever recorded).
    /// The stored file's owner, mode and link count are checked, and the
    /// content passes strict JSON parsing plus `validate_ledger`.
    pub fn load(&self) -> Result<Option<Ledger>, LedgerError> {
        match crate::safefs::read_pinned_at(&self.dir, FILE, MAX_LEDGER, self.strict) {
            Ok(p) => {
                let euid = rustix::process::geteuid().as_raw();
                let owner_ok = p.meta.uid == 0 || (!self.strict && p.meta.uid == euid);
                if p.nlink != 1 || p.meta.mode & 0o022 != 0 || !owner_ok {
                    return Err(LedgerError::Corrupt(
                        "the ledger file is not a trusted regular file".into(),
                    ));
                }
                let v = crate::sjson::parse(&p.text, 12).map_err(LedgerError::Corrupt)?;
                parse_ledger_value(&v).map(Some)
            }
            Err(crate::host::Unavail::NotFound) => Ok(None),
            Err(e) => Err(LedgerError::io(format!(
                "cannot read the ledger: {}",
                e.code()
            ))),
        }
    }

    /// Probe the lock-file state (P41-NB04). Opens the existing lock
    /// file only; never creates anything. An unreadable probe result is
    /// `Unknown`, an untrusted lock file is `Invalid` — neither is read
    /// as "not held".
    pub fn lock_state(&self) -> LockState {
        let (fd, m, nlink) = match crate::safefs::open_existing_at(&self.dir, LOCK, self.strict) {
            Ok(t) => t,
            Err(crate::host::Unavail::NotFound) => return LockState::NoLockFile,
            Err(_) => return LockState::Unknown,
        };
        let euid = rustix::process::geteuid().as_raw();
        let owner_ok = m.uid == 0 || (!self.strict && m.uid == euid);
        if m.kind != crate::host::Kind::File || nlink != 1 || m.mode & 0o022 != 0 || !owner_ok {
            return LockState::Invalid;
        }
        match rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => LockState::NotHeld,
            Err(rustix::io::Errno::WOULDBLOCK) => LockState::Held,
            Err(_) => LockState::Unknown,
        }
    }

    /// Whether another live process provably holds the ledger lock.
    /// (Retained for simple callers; `Unknown`/`Invalid` read as false
    /// here and must be handled via [`Store::lock_state`] where the
    /// distinction matters.)
    pub fn lock_held(&self) -> bool {
        self.lock_state() == LockState::Held
    }

    fn lock(&self) -> Result<Lock, LedgerError> {
        use rustix::fs::{flock, FlockOperation, Mode, OFlags};
        let euid = rustix::process::geteuid().as_raw();
        let fd = match rustix::fs::openat(
            &self.dir,
            LOCK,
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::EXIST) => {
                let (fd, m, nlink) = crate::safefs::open_existing_at(&self.dir, LOCK, self.strict)
                    .map_err(|e| match e {
                        crate::host::Unavail::NotFound => {
                            LedgerError::io("the ledger lock file vanished".into())
                        }
                        _ => LedgerError::refused("the ledger lock file is not valid"),
                    })?;
                if nlink != 1
                    || m.kind != crate::host::Kind::File
                    || m.mode & 0o022 != 0
                    || (m.uid != 0 && (self.strict || m.uid != euid))
                {
                    return Err(LedgerError::refused(
                        "the ledger lock file is not a regular file of root or this user with one link",
                    ));
                }
                fd
            }
            Err(e) => {
                return Err(LedgerError::io(format!(
                    "cannot create the ledger lock file: {}",
                    errno_text(e)
                )))
            }
        };
        match flock(&fd, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Lock(fd)),
            Err(rustix::io::Errno::WOULDBLOCK) => {
                Err(LedgerError::refused("another transaction is running"))
            }
            Err(e) => Err(LedgerError::io(format!(
                "cannot lock the ledger: {}",
                errno_text(e)
            ))),
        }
    }

    /// Remove a temporary file *we created* during this save: the name
    /// is unique, and identity (device/inode), link count, owner and
    /// mode are re-verified through the directory fd before removal
    /// (P41-NB05). Anything else is left alone.
    fn cleanup_temp(&self, name: &str, dev: i64, ino: u64) {
        use rustix::fs::{fstat, openat, Mode, OFlags};
        let Ok(fd) = openat(
            &self.dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) else {
            return;
        };
        let Ok(st) = fstat(&fd) else { return };
        let euid = rustix::process::geteuid().as_raw();
        let is_file = st.st_mode & 0o170000 == 0o100000;
        let mode = st.st_mode & 0o7777;
        let owner_ok = st.st_uid == 0 || (!self.strict && st.st_uid == euid);
        if st.st_dev as i64 == dev
            && st.st_ino == ino
            && st.st_nlink == 1
            && is_file
            && mode & 0o022 == 0
            && owner_ok
        {
            let _ = rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty());
        }
    }

    /// Re-sync the recorded state before trusting it (P41-R1-B03): the
    /// ledger file (if any) and the ledger directory are `fsync`ed under
    /// the lock. A rename an earlier process made — whose directory sync
    /// failed or whose process died before it — is thereby made durable
    /// before a new change relies on it. The file is opened read-only
    /// through the pinned path (no FIFO/device opened); nothing is
    /// changed. Any failure is an error: the start is refused.
    fn resync(&self) -> Result<(), LedgerError> {
        self.fire(Step::Resync, "resync")?;
        match crate::safefs::open_pinned_at(&self.dir, FILE, MAX_LEDGER, self.strict) {
            Ok((fd, _, _)) => rustix::fs::fsync(&fd).map_err(|e| {
                LedgerError::io_stage(
                    format!("cannot re-sync the ledger: {}", errno_text(e)),
                    "resync",
                )
            })?,
            Err(crate::host::Unavail::NotFound) => {}
            Err(e) => {
                return Err(LedgerError::io_stage(
                    format!("cannot open the ledger to re-sync it: {}", e.code()),
                    "resync",
                ))
            }
        }
        rustix::fs::fsync(&self.dir).map_err(|e| {
            LedgerError::io_stage(
                format!("cannot re-sync the ledger directory: {}", errno_text(e)),
                "resync",
            )
        })
    }

    /// Persist `ledger` atomically (unique temp file, sync, rename, dir
    /// sync). The record is semantically validated before writing, size
    /// -checked, and round-tripped through the parser so a record we
    /// could not read back is never written (P41-B05).
    fn save(&self, old: Option<&Ledger>, ledger: &Ledger) -> Result<(), LedgerError> {
        use rustix::fs::{openat, renameat, Mode, OFlags};
        self.save_no.set(self.save_no.get() + 1);
        validate_ledger(ledger).map_err(|e| LedgerError::refused(&e))?;
        check_succession(old, ledger).map_err(|e| LedgerError::refused(&e))?;
        let bytes = encode_ledger(ledger);
        if bytes.len() as u64 > MAX_LEDGER {
            return Err(LedgerError::refused("ledger would exceed the size limit"));
        }
        let text = String::from_utf8(bytes.clone())
            .map_err(|_| LedgerError::refused("ledger is not UTF-8"))?;
        let v = crate::sjson::parse(&text, 12)
            .map_err(|_| LedgerError::refused("generated ledger does not re-parse"))?;
        let back = parse_ledger_value(&v)
            .map_err(|_| LedgerError::refused("generated ledger does not re-validate"))?;
        if back != *ledger {
            return Err(LedgerError::refused("generated ledger does not round-trip"));
        }
        self.fire(Step::BeforeWrite, "write")?;
        // Create our temp file under a fresh unpredictable name (O_EXCL);
        // a fixed name is never removed or overwritten (P41-NB05).
        let mut created: Option<(String, i64, u64)> = None;
        let mut fd_opt: Option<OwnedFd> = None;
        for _ in 0..MAX_TEMP_TRIES {
            let suffix = random_hex16().ok_or_else(|| {
                LedgerError::io_stage("random source unavailable".into(), "write")
            })?;
            let name = format!(".{FILE}.tmp-{suffix}");
            match openat(
                &self.dir,
                name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(fd) => {
                    let st = rustix::fs::fstat(&fd).map_err(|e| {
                        LedgerError::io_stage(
                            format!("cannot stat the ledger temporary file: {}", errno_text(e)),
                            "write",
                        )
                    })?;
                    if st.st_nlink != 1 {
                        let _ = rustix::fs::unlinkat(
                            &self.dir,
                            name.as_str(),
                            rustix::fs::AtFlags::empty(),
                        );
                        return Err(LedgerError::io_stage(
                            "temporary file is not fresh".into(),
                            "write",
                        ));
                    }
                    fd_opt = Some(fd);
                    created = Some((name, st.st_dev as i64, st.st_ino));
                    break;
                }
                Err(rustix::io::Errno::EXIST) => continue,
                Err(e) => {
                    return Err(LedgerError::io_stage(
                        format!("cannot create the ledger temporary file: {}", errno_text(e)),
                        "write",
                    ))
                }
            }
        }
        let (tmp, tdev, tino) = created.ok_or_else(|| {
            LedgerError::io_stage(
                "cannot create a unique ledger temporary file".into(),
                "write",
            )
        })?;
        let fd = fd_opt.expect("created with fd");
        let mut f = File::from(fd);
        let attempt = (|| -> Result<(), LedgerError> {
            if self.fault_active(Step::MidWrite) {
                let half = bytes.len() / 2;
                let _ = f.write_all(&bytes[..half]);
                return Err(LedgerError::io_stage(
                    "injected mid-write fault".into(),
                    "write",
                ));
            }
            f.write_all(&bytes).map_err(|e| {
                LedgerError::io_stage(format!("write failed: {}", e.kind()), "write")
            })?;
            self.fire(Step::BeforeSync, "sync")?;
            f.sync_all()
                .map_err(|e| LedgerError::io_stage(format!("sync failed: {}", e.kind()), "sync"))?;
            self.fire(Step::BeforeRename, "rename")?;
            renameat(&self.dir, tmp.as_str(), &self.dir, FILE).map_err(|e| {
                LedgerError::io_stage(format!("rename failed: {}", errno_text(e)), "rename")
            })
        })();
        drop(f);
        if let Err(e) = attempt {
            self.cleanup_temp(&tmp, tdev, tino);
            return Err(e);
        }
        // Committed by the rename; a failure from here is uncertain.
        self.fire_uncertain(Step::BeforeDirSync, "dir_sync")?;
        rustix::fs::fsync(&self.dir).map_err(|e| {
            LedgerError::uncertain(
                format!("directory sync failed: {}", errno_text(e)),
                "dir_sync",
            )
        })?;
        self.fire_uncertain(Step::AfterCommit, "after_commit")?;
        Ok(())
    }

    /// Begin a transaction (P41-B01, P41-R1-B02/B03). In order, under
    /// the lock:
    ///
    /// 1. the inputs are validated (steps all planned, unique ids…);
    /// 2. the lock is taken (another holder: refused);
    /// 3. the recorded state is re-synced (`fsync` of file and directory;
    ///    failure: refused) and re-read with full validation (unreadable
    ///    or invalid: refused);
    /// 4. reality is consulted through `reality`: the record is reconciled
    ///    (or, without a record, unregistered Nagiwrap assets are looked
    ///    for); "cannot confirm" is never read as "fine";
    /// 5. the state is derived ([`derive_state`], with this process as the
    ///    lock holder, so a recorded in-flight transaction is interrupted)
    ///    and the start table ([`start_decision`]) decides: begin, no-op
    ///    (nothing written), refuse, or recovery required.
    ///
    /// A fresh baseline is established only from `not_installed` or after
    /// a verified `removed`; otherwise the baseline and the managed-asset
    /// register are carried unchanged and a `seed` is refused.
    pub fn begin(
        &self,
        op: Op,
        steps: Vec<StepRecord>,
        units_before: Vec<UnitSnap>,
        seed: Option<BaselineSeed>,
        reality: &dyn Reality,
        now: i64,
    ) -> Result<Start<'_>, LedgerError> {
        Self::check_planned(&steps, &units_before, seed.as_ref())?;
        let mut given = Some(Planned {
            steps,
            units_before,
            seed,
            mode: None,
            coexist: None,
        });
        self.begin_planned(op, reality, now, &mut |_| {
            given
                .take()
                .ok_or_else(|| "the plan was already used".to_string())
        })
    }

    /// [`Store::begin`] with the plan made *under the lock* (Phase 4-2):
    /// after the lock is taken, the record re-synced, re-read, validated
    /// and reconciled, and the start table said `begin`, `plan` is called
    /// with the recorded transaction (if any). It observes the host and
    /// returns the steps (their pre-change states taken now), the units
    /// before and the baseline seed — or a refusal, in which case nothing
    /// is written. Only then is the `preparing` record persisted.
    pub fn begin_planned(
        &self,
        op: Op,
        reality: &dyn Reality,
        now: i64,
        plan: &mut dyn FnMut(Option<&Ledger>) -> Result<Planned, String>,
    ) -> Result<Start<'_>, LedgerError> {
        if !valid_time(now) {
            return Err(LedgerError::refused("transaction time is out of range"));
        }
        let lock = self.lock()?;
        self.begin_locked(op, reality, now, lock, plan)
    }

    fn check_planned(
        steps: &[StepRecord],
        units_before: &[UnitSnap],
        seed: Option<&BaselineSeed>,
    ) -> Result<(), LedgerError> {
        if steps.is_empty() || steps.len() > MAX_STEPS {
            return Err(LedgerError::refused("a transaction needs 1..=256 steps"));
        }
        let mut ids = std::collections::BTreeSet::new();
        for s in steps {
            if s.state != StepState::Planned || s.after.is_some() {
                return Err(LedgerError::refused(
                    "a new transaction's steps must all be planned",
                ));
            }
            if !valid_id(&s.id) || !valid_title(&s.title) || !ids.insert(s.id.clone()) {
                return Err(LedgerError::refused("step ids are invalid or duplicated"));
            }
            if let Some(sn) = &s.before {
                valid_snapshot(sn).map_err(|e| LedgerError::refused(&e))?;
            }
            if let Some(a) = &s.asset {
                valid_step_asset(s, a).map_err(|e| LedgerError::refused(&e))?;
            }
            // schema 5: only an account step carries evidence from the
            // start (its token); an inode exists only once created.
            // Schema 6: an unlink step carries the evidence of the link it
            // removes (checked against the record it follows when the
            // transaction begins)
            match (&s.proof, &s.asset) {
                (None, _) => {}
                (Some(Proof::Token(_)), Some(a)) if a.asset_type == AssetType::User => {}
                (Some(Proof::Link { .. }), Some(a)) if a.asset_type == AssetType::Link => {}
                // Phase 4-3-R1 (P43-A03): the carried evidence of the
                // configuration directory's mode change (Phase 4-3-R2,
                // P43R1-B02: also of an RPM CGI directory or CGI); Phase
                // 4-3-R2 (P43R1-B01): of an interrupted update of a managed
                // file (checked against the record when the transaction
                // begins)
                (Some(Proof::Inode { .. }), Some(a))
                    if is_mode_target(a.asset_type, &a.target)
                        || (a.asset_type.is_file_like()
                            && steps.first().is_some_and(|f| f.id == REFRESH_STEP)) =>
                {
                    if s.before.as_ref().is_none_or(|b| !b.exists) {
                        return Err(LedgerError::refused("a planned step carries evidence"));
                    }
                }
                _ => return Err(LedgerError::refused("a planned step carries evidence")),
            }
        }
        valid_units(units_before, "units_before").map_err(|e| LedgerError::refused(&e))?;
        if let Some(sd) = seed {
            if sd.assets.len() > MAX_ASSETS || sd.accounts.len() > MAX_ACCOUNTS {
                return Err(LedgerError::refused("baseline seed is too large"));
            }
            for a in &sd.assets {
                valid_snapshot(a).map_err(|e| LedgerError::refused(&e))?;
            }
            for a in &sd.accounts {
                valid_account(a).map_err(|e| LedgerError::refused(&e))?;
            }
        }
        Ok(())
    }

    fn begin_locked(
        &self,
        op: Op,
        reality: &dyn Reality,
        now: i64,
        lock: Lock,
        plan: &mut dyn FnMut(Option<&Ledger>) -> Result<Planned, String>,
    ) -> Result<Start<'_>, LedgerError> {
        self.resync()?;
        let existing = self.load()?;
        let (reconcile, unrecorded) = match &existing {
            None => (ReconcileStatus::Unknown, reality.unrecorded_assets()),
            Some(l) => (reality.reconcile(l), AssetPresence::Absent),
        };
        let state = derive_state(&StateInputs {
            ledger: existing.as_ref(),
            ledger_unreadable: false,
            lock: LockState::NotHeld,
            reconcile,
            unrecorded,
        });
        let recorded = existing.as_ref().map(|l| (l.op, l.phase));
        let refresh = existing.as_ref().is_some_and(is_refresh);
        match start_decision_refresh(state, op, recorded, refresh) {
            StartDecision::Begin => {}
            StartDecision::NoOp => return Ok(Start::NoOp(state)),
            StartDecision::Refuse => {
                return Err(LedgerError::Refused(format!(
                    "{} cannot start in state {}",
                    op.as_str(),
                    state.code()
                )))
            }
            StartDecision::RecoveryRequired => {
                return Err(LedgerError::Refused(format!(
                    "{} cannot start in state {}: an explicit recovery decision is required",
                    op.as_str(),
                    state.code()
                )))
            }
        }
        // a recovery after an apply adopts the assets that apply intended
        // to create and that exist now (schema 4, P42-G01); the plan sees
        // the register with them
        let adopted = match &existing {
            Some(old)
                if matches!(old.phase, Phase::Failed | Phase::Applying | Phase::Removing)
                    && old.op == Op::Apply =>
            {
                adopt(old, reality)?
            }
            _ => Vec::new(),
        };
        let view = existing.as_ref().map(|old| {
            let mut v = old.clone();
            v.managed.extend(adopted.iter().cloned());
            v
        });
        // the plan, observed under the lock (refusal: nothing written)
        let Planned {
            steps,
            units_before,
            seed,
            mode: planned_mode,
            coexist: planned_coexist,
        } = plan(view.as_ref()).map_err(LedgerError::Refused)?;
        // Phase 4-3-R1 (P43-A01): an apply in the applied state with
        // nothing to do: confirmed, no transaction and no ledger write
        if steps.is_empty() && op == Op::Apply && state == InstallState::Applied {
            return Ok(Start::NoOp(state));
        }
        Self::check_planned(&steps, &units_before, seed.as_ref())?;
        // schema 6 (P42-R1-B01): a link's evidence is never made up by a
        // plan; an unlink step carries exactly what the record it follows
        // proves, and an apply carries none
        for s in &steps {
            // Phase 4-3-R1: a refresh keeps the links the record proves and
            // carries their evidence the same way (only from a record
            // that proves them: never after a rollback or a removal)
            if let (Some(p @ Proof::Link { .. }), Some(a)) = (s.proof, &s.asset) {
                let proven = existing
                    .as_ref()
                    .is_some_and(|o| link_evidence(o, &a.target) == LinkEvidence::Proven(p));
                if !proven {
                    return Err(LedgerError::refused(
                        "a link's evidence is not the one the record proves",
                    ));
                }
            }
            // Phase 4-3-R1 (P43-A03): the evidence of the configuration
            // directory's mode change is carried only as the record has it.
            // Phase 4-3-R2 (P43R1-B01): so is the evidence of the object an
            // interrupted refresh wrote to replace a managed file (at the
            // file's name, or at its temporary name)
            if let (Some(Proof::Inode { dev, ino }), Some(a)) = (s.proof, &s.asset) {
                let proven = existing.as_ref().is_some_and(|o| {
                    conf_record(o, &a.target).is_some_and(|(d, i, b)| {
                        (d, i) == (dev, ino) && s.before.as_ref() == Some(&b)
                    }) || {
                        let file = a
                            .target
                            .strip_suffix(UPDATE_TEMP_SUFFIX)
                            .unwrap_or(&a.target);
                        a.asset_type.is_file_like() && update_evidence(o, file) == Some((dev, ino))
                    }
                });
                if !proven {
                    return Err(LedgerError::refused(
                        "a directory's evidence is not the one the record proves",
                    ));
                }
            }
        }
        let txn_id = random_hex16()
            .ok_or_else(|| LedgerError::io_stage("random source unavailable".into(), "write"))?;
        let fresh_baseline = |seed: Option<BaselineSeed>| -> Result<Baseline, LedgerError> {
            Ok(Baseline {
                baseline_id: random_hex16().ok_or_else(|| {
                    LedgerError::io_stage("random source unavailable".into(), "write")
                })?,
                established_txn: txn_id.clone(),
                established_at: now,
                units_before: units_before.clone(),
                assets: seed.as_ref().map_or_else(Vec::new, |s| s.assets.clone()),
                accounts: seed.as_ref().map_or_else(Vec::new, |s| s.accounts.clone()),
                listeners: seed.as_ref().map_or_else(Vec::new, |s| s.listeners.clone()),
                auth: seed.as_ref().map_or_else(Vec::new, |s| s.auth.clone()),
            })
        };
        let (baseline, managed, previous_txn) = match &existing {
            None => (fresh_baseline(seed)?, Vec::new(), None),
            Some(old) if old.phase == Phase::Removed => {
                (fresh_baseline(seed)?, Vec::new(), Some(old.txn_id.clone()))
            }
            Some(old) => {
                // preparing (same op), applied, rolled_back, or a failed
                // or interrupted transaction followed by its recovery: the
                // cycle continues with its baseline and register
                // (P41-R1-B01); a recovery after an apply adopts the
                // assets that apply intended to create (schema 4)
                if seed.is_some() {
                    return Err(LedgerError::refused(
                        "a baseline is already established; a seed is not accepted",
                    ));
                }
                let mut managed = old.managed.clone();
                managed.extend(adopted);
                (old.baseline.clone(), managed, Some(old.txn_id.clone()))
            }
        };
        let fresh_cycle = match &existing {
            None => true,
            Some(old) => old.phase == Phase::Removed,
        };
        let (mode, coexist) = if fresh_cycle {
            let m = planned_mode.unwrap_or(crate::deploy::Mode::Dedicated);
            let c = if m == crate::deploy::Mode::Coexist {
                planned_coexist
            } else {
                None
            };
            (m, c)
        } else {
            let old = existing
                .as_ref()
                .ok_or_else(|| LedgerError::refused("no record"))?;
            let m = planned_mode.unwrap_or(old.mode);
            if m != old.mode
                && !(op == Op::Apply
                    && old.phase == Phase::RolledBack
                    && old.mode == crate::deploy::Mode::Dedicated
                    && m == crate::deploy::Mode::Coexist)
            {
                return Err(LedgerError::refused(
                    "a mode change is only allowed by apply after a dedicated rollback",
                ));
            }
            let c = if m == crate::deploy::Mode::Coexist {
                let old_c = old.coexist.as_ref();
                let spec = planned_coexist.as_ref().map(|c| c.spec);
                if let (Some(a), Some(b)) = (old_c, spec) {
                    if a.spec != b {
                        return Err(LedgerError::refused(
                            "coexistence ports cannot be changed in place",
                        ));
                    }
                }
                let rec = planned_coexist.or_else(|| old.coexist.clone());
                if rec.is_none() {
                    return Err(LedgerError::refused("coexistence record missing"));
                }
                rec
            } else {
                None
            };
            (m, c)
        };
        let schema = if mode == crate::deploy::Mode::Coexist {
            SCHEMA_COEXIST
        } else {
            SCHEMA
        };
        let ledger = Ledger {
            schema,
            txn_id,
            op,
            phase: Phase::Preparing,
            created_at: now,
            updated_at: now,
            previous_txn,
            baseline,
            managed,
            steps,
            units_before,
            units_after: Vec::new(),
            failure: None,
            mode,
            coexist,
        };
        validate_ledger(&ledger).map_err(|e| LedgerError::refused(&e))?;
        self.save(existing.as_ref(), &ledger)?;
        Ok(Start::Txn(Box::new(Txn {
            store: self,
            ledger,
            lock,
            poisoned: false,
        })))
    }
}

/// What [`Store::begin_planned`]'s plan returns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Planned {
    pub steps: Vec<StepRecord>,
    pub units_before: Vec<UnitSnap>,
    pub seed: Option<BaselineSeed>,
    /// Phase 1 coexistence: the mode of a fresh/transition apply cycle and
    /// its record. `None` opens/keeps the existing record (dedicated or
    /// refresh/rollback/uninstall).
    pub mode: Option<crate::deploy::Mode>,
    pub coexist: Option<CoexistRecord>,
}

/// One in-flight transaction (holds the lock until dropped).
pub struct Txn<'a> {
    store: &'a Store,
    ledger: Ledger,
    #[allow(dead_code)]
    lock: Lock,
    /// Set when a persistence attempt failed: no further transition is
    /// accepted through this handle (P41-B05).
    poisoned: bool,
}

impl<'a> Txn<'a> {
    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    /// Whether this handle was poisoned by a persistence failure.
    pub fn poisoned(&self) -> bool {
        self.poisoned
    }

    fn poisoned_refusal(&self) -> Option<LedgerError> {
        self.poisoned.then(|| {
            LedgerError::refused(
                "transaction persistence previously failed (result uncertain or not committed); \
                 this handle will not advance the record further",
            )
        })
    }

    /// Apply one transition to a candidate copy, validate it, persist
    /// it, and only then adopt it. A pre-rename failure leaves both the
    /// stored and the in-memory record at the old value; an uncertain
    /// (post-rename) failure adopts the candidate — which is what a
    /// fresh load reads — but poisons the handle either way.
    fn transition(
        &mut self,
        now: i64,
        mutate: impl FnOnce(&mut Ledger),
    ) -> Result<(), LedgerError> {
        if let Some(e) = self.poisoned_refusal() {
            return Err(e);
        }
        if !valid_time(now) || now < self.ledger.updated_at {
            return Err(LedgerError::refused(
                "transition time is out of range or went backwards",
            ));
        }
        let mut candidate = self.ledger.clone();
        mutate(&mut candidate);
        candidate.updated_at = now;
        validate_ledger(&candidate).map_err(|e| LedgerError::refused(&e))?;
        match self.store.save(Some(&self.ledger), &candidate) {
            Ok(()) => {
                self.ledger = candidate;
                Ok(())
            }
            Err(e) => {
                if e.committed() {
                    // The rename happened: a fresh load reads the
                    // candidate. Adopt it so memory and disk agree,
                    // but poison the handle (P41-B05).
                    self.ledger = candidate;
                }
                self.poisoned = true;
                Err(e)
            }
        }
    }

    fn in_flight(&self) -> Result<(), LedgerError> {
        if self.poisoned {
            return Err(self.poisoned_refusal().unwrap());
        }
        if self.ledger.phase != Phase::in_flight(self.ledger.op) {
            return Err(LedgerError::refused(
                "steps can only be recorded while the transaction is in flight",
            ));
        }
        Ok(())
    }

    fn step_transition(
        &mut self,
        id: &str,
        new_state: StepState,
        after: Option<Snapshot>,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        let Some(current) = self.ledger.steps.iter().find(|s| s.id == id) else {
            return Err(LedgerError::refused("unknown step id"));
        };
        if !matches!(current.state, StepState::Planned | StepState::Started) {
            return Err(LedgerError::refused("step is no longer planned"));
        }
        if let Some(sn) = &after {
            valid_snapshot(sn).map_err(|e| LedgerError::refused(&e))?;
        }
        let id_owned = id.to_string();
        self.transition(now, move |l| {
            if let Some(s) = l.steps.iter_mut().find(|s| s.id == id_owned) {
                s.state = new_state;
                s.after = after;
            }
        })
    }

    /// Record that external execution is starting (persisted first).
    /// Only from `preparing` (P41-B02).
    pub fn mark_applying(&mut self, now: i64) -> Result<(), LedgerError> {
        if let Some(e) = self.poisoned_refusal() {
            return Err(e);
        }
        if self.ledger.phase != Phase::Preparing {
            return Err(LedgerError::refused(
                "mark_applying requires the preparing phase",
            ));
        }
        let target = Phase::in_flight(self.ledger.op);
        self.transition(now, move |l| l.phase = target)
    }

    /// Record that a planned step's external change is about to begin
    /// (schema 5): persisted before the change, so a later recovery knows
    /// that something may exist at the step's name.
    pub fn step_started(&mut self, id: &str, now: i64) -> Result<(), LedgerError> {
        self.in_flight()?;
        let Some(current) = self.ledger.steps.iter().find(|s| s.id == id) else {
            return Err(LedgerError::refused("unknown step id"));
        };
        if current.state != StepState::Planned {
            return Err(LedgerError::refused("step is no longer planned"));
        }
        let id_owned = id.to_string();
        self.transition(now, move |l| {
            if let Some(s) = l.steps.iter_mut().find(|s| s.id == id_owned) {
                s.state = StepState::Started;
            }
        })
    }

    /// Record the inode of the object a started path step just created
    /// (schema 5): once, before the object is filled or given its owner
    /// and mode.
    pub fn step_proof(
        &mut self,
        id: &str,
        dev: u64,
        ino: u64,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        let Some(current) = self.ledger.steps.iter().find(|s| s.id == id) else {
            return Err(LedgerError::refused("unknown step id"));
        };
        if current.state != StepState::Started || current.proof.is_some() {
            return Err(LedgerError::refused(
                "evidence is recorded once, for a started step",
            ));
        }
        let id_owned = id.to_string();
        self.transition(now, move |l| {
            if let Some(s) = l.steps.iter_mut().find(|s| s.id == id_owned) {
                s.proof = Some(Proof::Inode { dev, ino });
            }
        })
    }

    /// Record the identity of the symlink a started link step just
    /// created (schema 6, P42-R1-B01): once, right after the symlink is created.
    pub fn step_link_proof(
        &mut self,
        id: &str,
        dev: u64,
        ino: u64,
        ctime_ns: i64,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        let Some(current) = self.ledger.steps.iter().find(|s| s.id == id) else {
            return Err(LedgerError::refused("unknown step id"));
        };
        if current.state != StepState::Started
            || current.proof.is_some()
            || current
                .asset
                .as_ref()
                .is_none_or(|a| a.asset_type != AssetType::Link)
        {
            return Err(LedgerError::refused(
                "link evidence is recorded once, for a started link step",
            ));
        }
        let id_owned = id.to_string();
        self.transition(now, move |l| {
            if let Some(s) = l.steps.iter_mut().find(|s| s.id == id_owned) {
                s.proof = Some(Proof::Link { dev, ino, ctime_ns });
            }
        })
    }

    /// Record one planned step as done, with its after-snapshot.
    /// Requires the in-flight phase and a still-planned step.
    pub fn step_done(
        &mut self,
        id: &str,
        after: Option<Snapshot>,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.step_transition(id, StepState::Done, after, now)
    }

    /// Record one planned step as failed (the executor stopped there).
    pub fn step_failed(
        &mut self,
        id: &str,
        after: Option<Snapshot>,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.step_transition(id, StepState::Failed, after, now)
    }

    /// Record one planned step's outcome as unknown.
    pub fn step_unknown(
        &mut self,
        id: &str,
        after: Option<Snapshot>,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.step_transition(id, StepState::Unknown, after, now)
    }

    /// Register an asset this apply created or took over (P41-R1-B01).
    /// Path assets name the step that touched them: its `before`
    /// snapshot (persisted before execution) is the pre-creation state
    /// and decides the origin; the step must be done. The ledger observes
    /// the asset itself through `reality`; it must be present with the
    /// type's kind (absent or unconfirmed: refused). Accounts take their
    /// origin from the baseline and must be observed present. An asset
    /// already registered is refused (a re-run never rewrites it).
    pub fn record_asset(
        &mut self,
        asset_type: AssetType,
        target: &str,
        step_id: Option<&str>,
        reality: &dyn Reality,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        if self.ledger.op != Op::Apply {
            return Err(LedgerError::refused("assets are registered only by apply"));
        }
        let key = asset_key(asset_type, target);
        if self.ledger.managed.iter().any(|a| a.key() == key) {
            return Err(LedgerError::refused("the asset is already registered"));
        }
        // schema 4 (P42-G01): only the asset a done step intended
        let Some(step) = step_id.and_then(|id| self.ledger.steps.iter().find(|s| s.id == id))
        else {
            return Err(LedgerError::refused(
                "an asset needs the step that created it",
            ));
        };
        if step.asset.as_ref().map(StepAsset::key) != Some(key.clone()) {
            return Err(LedgerError::refused("the step did not intend this asset"));
        }
        if step.state != StepState::Done {
            return Err(LedgerError::refused("the asset's step is not done"));
        }
        if asset_type == AssetType::Link {
            return Err(LedgerError::refused(
                "a publication link is never registered",
            ));
        }
        let txn = self.ledger.txn_id.clone();
        let entry = if asset_type.is_account() {
            let Some(base) = self
                .ledger
                .baseline
                .accounts
                .iter()
                .find(|a| a.kind == asset_type.as_str() && a.name == target)
            else {
                return Err(LedgerError::refused(
                    "an account needs its pre-introduction state in the baseline",
                ));
            };
            let (uid, gid, tag) = match reality.observe_account(asset_type, target) {
                AccountObserved::Present { uid, gid, tag } => (uid, gid, tag),
                AccountObserved::Absent => {
                    return Err(LedgerError::refused("the account is not present"))
                }
                AccountObserved::Unknown => {
                    return Err(LedgerError::refused("the account cannot be confirmed"))
                }
            };
            // schema 5 (P42-B01): a created account carries the token of
            // the user step that created it (a group: its user's, and the
            // group is that user's primary group)
            let proof = if base.exists {
                None
            } else {
                let user_key = asset_key(AssetType::User, target);
                let Some(us) = self
                    .ledger
                    .steps
                    .iter()
                    .find(|s| s.asset.as_ref().map(StepAsset::key) == Some(user_key.clone()))
                else {
                    return Err(LedgerError::refused(
                        "the account's creating step is missing",
                    ));
                };
                let Some(Proof::Token(t)) = us.proof else {
                    return Err(LedgerError::refused("the account step carries no token"));
                };
                let ok = if asset_type == AssetType::User {
                    tag == Some(t)
                } else {
                    self.ledger.managed.iter().any(|m| {
                        m.asset_type == AssetType::User
                            && m.target == target
                            && m.state == AssetState::Managed
                            && m.proof == Some(Proof::Token(t))
                            && m.gid == gid
                    })
                };
                if !ok {
                    return Err(LedgerError::refused(
                        "the account is not the one this step created",
                    ));
                }
                Some(Proof::Token(t))
            };
            ManagedAsset {
                asset_type,
                target: target.to_string(),
                origin: if base.exists {
                    Origin::Preexisting
                } else {
                    Origin::Created
                },
                before: None,
                expected: None,
                uid: if asset_type == AssetType::User {
                    uid
                } else {
                    None
                },
                gid,
                state: AssetState::Managed,
                recorded_txn: txn,
                released_txn: None,
                proof,
            }
        } else {
            let Some(before) = step.before.clone().filter(|b| b.path == target) else {
                return Err(LedgerError::refused(
                    "the step has no pre-creation state for this path",
                ));
            };
            let (got, id) = reality.observe_path_id(target);
            let expected = match got {
                Observed::Present(s) if s.kind.as_deref() == Some(asset_type.snapshot_kind()) => s,
                Observed::Present(_) => {
                    return Err(LedgerError::refused("the asset has an unexpected type"))
                }
                Observed::Absent => return Err(LedgerError::refused("the asset is not present")),
                Observed::Unknown => {
                    return Err(LedgerError::refused("the asset cannot be confirmed"))
                }
            };
            // schema 5 (P42-B01): a created object is the very one the
            // step created (its persisted inode)
            let proof = if before.exists {
                None
            } else {
                match (step.proof, id) {
                    (Some(Proof::Inode { dev, ino }), Some(x)) if x == (dev, ino) => step.proof,
                    _ => {
                        return Err(LedgerError::refused(
                            "the object is not the one this step created",
                        ))
                    }
                }
            };
            ManagedAsset {
                asset_type,
                target: target.to_string(),
                origin: if before.exists {
                    Origin::Preexisting
                } else {
                    Origin::Created
                },
                before: Some(before),
                expected: Some(expected),
                uid: None,
                gid: None,
                state: AssetState::Managed,
                recorded_txn: txn,
                released_txn: None,
                proof,
            }
        };
        // validate against the baseline before persisting
        valid_managed(&entry, &self.ledger.baseline).map_err(|e| LedgerError::refused(&e))?;
        self.transition(now, move |l| l.managed.push(entry))
    }

    /// Phase 4-3-R2 (P43R1-B01): a refresh replaced a managed file (the
    /// binary, a unit file) with a new version: the register entry takes
    /// the new object, observed by the ledger itself — the very object the
    /// done step `step_id` persisted (its device and inode) — in place of the
    /// one the step replaced (its `before`, the entry's expected state).
    /// Everything else of the entry is kept (its pre-introduction state, its
    /// origin).
    pub fn replace_asset(
        &mut self,
        target: &str,
        step_id: &str,
        reality: &dyn Reality,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        let coexist_transition = self.ledger.op == Op::Apply
            && self.ledger.mode == crate::deploy::Mode::Coexist
            && (target == crate::deploy::WEB_CONF
                || target == crate::deploy::BINARY
                || target == "/etc/systemd/system/nagiwrap-web.socket");
        if !is_refresh(&self.ledger) && !coexist_transition {
            return Err(LedgerError::refused(
                "a managed file is replaced only by a refresh or a coexistence transition",
            ));
        }
        let Some(idx) = self.ledger.managed.iter().position(|a| {
            a.target == target
                && a.asset_type.is_file_like()
                && a.state == AssetState::Managed
                && a.origin == Origin::Created
        }) else {
            return Err(LedgerError::refused(
                "only a managed file Nagiwrap created is replaced",
            ));
        };
        let key = self.ledger.managed[idx].key();
        let Some(step) = self.ledger.steps.iter().find(|s| s.id == step_id) else {
            return Err(LedgerError::refused("the replacing step is missing"));
        };
        if step.asset.as_ref().map(StepAsset::key) != Some(key)
            || step.state != StepState::Done
            || step.before.as_ref() != self.ledger.managed[idx].expected.as_ref()
        {
            return Err(LedgerError::refused(
                "the step did not replace this asset as recorded",
            ));
        }
        let Some(Proof::Inode { dev, ino }) = step.proof else {
            return Err(LedgerError::refused(
                "the replacing step carries no evidence",
            ));
        };
        let (got, id) = reality.observe_path_id(target);
        let expected = match got {
            Observed::Present(s) if s.kind.as_deref() == Some("file") && id == Some((dev, ino)) => {
                s
            }
            Observed::Unknown => return Err(LedgerError::refused("the asset cannot be confirmed")),
            _ => {
                return Err(LedgerError::refused(
                    "the object is not the one this step wrote",
                ))
            }
        };
        let mut entry = self.ledger.managed[idx].clone();
        entry.expected = Some(expected);
        entry.proof = step.proof;
        entry.recorded_txn = self.ledger.txn_id.clone();
        valid_managed(&entry, &self.ledger.baseline).map_err(|e| LedgerError::refused(&e))?;
        self.transition(now, move |l| l.managed[idx] = entry)
    }

    /// Release a registered asset during uninstall (P41-R1-B01), after
    /// the ledger itself observed the result: a created asset must be
    /// absent; a pre-existing one must be back at its recorded
    /// pre-introduction state (kind/owner/group/mode/hash as recorded).
    /// Unconfirmed or different: refused, the entry stays managed.
    pub fn release_asset(
        &mut self,
        asset_type: AssetType,
        target: &str,
        reality: &dyn Reality,
        now: i64,
    ) -> Result<(), LedgerError> {
        self.in_flight()?;
        if self.ledger.op != Op::Uninstall {
            return Err(LedgerError::refused(
                "assets are released only by uninstall",
            ));
        }
        let key = asset_key(asset_type, target);
        let Some(a) = self.ledger.managed.iter().find(|a| a.key() == key) else {
            return Err(LedgerError::refused("the asset is not registered"));
        };
        if a.state == AssetState::Released {
            return Err(LedgerError::refused("the asset is already released"));
        }
        // an unconfirmed entry is released only when it is gone (Nagiwrap
        // never removed it)
        let origin = if a.state == AssetState::Unconfirmed {
            Origin::Created
        } else {
            a.origin
        };
        let confirmed = if asset_type.is_account() {
            let base = self
                .ledger
                .baseline
                .accounts
                .iter()
                .find(|b| b.kind == asset_type.as_str() && b.name == target);
            match (origin, reality.observe_account(asset_type, target)) {
                (_, AccountObserved::Unknown) => None,
                (Origin::Created, o) => Some(o == AccountObserved::Absent),
                (Origin::Preexisting, AccountObserved::Present { uid, gid, .. }) => {
                    Some(base.is_some_and(|b| {
                        b.gid == gid && (asset_type == AssetType::Group || b.uid == uid)
                    }))
                }
                (Origin::Preexisting, AccountObserved::Absent) => Some(false),
            }
        } else {
            match (origin, reality.observe_path(target)) {
                (_, Observed::Unknown) => None,
                (Origin::Created, o) => Some(o == Observed::Absent),
                (Origin::Preexisting, Observed::Absent) => Some(false),
                (Origin::Preexisting, Observed::Present(got)) => {
                    let want = a.before.as_ref().expect("validated path entry");
                    if want.sha256.is_some() && got.sha256.is_none() {
                        None
                    } else {
                        Some(
                            got.kind == want.kind
                                && got.uid == want.uid
                                && got.gid == want.gid
                                && got.mode == want.mode
                                && (want.sha256.is_none() || got.sha256 == want.sha256),
                        )
                    }
                }
            }
        };
        match confirmed {
            None => Err(LedgerError::refused(
                "the asset's state cannot be confirmed",
            )),
            Some(false) => Err(LedgerError::refused(
                "the asset is not removed or restored as recorded",
            )),
            Some(true) => {
                let txn = self.ledger.txn_id.clone();
                self.transition(now, move |l| {
                    if let Some(e) = l.managed.iter_mut().find(|e| e.key() == key) {
                        e.state = AssetState::Released;
                        e.released_txn = Some(txn);
                    }
                })
            }
        }
    }

    /// Record verified completion (P41-B02, R1-NB01). Requires the
    /// in-flight phase and every step done; an uninstall additionally
    /// needs every registered asset released. The ledger then verifies
    /// the completion candidate itself through
    /// [`Reality::verify_completion`]: only `Match` is recorded. A
    /// mismatch or an unconfirmed verification returns
    /// [`LedgerError::Unverified`] and leaves the transaction in flight,
    /// so the caller can record it with [`Txn::fail`] (R1-NB02). There
    /// is no caller-asserted "verified" flag.
    pub fn complete(
        &mut self,
        units_after: Vec<UnitSnap>,
        reality: &dyn Reality,
        now: i64,
    ) -> Result<Ledger, LedgerError> {
        if let Some(e) = self.poisoned_refusal() {
            return Err(e);
        }
        if self.ledger.phase != Phase::in_flight(self.ledger.op) {
            return Err(LedgerError::refused(
                "completion requires the in-flight phase",
            ));
        }
        if self.ledger.steps.iter().any(|s| s.state != StepState::Done) {
            return Err(LedgerError::refused("completion requires every step done"));
        }
        if self.ledger.op == Op::Uninstall
            && self
                .ledger
                .managed
                .iter()
                .any(|a| a.state != AssetState::Released)
        {
            return Err(LedgerError::refused(
                "uninstall completion requires every managed asset released",
            ));
        }
        // schema 4 (P42-G01): every intended asset accounted for
        for s in &self.ledger.steps {
            let Some(a) = &s.asset else { continue };
            if a.asset_type == AssetType::Link {
                let got = reality.observe_path(&a.target);
                let want_present = self.ledger.op == Op::Apply;
                let ok = match got {
                    Observed::Unknown => {
                        return Err(LedgerError::Unverified(FailureKind::VerificationUnknown))
                    }
                    Observed::Absent => !want_present,
                    // schema 6 (P42-R1-B01): the very link the step made
                    Observed::Present(g) => {
                        want_present
                            && g.kind.as_deref() == Some("symlink")
                            && s.after
                                .as_ref()
                                .is_some_and(|w| w.link_target == g.link_target)
                            && matches!(
                                s.proof,
                                Some(Proof::Link { dev, ino, ctime_ns })
                                    if reality.observe_link_id(&a.target)
                                        == Some((dev, ino, ctime_ns))
                            )
                    }
                };
                if !ok {
                    return Err(LedgerError::Unverified(FailureKind::VerificationFailed));
                }
                continue;
            }
            // Phase 4-3-R1 (P43-A03): the record of Nagiwrap's mode change of
            // the Nagios configuration directory (EL8 to EL10) is evidence,
            // never a registered asset
            // Phase 4-3-R2 (P43R1-B01): the unfinished new version of an
            // interrupted update, removed by its step (never registered)
            if a.asset_type.is_file_like()
                && a.target.ends_with(UPDATE_TEMP_SUFFIX)
                && is_refresh(&self.ledger)
                && reality.observe_path_id(&a.target).0 == Observed::Absent
            {
                continue;
            }
            if is_mode_target(a.asset_type, &a.target)
                && matches!(s.proof, Some(Proof::Inode { .. }))
                && !self.ledger.managed.iter().any(|m| m.key() == a.key())
            {
                continue;
            }
            let registered = self.ledger.managed.iter().find(|m| m.key() == a.key());
            let ok = match self.ledger.op {
                Op::Apply => registered.is_some_and(|m| m.state == AssetState::Managed),
                Op::Rollback => true,
                Op::Uninstall => registered.is_none_or(|m| m.state == AssetState::Released),
            };
            if !ok {
                return Err(LedgerError::refused(
                    "an intended asset is not registered (completion refused)",
                ));
            }
        }
        if !valid_time(now) || now < self.ledger.updated_at {
            return Err(LedgerError::refused(
                "transition time is out of range or went backwards",
            ));
        }
        let target = Phase::done(self.ledger.op);
        let mut candidate = self.ledger.clone();
        candidate.phase = target;
        candidate.units_after = units_after.clone();
        candidate.updated_at = now;
        validate_ledger(&candidate).map_err(|e| LedgerError::refused(&e))?;
        match reality.verify_completion(&candidate) {
            ReconcileStatus::Match => {}
            ReconcileStatus::Drift => {
                return Err(LedgerError::Unverified(FailureKind::VerificationFailed))
            }
            ReconcileStatus::Unknown => {
                return Err(LedgerError::Unverified(FailureKind::VerificationUnknown))
            }
        }
        self.transition(now, move |l| {
            l.phase = target;
            l.units_after = units_after;
        })?;
        Ok(self.ledger.clone())
    }

    /// Record a failed stop with its kind (no automatic rollback). From
    /// `preparing` or the in-flight phase. A finished execution (every
    /// step done) can be recorded only with a verification kind
    /// (`verification_failed`, `verification_unknown`,
    /// `publication_mismatch`), `restore_incomplete` (rollback/uninstall)
    /// or `persistence_uncertain` — never as a success (R1-NB02).
    pub fn fail(mut self, kind: FailureKind, now: i64) -> Result<Ledger, LedgerError> {
        if let Some(e) = self.poisoned_refusal() {
            return Err(e);
        }
        if !matches!(
            self.ledger.phase,
            Phase::Preparing | Phase::Applying | Phase::Removing
        ) {
            return Err(LedgerError::refused(
                "only a preparing or in-flight transaction can fail",
            ));
        }
        let all_done = self.ledger.steps.iter().all(|s| s.state == StepState::Done);
        if kind.needs_not_all_done() && all_done {
            return Err(LedgerError::refused(
                "every step is done: record the verification result instead",
            ));
        }
        if kind.needs_all_done() && !all_done {
            return Err(LedgerError::refused(
                "a verification failure needs every step done",
            ));
        }
        self.transition(now, move |l| {
            l.phase = Phase::Failed;
            l.failure = Some(kind);
        })?;
        Ok(self.ledger.clone())
    }
}

/// The canonical JSON encoding of a record (what `save` writes). Pure;
/// performs no validation and no I/O.
pub fn encode_ledger(l: &Ledger) -> Vec<u8> {
    let snap = |s: &Option<Snapshot>| match s {
        None => serde_json::Value::Null,
        Some(s) => serde_json::json!({
            "path": s.path,
            "exists": s.exists,
            "kind": s.kind,
            "uid": s.uid,
            "gid": s.gid,
            "mode": s.mode,
            "sha256": s.sha256,
            "link_target": s.link_target,
        }),
    };
    let unit = |u: &UnitSnap| {
        serde_json::json!({
            "id": u.id,
            "load_state": u.load_state,
            "active_state": u.active_state,
            "unit_file_state": u.unit_file_state,
        })
    };
    let account = |a: &AccountSnap| {
        serde_json::json!({
            "name": a.name,
            "kind": a.kind,
            "exists": a.exists,
            "uid": a.uid,
            "gid": a.gid,
        })
    };
    let proof = |p: &Option<Proof>| match p {
        None => serde_json::Value::Null,
        Some(Proof::Inode { dev, ino }) => serde_json::json!({"inode": {"dev": dev, "ino": ino}}),
        Some(Proof::Token(t)) => serde_json::json!({"token": format!("{t:016x}")}),
        Some(Proof::Link { dev, ino, ctime_ns }) => {
            serde_json::json!({"link": {"dev": dev, "ino": ino, "ctime_ns": ctime_ns}})
        }
    };
    let v = serde_json::json!({
        "schema": l.schema,
        "txn_id": l.txn_id,
        "op": l.op.as_str(),
        "phase": l.phase.as_str(),
        "created_at": l.created_at,
        "updated_at": l.updated_at,
        "previous_txn": l.previous_txn,
        "baseline": {
            "baseline_id": l.baseline.baseline_id,
            "established_txn": l.baseline.established_txn,
            "established_at": l.baseline.established_at,
            "units_before": l.baseline.units_before.iter().map(unit).collect::<Vec<_>>(),
            "assets": l.baseline.assets.iter().map(|s| snap(&Some(s.clone())).clone()).collect::<Vec<_>>(),
            "accounts": l.baseline.accounts.iter().map(account).collect::<Vec<_>>(),
            "listeners": l.baseline.listeners.iter().map(|x| serde_json::json!({
                "addr": x.addr, "port": x.port, "process": x.process,
            })).collect::<Vec<_>>(),
            "auth": l.baseline.auth.iter().map(|x| serde_json::json!({
                "port": x.port, "tls": x.tls, "result": x.result,
            })).collect::<Vec<_>>(),
        },
        "managed": l.managed.iter().map(|a| serde_json::json!({
            "type": a.asset_type.as_str(),
            "target": a.target,
            "origin": a.origin.as_str(),
            "before": snap(&a.before),
            "expected": snap(&a.expected),
            "uid": a.uid,
            "gid": a.gid,
            "state": a.state.as_str(),
            "recorded_txn": a.recorded_txn,
            "released_txn": a.released_txn,
            "proof": proof(&a.proof),
        })).collect::<Vec<_>>(),
        "steps": l.steps.iter().map(|s| serde_json::json!({
            "id": s.id,
            "title": s.title,
            "state": match s.state {
                StepState::Planned => "planned",
                StepState::Started => "started",
                StepState::Done => "done",
                StepState::Failed => "failed",
                StepState::Unknown => "unknown",
            },
            "before": snap(&s.before),
            "after": snap(&s.after),
            "asset": s.asset.as_ref().map(|a| serde_json::json!({
                "type": a.asset_type.as_str(),
                "target": a.target,
            })),
            "proof": proof(&s.proof),
        })).collect::<Vec<_>>(),
        "units_before": l.units_before.iter().map(unit).collect::<Vec<_>>(),
        "units_after": l.units_after.iter().map(unit).collect::<Vec<_>>(),
        "failure": l.failure.map(|k| k.as_str()),
    });
    let mut v = v;
    if l.schema == SCHEMA_COEXIST {
        v["mode"] = serde_json::json!(l.mode.as_str());
        v["coexist"] = match &l.coexist {
            None => serde_json::Value::Null,
            Some(c) => serde_json::json!({
                "https_port": c.spec.https_port,
                "http_port": c.spec.http_port,
                "original": snap(&Some(c.original.clone())),
                "placeholder": snap(&Some(c.placeholder.clone())),
                "backup": snap(&Some(c.backup.clone())),
            }),
        };
    }
    serde_json::to_vec(&v).unwrap_or_default()
}

fn bad() -> LedgerError {
    LedgerError::Corrupt("the ledger is not valid for schema 5".into())
}

fn parse_proof(v: Option<&serde_json::Value>) -> Result<Option<Proof>, LedgerError> {
    let v = v.ok_or_else(bad)?;
    if v.is_null() {
        return Ok(None);
    }
    let o = v.as_object().ok_or_else(bad)?;
    if o.len() != 1 {
        return Err(bad());
    }
    if let Some(i) = o.get("inode") {
        let io = crate::sjson::obj(i, "inode", &["dev", "ino"]).map_err(|_| bad())?;
        let n = |k: &str| io.get(k).and_then(|v| v.as_u64()).ok_or_else(bad);
        return Ok(Some(Proof::Inode {
            dev: n("dev")?,
            ino: n("ino")?,
        }));
    }
    if let Some(i) = o.get("link") {
        let io = crate::sjson::obj(i, "link", &["dev", "ino", "ctime_ns"]).map_err(|_| bad())?;
        let n = |k: &str| io.get(k).and_then(|v| v.as_u64()).ok_or_else(bad);
        let t = io
            .get("ctime_ns")
            .and_then(|v| v.as_i64())
            .filter(|t| *t > 0)
            .ok_or_else(bad)?;
        return Ok(Some(Proof::Link {
            dev: n("dev")?,
            ino: n("ino")?,
            ctime_ns: t,
        }));
    }
    if let Some(t) = o.get("token").and_then(|v| v.as_str()) {
        if t.len() != 16 || !valid_hex16(t) {
            return Err(bad());
        }
        return Ok(Some(Proof::Token(
            u64::from_str_radix(t, 16).map_err(|_| bad())?,
        )));
    }
    Err(bad())
}

fn parse_snapshot(v: &serde_json::Value) -> Result<Option<Snapshot>, LedgerError> {
    if v.is_null() {
        return Ok(None);
    }
    let o = crate::sjson::obj(
        v,
        "snapshot",
        &[
            "path",
            "exists",
            "kind",
            "uid",
            "gid",
            "mode",
            "sha256",
            "link_target",
        ],
    )
    .map_err(|_| bad())?;
    let num = |k: &str| -> Result<Option<u32>, LedgerError> {
        match o.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::Number(n)) => u32::try_from(n.as_u64().ok_or_else(bad)?)
                .map(Some)
                .map_err(|_| bad()),
            Some(_) => Err(bad()),
        }
    };
    let text = |k: &str| -> Result<Option<String>, LedgerError> {
        match o.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(bad()),
        }
    };
    Ok(Some(Snapshot {
        path: o
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(bad)?
            .to_string(),
        exists: o.get("exists").and_then(|v| v.as_bool()).ok_or_else(bad)?,
        kind: text("kind")?,
        uid: num("uid")?,
        gid: num("gid")?,
        mode: num("mode")?,
        sha256: text("sha256")?,
        link_target: text("link_target")?,
    }))
}

fn parse_units(v: &serde_json::Value) -> Result<Vec<UnitSnap>, LedgerError> {
    let arr = v.as_array().ok_or_else(bad)?;
    let mut out = Vec::new();
    for u in arr {
        let o = crate::sjson::obj(
            u,
            "unit",
            &["id", "load_state", "active_state", "unit_file_state"],
        )
        .map_err(|_| bad())?;
        let text = |k: &str| -> Result<String, LedgerError> {
            o.get(k)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .ok_or_else(bad)
        };
        out.push(UnitSnap {
            id: text("id")?,
            load_state: text("load_state")?,
            active_state: text("active_state")?,
            unit_file_state: text("unit_file_state")?,
        });
    }
    Ok(out)
}

fn parse_ledger_value(v: &serde_json::Value) -> Result<Ledger, LedgerError> {
    let schema_peek = v
        .as_object()
        .and_then(|m| m.get("schema"))
        .and_then(|x| x.as_u64())
        .ok_or_else(bad)?;
    if !matches!(schema_peek, 5..=7) {
        return Err(LedgerError::Corrupt(format!(
            "unknown ledger schema {}",
            schema_peek
        )));
    }
    let keys: &[&str] = if schema_peek == u64::from(SCHEMA_COEXIST) {
        &[
            "schema",
            "txn_id",
            "op",
            "phase",
            "created_at",
            "updated_at",
            "previous_txn",
            "baseline",
            "managed",
            "steps",
            "units_before",
            "units_after",
            "failure",
            "mode",
            "coexist",
        ]
    } else {
        &[
            "schema",
            "txn_id",
            "op",
            "phase",
            "created_at",
            "updated_at",
            "previous_txn",
            "baseline",
            "managed",
            "steps",
            "units_before",
            "units_after",
            "failure",
        ]
    };
    let o = crate::sjson::obj(v, "ledger", keys).map_err(|_| bad())?;
    let schema = o.get("schema").and_then(|v| v.as_u64()).ok_or_else(bad)?;
    if !matches!(schema, 5..=7) {
        return Err(LedgerError::Corrupt(format!(
            "unknown ledger schema {}",
            schema
        )));
    }
    let s = |k: &str| o.get(k).and_then(|v| v.as_str()).map(str::to_string);
    let i64_of = |k: &str| o.get(k).and_then(|v| v.as_i64()).ok_or_else(bad);
    let opt_text = |k: &str| -> Result<Option<String>, LedgerError> {
        match o.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(x)) => Ok(Some(x.clone())),
            Some(_) => Err(bad()),
        }
    };
    let op = match s("op").as_deref() {
        Some("apply") => Op::Apply,
        Some("rollback") => Op::Rollback,
        Some("uninstall") => Op::Uninstall,
        _ => return Err(bad()),
    };
    let phase = s("phase")
        .as_deref()
        .and_then(Phase::parse)
        .ok_or_else(bad)?;
    // Baseline (required in schema 2; never defaulted).
    let bo = crate::sjson::obj(
        o.get("baseline").ok_or_else(bad)?,
        "baseline",
        &[
            "baseline_id",
            "established_txn",
            "established_at",
            "units_before",
            "assets",
            "accounts",
            "listeners",
            "auth",
        ],
    )
    .map_err(|_| bad())?
    .clone();
    let btext = |k: &str| -> Result<String, LedgerError> {
        bo.get(k)
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(bad)
    };
    let mut assets = Vec::new();
    for av in bo
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(bad)?
    {
        assets.push(parse_snapshot(av)?.ok_or_else(bad)?);
    }
    let mut accounts = Vec::new();
    for av in bo
        .get("accounts")
        .and_then(|v| v.as_array())
        .ok_or_else(bad)?
    {
        let ao = crate::sjson::obj(av, "account", &["name", "kind", "exists", "uid", "gid"])
            .map_err(|_| bad())?;
        let anum = |k: &str| -> Result<Option<u32>, LedgerError> {
            match ao.get(k) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::Number(n)) => u32::try_from(n.as_u64().ok_or_else(bad)?)
                    .map(Some)
                    .map_err(|_| bad()),
                Some(_) => Err(bad()),
            }
        };
        accounts.push(AccountSnap {
            name: ao
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(bad)?
                .to_string(),
            kind: ao
                .get("kind")
                .and_then(|v| v.as_str())
                .ok_or_else(bad)?
                .to_string(),
            exists: ao.get("exists").and_then(|v| v.as_bool()).ok_or_else(bad)?,
            uid: anum("uid")?,
            gid: anum("gid")?,
        });
    }
    let baseline = Baseline {
        baseline_id: btext("baseline_id")?,
        established_txn: btext("established_txn")?,
        established_at: bo
            .get("established_at")
            .and_then(|v| v.as_i64())
            .ok_or_else(bad)?,
        units_before: parse_units(bo.get("units_before").ok_or_else(bad)?)?,
        assets,
        accounts,
        listeners: {
            let mut v = Vec::new();
            for x in bo
                .get("listeners")
                .and_then(|v| v.as_array())
                .ok_or_else(bad)?
            {
                let xo = crate::sjson::obj(x, "listener", &["addr", "port", "process"])
                    .map_err(|_| bad())?;
                v.push(ListenSnap {
                    addr: xo
                        .get("addr")
                        .and_then(|v| v.as_str())
                        .ok_or_else(bad)?
                        .to_string(),
                    port: xo
                        .get("port")
                        .and_then(|v| v.as_u64())
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(bad)?,
                    process: xo
                        .get("process")
                        .and_then(|v| v.as_str())
                        .ok_or_else(bad)?
                        .to_string(),
                });
            }
            v
        },
        auth: {
            let mut v = Vec::new();
            for x in bo.get("auth").and_then(|v| v.as_array()).ok_or_else(bad)? {
                let xo =
                    crate::sjson::obj(x, "auth", &["port", "tls", "result"]).map_err(|_| bad())?;
                v.push(AuthSnap {
                    port: xo
                        .get("port")
                        .and_then(|v| v.as_u64())
                        .and_then(|p| u16::try_from(p).ok())
                        .ok_or_else(bad)?,
                    tls: xo.get("tls").and_then(|v| v.as_bool()).ok_or_else(bad)?,
                    result: xo
                        .get("result")
                        .and_then(|v| v.as_str())
                        .ok_or_else(bad)?
                        .to_string(),
                });
            }
            v
        },
    };
    let mut managed = Vec::new();
    for mv in o
        .get("managed")
        .and_then(|v| v.as_array())
        .ok_or_else(bad)?
    {
        let mo = crate::sjson::obj(
            mv,
            "managed",
            &[
                "type",
                "target",
                "origin",
                "before",
                "expected",
                "uid",
                "gid",
                "state",
                "recorded_txn",
                "released_txn",
                "proof",
            ],
        )
        .map_err(|_| bad())?;
        let mtext = |k: &str| mo.get(k).and_then(|v| v.as_str()).ok_or_else(bad);
        let mnum = |k: &str| -> Result<Option<u32>, LedgerError> {
            match mo.get(k) {
                None | Some(serde_json::Value::Null) => Ok(None),
                Some(serde_json::Value::Number(n)) => u32::try_from(n.as_u64().ok_or_else(bad)?)
                    .map(Some)
                    .map_err(|_| bad()),
                Some(_) => Err(bad()),
            }
        };
        managed.push(ManagedAsset {
            asset_type: AssetType::parse(mtext("type")?).ok_or_else(bad)?,
            target: mtext("target")?.to_string(),
            origin: match mtext("origin")? {
                "created" => Origin::Created,
                "preexisting" => Origin::Preexisting,
                _ => return Err(bad()),
            },
            before: parse_snapshot(mo.get("before").ok_or_else(bad)?)?,
            expected: parse_snapshot(mo.get("expected").ok_or_else(bad)?)?,
            uid: mnum("uid")?,
            gid: mnum("gid")?,
            state: match mtext("state")? {
                "managed" => AssetState::Managed,
                "released" => AssetState::Released,
                "unconfirmed" => AssetState::Unconfirmed,
                _ => return Err(bad()),
            },
            recorded_txn: mtext("recorded_txn")?.to_string(),
            released_txn: match mo.get("released_txn") {
                Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::String(x)) => Some(x.clone()),
                _ => return Err(bad()),
            },
            proof: parse_proof(mo.get("proof"))?,
        });
    }
    let failure = match opt_text("failure")? {
        None => None,
        Some(f) => Some(FailureKind::parse(&f).ok_or_else(bad)?),
    };
    let mut steps = Vec::new();
    for sv in o.get("steps").and_then(|v| v.as_array()).ok_or_else(bad)? {
        let so = crate::sjson::obj(
            sv,
            "step",
            &["id", "title", "state", "before", "after", "asset", "proof"],
        )
        .map_err(|_| bad())?;
        let asset = match so.get("asset") {
            Some(serde_json::Value::Null) => None,
            Some(av) => {
                let ao = crate::sjson::obj(av, "asset", &["type", "target"]).map_err(|_| bad())?;
                Some(StepAsset {
                    asset_type: ao
                        .get("type")
                        .and_then(|v| v.as_str())
                        .and_then(AssetType::parse)
                        .ok_or_else(bad)?,
                    target: ao
                        .get("target")
                        .and_then(|v| v.as_str())
                        .ok_or_else(bad)?
                        .to_string(),
                })
            }
            None => return Err(bad()),
        };
        let state = match so.get("state").and_then(|v| v.as_str()) {
            Some("planned") => StepState::Planned,
            Some("started") => StepState::Started,
            Some("done") => StepState::Done,
            Some("failed") => StepState::Failed,
            Some("unknown") => StepState::Unknown,
            _ => return Err(bad()),
        };
        steps.push(StepRecord {
            id: so
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(bad)?
                .to_string(),
            title: so
                .get("title")
                .and_then(|v| v.as_str())
                .ok_or_else(bad)?
                .to_string(),
            state,
            before: parse_snapshot(so.get("before").ok_or_else(bad)?)?,
            after: parse_snapshot(so.get("after").ok_or_else(bad)?)?,
            asset,
            proof: parse_proof(so.get("proof"))?,
        });
    }
    let (mode, coexist) = if schema == u64::from(SCHEMA_COEXIST) {
        let mode = o
            .get("mode")
            .and_then(|v| v.as_str())
            .and_then(crate::deploy::Mode::parse)
            .ok_or_else(bad)?;
        let c = o.get("coexist").ok_or_else(bad)?;
        if c.is_null() {
            (mode, None)
        } else {
            let co = crate::sjson::obj(
                c,
                "coexist",
                &[
                    "https_port",
                    "http_port",
                    "original",
                    "placeholder",
                    "backup",
                ],
            )
            .map_err(|_| bad())?;
            let port = |k: &str| -> Result<u16, LedgerError> {
                co.get(k)
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .ok_or_else(bad)
            };
            let http_port = match co.get("http_port") {
                None | Some(serde_json::Value::Null) => None,
                Some(serde_json::Value::Number(n)) => {
                    Some(u16::try_from(n.as_u64().ok_or_else(bad)?).map_err(|_| bad())?)
                }
                _ => return Err(bad()),
            };
            let original = parse_snapshot(co.get("original").ok_or_else(bad)?)?.ok_or_else(bad)?;
            let placeholder =
                parse_snapshot(co.get("placeholder").ok_or_else(bad)?)?.ok_or_else(bad)?;
            let backup = parse_snapshot(co.get("backup").ok_or_else(bad)?)?.ok_or_else(bad)?;
            (
                mode,
                Some(CoexistRecord {
                    spec: crate::deploy::CoexistSpec {
                        https_port: port("https_port")?,
                        http_port,
                    },
                    original,
                    placeholder,
                    backup,
                }),
            )
        }
    } else {
        (crate::deploy::Mode::Dedicated, None)
    };
    let l = Ledger {
        // the schema read (5, 6 or 7): validation refuses invalid combinations
        schema: schema as u32,
        mode,
        coexist,
        txn_id: s("txn_id").ok_or_else(bad)?,
        op,
        phase,
        created_at: i64_of("created_at")?,
        updated_at: i64_of("updated_at")?,
        previous_txn: opt_text("previous_txn")?,
        baseline,
        managed,
        steps,
        units_before: parse_units(o.get("units_before").ok_or_else(bad)?)?,
        units_after: parse_units(o.get("units_after").ok_or_else(bad)?)?,
        failure,
    };
    validate_ledger(&l).map_err(LedgerError::Corrupt)?;
    Ok(l)
}

fn errno_text(e: rustix::io::Errno) -> String {
    e.kind().to_string()
}
