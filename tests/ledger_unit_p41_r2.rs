//! Unit tests of the change ledger (Phase 4-1, 4-1-R1, 4-1-R2), through
//! the public API.
//!
//! Fault injection here uses the deterministic save/re-sync hooks of the
//! store and a fixture [`Reality`]; it is not a power-loss or crash test
//! (see `docs/phase4/06` for the verified scope). A separate store opened
//! on the same directory stands in for "the next process": nothing but
//! the files is shared.
//!
//! R1-NB05: this test binary starts **no child process**. A child started
//! from any thread of a process inherits that process's open descriptors,
//! the ledger lock included, until its `exec`; the lock (`flock`, which
//! belongs to the open file description) then reads as held for that
//! moment, and a parallel test of the same process is refused with
//! "another transaction is running". That is a property of the shared
//! test process, not contention between Nagiwrap processes, so the tests
//! that need child processes (FIFOs, real process termination) live in
//! `tests/ledger_procs_p41_r2.rs` and run one after another in a single
//! test function. `tests/db_export.rs` checks that this file spawns nothing.

use nagiwrap::ledger::*;

const LOCK: &str = "ledger.lock";
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

/// 64 random bits from the kernel, as hex (test directory names).
fn random_hex16() -> String {
    use std::io::Read;
    let mut b = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A unique, exclusively created test directory (R1-NB05): a random
/// name, created with `create_dir` (never reusing a directory left by an
/// earlier run whose process id happened to repeat), mode 0700.
fn tmpdir(tag: &str) -> String {
    for _ in 0..16 {
        let d = std::env::temp_dir().join(format!(
            "nagiwrap-ledger-{}-{}-{}",
            tag,
            std::process::id(),
            random_hex16()
        ));
        match std::fs::create_dir(&d) {
            Ok(()) => {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
                return d.to_string_lossy().into_owned();
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("cannot create a test directory: {e}"),
        }
    }
    panic!("no unique test directory");
}

/// A fixture of reality. Defaults: everything matches, no unrecorded
/// assets, unknown paths/accounts are `Unknown`.
struct Fake {
    reconcile: Cell<ReconcileStatus>,
    unrecorded: Cell<AssetPresence>,
    completion: Cell<Option<ReconcileStatus>>,
    paths: RefCell<BTreeMap<String, Observed>>,
    accounts: RefCell<BTreeMap<String, AccountObserved>>,
    ids: RefCell<BTreeMap<String, (u64, u64)>>,
}

impl Fake {
    fn ok() -> Fake {
        Fake {
            reconcile: Cell::new(ReconcileStatus::Match),
            unrecorded: Cell::new(AssetPresence::Absent),
            completion: Cell::new(None),
            paths: RefCell::new(BTreeMap::new()),
            accounts: RefCell::new(BTreeMap::new()),
            ids: RefCell::new(BTreeMap::new()),
        }
    }
    fn with(reconcile: ReconcileStatus, unrecorded: AssetPresence) -> Fake {
        let f = Fake::ok();
        f.reconcile.set(reconcile);
        f.unrecorded.set(unrecorded);
        f
    }
    fn path(&self, p: &str, o: Observed) {
        self.paths.borrow_mut().insert(p.to_string(), o);
    }
    fn account(&self, t: AssetType, name: &str, o: AccountObserved) {
        self.accounts.borrow_mut().insert(asset_key(t, name), o);
    }
    fn id(&self, p: &str, ino: u64) {
        self.ids.borrow_mut().insert(p.to_string(), (1, ino));
    }
}

/// The token of the user steps of these fixtures (schema 5).
const TOKEN: u64 = 0x0123_4567_89ab_cdef;

/// Schema 5: a step that creates `path` is started and its new object's
/// inode recorded (and observed) before it is done.
fn prove(tx: &mut Txn<'_>, r: &Fake, id: &str, path: &str, ino: u64) {
    tx.step_started(id, 102).unwrap();
    tx.step_proof(id, 1, ino, 102).unwrap();
    r.id(path, ino);
}

impl Reality for Fake {
    fn reconcile(&self, _l: &Ledger) -> ReconcileStatus {
        self.reconcile.get()
    }
    fn unrecorded_assets(&self) -> AssetPresence {
        self.unrecorded.get()
    }
    fn observe_path(&self, path: &str) -> Observed {
        self.paths
            .borrow()
            .get(path)
            .cloned()
            .unwrap_or(Observed::Unknown)
    }
    fn observe_path_id(&self, path: &str) -> (Observed, Option<(u64, u64)>) {
        (
            self.observe_path(path),
            self.ids.borrow().get(path).copied(),
        )
    }
    fn observe_account(&self, kind: AssetType, name: &str) -> AccountObserved {
        self.accounts
            .borrow()
            .get(&asset_key(kind, name))
            .copied()
            .unwrap_or(AccountObserved::Unknown)
    }
    fn verify_completion(&self, _c: &Ledger) -> ReconcileStatus {
        self.completion.get().unwrap_or(self.reconcile.get())
    }
}

const UNIT: &str = "/etc/systemd/system/nagiwrap-web.service";
const CONF: &str = "/etc/nagios/nagios.cfg";
const AUTH: &str = "nagiwrap-auth";

fn step(id: &str) -> StepRecord {
    StepRecord {
        id: id.into(),
        title: id.into(),
        state: StepState::Planned,
        before: None,
        after: None,
        asset: None,
        proof: None,
    }
}

/// A step on a path; schema 4 (P42-G01): the step names the asset it
/// intends (the type follows the path).
fn step_on(id: &str, before: Snapshot) -> StepRecord {
    let ty = if before.path.ends_with(".service") {
        AssetType::Unit
    } else if before.path.ends_with(".socket") {
        AssetType::Socket
    } else if before.path.ends_with("/tls") {
        AssetType::Directory
    } else {
        AssetType::File
    };
    let mut s = step(id);
    s.asset = Some(StepAsset {
        asset_type: ty,
        target: before.path.clone(),
    });
    s.before = Some(before);
    s
}

/// A step on an account (no path snapshot).
fn step_account(id: &str, ty: AssetType, name: &str) -> StepRecord {
    let mut s = step(id);
    s.asset = Some(StepAsset {
        asset_type: ty,
        target: name.into(),
    });
    if ty == AssetType::User {
        s.proof = Some(Proof::Token(TOKEN));
    }
    s
}

fn snap_file(path: &str, h: char) -> Snapshot {
    Snapshot {
        path: path.into(),
        exists: true,
        kind: Some("file".into()),
        uid: Some(0),
        gid: Some(0),
        mode: Some(0o644),
        sha256: Some(h.to_string().repeat(64)),
        link_target: None,
    }
}

fn snap_existing(path: &str) -> Snapshot {
    snap_file(path, 'a')
}

fn snap_missing(path: &str) -> Snapshot {
    Snapshot {
        path: path.into(),
        exists: false,
        kind: None,
        uid: None,
        gid: None,
        mode: None,
        sha256: None,
        link_target: None,
    }
}

fn unit(id: &str) -> UnitSnap {
    UnitSnap {
        id: id.into(),
        load_state: "loaded".into(),
        active_state: "active".into(),
        unit_file_state: "enabled".into(),
    }
}

fn account(name: &str, exists: bool) -> AccountSnap {
    AccountSnap {
        name: name.into(),
        kind: "user".into(),
        exists,
        uid: exists.then_some(996),
        gid: exists.then_some(993),
    }
}

fn seed() -> BaselineSeed {
    BaselineSeed {
        assets: vec![snap_existing(CONF)],
        accounts: vec![account("nagios", true), account(AUTH, false)],
        listeners: vec![],
        auth: vec![],
    }
}

fn open(dir: &str) -> Store {
    Store::open_or_create(dir, false).unwrap()
}

fn reopen(dir: &str) -> Store {
    Store::open_existing(dir, false).unwrap()
}

fn begin_op<'a>(
    st: &'a Store,
    op: Op,
    steps: Vec<StepRecord>,
    seed: Option<BaselineSeed>,
    r: &Fake,
    now: i64,
) -> Txn<'a> {
    st.begin(op, steps, vec![unit("httpd.service")], seed, r, now)
        .unwrap()
        .into_txn()
        .expect("a transaction, not a no-op")
}

fn begin_apply<'a>(st: &'a Store, steps: Vec<StepRecord>, r: &Fake, now: i64) -> Txn<'a> {
    begin_op(st, Op::Apply, steps, Some(seed()), r, now)
}

fn is_refused<T>(r: Result<T, LedgerError>) -> bool {
    matches!(r, Err(LedgerError::Refused(_)))
}

fn refusal<T>(r: Result<T, LedgerError>) -> String {
    match r {
        Err(LedgerError::Refused(s)) => s,
        Err(e) => panic!("expected a refusal, got {}", e.code()),
        Ok(_) => panic!("expected a refusal, got success"),
    }
}

fn applied_dir(tag: &str) -> (String, Store, Ledger, Fake) {
    let dir = tmpdir(tag);
    let st = open(&dir);
    let r = Fake::ok();
    let done = {
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_done("a", None, 102).unwrap();
        tx.complete(vec![unit("nagiwrap-web.service")], &r, 103)
            .unwrap()
    };
    (dir, st, done, r)
}

/// An applied cycle with three registered assets: a created unit file,
/// a taken-over pre-existing file, and a created account.
fn applied_with_assets(tag: &str) -> (String, Store, Ledger, Fake) {
    let dir = tmpdir(tag);
    let st = open(&dir);
    let r = Fake::ok();
    let done = {
        let mut tx = begin_apply(
            &st,
            vec![
                step_on("unit", snap_missing(UNIT)),
                step_on("conf", snap_existing(CONF)),
                step_account("user", AssetType::User, AUTH),
            ],
            &r,
            100,
        );
        tx.mark_applying(101).unwrap();
        prove(&mut tx, &r, "unit", UNIT, 7);
        tx.step_started("user", 102).unwrap();
        for s in ["unit", "conf", "user"] {
            tx.step_done(s, None, 102).unwrap();
        }
        r.path(UNIT, Observed::Present(snap_file(UNIT, 'b')));
        r.path(CONF, Observed::Present(snap_file(CONF, 'c')));
        r.account(
            AssetType::User,
            AUTH,
            AccountObserved::Present {
                uid: Some(990),
                gid: Some(990),
                tag: Some(TOKEN),
            },
        );
        tx.record_asset(AssetType::Unit, UNIT, Some("unit"), &r, 103)
            .unwrap();
        tx.record_asset(AssetType::File, CONF, Some("conf"), &r, 104)
            .unwrap();
        tx.record_asset(AssetType::User, AUTH, Some("user"), &r, 105)
            .unwrap();
        tx.complete(vec![unit("nagiwrap-web.service")], &r, 106)
            .unwrap()
    };
    (dir, st, done, r)
}

fn rollback_done(st: &Store, r: &Fake, now: i64) -> Ledger {
    let mut tx = begin_op(st, Op::Rollback, vec![step("r")], None, r, now);
    tx.mark_applying(now + 1).unwrap();
    tx.step_done("r", None, now + 2).unwrap();
    tx.complete(vec![unit("httpd.service")], r, now + 3)
        .unwrap()
}

/// Make reality show every registered asset removed/restored.
fn reality_after_uninstall(r: &Fake) {
    r.path(UNIT, Observed::Absent);
    r.path(CONF, Observed::Present(snap_existing(CONF)));
    r.account(AssetType::User, AUTH, AccountObserved::Absent);
}

/// Phase 4-2 (schema 4): a failed or interrupted record is never
/// superseded by apply (nothing written); the explicit recovery starts
/// from it — uninstall always, rollback after an apply or a rollback —
/// carrying the baseline and the register. Each recovery is tried on its
/// own copy of the store.
fn assert_recovery_only(dir: &str, r: &Fake, word: &str) {
    let st = reopen(dir);
    let before = st.load().unwrap().unwrap();
    let msg = refusal(st.begin(Op::Apply, vec![step("x")], vec![], None, r, 200));
    assert!(msg.contains(word), "{msg}");
    assert_eq!(
        st.load().unwrap().unwrap(),
        before,
        "a refusal writes nothing"
    );
    for op in [Op::Rollback, Op::Uninstall] {
        let copy = tmpdir("recovery-copy");
        std::fs::copy(format!("{dir}/{FILE}"), format!("{copy}/{FILE}")).unwrap();
        let cst = open(&copy);
        let allowed = op == Op::Uninstall || matches!(before.op, Op::Apply | Op::Rollback);
        let res = cst.begin(op, vec![step("x")], vec![], None, r, 200);
        if allowed {
            let t = res.unwrap().into_txn().expect("a recovery transaction");
            assert_eq!(t.ledger().op, op);
            assert_eq!(t.ledger().baseline, before.baseline);
            assert!(t.ledger().managed.starts_with(&before.managed));
            drop(t);
        } else {
            assert!(is_refused(res), "{op:?} after {:?}", before.op);
        }
        rm(&copy);
    }
}

fn rm(dir: &str) {
    let _ = std::fs::remove_dir_all(dir);
}

fn state_of(l: &Ledger, lock: LockState, reconcile: ReconcileStatus) -> InstallState {
    derive_state(&StateInputs {
        ledger: Some(l),
        ledger_unreadable: false,
        lock,
        reconcile,
        unrecorded: AssetPresence::Absent,
    })
}

// ---------------------------------------------------- Phase 4-1 / 4-1-R1

#[test]
fn begin_complete_and_load() {
    let dir = tmpdir("basic");
    let st = open(&dir);
    let r = Fake::ok();
    assert!(st.load().unwrap().is_none());
    assert_eq!(st.lock_state(), LockState::NoLockFile);
    let mut tx = begin_apply(&st, vec![step("a"), step("b")], &r, 100);
    assert_eq!(tx.ledger().phase, Phase::Preparing);
    let baseline_id = tx.ledger().baseline.baseline_id.clone();
    tx.mark_applying(101).unwrap();
    tx.step_done("a", None, 102).unwrap();
    tx.step_done("b", None, 103).unwrap();
    let done = tx
        .complete(vec![unit("nagiwrap-web.service")], &r, 104)
        .unwrap();
    assert_eq!(done.phase, Phase::Applied);
    assert_eq!(done.baseline.baseline_id, baseline_id);
    assert_eq!(done.baseline.assets.len(), 1);
    assert_eq!(done.baseline.accounts.len(), 2);
    let l = st.load().unwrap().unwrap();
    assert_eq!(l, done);
    assert_eq!(l.schema, nagiwrap::ledger::SCHEMA);
    assert_eq!(
        state_of(&l, LockState::NotHeld, ReconcileStatus::Match),
        InstallState::Applied
    );
    assert_eq!(
        state_of(&l, LockState::NotHeld, ReconcileStatus::Drift),
        InstallState::DriftDetected
    );
    assert_eq!(
        state_of(&l, LockState::NotHeld, ReconcileStatus::Unknown),
        InstallState::Unknown
    );
    rm(&dir);
}

#[test]
fn invalid_transitions_are_refused() {
    let r = Fake::ok();
    // step_done before mark_applying
    let dir = tmpdir("inv1");
    let st = open(&dir);
    let mut tx = begin_apply(&st, vec![step("a"), step("b")], &r, 100);
    assert!(is_refused(tx.step_done("a", None, 101)));
    assert_eq!(tx.ledger().phase, Phase::Preparing);
    // mark twice
    tx.mark_applying(101).unwrap();
    assert!(is_refused(tx.mark_applying(102)));
    // unknown step id
    assert!(is_refused(tx.step_done("nope", None, 102)));
    // done step cannot be re-updated
    tx.step_done("a", None, 103).unwrap();
    assert!(is_refused(tx.step_done("a", None, 104)));
    // complete with a planned step remaining
    assert!(is_refused(tx.complete(vec![], &r, 105)));
    drop(tx);
    rm(&dir);

    // direct Preparing -> complete
    let dir = tmpdir("inv2");
    let st = open(&dir);
    let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
    assert!(is_refused(tx.complete(vec![], &r, 101)));
    drop(tx);
    rm(&dir);

    // Failed / Unknown step remaining blocks complete
    for (i, failed) in [true, false].into_iter().enumerate() {
        let dir = tmpdir(&format!("inv3{i}"));
        let st = open(&dir);
        let mut tx = begin_apply(&st, vec![step("a"), step("b")], &r, 100);
        tx.mark_applying(101).unwrap();
        if failed {
            tx.step_failed("a", None, 102).unwrap();
        } else {
            tx.step_unknown("a", None, 102).unwrap();
        }
        tx.step_done("b", None, 103).unwrap();
        assert!(is_refused(tx.complete(vec![], &r, 104)));
        drop(tx);
        rm(&dir);
    }
}

#[test]
fn begin_input_validation() {
    let dir = tmpdir("beginval");
    let st = open(&dir);
    let r = Fake::ok();
    let b = |steps: Vec<StepRecord>, units: Vec<UnitSnap>| {
        st.begin(Op::Apply, steps, units, None, &r, 100).err()
    };
    assert!(matches!(b(vec![], vec![]), Some(LedgerError::Refused(_))));
    assert!(b(vec![step("a"), step("a")], vec![]).is_some());
    let mut bad = step("a");
    bad.state = StepState::Done;
    assert!(b(vec![bad], vec![]).is_some());
    assert!(b(vec![step("a b")], vec![]).is_some());
    assert!(b(vec![step("a")], vec![unit("x.service"), unit("x.service")]).is_some());
    // nothing was recorded by the refused begins
    assert!(st.load().unwrap().is_none());
    rm(&dir);
}

#[test]
fn interrupted_transaction_blocks_new_begin() {
    let dir = tmpdir("interrupt");
    let st = open(&dir);
    let r = Fake::ok();
    {
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        // dropped without completing: the record stays "applying"
    }
    let l = st.load().unwrap().unwrap();
    assert_eq!(l.phase, Phase::Applying);
    assert_eq!(
        state_of(&l, LockState::NotHeld, ReconcileStatus::Unknown),
        InstallState::Interrupted
    );
    // unconfirmed lock state is never read as "not held"
    for lock in [LockState::Unknown, LockState::Invalid] {
        assert_eq!(
            state_of(&l, lock, ReconcileStatus::Unknown),
            InstallState::Unknown
        );
    }
    assert_eq!(
        state_of(&l, LockState::Held, ReconcileStatus::Unknown),
        InstallState::Applying
    );
    assert_recovery_only(&dir, &r, "interrupted");
    rm(&dir);
}

#[test]
fn failed_transaction_blocks_new_begin() {
    let dir = tmpdir("failedblock");
    let st = open(&dir);
    let r = Fake::ok();
    let mut tx = begin_apply(&st, vec![step("a"), step("b")], &r, 100);
    tx.mark_applying(101).unwrap();
    tx.step_failed("a", None, 102).unwrap();
    let failed = tx.fail(FailureKind::ExecutionFailed, 103).unwrap();
    assert_eq!(failed.phase, Phase::Failed);
    assert_eq!(failed.failure, Some(FailureKind::ExecutionFailed));
    assert_eq!(
        state_of(&failed, LockState::NotHeld, ReconcileStatus::Unknown),
        InstallState::Failed
    );
    assert_recovery_only(&dir, &r, "recovery");
    rm(&dir);
}

#[test]
fn safe_preparing_supersede_and_unsafe_refused() {
    let dir = tmpdir("prep");
    let st = open(&dir);
    let r = Fake::ok();
    let (first_id, baseline_id) = {
        let tx = begin_apply(&st, vec![step("a")], &r, 100);
        (
            tx.ledger().txn_id.clone(),
            tx.ledger().baseline.baseline_id.clone(),
        )
        // dropped in preparing: nothing executed
    };
    // a seed while a baseline exists is refused
    assert!(is_refused(st.begin(
        Op::Apply,
        vec![step("b")],
        vec![],
        Some(seed()),
        &r,
        200
    )));
    // another operation cannot supersede a prepared apply (P41-R1-B02)
    for op in [Op::Rollback, Op::Uninstall] {
        assert!(is_refused(st.begin(
            op,
            vec![step("b")],
            vec![],
            None,
            &r,
            200
        )));
    }
    // superseding needs reality to match
    let unk = Fake::with(ReconcileStatus::Unknown, AssetPresence::Absent);
    assert!(is_refused(st.begin(
        Op::Apply,
        vec![step("b")],
        vec![],
        None,
        &unk,
        200
    )));
    let tx2 = begin_op(&st, Op::Apply, vec![step("b")], None, &r, 201);
    assert_eq!(
        tx2.ledger().previous_txn.as_deref(),
        Some(first_id.as_str())
    );
    assert_eq!(tx2.ledger().baseline.baseline_id, baseline_id);
    drop(tx2);
    rm(&dir);

    // a crafted "preparing" record with an executed step is corrupt and
    // cannot be superseded
    let dir = tmpdir("prep2");
    let st = open(&dir);
    drop(begin_apply(&st, vec![step("a")], &r, 100));
    let mut v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(format!("{dir}/{FILE}")).unwrap()).unwrap();
    v["steps"][0]["state"] = serde_json::json!("done");
    std::fs::write(format!("{dir}/{FILE}"), serde_json::to_vec(&v).unwrap()).unwrap();
    assert!(matches!(st.load(), Err(LedgerError::Corrupt(_))));
    assert!(st
        .begin(Op::Apply, vec![step("b")], vec![], None, &r, 200)
        .is_err());
    rm(&dir);
}

#[test]
fn lock_contention_and_states() {
    let r = Fake::ok();
    let dir = tmpdir("lock");
    let st = open(&dir);
    // read-only probes create no lock file
    assert_eq!(st.lock_state(), LockState::NoLockFile);
    assert!(!std::path::Path::new(&format!("{dir}/{LOCK}")).exists());
    let tx = begin_apply(&st, vec![step("a")], &r, 100);
    assert_eq!(st.lock_state(), LockState::Held);
    assert!(st.lock_held());
    assert!(is_refused(st.begin(
        Op::Apply,
        vec![step("b")],
        vec![],
        None,
        &r,
        101
    )));
    drop(tx);
    // holder gone (fd closed, as on process death): lock free again
    assert_eq!(st.lock_state(), LockState::NotHeld);
    assert!(!st.lock_held());
    rm(&dir);

    // invalid lock file: group/world-writable regular file
    let dir = tmpdir("lock2");
    let st = open(&dir);
    std::fs::write(format!("{dir}/{LOCK}"), b"").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            format!("{dir}/{LOCK}"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
    }
    assert_eq!(st.lock_state(), LockState::Invalid);
    assert!(is_refused(st.begin(
        Op::Apply,
        vec![step("a")],
        vec![],
        None,
        &r,
        100
    )));
    rm(&dir);

    // lock path replaced by a symlink: confirmation unknown, never held
    let dir = tmpdir("lock3");
    let st = open(&dir);
    std::os::unix::fs::symlink("/etc/passwd", format!("{dir}/{LOCK}")).unwrap();
    assert_eq!(st.lock_state(), LockState::Unknown);
    assert!(st
        .begin(Op::Apply, vec![step("a")], vec![], None, &r, 100)
        .is_err());
    rm(&dir);
}

fn good_ledger_text(dir: &str) -> String {
    let st = open(dir);
    let r = Fake::ok();
    drop(begin_apply(&st, vec![step("a")], &r, 100));
    std::fs::read_to_string(format!("{dir}/{FILE}")).unwrap()
}

/// Write `mutate`d JSON of `text` and assert the load is refused.
fn assert_corrupt_text(tag: &str, text: &str, mutate: impl FnOnce(&mut serde_json::Value)) {
    let dir = tmpdir(tag);
    let mut v: serde_json::Value = serde_json::from_str(text).unwrap();
    mutate(&mut v);
    std::fs::write(format!("{dir}/{FILE}"), serde_json::to_vec(&v).unwrap()).unwrap();
    let r = open(&dir).load();
    rm(&dir);
    assert!(
        matches!(r, Err(LedgerError::Corrupt(_))),
        "{tag}: got {r:?}"
    );
}

fn corrupt_value(tag: &str, mutate: impl FnOnce(&mut serde_json::Value)) {
    let src = tmpdir(&format!("{tag}-src"));
    let text = good_ledger_text(&src);
    rm(&src);
    assert_corrupt_text(tag, &text, mutate);
}

#[test]
fn corrupt_and_semantic_records_are_refused() {
    // not JSON
    let dir = tmpdir("corrupt");
    std::fs::write(format!("{dir}/{FILE}"), b"not json").unwrap();
    let st = open(&dir);
    assert!(matches!(st.load(), Err(LedgerError::Corrupt(_))));
    // old schema 1 refused, never converted
    std::fs::write(format!("{dir}/{FILE}"), br#"{"schema":1,"txn_id":"x"}"#).unwrap();
    assert!(matches!(st.load(), Err(LedgerError::Corrupt(_))));
    // oversized file refused promptly
    std::fs::write(format!("{dir}/{FILE}"), vec![b' '; 1_100_000]).unwrap();
    assert!(st.load().is_err());
    rm(&dir);

    // duplicate JSON key (strict parser)
    let dir = tmpdir("dupkey");
    let text = good_ledger_text(&dir);
    let dup = text.replacen("\"schema\":6", "\"schema\":6,\"schema\":6", 1);
    assert_ne!(dup, text);
    std::fs::write(format!("{dir}/{FILE}"), dup).unwrap();
    assert!(matches!(open(&dir).load(), Err(LedgerError::Corrupt(_))));
    rm(&dir);

    corrupt_value("missing", |v| {
        v.as_object_mut().unwrap().remove("txn_id");
    });
    corrupt_value("unknownf", |v| {
        v["surprise"] = serde_json::json!(true);
    });
    corrupt_value("opphase", |v| {
        v["op"] = serde_json::json!("rollback");
        v["phase"] = serde_json::json!("applied");
    });
    corrupt_value("appliedplanned", |v| {
        v["phase"] = serde_json::json!("applied");
    });
    corrupt_value("timeorder", |v| {
        v["updated_at"] = serde_json::json!(1);
    });
    corrupt_value("dupunit", |v| {
        let u = v["units_before"][0].clone();
        v["units_before"].as_array_mut().unwrap().push(u);
    });
    corrupt_value("snapcontra", |v| {
        v["steps"][0]["before"] = serde_json::json!({
            "path": "/etc/x.conf", "exists": false, "kind": null,
            "uid": 5, "gid": null, "mode": null, "sha256": null
        });
    });
    corrupt_value("badsha", |v| {
        v["baseline"]["assets"][0]["sha256"] = serde_json::json!("zzzz");
    });
    corrupt_value("badpath", |v| {
        v["baseline"]["assets"][0]["path"] = serde_json::json!("etc/nagios.cfg");
    });
    corrupt_value("failednoreason", |v| {
        v["phase"] = serde_json::json!("failed");
    });
    // free-form failure words are no longer accepted (fixed vocabulary)
    corrupt_value("failedfree", |v| {
        v["phase"] = serde_json::json!("failed");
        v["failure"] = serde_json::json!("step_failed");
    });
}

/// Schema 2 (Phase 4-1-R1) records are refused, never converted
/// (P41-R1-B01: the register cannot be reconstructed from steps).
#[test]
fn schema_2_is_refused_not_converted() {
    let src = tmpdir("s2src");
    let text = good_ledger_text(&src);
    rm(&src);
    assert_corrupt_text("s2", &text, |v| {
        v["schema"] = serde_json::json!(2);
        v.as_object_mut().unwrap().remove("managed");
    });
    // Phase 4-2-R2: a schema newer than the current one is refused
    assert_corrupt_text("s7", &text, |v| {
        v["schema"] = serde_json::json!(7);
    });
    // Phase 4-2: a schema 3 record (no step intents, no link targets) is
    // refused, never converted
    assert_corrupt_text("s3", &text, |v| {
        v["schema"] = serde_json::json!(3);
        for st in v["steps"].as_array_mut().unwrap() {
            st.as_object_mut().unwrap().remove("asset");
        }
    });
    assert_corrupt_text("s3same", &text, |v| {
        v["schema"] = serde_json::json!(3);
    });
    // a schema 4 step without its intent key is not defaulted
    assert_corrupt_text("s4noasset", &text, |v| {
        for st in v["steps"].as_array_mut().unwrap() {
            st.as_object_mut().unwrap().remove("asset");
        }
    });
    // schema 4 without the register is not defaulted to empty
    assert_corrupt_text("s3nomanaged", &text, |v| {
        v.as_object_mut().unwrap().remove("managed");
    });
    // Phase 4-2-R1: a schema 4 record (no creation evidence) is refused,
    // never converted: its intents alone prove nothing (P42-B01)
    assert_corrupt_text("s4same", &text, |v| {
        v["schema"] = serde_json::json!(4);
    });
    assert_corrupt_text("s4noproof", &text, |v| {
        v["schema"] = serde_json::json!(4);
        for st in v["steps"].as_array_mut().unwrap() {
            st.as_object_mut().unwrap().remove("proof");
        }
    });
    // schema 5: the evidence keys are never defaulted
    assert_corrupt_text("s5noproof", &text, |v| {
        for st in v["steps"].as_array_mut().unwrap() {
            st.as_object_mut().unwrap().remove("proof");
        }
    });
    assert_corrupt_text("s5nolisteners", &text, |v| {
        v["baseline"].as_object_mut().unwrap().remove("listeners");
    });
    assert_corrupt_text("s5noauth", &text, |v| {
        v["baseline"].as_object_mut().unwrap().remove("auth");
    });
}

#[test]
fn ledger_file_trust_is_checked() {
    let dir = tmpdir("trust1");
    let _ = good_ledger_text(&dir);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            format!("{dir}/{FILE}"),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
    }
    assert!(matches!(open(&dir).load(), Err(LedgerError::Corrupt(_))));
    rm(&dir);

    let dir = tmpdir("trust2");
    let _ = good_ledger_text(&dir);
    std::fs::hard_link(format!("{dir}/{FILE}"), format!("{dir}/alias")).unwrap();
    assert!(matches!(open(&dir).load(), Err(LedgerError::Corrupt(_))));
    rm(&dir);
}

#[test]
fn symlink_ledger_is_refused() {
    let dir = tmpdir("types");
    let st = open(&dir);
    let target = format!("{dir}/target");
    std::fs::write(&target, b"{}").unwrap();
    std::os::unix::fs::symlink(&target, format!("{dir}/{FILE}")).unwrap();
    assert!(matches!(st.load(), Err(LedgerError::Io { .. })));
    // the start re-sync refuses it as well
    let r = Fake::ok();
    assert!(st
        .begin(Op::Apply, vec![step("a")], vec![], None, &r, 100)
        .is_err());
    // (a FIFO in place of the ledger: tests/ledger_procs_p41_r2.rs)
    rm(&dir);
}

#[test]
fn temp_files_of_others_are_never_deleted() {
    let dir = tmpdir("tempkeep");
    std::fs::write(format!("{dir}/.ledger.json.tmp"), b"keep-fixed").unwrap();
    std::fs::write(
        format!("{dir}/.ledger.json.tmp-0123456789abcdef"),
        b"keep-unique",
    )
    .unwrap();
    let st = open(&dir);
    let r = Fake::ok();
    let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
    tx.mark_applying(101).unwrap();
    tx.step_done("a", None, 102).unwrap();
    tx.complete(vec![], &r, 103).unwrap();
    assert_eq!(
        std::fs::read(format!("{dir}/.ledger.json.tmp")).unwrap(),
        b"keep-fixed"
    );
    assert_eq!(
        std::fs::read(format!("{dir}/.ledger.json.tmp-0123456789abcdef")).unwrap(),
        b"keep-unique"
    );
    drop(tx);
    rm(&dir);
}

#[test]
fn fault_before_rename_keeps_old_record() {
    let dir = tmpdir("fault2");
    let r = Fake::ok();
    let s2 = open(&dir);
    drop(begin_apply(&s2, vec![step("a")], &r, 100));
    let s3 = reopen(&dir).with_fault(Step::BeforeRename);
    match s3.begin(Op::Apply, vec![step("b")], vec![], None, &r, 200) {
        Err(e @ LedgerError::Io { .. }) => {
            assert!(!e.committed());
            assert_eq!(e.stage(), "rename");
        }
        Err(e) => panic!("expected rename io error, got {}", e.code()),
        Ok(_) => panic!("expected rename io error, got success"),
    }
    let l = s2.load().unwrap().unwrap();
    assert_eq!(l.phase, Phase::Preparing);
    assert_eq!(l.steps[0].id, "a");
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".ledger.json.tmp-")
        })
        .collect();
    assert!(leftovers.is_empty(), "temp leftovers: {leftovers:?}");
    rm(&dir);
}

#[test]
fn fault_after_rename_is_uncertain() {
    let dir = tmpdir("fault3");
    let r = Fake::ok();
    let s = open(&dir);
    let s_fault = reopen(&dir).with_fault(Step::BeforeDirSync);
    match s_fault.begin(Op::Apply, vec![step("a")], vec![], None, &r, 100) {
        Err(e @ LedgerError::Io { .. }) => {
            assert!(e.committed());
            assert_eq!(e.stage(), "dir_sync");
            assert_eq!(e.code(), "uncertain");
        }
        Err(e) => panic!("expected uncertain io error, got {}", e.code()),
        Ok(_) => panic!("expected uncertain io error, got success"),
    }
    let l = s.load().unwrap().unwrap();
    assert_eq!(l.phase, Phase::Preparing);
    rm(&dir);
}

/// Mid-transaction persistence faults (P41-B05): a failed save poisons
/// the handle; pre-rename failures leave memory and disk at the old
/// record, post-rename failures adopt the candidate but still refuse
/// every further transition.
#[test]
fn mid_transaction_faults_poison_the_handle() {
    let cases: &[(Step, bool, &str)] = &[
        (Step::BeforeWrite, false, "write"),
        (Step::MidWrite, false, "write"),
        (Step::BeforeSync, false, "sync"),
        (Step::BeforeRename, false, "rename"),
        (Step::BeforeDirSync, true, "dir_sync"),
        (Step::AfterCommit, true, "after_commit"),
    ];
    let r = Fake::ok();
    for (i, (fault, committed, stage)) in cases.iter().enumerate() {
        let dir = tmpdir(&format!("poison{i}"));
        // saves: 1=begin, 2=mark_applying, 3=step_done (fault here)
        let st = open(&dir).with_fault_on_save(*fault, 3);
        let mut tx = begin_op(&st, Op::Apply, vec![step("a"), step("b")], None, &r, 100);
        tx.mark_applying(101).unwrap();
        let before = tx.ledger().clone();
        match tx.step_done("a", None, 102) {
            Err(e @ LedgerError::Io { .. }) => {
                assert_eq!(e.committed(), *committed, "case {fault:?}");
                assert_eq!(e.stage(), *stage, "case {fault:?}");
            }
            Err(e) => panic!("case {fault:?}: expected io error, got {}", e.code()),
            Ok(()) => panic!("case {fault:?}: expected io error"),
        }
        assert!(tx.poisoned(), "case {fault:?}");
        let load = st.load().unwrap().unwrap();
        if *committed {
            assert_eq!(load, *tx.ledger(), "case {fault:?}");
            assert_eq!(load.steps[0].state, StepState::Done);
        } else {
            assert_eq!(*tx.ledger(), before, "case {fault:?}");
            assert_eq!(load, before, "case {fault:?}");
            assert_eq!(load.steps[0].state, StepState::Planned);
        }
        assert!(is_refused(tx.step_done("b", None, 103)));
        assert!(is_refused(tx.step_done("a", None, 103)));
        assert!(is_refused(tx.complete(vec![], &r, 104)));
        drop(tx);
        rm(&dir);
    }
}

#[test]
fn derived_state_without_a_ledger_is_tri_state() {
    let s = |unrecorded| {
        derive_state(&StateInputs {
            ledger: None,
            ledger_unreadable: false,
            lock: LockState::NoLockFile,
            reconcile: ReconcileStatus::Unknown,
            unrecorded,
        })
    };
    assert_eq!(s(AssetPresence::Absent), InstallState::NotInstalled);
    assert_eq!(s(AssetPresence::Present), InstallState::OrphanedAssets);
    // R1-NB03: a scan that could not be completed is never "no assets"
    assert_eq!(s(AssetPresence::Unknown), InstallState::Unknown);
    // an unreadable ledger is unknown, whatever else is seen
    assert_eq!(
        derive_state(&StateInputs {
            ledger: None,
            ledger_unreadable: true,
            lock: LockState::NoLockFile,
            reconcile: ReconcileStatus::Unknown,
            unrecorded: AssetPresence::Absent,
        }),
        InstallState::Unknown
    );
}

// ------------------------------------------- P41-R1-B01: managed assets

#[test]
fn managed_assets_survive_apply_and_reload() {
    let (dir, st, done, _r) = applied_with_assets("keep-apply");
    assert_eq!(done.managed.len(), 3);
    let unit_a = done.managed.iter().find(|a| a.target == UNIT).unwrap();
    assert_eq!(unit_a.origin, Origin::Created);
    assert!(!unit_a.before.as_ref().unwrap().exists);
    assert_eq!(
        unit_a.expected.as_ref().unwrap().sha256,
        Some("b".repeat(64))
    );
    assert_eq!(unit_a.state, AssetState::Managed);
    let conf = done.managed.iter().find(|a| a.target == CONF).unwrap();
    assert_eq!(conf.origin, Origin::Preexisting);
    let user = done.managed.iter().find(|a| a.target == AUTH).unwrap();
    assert_eq!(user.origin, Origin::Created);
    assert_eq!((user.uid, user.gid), (Some(990), Some(990)));
    // the register is in the file, not only in memory or in steps
    let reloaded = reopen(&dir).load().unwrap().unwrap();
    assert_eq!(reloaded, done);
    assert_eq!(reloaded.managed, done.managed);
    drop(st);
    rm(&dir);
}

#[test]
fn managed_assets_survive_rollback_paths() {
    // rollback begin / interruption / failure / completion all keep the
    // register (which no longer lives only in the replaced steps)
    let (dir, st, applied, r) = applied_with_assets("keep-rb");
    {
        let mut tx = begin_op(
            &st,
            Op::Rollback,
            vec![step("r1"), step("r2")],
            None,
            &r,
            200,
        );
        assert_eq!(tx.ledger().managed, applied.managed);
        assert_eq!(st.load().unwrap().unwrap().managed, applied.managed);
        tx.mark_applying(201).unwrap();
        tx.step_done("r1", None, 202).unwrap();
        // interrupted here
    }
    let l = reopen(&dir).load().unwrap().unwrap();
    assert_eq!(l.phase, Phase::Removing);
    assert_eq!(l.managed, applied.managed);
    assert_eq!(l.baseline, applied.baseline);
    rm(&dir);

    let (dir, st, applied, r) = applied_with_assets("keep-rbfail");
    let mut tx = begin_op(
        &st,
        Op::Rollback,
        vec![step("r1"), step("r2")],
        None,
        &r,
        200,
    );
    tx.mark_applying(201).unwrap();
    tx.step_failed("r1", None, 202).unwrap();
    let failed = tx.fail(FailureKind::RestoreIncomplete, 203).unwrap();
    assert_eq!(failed.managed, applied.managed);
    assert_eq!(
        reopen(&dir).load().unwrap().unwrap().managed,
        applied.managed
    );
    rm(&dir);

    // completed rollback: rolled_back, register and baseline kept, and a
    // re-apply carries both (no new baseline)
    let (dir, st, applied, r) = applied_with_assets("keep-rbdone");
    let rb = rollback_done(&st, &r, 200);
    assert_eq!(rb.phase, Phase::RolledBack);
    assert_eq!(rb.managed, applied.managed);
    assert_eq!(rb.baseline, applied.baseline);
    let tx = begin_op(&st, Op::Apply, vec![step("again")], None, &r, 300);
    assert_eq!(tx.ledger().managed, applied.managed);
    assert_eq!(tx.ledger().baseline, applied.baseline);
    drop(tx);
    rm(&dir);
}

#[test]
fn managed_assets_survive_uninstall_paths() {
    // uninstall begin, partial release, interruption
    let (dir, st, applied, r) = applied_with_assets("keep-un");
    {
        let mut tx = begin_op(&st, Op::Uninstall, vec![step("u")], None, &r, 200);
        assert_eq!(tx.ledger().managed, applied.managed);
        tx.mark_applying(201).unwrap();
        tx.step_done("u", None, 202).unwrap();
        r.path(UNIT, Observed::Absent);
        tx.release_asset(AssetType::Unit, UNIT, &r, 203).unwrap();
        // interrupted with one asset released, two still managed
    }
    let l = reopen(&dir).load().unwrap().unwrap();
    assert_eq!(l.phase, Phase::Removing);
    assert_eq!(l.managed.len(), 3);
    let released: Vec<_> = l
        .managed
        .iter()
        .filter(|a| a.state == AssetState::Released)
        .map(|a| a.target.as_str())
        .collect();
    assert_eq!(released, vec![UNIT]);
    assert!(l
        .managed
        .iter()
        .all(|a| applied.managed.iter().any(|b| b.identity_eq(a))));
    rm(&dir);

    // uninstall failure keeps the register (released entries included)
    let (dir, st, applied, r) = applied_with_assets("keep-unfail");
    let mut tx = begin_op(
        &st,
        Op::Uninstall,
        vec![step("u"), step("v")],
        None,
        &r,
        200,
    );
    tx.mark_applying(201).unwrap();
    tx.step_done("u", None, 202).unwrap();
    r.path(UNIT, Observed::Absent);
    tx.release_asset(AssetType::Unit, UNIT, &r, 203).unwrap();
    tx.step_failed("v", None, 204).unwrap();
    let failed = tx.fail(FailureKind::RestoreIncomplete, 205).unwrap();
    assert_eq!(failed.managed.len(), applied.managed.len());
    let l = reopen(&dir).load().unwrap().unwrap();
    assert_eq!(l, failed);
    assert_eq!(l.baseline, applied.baseline);
    // after a failed uninstall only uninstall continues
    assert_recovery_only(&dir, &r, "recovery");
    rm(&dir);
}

#[test]
fn existing_and_created_assets_are_distinguished() {
    let (dir, st, _applied, r) = applied_with_assets("origin");
    // uninstall: a created asset is released only when observed absent;
    // a pre-existing one never "removed" — only restored to its state
    let mut tx = begin_op(&st, Op::Uninstall, vec![step("u")], None, &r, 200);
    tx.mark_applying(201).unwrap();
    tx.step_done("u", None, 202).unwrap();
    // still present: refused
    r.path(UNIT, Observed::Present(snap_file(UNIT, 'b')));
    assert!(is_refused(tx.release_asset(AssetType::Unit, UNIT, &r, 203)));
    // unconfirmed: refused, never read as absent
    r.path(UNIT, Observed::Unknown);
    assert!(is_refused(tx.release_asset(AssetType::Unit, UNIT, &r, 203)));
    // a pre-existing file that is absent was deleted — not a restore
    r.path(CONF, Observed::Absent);
    assert!(is_refused(tx.release_asset(AssetType::File, CONF, &r, 203)));
    // still in Nagiwrap's state: not restored
    r.path(CONF, Observed::Present(snap_file(CONF, 'c')));
    assert!(is_refused(tx.release_asset(AssetType::File, CONF, &r, 203)));
    // a pre-existing account is never a deletion target; the created one
    // must be gone
    r.account(
        AssetType::User,
        AUTH,
        AccountObserved::Present {
            uid: Some(990),
            gid: Some(990),
            tag: Some(TOKEN),
        },
    );
    assert!(is_refused(tx.release_asset(AssetType::User, AUTH, &r, 203)));
    // completion needs every asset released
    assert!(is_refused(tx.complete(vec![], &r, 204)));
    reality_after_uninstall(&r);
    tx.release_asset(AssetType::Unit, UNIT, &r, 205).unwrap();
    tx.release_asset(AssetType::File, CONF, &r, 206).unwrap();
    tx.release_asset(AssetType::User, AUTH, &r, 207).unwrap();
    assert!(is_refused(tx.release_asset(AssetType::Unit, UNIT, &r, 208)));
    let removed = tx.complete(vec![], &r, 209).unwrap();
    assert_eq!(removed.phase, Phase::Removed);
    assert!(removed
        .managed
        .iter()
        .all(|a| a.state == AssetState::Released));
    drop(tx);
    rm(&dir);

    // registering: a path already existing before (step.before.exists)
    // is pre-existing even if the caller would like it "created"; a
    // created claim that contradicts the baseline is refused
    let dir = tmpdir("origin2");
    let st = open(&dir);
    let r = Fake::ok();
    let mut tx = begin_apply(
        &st,
        vec![
            // baseline says CONF existed; this step claims it was absent
            step_on("liar", snap_missing(CONF)),
            step_on("dir", snap_missing("/var/lib/nagiwrap/tls")),
        ],
        &r,
        100,
    );
    tx.mark_applying(101).unwrap();
    tx.step_done("liar", None, 102).unwrap();
    prove(&mut tx, &r, "dir", "/var/lib/nagiwrap/tls", 9);
    tx.step_done("dir", None, 102).unwrap();
    r.path(CONF, Observed::Present(snap_file(CONF, 'c')));
    assert!(is_refused(tx.record_asset(
        AssetType::File,
        CONF,
        Some("liar"),
        &r,
        103
    )));
    // the asset must be observed present with the right kind
    r.path("/var/lib/nagiwrap/tls", Observed::Unknown);
    assert!(is_refused(tx.record_asset(
        AssetType::Directory,
        "/var/lib/nagiwrap/tls",
        Some("dir"),
        &r,
        103
    )));
    r.path(
        "/var/lib/nagiwrap/tls",
        Observed::Present(snap_file("/var/lib/nagiwrap/tls", 'd')),
    );
    assert!(is_refused(tx.record_asset(
        AssetType::Directory,
        "/var/lib/nagiwrap/tls",
        Some("dir"),
        &r,
        103
    )));
    let mut dsnap = snap_existing("/var/lib/nagiwrap/tls");
    dsnap.kind = Some("directory".into());
    dsnap.sha256 = None;
    dsnap.mode = Some(0o700);
    r.path("/var/lib/nagiwrap/tls", Observed::Present(dsnap));
    tx.record_asset(
        AssetType::Directory,
        "/var/lib/nagiwrap/tls",
        Some("dir"),
        &r,
        104,
    )
    .unwrap();
    // registering twice is refused (a re-run never rewrites an entry)
    assert!(is_refused(tx.record_asset(
        AssetType::Directory,
        "/var/lib/nagiwrap/tls",
        Some("dir"),
        &r,
        105
    )));
    // an account must have its pre-introduction state in the baseline
    r.account(
        AssetType::Group,
        "nagiwrap",
        AccountObserved::Present {
            uid: None,
            gid: Some(5),
            tag: None,
        },
    );
    assert!(is_refused(tx.record_asset(
        AssetType::Group,
        "nagiwrap",
        None,
        &r,
        105
    )));
    // a planned (not executed) step cannot register its asset
    drop(tx);
    rm(&dir);
}

/// Base ledger with one managed entry for the register validation tests.
fn ledger_with_assets() -> Ledger {
    let (dir, _st, done, _r) = applied_with_assets("val");
    rm(&dir);
    done
}

fn assert_invalid(l: &Ledger, why: &str) {
    assert!(validate_ledger(l).is_err(), "{why} was accepted");
    // and it is refused when read from disk
    let dir = tmpdir("invalid");
    std::fs::write(format!("{dir}/{FILE}"), encode_ledger(l)).unwrap();
    let r = open(&dir).load();
    rm(&dir);
    assert!(matches!(r, Err(LedgerError::Corrupt(_))), "{why}: {r:?}");
}

#[test]
fn invalid_and_contradictory_asset_records_are_refused() {
    let base = ledger_with_assets();
    assert!(validate_ledger(&base).is_ok());
    let unit_ix = base.managed.iter().position(|a| a.target == UNIT).unwrap();
    let conf_ix = base.managed.iter().position(|a| a.target == CONF).unwrap();
    let user_ix = base.managed.iter().position(|a| a.target == AUTH).unwrap();

    let mut l = base.clone();
    l.managed.push(l.managed[unit_ix].clone());
    assert_invalid(&l, "duplicate entry");

    let mut l = base.clone();
    l.managed[unit_ix].origin = Origin::Preexisting;
    assert_invalid(&l, "created asset claimed pre-existing");

    let mut l = base.clone();
    l.managed[conf_ix].origin = Origin::Created;
    l.managed[conf_ix].before = Some(snap_missing(CONF));
    assert_invalid(
        &l,
        "pre-existing asset claimed created (baseline contradiction)",
    );

    let mut l = base.clone();
    l.managed[unit_ix].target = "/etc/systemd/system/nagiwrap-web.conf".into();
    assert_invalid(&l, "unit path that is not a unit");

    let mut l = base.clone();
    l.managed[unit_ix].expected = Some(snap_missing(UNIT));
    assert_invalid(&l, "expected state absent");

    let mut l = base.clone();
    let mut d = snap_file(UNIT, 'b');
    d.kind = Some("directory".into());
    l.managed[unit_ix].expected = Some(d);
    assert_invalid(&l, "expected kind mismatch");

    let mut l = base.clone();
    l.managed[unit_ix].before = None;
    assert_invalid(&l, "path asset without a before state");

    let mut l = base.clone();
    l.managed[unit_ix].state = AssetState::Released;
    l.managed[unit_ix].released_txn = Some(l.txn_id.clone());
    assert_invalid(&l, "released by an apply");

    let mut l = base.clone();
    l.managed[unit_ix].released_txn = Some(l.txn_id.clone());
    assert_invalid(&l, "managed entry with a release record");

    let mut l = base.clone();
    l.managed[user_ix].uid = None;
    assert_invalid(&l, "user without uid");

    let mut l = base.clone();
    l.baseline.accounts.retain(|a| a.name != AUTH);
    assert_invalid(&l, "account without baseline record");

    let mut l = base.clone();
    l.managed[unit_ix].recorded_txn = "xyz".into();
    assert_invalid(&l, "bad transaction id");

    // unknown type / origin / state words in the file
    let src = tmpdir("vsrc");
    {
        let (d, _s, _done, _r) = applied_with_assets("vsrc2");
        let text = std::fs::read_to_string(format!("{d}/{FILE}")).unwrap();
        rm(&d);
        for (tag, k, val) in [
            ("t", "type", "binary"),
            ("o", "origin", "maybe"),
            ("s", "state", "gone"),
        ] {
            assert_corrupt_text(tag, &text, |v| {
                v["managed"][0][k] = serde_json::json!(val);
            });
        }
        assert_corrupt_text("extra", &text, |v| {
            v["managed"][0]["content"] = serde_json::json!("secret");
        });
    }
    rm(&src);
}

#[test]
fn updates_that_lose_register_information_are_refused() {
    let old = ledger_with_assets();
    // same transaction: drop an entry
    let mut n = old.clone();
    n.managed.pop();
    assert!(check_succession(Some(&old), &n).is_err());
    // rewrite an entry's identity
    let mut n = old.clone();
    n.managed[0].expected = Some(snap_file(&old.managed[0].target, 'f'));
    assert!(check_succession(Some(&old), &n).is_err());
    // swap the baseline inside a cycle
    let mut n = old.clone();
    n.baseline.assets.clear();
    assert!(check_succession(Some(&old), &n).is_err());

    // a new transaction must carry the register unchanged
    let mut n = old.clone();
    n.txn_id = "00000000000000aa".into();
    n.previous_txn = Some(old.txn_id.clone());
    n.op = Op::Rollback;
    n.phase = Phase::Preparing;
    n.units_after.clear();
    for s in &mut n.steps {
        s.state = StepState::Planned;
    }
    assert!(check_succession(Some(&old), &n).is_ok());
    let mut lost = n.clone();
    lost.managed.remove(0);
    assert!(check_succession(Some(&old), &lost).is_err());
    // nor start a new baseline (cycle) unless the old record is a
    // verified, fully released removal
    let mut fresh = n.clone();
    fresh.op = Op::Apply;
    fresh.baseline.baseline_id = "00000000000000bb".into();
    fresh.baseline.established_txn = fresh.txn_id.clone();
    fresh.managed.clear();
    assert!(check_succession(Some(&old), &fresh).is_err());
    // a released entry cannot come back, and assets are added only by
    // this apply
    let mut un = n.clone();
    un.op = Op::Uninstall;
    un.phase = Phase::Removing;
    let un_old = un.clone();
    un.managed[0].state = AssetState::Released;
    un.managed[0].released_txn = Some(un.txn_id.clone());
    assert!(check_succession(Some(&un_old), &un).is_ok());
    let mut back = un.clone();
    back.managed[0].state = AssetState::Managed;
    back.managed[0].released_txn = None;
    assert!(check_succession(Some(&un), &back).is_err());
    let mut rb = n.clone();
    rb.phase = Phase::Removing;
    let rb_old = rb.clone();
    let mut extra = rb.managed[0].clone();
    extra.target = "/etc/systemd/system/nagiwrap-x.service".into();
    extra.before = Some(snap_missing(&extra.target));
    extra.expected = Some(snap_file(&extra.target, 'e'));
    extra.recorded_txn = rb.txn_id.clone();
    rb.managed.push(extra);
    assert!(check_succession(Some(&rb_old), &rb).is_err());
    // the first record of a store must be a fresh, empty cycle
    assert!(check_succession(None, &old).is_err());
}

// ---------------------------------------- P41-R1-B02: the start table

#[test]
fn start_table_covers_every_state_and_operation() {
    use InstallState as S;
    use StartDecision::*;
    const PHASES: [Phase; 7] = [
        Phase::Preparing,
        Phase::Applying,
        Phase::Applied,
        Phase::Removing,
        Phase::RolledBack,
        Phase::Removed,
        Phase::Failed,
    ];
    let ops = [Op::Apply, Op::Rollback, Op::Uninstall];
    let table: &[(InstallState, [StartDecision; 3])] = &[
        (S::NotInstalled, [Begin, NoOp, NoOp]),
        (S::Applying, [Refuse, Refuse, Refuse]),
        (S::RollingBack, [Refuse, Refuse, Refuse]),
        (S::Uninstalling, [Refuse, Refuse, Refuse]),
        // Phase 4-3-R1 (P43-A01): an apply in the applied state begins a
        // refresh (its plan is empty, a confirmed no-op, when nothing is
        // needed: see install_p4_2)
        (S::Applied, [Begin, Begin, Begin]),
        (S::RolledBack, [Begin, NoOp, Begin]),
        (S::Removed, [Begin, NoOp, NoOp]),
        (S::OrphanedAssets, [RecoveryRequired; 3]),
        (S::Unknown, [Refuse, Refuse, Refuse]),
    ];
    for (state, want) in table {
        for (op, w) in ops.iter().zip(want) {
            for p in [
                None,
                Some(Op::Apply),
                Some(Op::Rollback),
                Some(Op::Uninstall),
            ] {
                for ph in PHASES {
                    assert_eq!(
                        start_decision(*state, *op, p.map(|o| (o, ph))),
                        *w,
                        "{state:?} {op:?}"
                    );
                }
            }
        }
    }
    // failed / interrupted (schema 4): never apply; uninstall from any
    // recorded operation; rollback after an apply or a rollback; nothing
    // without a recorded operation
    for state in [S::Failed, S::Interrupted] {
        assert_eq!(start_decision(state, Op::Apply, None), RecoveryRequired);
        assert_eq!(start_decision(state, Op::Rollback, None), RecoveryRequired);
        assert_eq!(start_decision(state, Op::Uninstall, None), RecoveryRequired);
        for p in ops {
            assert_eq!(
                start_decision(state, Op::Apply, Some((p, Phase::Applying))),
                RecoveryRequired
            );
            assert_eq!(
                start_decision(state, Op::Uninstall, Some((p, Phase::Applying))),
                Begin
            );
            assert_eq!(
                start_decision(state, Op::Rollback, Some((p, Phase::Applying))),
                if p == Op::Uninstall {
                    RecoveryRequired
                } else {
                    Begin
                },
                "{state:?} after {p:?}"
            );
        }
    }
    // drift (Phase 4-2-R2; Phase 4-2-R3, decision 6.1): never apply;
    // rollback and uninstall only of a *completed* apply (recorded apply
    // in phase applied). An apply recorded as preparing (stopped before
    // its first change) or in any other phase is not completed: recovery.
    for p in [
        None,
        Some(Op::Apply),
        Some(Op::Rollback),
        Some(Op::Uninstall),
    ] {
        for ph in PHASES {
            let r = p.map(|o| (o, ph));
            let w = if r == Some((Op::Apply, Phase::Applied)) {
                Begin
            } else {
                RecoveryRequired
            };
            // Phase 4-3-R1 (P43-A01): an apply of a completed apply under
            // drift begins too (a refresh: its planner checks every asset
            // first and repairs only a lost mask and the like)
            assert_eq!(start_decision(S::DriftDetected, Op::Apply, r), w, "{r:?}");
            assert_eq!(
                start_decision(S::DriftDetected, Op::Rollback, r),
                w,
                "{r:?}"
            );
            assert_eq!(
                start_decision(S::DriftDetected, Op::Uninstall, r),
                w,
                "{r:?}"
            );
        }
    }
    // the case the R2 audit found: drift over a preparing apply
    assert_eq!(
        start_decision(
            S::DriftDetected,
            Op::Rollback,
            Some((Op::Apply, Phase::Preparing))
        ),
        RecoveryRequired
    );
    assert_eq!(
        start_decision(
            S::DriftDetected,
            Op::Uninstall,
            Some((Op::Apply, Phase::Preparing))
        ),
        RecoveryRequired
    );
    // preparing: only the same operation supersedes
    for p in ops {
        for op in ops {
            let want = if p == op { Begin } else { Refuse };
            assert_eq!(
                start_decision(S::Preparing, op, Some((p, Phase::Preparing))),
                want
            );
        }
        assert_eq!(start_decision(S::Preparing, p, None), Refuse);
    }
    // every state is covered by the table above, the drift rule or the
    // preparing rule
    for s in InstallState::ALL {
        assert!(
            matches!(
                s,
                S::Preparing | S::Failed | S::Interrupted | S::DriftDetected
            ) || table.iter().any(|(t, _)| *t == s),
            "{s:?}"
        );
    }
}

#[test]
fn begin_follows_the_start_table() {
    // not installed: rollback/uninstall are confirmed no-ops that write
    // nothing (no ledger, no baseline)
    let dir = tmpdir("tbl-none");
    let st = open(&dir);
    let r = Fake::ok();
    for op in [Op::Rollback, Op::Uninstall] {
        let s = st
            .begin(op, vec![step("x")], vec![], None, &r, 100)
            .unwrap();
        assert_eq!(s.no_op(), Some(InstallState::NotInstalled));
    }
    assert!(st.load().unwrap().is_none());
    assert!(!std::path::Path::new(&format!("{dir}/{FILE}")).exists());
    // orphaned assets or an unconfirmed scan: no new baseline either
    for (presence, word) in [
        (AssetPresence::Present, "orphaned_assets"),
        (AssetPresence::Unknown, "unknown"),
    ] {
        let f = Fake::with(ReconcileStatus::Unknown, presence);
        for op in [Op::Apply, Op::Rollback, Op::Uninstall] {
            let msg = refusal(st.begin(op, vec![step("x")], vec![], Some(seed()), &f, 100));
            assert!(msg.contains(word), "{msg}");
        }
    }
    assert!(st.load().unwrap().is_none());
    rm(&dir);

    // applied: an apply with nothing planned is a no-op and does not touch
    // the record (Phase 4-3-R1: with a plan, it is a refresh and begins;
    // its planner checks every asset first, see install_p4_2)
    let (dir, st, applied, r) = applied_dir("tbl-applied");
    let s = st
        .begin_planned(Op::Apply, &r, 200, &mut |_| {
            Ok(Planned {
                steps: Vec::new(),
                units_before: Vec::new(),
                seed: None,
                mode: None,
                coexist: None,
            })
        })
        .unwrap();
    assert_eq!(s.no_op(), Some(InstallState::Applied));
    drop(s);
    assert_eq!(st.load().unwrap().unwrap(), applied);
    {
        let (d2, _s, applied2, r2) = applied_dir("tbl-refresh");
        let st2 = reopen(&d2);
        let t = st2
            .begin(Op::Apply, vec![step("refresh")], vec![], None, &r2, 200)
            .unwrap()
            .into_txn()
            .unwrap();
        assert_eq!(t.ledger().op, Op::Apply);
        assert_eq!(
            t.ledger().baseline,
            applied2.baseline,
            "the baseline is kept"
        );
        drop(t);
        rm(&d2);
    }
    // drift: a rollback, an uninstall (Phase 4-2-R2) and a refresh
    // (Phase 4-3-R1) of the completed apply may start, see `start_decision`
    // and r3_drift_over_a_preparing_apply_is_not_a_completed_apply; their
    // planners check every asset first; unconfirmed reality: nothing starts
    for (rec, word, ops) in [(
        ReconcileStatus::Unknown,
        "unknown",
        &[Op::Apply, Op::Rollback, Op::Uninstall][..],
    )] {
        let f = Fake::with(rec, AssetPresence::Absent);
        for op in ops.iter().copied() {
            let msg = refusal(st.begin(op, vec![step("x")], vec![], None, &f, 200));
            assert!(msg.contains(word), "{msg}");
        }
    }
    assert_eq!(st.load().unwrap().unwrap(), applied);
    // rolled back: a second rollback is a no-op
    let rb = rollback_done(&st, &r, 300);
    let s = st
        .begin(Op::Rollback, vec![step("x")], vec![], None, &r, 400)
        .unwrap();
    assert_eq!(s.no_op(), Some(InstallState::RolledBack));
    drop(s);
    assert_eq!(st.load().unwrap().unwrap(), rb);
    rm(&dir);
}

#[test]
fn rollback_and_uninstall_are_distinct() {
    let (dir, st, applied, r) = applied_with_assets("rb-vs-un");
    // rollback restores the publication path only: rolled_back, assets
    // and baseline kept, the cycle not over
    let rb = rollback_done(&st, &r, 200);
    assert_eq!(rb.phase, Phase::RolledBack);
    assert_eq!(rb.managed, applied.managed);
    assert!(rb.managed.iter().all(|a| a.state == AssetState::Managed));
    assert_eq!(rb.baseline, applied.baseline);
    // a fresh seed is refused (the cycle continues)
    assert!(is_refused(st.begin(
        Op::Apply,
        vec![step("x")],
        vec![],
        Some(seed()),
        &r,
        300
    )));
    // uninstall from rolled_back
    let mut tx = begin_op(&st, Op::Uninstall, vec![step("u")], None, &r, 300);
    tx.mark_applying(301).unwrap();
    tx.step_done("u", None, 302).unwrap();
    assert!(is_refused(tx.complete(vec![], &r, 303)));
    reality_after_uninstall(&r);
    for (t, p) in [
        (AssetType::Unit, UNIT),
        (AssetType::File, CONF),
        (AssetType::User, AUTH),
    ] {
        tx.release_asset(t, p, &r, 304).unwrap();
    }
    let removed = tx.complete(vec![], &r, 305).unwrap();
    assert_eq!(removed.phase, Phase::Removed);
    drop(tx);
    // fully removed: rollback/uninstall are no-ops; apply opens a new
    // cycle with a new baseline and an empty register
    for op in [Op::Rollback, Op::Uninstall] {
        let s = st
            .begin(op, vec![step("x")], vec![], None, &r, 400)
            .unwrap();
        assert_eq!(s.no_op(), Some(InstallState::Removed));
    }
    let tx = begin_apply(&st, vec![step("n")], &r, 400);
    assert_ne!(
        tx.ledger().baseline.baseline_id,
        applied.baseline.baseline_id
    );
    assert!(tx.ledger().managed.is_empty());
    assert_eq!(
        tx.ledger().previous_txn.as_deref(),
        Some(removed.txn_id.as_str())
    );
    drop(tx);
    rm(&dir);

    // rollback directly to "removed" is an invalid record
    let mut l = rb.clone();
    l.phase = Phase::Removed;
    assert_invalid(&l, "rollback ending in removed");
    // a removed record still holding managed assets is invalid
    let mut l = removed.clone();
    l.managed[0].state = AssetState::Managed;
    l.managed[0].released_txn = None;
    assert_invalid(&l, "removed with a managed asset");
}

// -------------------------- P41-R1-B03: persistence uncertainty across stores

#[test]
fn resync_failure_refuses_the_start() {
    let (dir, _st, applied, r) = applied_dir("resync");
    let s2 = reopen(&dir).with_fault(Step::Resync);
    match s2.begin(Op::Rollback, vec![step("r")], vec![], None, &r, 200) {
        Err(e @ LedgerError::Io { .. }) => assert_eq!(e.stage(), "resync"),
        Err(e) => panic!("expected a re-sync error, got {}", e.code()),
        Ok(_) => panic!("expected a re-sync error, got success"),
    }
    // nothing changed and the lock is free again
    assert_eq!(reopen(&dir).load().unwrap().unwrap(), applied);
    assert_eq!(reopen(&dir).lock_state(), LockState::NotHeld);
    // a clean store re-establishes the start
    assert!(reopen(&dir)
        .begin(Op::Rollback, vec![step("r")], vec![], None, &r, 201)
        .unwrap()
        .into_txn()
        .is_some());
    rm(&dir);
}

/// Completion whose save fails at each stage, seen by a new store (the
/// next process): before the rename the old in-flight record remains
/// (interrupted -> recovery); after it, the completed record is re-synced
/// and then trusted only if reality matches.
#[test]
fn completion_persistence_uncertainty_across_stores() {
    let cases = [
        (Step::BeforeRename, false),
        (Step::BeforeDirSync, true),
        (Step::AfterCommit, true),
    ];
    for (fault, committed) in cases {
        let dir = tmpdir("cmp-unc");
        let r = Fake::ok();
        {
            // saves: 1 begin, 2 mark, 3 step, 4 complete
            let st = open(&dir).with_fault_on_save(fault, 4);
            let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
            tx.mark_applying(101).unwrap();
            tx.step_done("a", None, 102).unwrap();
            let e = tx
                .complete(vec![unit("nagiwrap-web.service")], &r, 103)
                .unwrap_err();
            assert_eq!(e.committed(), committed, "{fault:?}");
            assert!(tx.poisoned());
        }
        let next = reopen(&dir);
        let l = next.load().unwrap().unwrap();
        if committed {
            assert_eq!(l.phase, Phase::Applied, "{fault:?}");
            // unconfirmed reality: refused (under drift a rollback, an
            // uninstall (Phase 4-2-R2) and a refresh (Phase 4-3-R1) of the
            // applied record may start; their planners check first)
            let f = Fake::with(ReconcileStatus::Unknown, AssetPresence::Absent);
            assert!(is_refused(next.begin(
                Op::Rollback,
                vec![step("r")],
                vec![],
                None,
                &f,
                200
            )));
            // re-synced and matching: the start is re-established
            assert!(next
                .begin(Op::Rollback, vec![step("r")], vec![], None, &r, 200)
                .unwrap()
                .into_txn()
                .is_some());
        } else {
            assert_eq!(l.phase, Phase::Applying, "{fault:?}");
            drop(next);
            assert_recovery_only(&dir, &r, "interrupted");
        }
        rm(&dir);
    }
}

#[test]
fn begin_and_fail_persistence_uncertainty_across_stores() {
    // begin's own save uncertain: the preparing record is visible; only
    // the same operation re-establishes it after re-sync and matching
    let dir = tmpdir("begin-unc");
    let r = Fake::ok();
    {
        let st = open(&dir).with_fault(Step::BeforeDirSync);
        let e = st
            .begin(Op::Apply, vec![step("a")], vec![], Some(seed()), &r, 100)
            .err()
            .unwrap();
        assert!(e.committed());
    }
    let next = reopen(&dir);
    assert_eq!(next.load().unwrap().unwrap().phase, Phase::Preparing);
    assert!(is_refused(next.begin(
        Op::Rollback,
        vec![step("r")],
        vec![],
        None,
        &r,
        200
    )));
    let unk = Fake::with(ReconcileStatus::Unknown, AssetPresence::Absent);
    assert!(is_refused(next.begin(
        Op::Apply,
        vec![step("b")],
        vec![],
        None,
        &unk,
        200
    )));
    assert!(next
        .begin(Op::Apply, vec![step("b")], vec![], None, &r, 200)
        .unwrap()
        .into_txn()
        .is_some());
    rm(&dir);

    // fail's save uncertain: the failed record is visible -> recovery
    let dir = tmpdir("fail-unc");
    {
        // saves: 1 begin, 2 mark, 3 step_failed, 4 fail
        let st = open(&dir).with_fault_on_save(Step::BeforeDirSync, 4);
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_failed("a", None, 102).unwrap();
        let e = tx.fail(FailureKind::ExecutionFailed, 103).unwrap_err();
        assert!(e.committed());
    }
    let next = reopen(&dir);
    assert_eq!(next.load().unwrap().unwrap().phase, Phase::Failed);
    drop(next);
    assert_recovery_only(&dir, &r, "recovery");
    // fail's save failing before the rename: the in-flight record stays
    // (interrupted -> recovery), never a silent success
    let dir2 = tmpdir("fail-pre");
    {
        let st = open(&dir2).with_fault_on_save(Step::BeforeRename, 4);
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_failed("a", None, 102).unwrap();
        assert!(!tx
            .fail(FailureKind::ExecutionFailed, 103)
            .unwrap_err()
            .committed());
    }
    let next = reopen(&dir2);
    assert_eq!(next.load().unwrap().unwrap().phase, Phase::Applying);
    assert!(is_refused(next.begin(
        Op::Apply,
        vec![step("x")],
        vec![],
        None,
        &r,
        200
    )));
    rm(&dir);
    rm(&dir2);
}

// ------------------------------- R1-NB01 / NB02: verification and failure

#[test]
fn completion_is_verified_by_the_ledger_itself() {
    for (verdict, kind) in [
        (ReconcileStatus::Drift, FailureKind::VerificationFailed),
        (ReconcileStatus::Unknown, FailureKind::VerificationUnknown),
    ] {
        let dir = tmpdir("verify");
        let st = open(&dir);
        let r = Fake::ok();
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_done("a", None, 102).unwrap();
        r.completion.set(Some(verdict));
        match tx.complete(vec![], &r, 103) {
            Err(LedgerError::Unverified(k)) => assert_eq!(k, kind),
            other => panic!("expected unverified, got {:?}", other.map(|l| l.phase)),
        }
        // not recorded as complete; still in flight, not poisoned
        assert_eq!(tx.ledger().phase, Phase::Applying);
        assert!(!tx.poisoned());
        assert_eq!(st.load().unwrap().unwrap().phase, Phase::Applying);
        // R1-NB02: every step done, verification failed -> recordable
        let failed = tx.fail(kind, 104).unwrap();
        assert_eq!(failed.phase, Phase::Failed);
        assert_eq!(failed.failure, Some(kind));
        assert!(failed.steps.iter().all(|s| s.state == StepState::Done));
        let l = reopen(&dir).load().unwrap().unwrap();
        assert_eq!(l.failure, Some(kind));
        assert_eq!(
            state_of(&l, LockState::NotHeld, ReconcileStatus::Match),
            InstallState::Failed
        );
        rm(&dir);
    }
}

#[test]
fn failure_kinds_must_fit_the_execution() {
    let r = Fake::ok();
    for kind in FailureKind::ALL {
        let dir = tmpdir("kinds-done");
        let st = open(&dir);
        let mut tx = begin_apply(&st, vec![step("a")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_done("a", None, 102).unwrap();
        let ok = !matches!(
            kind,
            FailureKind::Aborted | FailureKind::ExecutionFailed | FailureKind::RestoreIncomplete
        );
        assert_eq!(tx.fail(kind, 103).is_ok(), ok, "all done, {kind:?}");
        rm(&dir);

        let dir = tmpdir("kinds-part");
        let st = open(&dir);
        let mut tx = begin_apply(&st, vec![step("a"), step("b")], &r, 100);
        tx.mark_applying(101).unwrap();
        tx.step_done("a", None, 102).unwrap();
        let ok = !matches!(
            kind,
            FailureKind::VerificationFailed
                | FailureKind::VerificationUnknown
                | FailureKind::PublicationMismatch
                | FailureKind::RestoreIncomplete
        );
        assert_eq!(tx.fail(kind, 103).is_ok(), ok, "partial, {kind:?}");
        rm(&dir);
    }
    // restore_incomplete belongs to rollback/uninstall
    let (dir, st, _applied, r) = applied_dir("kinds-rb");
    let mut tx = begin_op(&st, Op::Rollback, vec![step("r")], None, &r, 200);
    tx.mark_applying(201).unwrap();
    tx.step_done("r", None, 202).unwrap();
    assert!(tx.fail(FailureKind::RestoreIncomplete, 203).is_ok());
    rm(&dir);
    // a terminal transaction cannot fail
    let (dir, st, _applied, r) = applied_dir("kinds-term");
    let mut tx = begin_op(&st, Op::Rollback, vec![step("r")], None, &r, 200);
    tx.mark_applying(201).unwrap();
    tx.step_done("r", None, 202).unwrap();
    tx.complete(vec![], &r, 203).unwrap();
    assert!(is_refused(tx.fail(FailureKind::VerificationFailed, 204)));
    rm(&dir);
}

/// Phase 4-2-R3 (Owner decision 6.1): through the real state derivation
/// and `begin`, a rollback or uninstall under drift starts only over a
/// completed apply. Drift over an apply recorded as preparing (stopped
/// before its first change) is not a completed apply: refused, nothing
/// written; an apply under drift is always refused.
#[test]
fn r3_drift_over_a_preparing_apply_is_not_a_completed_apply() {
    let dir = tmpdir("r3-drift-prep");
    let st = open(&dir);
    let ok = Fake::ok();
    let tx = begin_apply(&st, vec![step("a")], &ok, 100);
    assert_eq!(tx.ledger().phase, Phase::Preparing);
    drop(tx);
    let drift = Fake::with(ReconcileStatus::Drift, AssetPresence::Absent);
    let before = st.load().unwrap().unwrap();
    assert_eq!(
        state_of(&before, LockState::NotHeld, ReconcileStatus::Drift),
        InstallState::DriftDetected
    );
    for op in [Op::Apply, Op::Rollback, Op::Uninstall] {
        let res = st.begin(op, vec![step("x")], vec![], None, &drift, 200);
        assert!(is_refused(res), "{op:?}");
        assert_eq!(st.load().unwrap().unwrap(), before, "{op:?}: written");
    }
    rm(&dir);
    // a completed apply under drift: rollback, uninstall and (Phase 4-3-R1)
    // a refresh may start (their planners check every asset before any
    // change); the preparing apply above never
    for op in [Op::Apply, Op::Rollback, Op::Uninstall] {
        let (dir, _st, _l, _r) = applied_dir("r3-drift-applied");
        let st = reopen(&dir);
        let res = st.begin(op, vec![step("x")], vec![], None, &drift, 200);
        {
            assert_eq!(res.unwrap().into_txn().unwrap().ledger().op, op);
        }
        rm(&dir);
    }
}

/// Phase 4-3-R1 (P43-A01): a failed or interrupted refresh is resumed by an
/// apply; any other failed or interrupted apply still needs rollback or
/// uninstall (unchanged), and a refresh never resumes another operation.
#[test]
fn a_failed_refresh_resumes_with_apply_only() {
    use nagiwrap::ledger::start_decision_refresh;
    use InstallState as S;
    use StartDecision::*;
    for state in [S::Failed, S::Interrupted] {
        for ph in [Phase::Failed, Phase::Applying] {
            assert_eq!(
                start_decision_refresh(state, Op::Apply, Some((Op::Apply, ph)), true),
                Begin
            );
            assert_eq!(
                start_decision_refresh(state, Op::Apply, Some((Op::Apply, ph)), false),
                RecoveryRequired
            );
            for p in [Op::Rollback, Op::Uninstall] {
                assert_eq!(
                    start_decision_refresh(state, Op::Apply, Some((p, ph)), true),
                    RecoveryRequired
                );
            }
            // rollback and uninstall stay open after a failed refresh
            assert_eq!(
                start_decision_refresh(state, Op::Rollback, Some((Op::Apply, ph)), true),
                Begin
            );
            assert_eq!(
                start_decision_refresh(state, Op::Uninstall, Some((Op::Apply, ph)), true),
                Begin
            );
        }
    }
    // the other states are as without the refresh mark
    for state in [S::Applying, S::Unknown, S::OrphanedAssets] {
        assert_ne!(
            start_decision_refresh(state, Op::Apply, Some((Op::Apply, Phase::Applying)), true),
            Begin
        );
    }
}
