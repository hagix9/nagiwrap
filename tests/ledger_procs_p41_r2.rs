//! Phase 4-1-R2: the change ledger across real processes, and the
//! special-file refusals that need a child process to create a FIFO.
//!
//! The cross-process cases start this test executable again as a child
//! (`child_entry`, ignored in normal runs) that works on a temporary
//! ledger directory and then ends — by `abort()` (SIGABRT), by being
//! killed (SIGKILL) while it holds the lock, or by a normal exit after a
//! save whose durability became uncertain. The parent then opens the
//! store as "the next process". This is real process termination; it is
//! not a power-loss or OS-crash test (those are not performed).
//!
//! R1-NB05: a child started from any thread of a process inherits that
//! process's descriptors, a ledger lock held by another thread included,
//! until its `exec`. So every case that starts a child runs inside the one
//! test function below, one after another, and no other test of this
//! binary holds a ledger lock at the same time. The product contract is
//! unchanged: a lock that is held, even for that moment, refuses.

use nagiwrap::ledger::*;
use std::cell::Cell;
use std::process::Command;

const CHILD_ENV: &str = "NAGIWRAP_P41R2_CHILD";

/// A unique, exclusively created directory under the temp directory.
fn tmpdir(tag: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    for _ in 0..64 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        let d = std::env::temp_dir().join(format!(
            "nagiwrap-p41r2-{tag}-{}-{}-{nanos}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        if std::fs::create_dir(&d).is_ok() {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
            return d.to_string_lossy().into_owned();
        }
    }
    panic!("no unique test directory");
}

struct Fake {
    reconcile: Cell<ReconcileStatus>,
}

impl Fake {
    fn new(r: ReconcileStatus) -> Fake {
        Fake {
            reconcile: Cell::new(r),
        }
    }
}

impl Reality for Fake {
    fn reconcile(&self, _l: &Ledger) -> ReconcileStatus {
        self.reconcile.get()
    }
    fn unrecorded_assets(&self) -> AssetPresence {
        AssetPresence::Absent
    }
    fn observe_path(&self, _p: &str) -> Observed {
        Observed::Unknown
    }
    fn observe_account(&self, _k: AssetType, _n: &str) -> AccountObserved {
        AccountObserved::Unknown
    }
    fn verify_completion(&self, _c: &Ledger) -> ReconcileStatus {
        self.reconcile.get()
    }
}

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

fn begin<'a>(st: &'a Store, op: Op, r: &Fake, now: i64) -> Txn<'a> {
    st.begin(op, vec![step("a")], vec![], None, r, now)
        .unwrap()
        .into_txn()
        .unwrap()
}

fn child(mode: &str, dir: &str) -> std::process::Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "child_entry",
            "--test-threads=1",
            "-q",
        ])
        .env(CHILD_ENV, format!("{mode}:{dir}"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

/// The child side of the cross-process tests.
#[test]
#[ignore = "child process entry of the cross-process tests"]
fn child_entry() {
    let Ok(spec) = std::env::var(CHILD_ENV) else {
        return;
    };
    let (mode, dir) = spec.split_once(':').unwrap();
    let r = Fake::new(ReconcileStatus::Match);
    match mode {
        // die mid-transaction without any cleanup (SIGABRT)
        "abort" => {
            let st = Store::open_or_create(dir, false).unwrap();
            let mut tx = begin(&st, Op::Apply, &r, 100);
            tx.mark_applying(101).unwrap();
            tx.step_done("a", None, 102).unwrap();
            std::process::abort();
        }
        // completion whose directory sync fails (rename done), then exit
        "uncertain" => {
            let st = Store::open_or_create(dir, false)
                .unwrap()
                .with_fault_on_save(Step::BeforeDirSync, 4);
            let mut tx = begin(&st, Op::Apply, &r, 100);
            tx.mark_applying(101).unwrap();
            tx.step_done("a", None, 102).unwrap();
            let e = tx.complete(vec![], &r, 103).unwrap_err();
            assert!(e.committed());
            std::process::exit(0);
        }
        // take the lock and hold it until killed
        "hold" => {
            let st = Store::open_or_create(dir, false).unwrap();
            let _tx = begin(&st, Op::Apply, &r, 100);
            std::fs::write(format!("{dir}.ready"), b"1").unwrap();
            loop {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        _ => panic!("unknown child mode"),
    }
}

fn a_process_killed_mid_transaction_leaves_an_interrupted_record() {
    // Phase 4-2: an interrupted apply is never superseded by another
    // apply; the explicit recovery operations (rollback, uninstall) may
    // start from it and keep its record's baseline and register
    for recovery in [Op::Rollback, Op::Uninstall] {
        let dir = tmpdir("abort");
        let status = child("abort", &dir).wait().unwrap();
        assert!(!status.success(), "the child must die abnormally");
        let st = Store::open_existing(&dir, false).unwrap();
        // the kernel released the dead holder's lock
        assert_eq!(st.lock_state(), LockState::NotHeld);
        let l = st.load().unwrap().unwrap();
        assert_eq!(l.phase, Phase::Applying);
        let r = Fake::new(ReconcileStatus::Match);
        match st.begin(Op::Apply, vec![step("x")], vec![], None, &r, 200) {
            Err(LedgerError::Refused(m)) => assert!(m.contains("interrupted"), "{m}"),
            Err(e) => panic!("expected a refusal, got {}", e.code()),
            Ok(_) => panic!("an interrupted record must not be superseded by apply"),
        }
        assert_eq!(st.load().unwrap().unwrap(), l, "a refusal writes nothing");
        match st.begin(recovery, vec![step("x")], vec![], None, &r, 200) {
            Ok(Start::Txn(t)) => {
                assert_eq!(t.ledger().op, recovery);
                assert_eq!(t.ledger().baseline, l.baseline);
                assert_eq!(t.ledger().managed, l.managed);
            }
            Ok(_) => panic!("expected a recovery transaction"),
            Err(e) => panic!(
                "{recovery:?} must start from an interrupted apply: {}",
                e.code()
            ),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn an_uncertain_completion_of_another_process_is_reestablished_or_refused() {
    let dir = tmpdir("uncertain");
    let status = child("uncertain", &dir).wait().unwrap();
    assert!(status.success());
    let st = Store::open_existing(&dir, false).unwrap();
    assert_eq!(st.load().unwrap().unwrap().phase, Phase::Applied);
    // re-sync failing: refused
    let faulty = Store::open_existing(&dir, false)
        .unwrap()
        .with_fault(Step::Resync);
    let r = Fake::new(ReconcileStatus::Match);
    assert!(faulty
        .begin(Op::Rollback, vec![step("r")], vec![], None, &r, 200)
        .is_err());
    drop(faulty);
    // reality not confirmed: refused (a rollback of the applied record may
    // start under drift, Phase 4-2-R2; since Phase 4-3-R1 so may an apply:
    // the refresh, whose plan repairs only the masks, the conf modes and
    // the EL7 copies and refuses any other drift before a change; that
    // start is the ledger's, not checked here)
    assert!(matches!(
        st.begin(
            Op::Rollback,
            vec![step("r")],
            vec![],
            None,
            &Fake::new(ReconcileStatus::Unknown),
            200
        ),
        Err(LedgerError::Refused(_))
    ));
    // re-synced, re-read, reconciled: the start is re-established
    let tx = begin(&st, Op::Rollback, &r, 200);
    assert_eq!(tx.ledger().phase, Phase::Preparing);
    drop(tx);
    let _ = std::fs::remove_dir_all(&dir);
}

fn a_lock_held_by_another_process_blocks_and_is_freed_when_it_is_killed() {
    let dir = tmpdir("hold");
    let mut c = child("hold", &dir);
    let ready = format!("{dir}.ready");
    let t0 = std::time::Instant::now();
    while !std::path::Path::new(&ready).exists() {
        assert!(t0.elapsed().as_secs() < 30, "child did not start");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let st = Store::open_existing(&dir, false).unwrap();
    assert_eq!(st.lock_state(), LockState::Held);
    let r = Fake::new(ReconcileStatus::Match);
    match st.begin(Op::Apply, vec![step("x")], vec![], None, &r, 200) {
        Err(LedgerError::Refused(m)) => assert!(m.contains("another transaction"), "{m}"),
        Err(e) => panic!("expected a refusal, got {}", e.code()),
        Ok(_) => panic!("a held lock must block"),
    }
    c.kill().unwrap(); // SIGKILL
    let _ = c.wait();
    assert_eq!(st.lock_state(), LockState::NotHeld);
    // the killed holder had only prepared (nothing executed): the same
    // operation may supersede it after re-sync and reconciliation
    assert_eq!(st.load().unwrap().unwrap().phase, Phase::Preparing);
    drop(begin(&st, Op::Apply, &r, 300));
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A FIFO in place of the ledger file, or hashed as an asset, is refused
/// promptly (never opened for reading, never blocks).
fn fifos_are_refused_promptly() {
    let dir = tmpdir("fifo");
    let fifo = format!("{dir}/{FILE}");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let st = Store::open_existing(&dir, false).unwrap();
    let r = Fake::new(ReconcileStatus::Match);
    let t = std::time::Instant::now();
    assert!(st.load().is_err());
    assert!(st
        .begin(Op::Apply, vec![step("a")], vec![], None, &r, 100)
        .is_err());
    assert!(nagiwrap::safefs::sha256_file_opts(&fifo, 1024, false).is_err());
    assert!(t.elapsed().as_secs() < 2);
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The lock descriptor is close-on-exec: a child started (and exec'd)
/// while a transaction holds the lock does not keep the lock once the
/// transaction ends (Phase 4-2 will run helpers under the lock).
fn the_lock_is_not_inherited_across_exec() {
    let dir = tmpdir("cloexec");
    let st = Store::open_or_create(&dir, false).unwrap();
    let r = Fake::new(ReconcileStatus::Match);
    let tx = begin(&st, Op::Apply, &r, 100);
    let mut c = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    assert_eq!(st.lock_state(), LockState::Held);
    drop(tx);
    // the child is still alive, yet the lock is free
    assert!(c.try_wait().unwrap().is_none());
    assert_eq!(st.lock_state(), LockState::NotHeld);
    drop(begin(&st, Op::Apply, &r, 200));
    c.kill().unwrap();
    let _ = c.wait();
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Every case with a child process, one after another (see the header).
#[test]
fn child_process_cases() {
    a_process_killed_mid_transaction_leaves_an_interrupted_record();
    an_uncertain_completion_of_another_process_is_reestablished_or_refused();
    a_lock_held_by_another_process_blocks_and_is_freed_when_it_is_killed();
    fifos_are_refused_promptly();
    the_lock_is_not_inherited_across_exec();
}
