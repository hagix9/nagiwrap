//! Phase 4-1-R2: the change ledger with independent stores in parallel,
//! the production reality probe (`HostReality`) and byte-exact hashing.
//!
//! R1-NB05: this test binary starts no child process (see
//! `tests/ledger_unit_p41_r2.rs`); the tests with child processes are in
//! `tests/ledger_procs_p41_r2.rs`.

mod common;
use common::*;
use nagiwrap::host::{Cmd, Unavail};
use nagiwrap::ledger::*;
use std::cell::Cell;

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

/// R1-NB05: many independent stores in parallel threads, each in its own
/// exclusively created directory, never contend.
#[test]
fn parallel_independent_stores_do_not_contend() {
    let handles: Vec<_> = (0..8)
        .map(|i| {
            std::thread::spawn(move || {
                for j in 0..5 {
                    let dir = tmpdir(&format!("par{i}-{j}"));
                    let st = Store::open_or_create(&dir, false).unwrap();
                    let r = Fake::new(ReconcileStatus::Match);
                    let mut tx = begin(&st, Op::Apply, &r, 100);
                    tx.mark_applying(101).unwrap();
                    tx.step_done("a", None, 102).unwrap();
                    tx.complete(vec![], &r, 103).unwrap();
                    drop(tx);
                    let _ = std::fs::remove_dir_all(&dir);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

// ------------------------------------------- production reality (R1-NB01)

#[test]
fn the_production_completion_verification_never_passes_yet() {
    // a record whose completion a caller might want to claim
    let dir = tmpdir("hostreality");
    let st = Store::open_or_create(&dir, false).unwrap();
    let r = Fake::new(ReconcileStatus::Match);
    let mut tx = begin(&st, Op::Apply, &r, 100);
    tx.mark_applying(101).unwrap();
    tx.step_done("a", None, 102).unwrap();
    let host = FixtureHost::rocky9();
    let hr = nagiwrap::HostReality::new(&host);
    // completing through the production reality is not possible: the
    // publication-path verification is a Phase 4-2 condition
    match tx.complete(vec![], &hr, 103) {
        Err(LedgerError::Unverified(k)) => {
            assert!(matches!(
                k,
                FailureKind::VerificationUnknown | FailureKind::VerificationFailed
            ))
        }
        Err(e) => panic!("expected unverified, got {}", e.code()),
        Ok(_) => panic!("the production verification must not pass yet"),
    }
    assert_eq!(st.load().unwrap().unwrap().phase, Phase::Applying);
    drop(tx);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_production_reality_sees_unregistered_and_unconfirmable_assets() {
    let clean = FixtureHost::rocky9();
    let hr = nagiwrap::HostReality::new(&clean);
    assert_eq!(hr.unrecorded_assets(), AssetPresence::Absent);
    let mut h = FixtureHost::rocky9();
    h.file("/etc/systemd/system/nagiwrap-web.service", "[Unit]\n");
    assert_eq!(
        nagiwrap::HostReality::new(&h).unrecorded_assets(),
        AssetPresence::Present
    );
    // R1-NB03: a path that cannot be examined is not "no asset"
    let mut h = FixtureHost::rocky9();
    h.set("/etc/systemd/system/nagiwrap-auth.service", Node::Denied);
    assert_eq!(
        nagiwrap::HostReality::new(&h).unrecorded_assets(),
        AssetPresence::Unknown
    );
    let mut h = FixtureHost::rocky9();
    h.set("/var/lib/nagiwrap/tls", Node::Err(Unavail::Untrusted));
    assert_eq!(
        nagiwrap::HostReality::new(&h).unrecorded_assets(),
        AssetPresence::Unknown
    );
    // accounts (Phase 4-2: through NSS, `getent`, so SSSD/LDAP accounts
    // count): present / absent / unconfirmable
    let mut h = FixtureHost::rocky9();
    // schema 5 (P42-NB04): "not found" is absence only with local NSS
    // sources
    h.file(
        "/etc/nsswitch.conf",
        "passwd: files systemd\ngroup: files systemd\n",
    );
    h.cmd(
        Cmd::GetentPasswd,
        Ok((Some(2), "nagiwrap-auth:x:990:991::/:/sbin/nologin\n".into())),
    );
    let hr = nagiwrap::HostReality::new(&h);
    assert_eq!(
        hr.observe_account(AssetType::User, "nagiwrap-auth"),
        AccountObserved::Present {
            uid: Some(990),
            gid: Some(991),
            tag: None,
        }
    );
    assert_eq!(
        hr.observe_account(AssetType::User, "nagiwrap-web"),
        AccountObserved::Absent
    );
    // an account present without a ledger is an unrecorded asset
    assert_eq!(hr.unrecorded_assets(), AssetPresence::Present);
    // getent unavailable, failing, or answering with a name it was not
    // asked for: unconfirmable, never absent
    for r in [
        Err(Unavail::CommandNotFound),
        Ok((Some(1), String::new())),
        Ok((Some(2), "someone:x:1:1::/:/bin/sh\n".into())),
        Ok((Some(2), "nagiwrap-cmd:x:bad:1::/:/sbin/nologin\n".into())),
    ] {
        let mut h = FixtureHost::rocky9();
        h.cmd(Cmd::GetentGroup, r);
        let hr = nagiwrap::HostReality::new(&h);
        assert_eq!(
            hr.observe_account(AssetType::Group, "nagiwrap-cmd"),
            AccountObserved::Unknown
        );
        assert_eq!(hr.unrecorded_assets(), AssetPresence::Unknown);
    }
    // a loaded formal unit without a ledger is present too
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::FormalUnitsShow,
        Ok((
            Some(0),
            common::publication_units_before().replace(
                "Id=nagiwrap-cmd.socket\nLoadState=not-found",
                "Id=nagiwrap-cmd.socket\nLoadState=loaded",
            ),
        )),
    );
    assert_eq!(
        nagiwrap::HostReality::new(&h).unrecorded_assets(),
        AssetPresence::Present
    );
    // and an enable link of the formal layout
    let mut h = FixtureHost::rocky9();
    h.set(
        "/etc/systemd/system/sockets.target.wants/nagiwrap-web.socket",
        Node::Symlink,
    );
    assert_eq!(
        nagiwrap::HostReality::new(&h).unrecorded_assets(),
        AssetPresence::Unknown,
        "a fixture symlink has no readable target: unconfirmable"
    );
}

// ------------------------------------------------- byte hashing (R1-NB04)

#[test]
fn hashes_are_taken_over_the_exact_bytes() {
    use sha2::Digest as _;
    let dir = tmpdir("sha");
    // two different invalid-UTF-8 files that a lossy conversion maps to
    // the same text
    let a: &[u8] = b"\xff\xfe\x00A";
    let b: &[u8] = b"\xfe\xff\x00A";
    assert_eq!(String::from_utf8_lossy(a), String::from_utf8_lossy(b));
    let pa = format!("{dir}/a.bin");
    let pb = format!("{dir}/b.bin");
    std::fs::write(&pa, a).unwrap();
    std::fs::write(&pb, b).unwrap();
    let ha = nagiwrap::safefs::sha256_file_opts(&pa, 1024, false).unwrap();
    let hb = nagiwrap::safefs::sha256_file_opts(&pb, 1024, false).unwrap();
    assert_ne!(ha, hb);
    assert_eq!(
        ha,
        nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(a))
    );
    assert_eq!(
        hb,
        nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(b))
    );
    // the production observation uses the same byte hash
    let host = RealAt(0);
    match nagiwrap::HostReality::new(&host).observe_path(&pa) {
        Observed::Present(s) => assert_eq!(s.sha256.as_deref(), Some(ha.as_str())),
        other => panic!("expected present, got {other:?}"),
    }
    // size limit, symlink, FIFO: refused (never hashed through)
    assert_eq!(
        nagiwrap::safefs::sha256_file_opts(&pa, 3, false),
        Err(Unavail::TooLarge)
    );
    let link = format!("{dir}/link");
    std::os::unix::fs::symlink(&pa, &link).unwrap();
    assert!(nagiwrap::safefs::sha256_file_opts(&link, 1024, false).is_err());
    match nagiwrap::HostReality::new(&host).observe_path(&link) {
        // the link itself is observed (lstat), never followed and hashed
        Observed::Present(s) => {
            assert_eq!(s.kind.as_deref(), Some("symlink"));
            assert_eq!(s.sha256, None);
            // Phase 4-2: the link target is part of the observation
            assert_eq!(s.link_target.as_deref(), Some(pa.as_str()));
        }
        other => panic!("expected the symlink itself, got {other:?}"),
    }
    // (FIFO: tests/ledger_procs_p41_r2.rs)
    // a missing file is absent, not unknown
    assert_eq!(
        nagiwrap::HostReality::new(&host).observe_path(&format!("{dir}/none")),
        Observed::Absent
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// R1-NB05: the test binaries whose tests hold ledger locks in parallel
/// threads start no child process (a child would inherit a lock held by
/// another thread until its exec); child processes are confined to
/// `ledger_procs_p41_r2.rs`.
#[test]
fn lock_holding_test_binaries_start_no_children() {
    for (name, src) in [
        (
            "ledger_unit_p41_r2.rs",
            include_str!("ledger_unit_p41_r2.rs"),
        ),
        ("ledger_p41_r2.rs", include_str!("ledger_p41_r2.rs")),
    ] {
        for pat in ["Command::new(", ".spawn(", "fork("] {
            let n = src.matches(pat).count();
            // this test's own pattern list mentions each pattern once
            let allowed = usize::from(name == "ledger_p41_r2.rs");
            assert_eq!(n, allowed, "{name} uses {pat}");
        }
    }
}
