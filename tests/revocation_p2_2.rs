//! Phase 2-2: revocation-only bundles through `db import FILE` (design
//! `01` §6.2, ledger P2-1-R1-L03, Owner ruling P2-2-O05), the shared store
//! binding (P2-1-R1-NB01) and the recovery cases of the store (P2-1-R1-O01, P2-2-O05).
//! Synthetic test keys and data only.

mod common;
use common::*;
use nagiwrap::dbsig::{self, TrustState};
use nagiwrap::dbstore::{self, ImportError, Outcome, Step};
use nagiwrap::vuln::{self, DbState};
use std::path::Path;

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";
const STORE: &str = dbsig::STORE;

fn spec(serial: u64) -> DbSpec {
    let mut s = DbSpec::new(G, E);
    s.serial = serial;
    s.records.push(record(
        "TEST-0001",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.9-1.el9"),
        "test-src",
    ));
    s
}

/// A revocation-only bundle signed by `key` (normally the root).
fn rev_bundle_by(key: &TestKey, seq: u64, revoked: &[u64], min: u64) -> String {
    let rv = rev_json(seq, revoked, min);
    dbsig::encode_revocation_bundle((rv.as_bytes(), &key.sign(rv.as_bytes())))
}

fn rev_bundle(seq: u64, revoked: &[u64], min: u64) -> String {
    rev_bundle_by(&root(), seq, revoked, min)
}

fn import_at(dir: &Path, text: &str, now: i64) -> Result<Outcome, ImportError> {
    dbstore::import_any_with(
        dir.to_str().unwrap(),
        text,
        &anchors(true),
        now,
        false,
        &mut |_| Ok(()),
    )
}

fn import(dir: &Path, text: &str) -> Result<Outcome, ImportError> {
    import_at(dir, text, t0())
}

fn rev_ok(r: Result<Outcome, ImportError>) -> dbstore::RevocationsImported {
    match r {
        Ok(Outcome::Revocations(i)) => i,
        other => panic!("expected a revocation import, got {:?}", other),
    }
}

fn db_ok(r: Result<Outcome, ImportError>) -> dbstore::Imported {
    match r {
        Ok(Outcome::Db(i)) => i,
        other => panic!("expected a DB import, got {:?}", other),
    }
}

fn rejected(r: Result<Outcome, ImportError>) -> &'static str {
    match r {
        Err(ImportError::Rejected(e)) => e.code,
        other => panic!("expected a rejection, got {:?}", other),
    }
}

fn store(dir: &Path) -> (TrustState, String) {
    let t = std::fs::read_to_string(dir.join(STORE)).unwrap();
    let (st, b) = dbsig::parse_store(&t).unwrap();
    (st, b.to_string())
}

fn db_state(dir: &Path) -> vuln::Db {
    vuln::load_db(&RealAt(t0()), dir.to_str().unwrap(), &anchors(true), t0())
}

fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap_or_default(),
                )
            })
            .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[test]
fn revocation_only_with_no_db() {
    let root_d = tmpdir("rev-nodb");
    let dir = root_d.join("db");
    // no DB and no revocation: nothing there
    assert_eq!(db_state(&dir).state, DbState::Missing);
    // revocation only: a store without a bundle, the list in force
    let r = rev_ok(import(&dir, &rev_bundle(3, &[1], 0)));
    assert_eq!(
        (r.seq, r.previous_seq, r.unchanged, r.has_db),
        (3, None, false, false)
    );
    let (st, b) = store(&dir);
    assert!(b.is_empty());
    assert_eq!(st.current, None);
    assert_eq!(st.revocation_seq, Some(3));
    assert!(st.revoked_epochs.contains(&1));
    assert_eq!(st.last_import_at, Some(t0()));
    // readers: no DB (never a usable empty DB), state shown
    let d = db_state(&dir);
    assert_eq!((d.state, d.reason_code), (DbState::Missing, Some("no_db")));
    assert_eq!(d.trust_state.as_ref().unwrap().revocation_seq, Some(3));
    assert!(d.doc.is_none());
    // the same list again: unchanged, nothing written
    let before = files(&dir);
    assert!(rev_ok(import(&dir, &rev_bundle(3, &[1], 0))).unchanged);
    assert_eq!(files(&dir), before);
    // same seq with other content, or an older list: refused, unchanged
    assert_eq!(
        rejected(import(&dir, &rev_bundle(3, &[], 0))),
        "revocation_rollback"
    );
    assert_eq!(
        rejected(import(&dir, &rev_bundle(2, &[1], 0))),
        "revocation_rollback"
    );
    assert_eq!(files(&dir), before);
    // a DB of the revoked key is never accepted (no revival)
    assert_eq!(rejected(import(&dir, &spec(7).bundle())), "key_revoked");
    // a legitimate DB of a new key, carrying an older list, is accepted;
    // the newer list stays in force
    let mut good = spec(7);
    good.epoch = 2;
    let i = db_ok(import(&dir, &good.bundle()));
    assert_eq!((i.serial, i.previous_serial), (7, None));
    let (st, _) = store(&dir);
    assert_eq!(st.revocation_seq, Some(3));
    assert!(st.revoked_epochs.contains(&1));
    assert_eq!(db_state(&dir).state, DbState::Valid);
}

#[test]
fn revoking_the_key_of_the_db_in_use() {
    let root_d = tmpdir("rev-current");
    let dir = root_d.join("db");
    db_ok(import(&dir, &spec(7).bundle()));
    assert_eq!(db_state(&dir).state, DbState::Valid);
    let (_, b_before) = store(&dir);
    // the root revokes epoch 1: the DB stays in the store, unusable
    let r = rev_ok(import(&dir, &rev_bundle(2, &[1], 0)));
    assert!(r.current_db_revoked && r.has_db);
    let (st, b) = store(&dir);
    assert_eq!(b, b_before, "the DB in use is kept, only the state changes");
    assert_eq!(st.revocation_seq, Some(2));
    let d = db_state(&dir);
    assert_eq!(
        (d.state, d.reason_code),
        (DbState::Unverifiable, Some("key_revoked"))
    );
    // judgments with it: all unverified, never safe
    let a = vuln::judge(
        &nagiwrap::facts::collect(&FixtureHost::rocky9()).vuln_input(),
        &d,
    );
    assert!(a.all_unverified);
    // re-importing the old DB bundle (old list) does not revive it
    assert_eq!(rejected(import(&dir, &spec(7).bundle())), "key_revoked");
    assert_eq!(rejected(import(&dir, &spec(8).bundle())), "key_revoked");
    // a new good DB restores judgments; the serial floor of the revoked
    // key does not block it
    let mut good = spec(5);
    good.epoch = 2;
    db_ok(import(&dir, &good.bundle()));
    let d = db_state(&dir);
    assert_eq!((d.state, d.serial), (DbState::Valid, Some(5)));
    // an older good DB of the new key is still a rollback
    let mut old = spec(4);
    old.epoch = 2;
    assert_eq!(rejected(import(&dir, &old.bundle())), "serial_rollback");
    // min_valid_epoch revokes every older key
    let r = rev_ok(import(&dir, &rev_bundle(3, &[], 3)));
    assert!(r.current_db_revoked);
    assert_eq!(db_state(&dir).reason_code, Some("key_revoked"));
}

#[test]
fn revocation_with_an_expired_db_and_time_rules() {
    let root_d = tmpdir("rev-expired");
    let dir = root_d.join("db");
    db_ok(import(&dir, &spec(7).bundle()));
    // later, the DB has expired: a revocation can still be applied
    let later = t0() + 30 * 86_400;
    let r = rev_ok(import_at(&dir, &rev_bundle(2, &[1], 0), later));
    assert!(r.current_db_revoked);
    // the clock before the last import (more than the skew): anomaly
    assert_eq!(
        rejected(import_at(&dir, &rev_bundle(3, &[1], 0), later - 2 * 3600)),
        "time_anomaly"
    );
    // a list issued in the future (more than the skew): anomaly
    let root_d2 = tmpdir("rev-future");
    let dir2 = root_d2.join("db");
    let issued = nagiwrap::parse::parse_utc("2026-11-01T00:00:00Z").unwrap();
    assert_eq!(
        rejected(import_at(&dir2, &rev_bundle(1, &[1], 0), issued - 2 * 3600)),
        "time_anomaly"
    );
    assert!(!dir2.exists(), "nothing is created for a refused bundle");
}

#[test]
fn bad_revocation_bundles_change_nothing() {
    let root_d = tmpdir("rev-bad");
    let dir = root_d.join("db");
    db_ok(import(&dir, &spec(7).bundle()));
    let before = files(&dir);
    // signed by a key that is not a root key (for example the leaked DB key)
    assert_eq!(
        rejected(import(&dir, &rev_bundle_by(&signer(1), 2, &[], 0))),
        "unknown_key"
    );
    assert_eq!(
        rejected(import(&dir, &rev_bundle_by(&rogue_root(), 2, &[], 0))),
        "unknown_key"
    );
    // malformed
    for t in [
        rev_bundle(2, &[], 0).replace("\"version\":1", "\"version\":2"),
        rev_bundle(2, &[], 0).replace(dbsig::REVOCATION_BUNDLE, "nagiwrap-db-other"),
        rev_bundle(2, &[], 0).replacen('{', "{\"db\":1,", 1),
        "{}".to_string(),
    ] {
        let c = rejected(import(&dir, &t));
        assert!(
            matches!(c, "malformed_bundle" | "bad_signature" | "unknown_key"),
            "{}: {}",
            t,
            c
        );
    }
    // no trust anchor: refused before the DB area is touched
    let r = dbstore::import_any_with(
        dir.to_str().unwrap(),
        &rev_bundle(2, &[], 0),
        &dbsig::TrustAnchors::default(),
        t0(),
        false,
        &mut |_| Ok(()),
    );
    assert_eq!(rejected(r), "no_trust_anchor");
    assert_eq!(files(&dir), before);
}

#[test]
fn revocation_import_is_atomic() {
    for step in [Step::BeforeWrite, Step::BeforeSync, Step::BeforeRename] {
        let root_d = tmpdir(&format!("rev-atomic-{:?}", step));
        let dir = root_d.join("db");
        db_ok(import(&dir, &spec(7).bundle()));
        let (st0, b0) = store(&dir);
        let r = dbstore::import_any_with(
            dir.to_str().unwrap(),
            &rev_bundle(2, &[1], 0),
            &anchors(true),
            t0(),
            false,
            &mut |s| {
                if s == step {
                    Err(std::io::Error::other("injected"))
                } else {
                    Ok(())
                }
            },
        );
        assert!(
            matches!(r, Err(ImportError::Io { kept: true, .. })),
            "{:?}: {:?}",
            step,
            r
        );
        let (st, b) = store(&dir);
        assert_eq!((st, b), (st0.clone(), b0.clone()), "{:?}", step);
        assert_eq!(db_state(&dir).state, DbState::Valid);
        // retry completes it
        rev_ok(import(&dir, &rev_bundle(2, &[1], 0)));
        assert_eq!(store(&dir).0.revocation_seq, Some(2));
    }
}

#[test]
fn store_binding_is_the_same_for_readers_and_import() {
    // P2-1-R1-NB01: a store whose state does not belong to its DB is
    // refused by readers and by `db import` (of either kind), with the
    // same rule.
    let root_d = tmpdir("binding");
    let dir = root_d.join("db");
    db_ok(import(&dir, &spec(7).bundle()));
    db_ok(import(&dir, &spec(9).bundle()));
    let sp = dir.join(STORE);
    let good = std::fs::read_to_string(&sp).unwrap();
    let (st, b9) = store(&dir);
    let mut st7 = st.clone();
    st7.current = st.accepted.iter().find(|a| a.serial == 7).cloned();
    let mut late = st.clone();
    late.last_import_at = Some(nagiwrap::parse::parse_utc(G).unwrap() - 2 * 3600);
    let cases: Vec<(&str, String)> = vec![
        // DB of serial 9 with a state naming serial 7 as current
        ("current names another DB", dbsig::encode_store(&st7, &b9)),
        // the DB of serial 7 put back with the state of serial 9
        (
            "older DB put back",
            dbsig::encode_store(&st, &spec(7).bundle()),
        ),
        // a tampered bundle (digest differs)
        (
            "tampered DB bytes",
            dbsig::encode_store(&st, &{
                let i = b9.find("\"db\":{\"data\":\"").unwrap() + 40;
                let mut t = b9.as_bytes().to_vec();
                t[i] = if t[i] == b'A' { b'B' } else { b'A' };
                String::from_utf8(t).unwrap()
            }),
        ),
        // last import before the DB was generated
        ("import before generation", dbsig::encode_store(&late, &b9)),
        // a revocation-only state with a bundle left in place
        (
            "revocation-only state with a bundle",
            dbsig::encode_store(
                &TrustState {
                    revocation_seq: Some(1),
                    revocation_sha256: Some([0; 32]),
                    last_import_at: Some(t0()),
                    ..Default::default()
                },
                &b9,
            ),
        ),
        // a DB state with the bundle removed
        ("DB state without its bundle", dbsig::encode_store(&st, "")),
        // an empty state and no bundle (never written)
        (
            "empty store",
            dbsig::encode_store(&TrustState::default(), ""),
        ),
    ];
    for (what, text) in cases {
        std::fs::write(&sp, &text).unwrap();
        let d = db_state(&dir);
        assert_eq!(d.state, DbState::Unverifiable, "{}", what);
        assert!(d.store_failed, "{}", what);
        let before = files(&dir);
        assert_eq!(
            rejected(import(&dir, &spec(10).bundle())),
            "store_invalid",
            "{}",
            what
        );
        assert_eq!(
            rejected(import(&dir, &rev_bundle(5, &[], 0))),
            "store_invalid",
            "{}",
            what
        );
        assert_eq!(files(&dir), before, "{}", what);
    }
    std::fs::write(&sp, &good).unwrap();
    assert_eq!(db_state(&dir).serial, Some(9));
}

#[test]
fn recovery_cases_never_lower_the_protection() {
    // P2-1-R1-O01: the store is never edited or deleted by hand; db import is
    // the only way forward, and no case below resets the rollback state.
    let root_d = tmpdir("recovery");
    let dir = root_d.join("db");
    db_ok(import(&dir, &spec(9).bundle()));
    rev_ok(import(&dir, &rev_bundle(2, &[], 0)));
    let sp = dir.join(STORE);
    let good = std::fs::read_to_string(&sp).unwrap();
    // (1) only the DB part damaged / (2) only the state damaged / (3) both:
    // readers say store_invalid (unverified), import refuses to start over
    let (st, b) = store(&dir);
    let header_state = format!("nagiwrap-db-store 1\n{}\n", st.to_json());
    for (what, text) in [
        (
            "DB part damaged",
            format!("{}{}", header_state, &b[..b.len() / 2]),
        ),
        (
            "state damaged",
            format!("nagiwrap-db-store 1\n{{\"format\":1}}\n{}", b),
        ),
        ("both damaged", "nagiwrap-db-store 1\n{\n{".to_string()),
    ] {
        std::fs::write(&sp, &text).unwrap();
        let d = db_state(&dir);
        assert!(
            d.store_failed && d.state == DbState::Unverifiable,
            "{}",
            what
        );
        assert_eq!(
            rejected(import(&dir, &spec(10).bundle())),
            "store_invalid",
            "{}",
            what
        );
    }
    std::fs::write(&sp, &good).unwrap();
    // (5) an older backup of the whole store restored: it is a complete,
    // consistent older pair. Readers and import accept it (documented
    // limit, design `01` §6.1 (c)); the next legitimate DB moves forward
    // and the floor of the restored state still refuses older DBs.
    let root_b = tmpdir("recovery-backup");
    let dirb = root_b.join("db");
    db_ok(import(&dirb, &spec(8).bundle()));
    let backup = std::fs::read_to_string(dirb.join(STORE)).unwrap();
    std::fs::write(&sp, &backup).unwrap();
    assert_eq!(db_state(&dir).serial, Some(8));
    assert_eq!(rejected(import(&dir, &spec(7).bundle())), "serial_rollback");
    db_ok(import(&dir, &spec(10).bundle()));
    // (4) the whole store lost: like a first installation (documented
    // limit). A revocation list must be imported again before older DBs
    // signed by a revoked key would be refused; the newest DB bundle
    // carries the current list.
    std::fs::remove_file(&sp).unwrap();
    assert_eq!(db_state(&dir).state, DbState::Missing);
}

#[test]
fn cli_revocation_import_verify_and_status() {
    let root_d = tmpdir("rev-cli");
    let dir = root_d.join("db");
    let d = dir.to_str().unwrap();
    let f = root_d.join("rev.json");
    std::fs::write(&f, rev_bundle(4, &[1], 0)).unwrap();
    let h = RealAt(t0());
    let run = |args: &[&str]| run_on(&h, args);
    // verify: read-only, accepted, nothing created
    let o = run(&["db", "verify", f.to_str().unwrap(), "--db-dir", d, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(
        (o.code, v["result"].as_str()),
        (0, Some("accepted")),
        "{}",
        o.stdout
    );
    assert_eq!(v["detail"]["kind"], "revocation_list");
    assert!(!dir.exists());
    // import with no DB: exit 2 (no DB, judgments unverified), store created
    let o = run(&["db", "import", f.to_str().unwrap(), "--db-dir", d, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["result"], "imported", "{}", o.stdout);
    assert_eq!(v["detail"]["db_present"], false);
    assert_eq!(o.code, 2, "no DB: judgments stay unverified");
    let o = run(&[
        "db",
        "import",
        f.to_str().unwrap(),
        "--db-dir",
        d,
        "--lang",
        "ja",
    ]);
    assert!(o.stdout.contains("失効リストだけ"), "{}", o.stdout);
    assert!(o.stdout.contains("DB はまだありません"), "{}", o.stdout);
    let o = run(&["db", "status", "--db-dir", d, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["db"]["state"], "missing", "{}", o.stdout);
    assert_eq!(v["state"]["revocation_seq"], 4);
    assert_eq!(o.code, 2);
    // scan with no DB: unverified, never safe
    let o = run(&["db", "verify", f.to_str().unwrap(), "--db-dir", d, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["result"], "unchanged");
    // English text
    let o = run(&[
        "db",
        "import",
        f.to_str().unwrap(),
        "--db-dir",
        d,
        "--lang",
        "en",
    ]);
    assert!(o.stdout.contains("revocation list only"), "{}", o.stdout);
}

#[test]
fn new_db_directory_is_synced_before_use() {
    // P2-1-R1-NB02: the directory created by the first import is synced
    // together with its parent (fsync; the real filesystem behaviour on
    // XFS/ext4 is a Phase 2-3 check). Here: the first import into a
    // missing directory still works under every umask the gate uses.
    let root_d = tmpdir("nb02");
    let dir = root_d.join("a").join("db");
    rev_ok(import(&dir, &rev_bundle(1, &[], 0)));
    let mode = |p: &Path| {
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::mode(
            &std::fs::metadata(p).unwrap().permissions(),
        ) & 0o777
    };
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&root_d.join("a")), 0o755);
}

fn run_on(h: &dyn nagiwrap::host::Host, args: &[&str]) -> Out {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let mut o = Vec::new();
    let mut e = Vec::new();
    let env = |_: &str| None;
    let code = nagiwrap::run(&args, h, &anchors(true), &env, &mut o, &mut e);
    Out {
        code,
        stdout: String::from_utf8(o).unwrap(),
        stderr: String::from_utf8(e).unwrap(),
    }
}
