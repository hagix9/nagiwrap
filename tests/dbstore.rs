//! Phase 2-1: `db import` into a real directory (atomic replacement,
//! rollback protection, failure and crash handling, locking, symlink and
//! file-type refusal) and the read-only commands around it. Synthetic test
//! keys and data only.

mod common;
use common::*;
use nagiwrap::dbstore::{self, ImportError, Step};
use nagiwrap::vuln::{self, DbState};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";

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

fn import(dir: &Path, text: &str) -> Result<dbstore::Imported, ImportError> {
    dbstore::import_with(
        dir.to_str().unwrap(),
        text,
        &anchors(true),
        t0(),
        false,
        &mut |_| Ok(()),
    )
}

fn rejected(r: Result<dbstore::Imported, ImportError>) -> &'static str {
    match r {
        Err(ImportError::Rejected(e)) => e.code,
        other => panic!("expected a rejection, got {:?}", other),
    }
}

/// Change one character of the signed DB data in a bundle.
fn tamper(b: &str) -> String {
    let i = b.find("\"db\":{\"data\":\"").unwrap() + 40;
    let mut t = b.as_bytes().to_vec();
    t[i] = if t[i] == b'A' { b'B' } else { b'A' };
    String::from_utf8(t).unwrap()
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

const STORE: &str = nagiwrap::dbsig::STORE;

/// The bundle and the state of the store file in `dir`.
fn store(dir: &Path) -> (nagiwrap::dbsig::TrustState, String) {
    let t = read(&dir.join(STORE));
    let (st, b) = nagiwrap::dbsig::parse_store(&t).unwrap();
    (st, b.to_string())
}

fn no_tmp(dir: &Path) -> bool {
    snapshot(dir).iter().all(|(n, _, _)| !n.contains(".tmp"))
}

/// A UNIX socket at `p` (bound at a short path, then moved: the test
/// directory's path is longer than a socket address may be).
fn socket_at(p: &Path) -> std::os::unix::net::UnixListener {
    let short = std::env::temp_dir().join(format!("nwsock-{}", std::process::id()));
    let _ = std::fs::remove_file(&short);
    let l = std::os::unix::net::UnixListener::bind(&short).unwrap();
    std::fs::rename(&short, p).expect("TMPDIR on the same filesystem as the target dir");
    l
}

fn mkfifo(p: &Path) {
    let st = std::process::Command::new("/usr/bin/mkfifo")
        .arg(p)
        .status()
        .unwrap();
    assert!(st.success());
}

fn db_state(dir: &Path) -> vuln::Db {
    vuln::load_db(&RealAt(t0()), dir.to_str().unwrap(), &anchors(true), t0())
}

/// File names and contents of a directory (for "nothing changed").
fn snapshot(dir: &Path) -> Vec<(String, Vec<u8>, i64)> {
    let mut v: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .map(|e| {
                let e = e.unwrap();
                let m = std::fs::symlink_metadata(e.path()).unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    if m.is_file() {
                        std::fs::read(e.path()).unwrap()
                    } else {
                        vec![]
                    },
                    m.mtime_nsec() + m.mtime() * 1_000_000_000,
                )
            })
            .collect(),
        Err(_) => vec![],
    };
    v.sort();
    v
}

#[test]
fn first_import_update_and_reimport() {
    let root = tmpdir("first");
    let dir = root.join("db");
    // first import creates the directory
    let r = import(&dir, &spec(7).bundle()).unwrap();
    assert_eq!((r.serial, r.previous_serial, r.unchanged), (7, None, false));
    let (st, b) = store(&dir);
    assert_eq!(b, spec(7).bundle());
    assert_eq!(st.accepted.len(), 1);
    assert_eq!(st.accepted[0].serial, 7);
    assert_eq!(st.current, Some(st.accepted[0].clone()));
    assert_eq!(st.revocation_seq, Some(1));
    assert_eq!(st.last_import_at, Some(t0()));
    // only the store and the lock: the DB and its state are one file
    let names: Vec<String> = snapshot(&dir).into_iter().map(|(n, _, _)| n).collect();
    assert_eq!(names, [STORE, "lock"]);
    // modes: directory 0755, store 0644 (umask-independent), lock 0600 or narrower
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(mode(&dir.join(STORE)), 0o644);
    assert_eq!(mode(&dir.join("lock")) & 0o077, 0);
    let db = db_state(&dir);
    assert_eq!(db.state, DbState::Valid);
    // read by an ordinary user: trusted at that user's level only
    assert_eq!(db.trust, Some(nagiwrap::host::StoreTrust::User));

    // the same bundle again: nothing written
    let before = snapshot(&dir);
    let r = import(&dir, &spec(7).bundle()).unwrap();
    assert!(r.unchanged);
    assert_eq!(snapshot(&dir), before);

    // newer serial: replaces the DB and its state together
    let r = import(&dir, &spec(8).bundle()).unwrap();
    assert_eq!(
        (r.serial, r.previous_serial, r.unchanged),
        (8, Some(7), false)
    );
    let (st, b) = store(&dir);
    assert_eq!(b, spec(8).bundle());
    assert_eq!(st.current.as_ref().map(|c| c.serial), Some(8));
    assert_eq!(
        st.accepted.iter().map(|a| a.serial).collect::<Vec<_>>(),
        [7, 8]
    );
    assert_eq!(db_state(&dir).serial, Some(8));
    assert!(no_tmp(&dir));
}

#[test]
fn refused_bundles_keep_the_db_in_use() {
    let root = tmpdir("refused");
    let dir = root.join("db");
    import(&dir, &spec(8).bundle()).unwrap();
    let before = snapshot(&dir);
    // older serial
    assert_eq!(rejected(import(&dir, &spec(7).bundle())), "serial_rollback");
    // same serial, other content
    let mut s = spec(8);
    s.records[0]["fixed_evr"] = "4.5.8-1.el9".into();
    assert_eq!(rejected(import(&dir, &s.bundle())), "serial_reused");
    // expired DB, time anomaly (not yet valid)
    let mut s = spec(9);
    s.generated = "2026-11-01T00:00:00Z".into();
    s.not_before = s.generated.clone();
    s.expires = "2026-11-08T00:00:00Z".into();
    assert_eq!(rejected(import(&dir, &s.bundle())), "db_expired");
    let mut s = spec(9);
    s.generated = "2026-12-03T00:00:00Z".into();
    s.not_before = s.generated.clone();
    s.expires = "2026-12-10T00:00:00Z".into();
    assert_eq!(rejected(import(&dir, &s.bundle())), "time_anomaly");
    // bad signature, malformed JSON, unknown key
    let t = tamper(&spec(9).bundle());
    assert_eq!(rejected(import(&dir, &t)), "bad_signature");
    assert_eq!(rejected(import(&dir, "{\"format\":")), "malformed_bundle");
    assert_eq!(
        rejected(dbstore::import_with(
            dir.to_str().unwrap(),
            &spec(9).bundle(),
            &anchors(false),
            t0(),
            false,
            &mut |_| Ok(())
        )),
        "unknown_key"
    );
    // revoked key
    let mut s = spec(9);
    s.rev = (2, vec![1], 0);
    assert_eq!(rejected(import(&dir, &s.bundle())), "key_revoked");
    assert_eq!(snapshot(&dir), before, "a refused import changes nothing");
    assert_eq!(db_state(&dir).serial, Some(8));
}

#[test]
fn nothing_is_created_for_a_bundle_that_cannot_be_accepted() {
    let root = tmpdir("nocreate");
    let dir = root.join("a/b");
    for (a, t) in [
        (anchors(true), tamper(&spec(7).bundle())),
        (nagiwrap::dbsig::TrustAnchors::empty(), spec(7).bundle()),
        (anchors(false), spec(7).bundle()),
    ] {
        assert!(
            dbstore::import_with(dir.to_str().unwrap(), &t, &a, t0(), false, &mut |_| Ok(()))
                .is_err()
        );
        assert!(!root.join("a").exists());
    }
    // db verify writes nothing either (CLI)
    let f = root.join("bundle.json");
    std::fs::write(&f, spec(7).bundle()).unwrap();
    let h = FixtureHost::empty();
    let o = run_with(
        &h,
        &anchors(true),
        &[
            "db",
            "verify",
            f.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["result"], "accepted");
    assert!(!root.join("a").exists());
    // with no trust anchor (the production build): refused, exit 2
    let o = run(
        &h,
        &[
            "db",
            "verify",
            f.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains("no_trust_anchor"));
    let o = run(
        &h,
        &[
            "db",
            "import",
            f.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 2);
    assert!(!root.join("a").exists());
}

/// P2-1-B02: a failure before the commit (the one rename) keeps the old DB
/// and its state; a failure after it is reported as uncertain, never as
/// success, and the store is then a complete new pair.
#[test]
fn write_failure_at_each_step_keeps_the_db_in_use() {
    let root = tmpdir("wfail");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    for step in [Step::BeforeWrite, Step::BeforeSync, Step::BeforeRename] {
        let before = read(&dir.join(STORE));
        let r = dbstore::import_with(
            dir.to_str().unwrap(),
            &spec(8).bundle(),
            &anchors(true),
            t0(),
            false,
            &mut |s| {
                if s == step {
                    // stands for EIO, ENOSPC, a failed fsync
                    Err(std::io::Error::other("injected"))
                } else {
                    Ok(())
                }
            },
        );
        match r {
            Err(ImportError::Io { kept: true, .. }) => {}
            other => panic!("{:?}: {:?}", step, other),
        }
        assert_eq!(read(&dir.join(STORE)), before, "{:?}", step);
        assert!(no_tmp(&dir), "tmp removed");
        let d = db_state(&dir);
        assert_eq!((d.state, d.serial), (DbState::Valid, Some(7)), "{:?}", step);
    }
    // after the commit: the directory sync fails -> uncertain, not success
    let r = dbstore::import_with(
        dir.to_str().unwrap(),
        &spec(8).bundle(),
        &anchors(true),
        t0(),
        false,
        &mut |s| {
            if s == Step::BeforeDirSync {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        },
    );
    match &r {
        Err(e @ ImportError::Io { kept: false, .. }) => {
            assert!(e.to_string().contains("not certain"), "{}", e)
        }
        other => panic!("{:?}", other),
    }
    // the store is the new pair (consistent); never the old DB with the
    // new state or the reverse
    let d = db_state(&dir);
    assert_eq!((d.state, d.serial), (DbState::Valid, Some(8)));
    // importing the same file again completes it: nothing is written, but
    // the directory is synced again, and a failure of that sync is still
    // reported as uncertain, never as success
    let mut synced = false;
    let stored = read(&dir.join(STORE));
    let r = dbstore::import_with(
        dir.to_str().unwrap(),
        &spec(8).bundle(),
        &anchors(true),
        t0(),
        false,
        &mut |s| {
            if s == Step::BeforeDirSync {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        },
    );
    assert!(
        matches!(r, Err(ImportError::Io { kept: false, .. })),
        "{:?}",
        r
    );
    // it was the same-file path: nothing was written
    assert_eq!(read(&dir.join(STORE)), stored);
    assert!(no_tmp(&dir));
    let r = dbstore::import_with(
        dir.to_str().unwrap(),
        &spec(8).bundle(),
        &anchors(true),
        t0(),
        false,
        &mut |s| {
            synced |= s == Step::BeforeDirSync;
            Ok(())
        },
    );
    assert!(r.unwrap().unchanged);
    assert!(synced, "the same-file import syncs the directory");
    // a later import succeeds
    import(&dir, &spec(9).bundle()).unwrap();
    assert_eq!(db_state(&dir).serial, Some(9));
}

#[test]
fn crash_during_an_update() {
    let root = tmpdir("crash");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    // crash with the new store written and synced, before the rename
    let d = dir.clone();
    let r = std::panic::catch_unwind(move || {
        let _ = dbstore::import_with(
            d.to_str().unwrap(),
            &spec(8).bundle(),
            &anchors(true),
            t0(),
            false,
            &mut |s| {
                if s == Step::BeforeRename {
                    panic!("simulated crash");
                }
                Ok(())
            },
        );
    });
    assert!(r.is_err());
    // the old DB and its state are still in use (not refused: B02)
    let s = db_state(&dir);
    assert_eq!((s.state, s.serial), (DbState::Valid, Some(7)));
    assert!(!no_tmp(&dir), "the crashed import left its temporary file");
    // the next import removes the stale temporary file and succeeds
    let r = import(&dir, &spec(8).bundle()).unwrap();
    assert!(!r.unchanged);
    assert_eq!(db_state(&dir).serial, Some(8));
    assert!(no_tmp(&dir));
    // crash right after the commit: the new pair is in use
    let d = dir.clone();
    let _ = std::panic::catch_unwind(move || {
        let _ = dbstore::import_with(
            d.to_str().unwrap(),
            &spec(9).bundle(),
            &anchors(true),
            t0(),
            false,
            &mut |s| {
                if s == Step::BeforeDirSync {
                    panic!("simulated crash");
                }
                Ok(())
            },
        );
    });
    let s = db_state(&dir);
    assert_eq!((s.state, s.serial), (DbState::Valid, Some(9)));
    // and the older DB cannot come back
    assert_eq!(rejected(import(&dir, &spec(8).bundle())), "serial_rollback");
}

#[test]
fn concurrent_import_is_refused_while_locked() {
    let root = tmpdir("lock");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("lock"))
        .unwrap();
    rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
    let before = snapshot(&dir);
    match import(&dir, &spec(8).bundle()) {
        Err(ImportError::Io { detail, kept: true }) => {
            assert!(detail.contains("another"), "{}", detail)
        }
        other => panic!("{:?}", other),
    }
    assert_eq!(snapshot(&dir), before);
    drop(f);
    // parallel imports of different serials: every one either succeeds or
    // is refused cleanly; the result is one of the bundles, never a mix
    let mut hs = Vec::new();
    for serial in 8..14u64 {
        let d = dir.clone();
        hs.push(std::thread::spawn(move || {
            import(&d, &spec(serial).bundle()).map(|r| r.serial)
        }));
    }
    let results: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(results.iter().any(|r| r.is_ok()));
    let s = db_state(&dir);
    assert_eq!(s.state, DbState::Valid);
    let (st, cur) = store(&dir);
    let n = (8..14u64).find(|n| cur == spec(*n).bundle()).unwrap();
    assert_eq!(st.current.unwrap().serial, n);
    assert_eq!(s.serial, Some(n));
    assert!(no_tmp(&dir));
}

#[test]
fn symlinks_and_odd_file_types_are_refused() {
    let root = tmpdir("links");
    let real = root.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o755)).unwrap();
    // DB directory is a symlink
    let link = root.join("db");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(
        import(&link, &spec(7).bundle()),
        Err(ImportError::Io { .. })
    ));
    assert!(snapshot(&real).is_empty());
    // a symlink on the way
    assert!(matches!(
        import(&link.join("sub"), &spec(7).bundle()),
        Err(ImportError::Io { .. })
    ));
    // group-writable directory
    let gw = root.join("gw");
    std::fs::create_dir(&gw).unwrap();
    std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(
        import(&gw, &spec(7).bundle()),
        Err(ImportError::Io { .. })
    ));
    assert!(snapshot(&gw).is_empty());
    // P2-1-B04: files of the DB area that are symlinks, FIFOs, sockets or
    // directories are refused without being opened; the import and the
    // read-only load never block on a FIFO and never write through a link
    for name in [STORE, "lock"] {
        for kind in ["symlink", "fifo", "socket", "dir"] {
            let d = root.join(format!("{}-{}", name.trim_start_matches('.'), kind));
            std::fs::create_dir(&d).unwrap();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
            let target = root.join("elsewhere");
            std::fs::write(&target, spec(1).bundle()).unwrap();
            let p = d.join(name);
            let _sock;
            match kind {
                "symlink" => std::os::unix::fs::symlink(&target, &p).unwrap(),
                "fifo" => mkfifo(&p),
                "socket" => _sock = socket_at(&p),
                _ => std::fs::create_dir(&p).unwrap(),
            }
            let r = import(&d, &spec(7).bundle());
            match &r {
                Err(ImportError::Io { kept: true, .. }) | Err(ImportError::Rejected(_)) => {}
                other => panic!("{} {}: {:?}", name, kind, other),
            }
            // the link target was not changed; no store was written
            assert_eq!(read(&target), spec(1).bundle());
            assert!(std::fs::symlink_metadata(d.join(STORE)).map_or(true, |m| !m.is_file()));
            assert_ne!(db_state(&d).state, DbState::Valid);
        }
    }
    // a stale temporary name that is a symlink or FIFO is removed by name
    // (never opened); one that is a directory stops the import
    for kind in ["symlink", "fifo", "dir"] {
        let d = root.join(format!("tmp-{}", kind));
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let target = root.join("elsewhere2");
        std::fs::write(&target, "x").unwrap();
        let p = d.join(format!(".{}.tmp", STORE));
        match kind {
            "symlink" => std::os::unix::fs::symlink(&target, &p).unwrap(),
            "fifo" => mkfifo(&p),
            _ => std::fs::create_dir(&p).unwrap(),
        }
        let r = import(&d, &spec(7).bundle());
        assert_eq!(read(&target), "x");
        if kind == "dir" {
            assert!(
                matches!(r, Err(ImportError::Io { kept: true, .. })),
                "{:?}",
                r
            );
            assert!(!d.join(STORE).exists());
        } else {
            r.unwrap();
            assert_eq!(db_state(&d).serial, Some(7));
        }
    }
}

/// P2-1-B01: the store is trusted only when nobody else can change it
/// (checked on the opened files): no hard link, no group or world write,
/// and for the strict (root) rules root-owned only.
#[test]
fn store_files_others_could_change_are_not_trusted() {
    let root = tmpdir("trust");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    let sp = dir.join(STORE);
    // a hard link (another name for the same file elsewhere)
    let other = root.join("other-name");
    std::fs::hard_link(&sp, &other).unwrap();
    let d = db_state(&dir);
    assert_eq!(
        (d.state, d.reason_code),
        (DbState::Unverifiable, Some("db_files_not_trusted"))
    );
    assert_eq!(
        rejected(import(&dir, &spec(8).bundle())),
        "db_files_not_trusted"
    );
    std::fs::remove_file(&other).unwrap();
    assert_eq!(db_state(&dir).state, DbState::Valid);
    // group- or world-writable store file or directory
    for (p, m, back) in [
        (&sp, 0o664, 0o644),
        (&sp, 0o646, 0o644),
        (&dir, 0o775, 0o755),
    ] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        assert_eq!(db_state(&dir).reason_code, Some("db_files_not_trusted"));
        assert!(import(&dir, &spec(8).bundle()).is_err());
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(back)).unwrap();
    }
    assert_eq!(db_state(&dir).serial, Some(7));
    // strict (root) rules: a directory and file owned by this ordinary user
    // are not root's, so a root import and a root read refuse them
    let r = dbstore::import_with(
        dir.to_str().unwrap(),
        &spec(8).bundle(),
        &anchors(true),
        t0(),
        true,
        &mut |_| Ok(()),
    );
    assert!(r.is_err(), "{:?}", r);
    let sf = nagiwrap::safefs::read_db_store(
        dir.to_str().unwrap(),
        STORE,
        nagiwrap::dbsig::MAX_STORE,
        false,
    )
    .unwrap();
    assert_eq!(
        nagiwrap::safefs::db_store_trust(&sf.dir, &sf.file, sf.nlink, sf.euid, true),
        Err("the DB directory or store file is not owned by root")
    );
    assert_eq!(
        nagiwrap::safefs::db_store_trust(&sf.dir, &sf.file, sf.nlink, sf.euid, false),
        Ok(nagiwrap::host::StoreTrust::User)
    );
    // as root's would be: owned by root -> Root; another user's -> refused
    let mut d0 = sf.dir.clone();
    let mut f0 = sf.file.clone();
    d0.uid = 0;
    f0.uid = 0;
    assert_eq!(
        nagiwrap::safefs::db_store_trust(&d0, &f0, 1, 0, true),
        Ok(nagiwrap::host::StoreTrust::Root)
    );
    f0.uid = 1000;
    assert!(nagiwrap::safefs::db_store_trust(&d0, &f0, 1, 0, true).is_err());
    assert!(nagiwrap::safefs::db_store_trust(&d0, &f0, 1, 2000, false).is_err());
    f0.uid = 0;
    assert!(nagiwrap::safefs::db_store_trust(&d0, &f0, 2, 0, true).is_err());
}

#[test]
fn oversized_and_unreadable_input_files() {
    let root = tmpdir("big");
    let dir = root.join("db");
    let f = root.join("big.json");
    let file = std::fs::File::create(&f).unwrap();
    file.set_len(nagiwrap::dbsig::MAX_BUNDLE + 1).unwrap(); // sparse
    drop(file);
    let h = FixtureHost::empty();
    for sub in ["verify", "import"] {
        let o = run_with(
            &h,
            &anchors(true),
            &[
                "db",
                sub,
                f.to_str().unwrap(),
                "--db-dir",
                dir.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(o.code, 2, "{}", o.stdout);
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["detail"]["reason_code"], "file_unreadable");
        assert_eq!(v["detail"]["reason"], "too_large");
    }
    // a symlink as input file is refused (no following of untrusted links)
    let good = root.join("good.json");
    std::fs::write(&good, spec(7).bundle()).unwrap();
    let l = root.join("link.json");
    std::os::unix::fs::symlink(&good, &l).unwrap();
    let o = run_with(
        &h,
        &anchors(true),
        &[
            "db",
            "import",
            l.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 2);
    assert!(!dir.exists());
    // malformed JSON
    let bad = root.join("bad.json");
    std::fs::write(&bad, "{\"format\":\"nagiwrap-db-bundle\",").unwrap();
    let o = run_with(
        &h,
        &anchors(true),
        &[
            "db",
            "import",
            bad.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(o.code, 2);
    assert!(o.stdout.contains("malformed_bundle"));
    assert!(!dir.exists());
}

#[test]
fn directory_creation_is_bounded() {
    let root = tmpdir("levels");
    assert!(import(&root.join("a/b/c"), &spec(7).bundle()).is_ok());
    assert!(matches!(
        import(&root.join("w/x/y/z/q"), &spec(7).bundle()),
        Err(ImportError::Io { .. })
    ));
    assert!(!root.join("w").exists() || snapshot(&root.join("w")).len() <= 1);
}

/// P2-1-B01: a damaged or inconsistent state is never used and never
/// replaced by an empty one (no rollback protection reset); a state that
/// belongs to another DB makes the DB unverifiable.
#[test]
fn damaged_or_inconsistent_state_is_not_used() {
    let root = tmpdir("badstate");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    import(&dir, &spec(9).bundle()).unwrap();
    let sp = dir.join(STORE);
    let good = read(&sp);
    let (st, b9) = store(&dir);
    let cases: Vec<(&str, String)> = vec![
        ("garbage", "{\"max_serial\": 1}".to_string()),
        ("no state line", format!("nagiwrap-db-store 1\n{}", b9)),
        // the state emptied: would drop the rollback protection
        (
            "empty state",
            nagiwrap::dbsig::encode_store(&nagiwrap::dbsig::TrustState::default(), &b9),
        ),
        // the current DB missing from the accepted list
        ("current not accepted", {
            let mut x = st.clone();
            x.accepted.retain(|a| a.serial != 9);
            nagiwrap::dbsig::encode_store(&x, &b9)
        }),
    ];
    for (what, text) in cases {
        std::fs::write(&sp, &text).unwrap();
        let d = db_state(&dir);
        assert_eq!(
            (d.state, d.reason_code),
            (DbState::Unverifiable, Some("store_invalid")),
            "{}",
            what
        );
        let before = snapshot(&dir);
        assert_eq!(
            rejected(import(&dir, &spec(8).bundle())),
            "store_invalid",
            "{}",
            what
        );
        assert_eq!(
            rejected(import(&dir, &spec(10).bundle())),
            "store_invalid",
            "{}",
            what
        );
        assert_eq!(snapshot(&dir), before, "{}", what);
    }
    // a consistent state that belongs to another DB (the DB of serial 7
    // put back with the state of serial 9)
    let mut x = st.clone();
    x.current = x.accepted.iter().find(|a| a.serial == 7).cloned();
    std::fs::write(&sp, nagiwrap::dbsig::encode_store(&x, &b9)).unwrap();
    assert_eq!(db_state(&dir).reason_code, Some("state_mismatch"));
    std::fs::write(&sp, nagiwrap::dbsig::encode_store(&st, &spec(7).bundle())).unwrap();
    let d = db_state(&dir);
    assert_eq!(d.state, DbState::Unverifiable);
    assert!(
        matches!(
            d.reason_code,
            Some("serial_rollback") | Some("state_mismatch")
        ),
        "{:?}",
        d.reason_code
    );
    std::fs::write(&sp, &good).unwrap();
    assert_eq!(db_state(&dir).serial, Some(9));
}

/// Review NB-6: setting the clock back before the last import does not make
/// an expired DB usable again.
#[test]
fn clock_set_back_before_the_last_import_is_an_anomaly() {
    let root = tmpdir("clockback");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    let d = dir.to_str().unwrap();
    let back = t0() - 2 * 86_400;
    let db = vuln::load_db(&RealAt(back), d, &anchors(true), back);
    assert_eq!(db.state, DbState::TimeAnomaly);
    let r = dbstore::import_with(
        d,
        &spec(8).bundle(),
        &anchors(true),
        back,
        false,
        &mut |_| Ok(()),
    );
    assert_eq!(rejected(r), "time_anomaly");
    // within the allowed skew it is still fine
    let near = t0() - 1800;
    assert_eq!(
        vuln::load_db(&RealAt(near), d, &anchors(true), near).state,
        DbState::Valid
    );
}

/// P2-1-B03, guarantee limit. With no trusted time source and read-only
/// scans, a clock set back to a time after the last import but within the
/// DB's validity cannot be detected: the expired DB is then reported valid
/// again. This test records that limit (design 01 §6.1); what is detected
/// is tested in `clock_set_back_before_the_last_import_is_an_anomaly`.
#[test]
fn clock_set_back_after_the_last_import_is_not_detectable() {
    let root = tmpdir("clocklimit");
    let dir = root.join("db");
    import(&dir, &spec(7).bundle()).unwrap();
    let d = dir.to_str().unwrap();
    let after_expiry = t0() + 10 * 86_400;
    assert_eq!(
        vuln::load_db(&RealAt(after_expiry), d, &anchors(true), after_expiry).state,
        DbState::Expired
    );
    // the clock is set back (nothing was written in between: scans only read)
    let back = t0() + 3600;
    assert_eq!(
        vuln::load_db(&RealAt(back), d, &anchors(true), back).state,
        DbState::Valid,
        "undetectable without a trusted time source (documented limit)"
    );
    // an import after the expiry raises the floor of detectable times
    let mut s = spec(8);
    s.generated = "2026-12-10T00:00:00Z".into();
    s.not_before = s.generated.clone();
    s.expires = "2026-12-17T00:00:00Z".into();
    s.cert_valid = (shift(&s.generated, -30), shift(&s.generated, 90));
    dbstore::import_with(
        d,
        &s.bundle(),
        &anchors(true),
        after_expiry,
        false,
        &mut |_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        vuln::load_db(&RealAt(back), d, &anchors(true), back).state,
        DbState::TimeAnomaly
    );
}

#[test]
fn cli_import_status_and_method_a_offline_flow() {
    // Method A: a signed DB carried into the closed network is verified and
    // imported there, then scan/assess judge with it. No network is used
    // (no network API in the crate: db_export.rs static checks).
    let root = tmpdir("cli");
    let dir = root.join("db");
    let f = root.join("bundle.json");
    std::fs::write(&f, spec(7).bundle()).unwrap();
    let h = RealAt(t0());
    let d = dir.to_str().unwrap();
    let o = run_with_host(
        &h,
        &["db", "import", f.to_str().unwrap(), "--db-dir", d, "--json"],
    );
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["result"], "imported");
    assert_eq!(v["detail"]["serial"], 7);
    // text output, both languages
    let o = run_with_host(
        &h,
        &[
            "db",
            "import",
            f.to_str().unwrap(),
            "--db-dir",
            d,
            "--lang",
            "ja",
        ],
    );
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("同じ DB がすでに使用中"), "{}", o.stdout);
    let o = run_with_host(
        &h,
        &[
            "db",
            "import",
            f.to_str().unwrap(),
            "--db-dir",
            d,
            "--lang",
            "en",
        ],
    );
    assert!(o.stdout.contains("already in use"));
    // status: read-only, valid
    let before = snapshot(&dir);
    let o = run_with_host(&h, &["db", "status", "--db-dir", d, "--json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["db"]["state"], "valid");
    assert_eq!(v["state"]["status"], "ok");
    assert_eq!(v["contents"]["records"], 1);
    let o = run_with_host(&h, &["db", "status", "--db-dir", d, "--lang", "ja"]);
    assert!(o.stdout.contains("[ロールバック防止状態]"));
    // assess an export file with the imported DB (method A on the
    // collecting host, or method B on another machine: same code path)
    let p = root.join("export.json");
    assert_eq!(
        run(
            &FixtureHost::rocky9(),
            &["scan", "--export", p.to_str().unwrap()]
        )
        .code,
        0
    );
    let o = run_with_host(
        &h,
        &["assess", p.to_str().unwrap(), "--db-dir", d, "--json"],
    );
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["db"]["state"], "valid");
    assert_eq!(v["results"][0]["input_authenticity"], "not_verified");
    let fs = v["results"][0]["findings"].as_array().unwrap();
    let t = fs.iter().find(|f| f["id"] == "TEST-0001").unwrap();
    assert_eq!(t["current"]["judgment"], "fixed"); // 4.5.9-1.el9 installed, fixed in 4.5.9-1.el9
    assert_eq!(o.code, 2); // host configuration is not in the export: unverified
                           // status, assess and scan of the DB area wrote nothing
    assert_eq!(snapshot(&dir), before);
    // status of a missing DB: exit 2, nothing created
    let missing = root.join("none");
    let o = run_with_host(&h, &["db", "status", "--db-dir", missing.to_str().unwrap()]);
    assert_eq!(o.code, 2);
    assert!(!missing.exists());
    let o = run_with_host(
        &h,
        &[
            "assess",
            p.to_str().unwrap(),
            "--db-dir",
            missing.to_str().unwrap(),
        ],
    );
    assert_eq!(o.code, 2);
    assert!(!missing.exists());
}

fn run_with_host(h: &dyn nagiwrap::host::Host, args: &[&str]) -> Out {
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

#[allow(dead_code)]
fn unused(_: PathBuf) {}

/// Usage scenarios of the Phase 2-1-R1 acceptance (§11): the CLI text a
/// user sees, with synthetic test keys and data. Not a check: run with
/// `--ignored --nocapture` to print them (evidence/phase2-1-r1).
#[test]
#[ignore]
fn ux_examples() {
    let root = tmpdir("ux");
    let dir = root.join("db");
    let d = dir.to_str().unwrap();
    let f = root.join("bundle.json");
    let show = |title: &str, o: &Out| {
        println!("===== {} (exit {})", title, o.code);
        print!("{}", o.stdout);
        if !o.stderr.is_empty() {
            print!("{}", o.stderr);
        }
        println!();
    };
    let h = RealAt(t0());
    // 1. first diagnosis, no DB yet (a Rocky 9 host)
    show(
        "1. 初回診断（DB なし）",
        &run_with(&FixtureHost::rocky9(), &anchors(true), &["scan"]),
    );
    // 2. import a signed DB
    std::fs::write(&f, spec(7).bundle()).unwrap();
    show(
        "2. 正常な DB の取り込み",
        &run_with_host(&h, &["db", "import", f.to_str().unwrap(), "--db-dir", d]),
    );
    // 3. the same DB again
    show(
        "3. 同じ DB の再取り込み",
        &run_with_host(&h, &["db", "import", f.to_str().unwrap(), "--db-dir", d]),
    );
    // 4. bad signature
    std::fs::write(&f, tamper(&spec(8).bundle())).unwrap();
    show(
        "4. 署名不正による拒否",
        &run_with_host(&h, &["db", "import", f.to_str().unwrap(), "--db-dir", d]),
    );
    // 5. the DB has expired
    let later = RealAt(t0() + 10 * 86_400);
    show(
        "5. DB 期限切れ（db status）",
        &run_with_host(&later, &["db", "status", "--db-dir", d]),
    );
    // 6. an update fails (injected disk error), then the retry succeeds
    let r = dbstore::import_with(
        d,
        &spec(8).bundle(),
        &anchors(true),
        t0(),
        false,
        &mut |s| {
            if s == Step::BeforeSync {
                Err(std::io::Error::other("No space left on device"))
            } else {
                Ok(())
            }
        },
    );
    let v = nagiwrap::report::db_import("bundle.json", d, r, t0());
    println!("===== 6a. 更新失敗（容量不足を注入）");
    print!(
        "{}",
        nagiwrap::report::render_db(&v, nagiwrap::report::Lang::Ja)
    );
    println!();
    std::fs::write(&f, spec(8).bundle()).unwrap();
    show(
        "6b. 同じコマンドでの再試行",
        &run_with_host(&h, &["db", "import", f.to_str().unwrap(), "--db-dir", d]),
    );
    // 7. the signing key is revoked
    let mut s = spec(9);
    s.rev = (2, vec![1], 0);
    std::fs::write(&f, s.bundle()).unwrap();
    show(
        "7. 鍵失効による拒否",
        &run_with_host(&h, &["db", "import", f.to_str().unwrap(), "--db-dir", d]),
    );
    // 8. the clock is before the last import
    let back = RealAt(t0() - 2 * 86_400);
    show(
        "8. 時刻異常（db status）",
        &run_with_host(&back, &["db", "status", "--db-dir", d]),
    );
    // 9. method A in a closed network: import (done above) and scan
    let mut fx = FixtureHost::rocky9();
    install_bundle(&mut fx, &spec(8).bundle());
    show(
        "9. 方式 A（閉域で db import 済みの DB で scan）",
        &run_with(&fx, &anchors(true), &["scan"]),
    );
    // 10. method B: export on the host, assess on another PC (no Nagios)
    let p = root.join("export.json");
    show(
        "10a. 方式 B（閉域ホストで scan --export）",
        &run_with(
            &FixtureHost::rocky9(),
            &anchors(true),
            &["scan", "--export", p.to_str().unwrap()],
        ),
    );
    show(
        "10b. 方式 B（別の PC で assess）",
        &run_with_host(&h, &["assess", p.to_str().unwrap(), "--db-dir", d]),
    );
}
