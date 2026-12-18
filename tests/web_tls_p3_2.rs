//! Phase 3-2: TLS material validation and the generation store
//! (P3-1-B04): one verified generation switched as a whole, the old
//! generation kept on every failure, locking, crashes, fsync failures,
//! damaged stores, file types and modes. Synthetic certificates only.

mod webcommon;
use nagiwrap::web::config::{self, Config};
use nagiwrap::web::tls::{self, StageError, StageOutcome, Step, TlsError};
use std::os::unix::fs::{symlink, PermissionsExt};
use webcommon::*;

fn me() -> Option<u32> {
    Some(rustix::process::geteuid().as_raw())
}

fn files_cfg(d: &str) -> Config {
    config::parse(
        &format!(
            "{}tls_source = files\ntls_cert = {}/src/cert.pem\ntls_key = {}/src/key.pem\n",
            config(d, 8443, ""),
            d,
            d
        ),
        false,
    )
    .unwrap()
}

fn put_source(d: &str, cert: &str, key: &str, key_mode: u32) {
    let s = format!("{}/src", d);
    if !std::path::Path::new(&s).exists() {
        mkdir(&s, 0o700);
    }
    write(&format!("{}/cert.pem", s), cert.as_bytes(), 0o644);
    write(&format!("{}/key.pem", s), key.as_bytes(), key_mode);
}

/// Taken (shared) around every stage and (exclusive) around the one child
/// process this file starts.
static FORK_GUARD: std::sync::RwLock<()> = std::sync::RwLock::new(());

/// The uninstall's removal, under the guard like a stage (its lock must
/// not be inherited by a child process being started).
fn clear_store(path: &str) -> Result<(), String> {
    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    tls::clear_store(path)
}

fn clear_store_with(
    path: &str,
    hook: &mut dyn FnMut(Step) -> std::io::Result<()>,
) -> Result<(), String> {
    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    tls::clear_store_with(path, hook)
}

fn stage(c: &Config) -> Result<StageOutcome, StageError> {
    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    tls::stage(c, now(), me(), &mut |_| Ok(()))
}

fn current_gen(d: &str) -> String {
    tls::read_current(&format!("{}/tls", d), me())
        .unwrap()
        .generation
}

fn gens(d: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(format!("{}/tls", d))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('g') || n.starts_with(".tmp-") || n.starts_with(".current"))
        .collect();
    v.sort();
    v
}

#[test]
fn valid_generation_then_unchanged_then_new() {
    let d = dir("tls-valid");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    let StageOutcome::Switched {
        generation,
        fingerprint,
        ..
    } = stage(&cfg).unwrap()
    else {
        panic!("not switched")
    };
    assert_eq!(generation, "g000001");
    let l = tls::load_current(&cfg.tls_dir, me(), now()).unwrap();
    assert_eq!(l.material.fingerprint, fingerprint);
    // the key copy is private (no other permission, no group without tls_group)
    let m = std::fs::metadata(format!("{}/tls/g000001/key.pem", d)).unwrap();
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    // same source: nothing written
    assert!(matches!(
        stage(&cfg).unwrap(),
        StageOutcome::Unchanged { .. }
    ));
    assert_eq!(gens(&d), vec!["g000001"]);
    // new source: g2, previous kept; third: g1 pruned after the durable switch
    let (c2, k2) = cert(&[NAME], None);
    put_source(&d, &c2, &k2, 0o600);
    assert!(matches!(
        stage(&cfg).unwrap(),
        StageOutcome::Switched { .. }
    ));
    assert_eq!(gens(&d), vec!["g000001", "g000002"]);
    let (c3, k3) = cert(&[NAME], None);
    put_source(&d, &c3, &k3, 0o600);
    let StageOutcome::Switched { pruned, .. } = stage(&cfg).unwrap() else {
        panic!()
    };
    assert_eq!(pruned, 1);
    assert_eq!(gens(&d), vec!["g000002", "g000003"]);
    // P3-2-R1 (O-P3-2-01): a removal that fails is reported, not hidden;
    // the switch itself stays durable and the next stage removes it
    let (c4, k4) = cert(&[NAME], None);
    put_source(&d, &c4, &k4, 0o600);
    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
    let r = tls::stage(&cfg, now(), me(), &mut |s| {
        if s == tls::Step::BeforePrune {
            Err(std::io::Error::other("injected"))
        } else {
            Ok(())
        }
    })
    .unwrap();
    drop(_g);
    let StageOutcome::Switched {
        generation,
        pruned,
        prune_failed,
        ..
    } = r
    else {
        panic!()
    };
    assert_eq!(
        (generation.as_str(), pruned, prune_failed),
        ("g000004", 0, 1)
    );
    assert_eq!(gens(&d), vec!["g000002", "g000003", "g000004"]);
    assert_eq!(
        tls::read_current(&cfg.tls_dir, me()).unwrap().generation,
        "g000004"
    );
    let (c5, k5) = cert(&[NAME], None);
    put_source(&d, &c5, &k5, 0o600);
    let StageOutcome::Switched {
        pruned,
        prune_failed,
        ..
    } = stage(&cfg).unwrap()
    else {
        panic!()
    };
    assert_eq!((pruned, prune_failed), (2, 0));
    assert_eq!(gens(&d), vec!["g000004", "g000005"]);
}

#[test]
fn invalid_new_material_keeps_the_old_generation() {
    let d = dir("tls-invalid");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    stage(&cfg).unwrap();
    let before = std::fs::read(format!("{}/tls/current", d)).unwrap();
    let (other_c, other_k) = cert(&[NAME], None);
    let (old_c, old_k) = cert(&[NAME], Some(((2020, 1, 1), (2021, 1, 1))));
    let (fut_c, fut_k) = cert(&[NAME], Some(((2090, 1, 1), (2091, 1, 1))));
    let cases: Vec<(String, String, u32, TlsError)> = vec![
        (c.clone(), other_k.clone(), 0o600, TlsError::KeyMismatch),
        (other_c.clone(), k.clone(), 0o600, TlsError::KeyMismatch),
        (old_c, old_k, 0o600, TlsError::Expired),
        (fut_c, fut_k, 0o600, TlsError::NotYetValid),
        (
            "not a pem".into(),
            k.clone(),
            0o600,
            TlsError::NoCertificate,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n".into(),
            k.clone(),
            0o600,
            TlsError::BadPem,
        ),
        (c.clone(), "nothing".into(), 0o600, TlsError::NoKey),
        (
            c.clone(),
            format!("{}{}", k, other_k),
            0o600,
            TlsError::MultipleKeys,
        ),
        (
            c.clone(),
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"
                .into(),
            0o600,
            TlsError::EncryptedKey,
        ),
        (c.repeat(9), k.clone(), 0o600, TlsError::TooManyCertificates),
        // key readable by others: refused before parsing
        (
            other_c.clone(),
            other_k.clone(),
            0o644,
            TlsError::Unreadable("untrusted_path"),
        ),
        (
            other_c.clone(),
            other_k.clone(),
            0o620,
            TlsError::Unreadable("untrusted_path"),
        ),
    ];
    for (cc, kk, mode, want) in cases {
        put_source(&d, &cc, &kk, mode);
        assert_eq!(
            stage(&cfg),
            Err(StageError::Invalid(want.clone())),
            "{:?}",
            want
        );
        assert_eq!(std::fs::read(format!("{}/tls/current", d)).unwrap(), before);
        assert_eq!(gens(&d), vec!["g000001"]);
        assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
    }
    // a large file is refused without reading it all
    put_source(&d, &"A".repeat(2 * 1024 * 1024), &k, 0o600);
    assert_eq!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable("too_large")))
    );
    // the error text never contains key material
    put_source(&d, &c, &other_k, 0o600);
    let e = format!(
        "{:?} {}",
        stage(&cfg).unwrap_err(),
        stage(&cfg).unwrap_err().code()
    );
    assert!(!e.contains("PRIVATE") && !e.contains(&other_k[40..80]));
}

#[test]
fn source_file_types_are_refused_without_opening() {
    let d = dir("tls-types");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    stage(&cfg).unwrap();
    let key = format!("{}/src/key.pem", d);
    // symlink to a valid key
    write(&format!("{}/src/real.pem", d), k.as_bytes(), 0o600);
    std::fs::remove_file(&key).unwrap();
    symlink(format!("{}/src/real.pem", d), &key).unwrap();
    assert_eq!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable(
            "symlink_not_followed"
        )))
    );
    // FIFO: refused before open (a FIFO open would block)
    std::fs::remove_file(&key).unwrap();
    // no stage may run while the child exists: between fork and exec it
    // holds copies of the lock descriptors of stages running in parallel
    // (P3-2-R1: the cause of an intermittent `Locked` in other tests)
    {
        let _g = FORK_GUARD.write().unwrap_or_else(|e| e.into_inner());
        assert!(std::process::Command::new("/usr/bin/mkfifo")
            .arg(&key)
            .status()
            .unwrap()
            .success());
    }
    assert_eq!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable(
            "not_regular_file"
        )))
    );
    // directory
    std::fs::remove_file(&key).unwrap();
    mkdir(&key, 0o700);
    assert_eq!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable(
            "not_regular_file"
        )))
    );
    std::fs::remove_dir(&key).unwrap();
    // hard link
    std::fs::hard_link(format!("{}/src/real.pem", d), &key).unwrap();
    assert_eq!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable("untrusted_path")))
    );
    std::fs::remove_file(&key).unwrap();
    // a parent directory writable by others
    write(&key, k.as_bytes(), 0o600);
    std::fs::set_permissions(format!("{}/src", d), std::fs::Permissions::from_mode(0o777)).unwrap();
    // refused by the path walk (world-writable without the sticky bit)
    assert!(matches!(
        stage(&cfg),
        Err(StageError::Invalid(TlsError::Unreadable(_)))
    ));
    std::fs::set_permissions(format!("{}/src", d), std::fs::Permissions::from_mode(0o700)).unwrap();
    // a symlinked directory on the way
    symlink(format!("{}/src", d), format!("{}/srclink", d)).unwrap();
    let mut c2 = cfg.clone();
    c2.tls_key = Some(format!("{}/srclink/key.pem", d));
    assert!(matches!(
        stage(&c2),
        Err(StageError::Invalid(TlsError::Unreadable(_)))
    ));
    assert_eq!(current_gen(&d), "g000001");
}

#[test]
fn failures_before_the_switch_keep_the_old_generation() {
    for step in [
        Step::BeforeWrite,
        Step::BeforeFileSync,
        Step::BeforeCurrentWrite,
        Step::BeforeSwitch,
    ] {
        let d = dir("tls-fail");
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let cfg = files_cfg(&d);
        stage(&cfg).unwrap();
        let (c2, k2) = cert(&[NAME], None);
        put_source(&d, &c2, &k2, 0o600);
        let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
        let r = tls::stage(&cfg, now(), me(), &mut |s| {
            if s == step {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        });
        drop(_g);
        assert!(
            matches!(r, Err(StageError::NotSwitched(_))),
            "{:?}: {:?}",
            step,
            r
        );
        assert_eq!(current_gen(&d), "g000001", "{:?}", step);
        assert_eq!(gens(&d), vec!["g000001"], "{:?}: leftovers", step);
        assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
        // and the next stage works
        assert!(matches!(
            stage(&cfg).unwrap(),
            StageOutcome::Switched { .. }
        ));
    }
}

#[test]
fn fsync_failure_after_the_switch_is_not_durable_not_success() {
    for step in [Step::BeforeDirSync, Step::AfterCommit] {
        let d = dir("tls-durable");
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let cfg = files_cfg(&d);
        stage(&cfg).unwrap();
        let (c2, k2) = cert(&[NAME], None);
        put_source(&d, &c2, &k2, 0o600);
        let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
        let r = tls::stage(&cfg, now(), me(), &mut |s| {
            if s == step {
                Err(std::io::Error::other("injected"))
            } else {
                Ok(())
            }
        });
        drop(_g);
        assert!(matches!(r, Err(StageError::NotDurable(_))), "{:?}", r);
        assert_eq!(r.unwrap_err().code(), "not_durable");
        // switched and complete: the new generation loads, the old one is kept
        assert_eq!(current_gen(&d), "g000002");
        assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
        assert_eq!(gens(&d), vec!["g000001", "g000002"]);
        // running it again completes (unchanged source)
        assert!(matches!(
            stage(&cfg).unwrap(),
            StageOutcome::Unchanged { .. }
        ));
    }
}

/// A crash in the middle of a stage leaves the old generation in use and
/// loading, and the next stage switches. Phase 4-2-R4: a crash once the
/// new record is complete (before its rename) leaves a temporary record
/// that accounts for the new generation: the next stage removes both and
/// reuses the number. A crash before that leaves a generation no record
/// names: kept (no evidence), its number not reused.
#[test]
fn a_crash_in_the_middle_leaves_a_usable_store() {
    for (step, recorded) in [
        (Step::BeforeFileSync, false),
        (Step::BeforeCurrentWrite, false),
        (Step::BeforeSwitch, true),
    ] {
        let d = dir("tls-crash");
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let cfg = files_cfg(&d);
        stage(&cfg).unwrap();
        let (c2, k2) = cert(&[NAME], None);
        put_source(&d, &c2, &k2, 0o600);
        let cfg2 = cfg.clone();
        let crashed = std::panic::catch_unwind(move || {
            let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
            let _ = tls::stage(&cfg2, now(), me(), &mut |s| {
                if s == step {
                    panic!("crash")
                }
                Ok(())
            });
        });
        assert!(crashed.is_err());
        // the old generation is in use and loads; leftovers exist
        assert_eq!(current_gen(&d), "g000001");
        assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
        assert!(gens(&d).contains(&"g000002".to_string()), "{step:?}");
        let StageOutcome::Switched { generation, .. } = stage(&cfg).unwrap() else {
            panic!()
        };
        if recorded {
            assert_eq!(generation, "g000002", "{step:?}");
            assert_eq!(gens(&d), vec!["g000001", "g000002"], "{step:?}");
        } else {
            assert_eq!(generation, "g000003", "{step:?}");
            assert_eq!(gens(&d), vec!["g000001", "g000002", "g000003"], "{step:?}");
        }
        assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
    }
}

#[test]
fn concurrent_stages_are_serialized() {
    let d = dir("tls-lock");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    stage(&cfg).unwrap();
    let (c2, k2) = cert(&[NAME], None);
    put_source(&d, &c2, &k2, 0o600);
    // hold the lock inside one stage while another runs
    let cfg2 = cfg.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        tls::stage(&cfg2, now(), me(), &mut |s| {
            if s == Step::BeforeWrite {
                tx.send(()).unwrap();
                go_rx.recv().unwrap();
            }
            Ok(())
        })
    });
    rx.recv().unwrap();
    assert_eq!(stage(&cfg), Err(StageError::Locked));
    go_tx.send(()).unwrap();
    assert!(matches!(
        t.join().unwrap(),
        Ok(StageOutcome::Switched { .. })
    ));
    assert_eq!(current_gen(&d), "g000002");
}

#[test]
fn damaged_store_is_never_loaded() {
    let d = dir("tls-damaged");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    stage(&cfg).unwrap();
    let key = format!("{}/tls/g000001/key.pem", d);
    let cur = format!("{}/tls/current", d);
    let orig_key = std::fs::read(&key).unwrap();
    // a different (valid) key in the generation: digest mismatch
    let (_, other_k) = cert(&[NAME], None);
    write(&key, other_k.as_bytes(), 0o600);
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::StoreDamaged
    );
    write(&key, &orig_key, 0o600);
    assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
    // a key readable by others in the store
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o604)).unwrap();
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::Unreadable("untrusted_path")
    );
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    // current pointing elsewhere
    let text = std::fs::read_to_string(&cur).unwrap();
    write(&cur, text.replace("g000001", "g000009").as_bytes(), 0o644);
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::StoreDamaged
    );
    write(&cur, b"garbage", 0o644);
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::StoreDamaged
    );
    // a damaged current blocks staging (no guess)
    assert!(matches!(stage(&cfg), Err(StageError::Store(_))));
    std::fs::remove_file(&cur).unwrap();
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::NoGeneration
    );
    // symlinked current
    symlink(format!("{}/src/cert.pem", d), &cur).unwrap();
    assert_eq!(
        tls::load_current(&cfg.tls_dir, me(), now()).err().unwrap(),
        TlsError::Unreadable("symlink_not_followed")
    );
}

#[test]
fn self_signed_generation_is_made_and_kept() {
    let d = dir("tls-self");
    let cfg = config::parse(&config(&d, 8443, ""), false).unwrap();
    let StageOutcome::Switched {
        generation,
        fingerprint,
        ..
    } = stage(&cfg).unwrap()
    else {
        panic!()
    };
    let l = tls::load_current(&cfg.tls_dir, me(), now()).unwrap();
    assert_eq!(l.material.fingerprint, fingerprint);
    assert!(l.material.not_after > now() + 390 * 86_400);
    // valid and same names: kept
    assert_eq!(
        stage(&cfg).unwrap(),
        StageOutcome::Unchanged {
            generation: generation.clone(),
            fingerprint
        }
    );
    // names changed: a new one
    let mut c2 = cfg.clone();
    c2.server_names
        .push(config::ServerName::parse("nagios2.example.test").unwrap());
    assert!(matches!(stage(&c2).unwrap(), StageOutcome::Switched { .. }));
    // close to expiry: renewed
    let later = now() + 380 * 86_400;
    assert!(matches!(
        tls::stage(&c2, later, me(), &mut |_| Ok(())).unwrap(),
        StageOutcome::Switched { .. }
    ));
}

// ------------------------------------------------- Phase 4-2-R3 (B01)

/// Every name in the store (sorted), lock files included.
fn all(d: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(format!("{}/tls", d))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// A store with two generations made by the store.
fn two_gens(name: &str) -> (String, Config) {
    let d = dir(name);
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg = files_cfg(&d);
    stage(&cfg).unwrap();
    let (c2, k2) = cert(&[NAME], None);
    put_source(&d, &c2, &k2, 0o600);
    stage(&cfg).unwrap();
    assert_eq!(gens(&d), vec!["g000001", "g000002"]);
    (d, cfg)
}

/// A generation-like directory a third party made, with plain files of
/// the same owner, one link each, the store's modes.
fn third_party_gen(path: &str) {
    mkdir(path, 0o700);
    write(&format!("{path}/cert.pem"), b"not the store's", 0o600);
    write(&format!("{path}/key.pem"), b"not the store's", 0o600);
}

/// Phase 4-2-R3 (P42-R2-B01): the normal removal takes exactly what the
/// store made (its generations and its record); its lock files are left
/// (the ledger's).
#[test]
fn r3_clear_removes_what_the_store_made() {
    let (d, cfg) = two_gens("r3-clear");
    let (c3, k3) = cert(&[NAME], None);
    put_source(&d, &c3, &k3, 0o600);
    stage(&cfg).unwrap();
    assert_eq!(gens(&d), vec!["g000002", "g000003"]);
    let _ = tls::reload_lock(&cfg).unwrap();
    assert!(tls::check_store(&cfg.tls_dir).is_ok());
    clear_store(&cfg.tls_dir).unwrap();
    assert_eq!(all(&d), vec!["lock", "reload-lock"]);
    // again: nothing to do
    clear_store(&cfg.tls_dir).unwrap();
    // and the store works again from scratch
    stage(&cfg).unwrap();
    assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
}

/// Third-party entries with regular names (a generation, a work
/// directory, a record or journal name, the pre-R3 temporary name) or an
/// extra file inside the store's generation: the uninstall's check and
/// clearing refuse as a whole, nothing is removed; a stage leaves them in
/// place and never reuses their numbers.
#[test]
fn r3_third_party_entries_with_regular_names_are_kept() {
    type Put = fn(&str);
    let cases: Vec<(&str, Put)> = vec![
        ("generation", |t| third_party_gen(&format!("{t}/g000007"))),
        ("work directory", |t| {
            third_party_gen(&format!("{t}/.tmp-g000007"))
        }),
        ("record name", |t| {
            write(&format!("{t}/.current-g000007.tmp"), b"x", 0o644)
        }),
        ("journal name", |t| {
            write(&format!("{t}/.stage-g000007"), b"x", 0o600)
        }),
        ("pre-R3 temporary name", |t| {
            write(&format!("{t}/.current.tmp"), b"x", 0o644)
        }),
        ("anything else", |t| {
            write(&format!("{t}/notes.txt"), b"x", 0o644)
        }),
        ("extra file in a generation", |t| {
            write(&format!("{t}/g000002/extra.pem"), b"x", 0o600)
        }),
        // the two replacements delete and re-create: a file system such as
        // XFS gives the new object the same device/inode at once (seen on
        // EL7); its change time is the only difference. They are made a
        // clock tick after the store's own (the kernel's file times are
        // coarse, 1 to 10 ms), as any later replacement is.
        ("a generation's file replaced (same attributes)", |t| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let p = format!("{t}/g000001/cert.pem");
            let b = std::fs::read(&p).unwrap();
            std::fs::remove_file(&p).unwrap();
            write(&p, &b, 0o600);
        }),
        ("a generation replaced (same names, same content)", |t| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let g = format!("{t}/g000001");
            let c = std::fs::read(format!("{g}/cert.pem")).unwrap();
            let k = std::fs::read(format!("{g}/key.pem")).unwrap();
            std::fs::remove_dir_all(&g).unwrap();
            mkdir(&g, 0o700);
            write(&format!("{g}/cert.pem"), &c, 0o600);
            write(&format!("{g}/key.pem"), &k, 0o600);
        }),
    ];
    for (what, put) in cases {
        let (d, cfg) = two_gens("r3-third");
        let t = format!("{d}/tls");
        put(&t);
        let before = all(&d);
        assert!(tls::check_store(&cfg.tls_dir).is_err(), "{what}");
        assert!(clear_store(&cfg.tls_dir).is_err(), "{what}");
        assert_eq!(all(&d), before, "{what}: something was removed");
        // a stage keeps them and never collides with them
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let StageOutcome::Switched {
            generation,
            prune_failed,
            ..
        } = stage(&cfg).unwrap()
        else {
            panic!("{what}")
        };
        assert!(generation.as_str() > "g000002", "{what}: {generation}");
        for n in &before {
            if n != "current" && n != "g000001" {
                assert!(all(&d).contains(n), "{what}: {n} removed by the stage");
            }
        }
        // g000001 (older than the previous) is pruned only when it is still
        // exactly what the store made
        let replaced = what.contains("replaced");
        assert_eq!(all(&d).contains(&"g000001".to_string()), replaced, "{what}");
        assert_eq!(prune_failed, usize::from(replaced), "{what}");
    }
}

/// A record that is not the store's: a pre-R3 record (format 1) or a
/// record replaced by a copy of itself. Neither is shown to be the
/// store's; the uninstall refuses with nothing removed. A replaced
/// format-2 record also stops a stage (never overwritten).
#[test]
fn r3_a_record_that_is_not_the_stores_is_never_trusted() {
    let (d, cfg) = two_gens("r3-record");
    let cur = format!("{d}/tls/current");
    let text = std::fs::read_to_string(&cur).unwrap();
    std::fs::remove_file(&cur).unwrap();
    write(&cur, text.as_bytes(), 0o644);
    let before = all(&d);
    assert!(tls::check_store(&cfg.tls_dir).is_err());
    assert!(clear_store(&cfg.tls_dir).is_err());
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    assert!(matches!(stage(&cfg), Err(StageError::Store(_))));
    assert_eq!(all(&d), before);
    assert_eq!(std::fs::read_to_string(&cur).unwrap(), text);
    // the web still loads what the record names (reading is unchanged)
    assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
    // a format-1 record (before Phase 4-2-R3): a stage switches (the
    // upgrade path) but prunes nothing it cannot show the store made
    let (d, cfg) = two_gens("r3-record-v1");
    let cur = format!("{d}/tls/current");
    let t = std::fs::read_to_string(&cur).unwrap();
    let v1: String = t
        .lines()
        .filter(|l| !l.starts_with("gen ") && !l.starts_with("self "))
        .map(|l| {
            format!(
                "{}\n",
                l.replace("nagiwrap-tls-current 3", "nagiwrap-tls-current 1")
            )
        })
        .collect();
    std::fs::remove_file(&cur).unwrap();
    write(&cur, v1.as_bytes(), 0o644);
    assert!(tls::load_current(&cfg.tls_dir, me(), now()).is_ok());
    assert!(clear_store(&cfg.tls_dir).is_err());
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    stage(&cfg).unwrap();
    assert_eq!(gens(&d), vec!["g000001", "g000002", "g000003"]);
    // the older generations are not the new record's: kept, and the
    // uninstall refuses until they are dealt with
    assert!(clear_store(&cfg.tls_dir).is_err());
}

/// Phase 4-2-R4 (P42-R3-B01): the stage journal of Phase 4-2-R3 is gone.
/// What an R3 stage left under its names (a journal, a work directory) is
/// no record of the store's: kept, the uninstall refuses as a whole.
#[test]
fn r4_leftovers_of_the_r3_journal_are_not_trusted() {
    use std::os::unix::fs::MetadataExt;
    let (d, cfg) = two_gens("r4-r3-journal");
    let t = format!("{d}/tls");
    let m = std::fs::metadata(format!("{t}/g000002")).unwrap();
    write(
        &format!("{t}/.stage-g000003"),
        format!(
            "nagiwrap-tls-stage 1\ngen g000003\ndir {}:{}\n",
            m.dev(),
            m.ino()
        )
        .as_bytes(),
        0o600,
    );
    mkdir(&format!("{t}/.tmp-g000003"), 0o700);
    let before = all(&d);
    assert!(tls::check_store(&cfg.tls_dir).is_err());
    assert!(clear_store(&cfg.tls_dir).is_err());
    assert_eq!(all(&d), before);
    // a stage leaves them and does not reuse their number
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let StageOutcome::Switched { generation, .. } = stage(&cfg).unwrap() else {
        panic!()
    };
    assert_eq!(generation, "g000004");
    assert!(all(&d).contains(&".stage-g000003".to_string()));
    assert!(all(&d).contains(&".tmp-g000003".to_string()));
}

/// The text of the store's record with its `self` line naming `id`.
fn with_self(text: &str, id: (u64, u64)) -> String {
    text.lines()
        .map(|l| {
            if l.starts_with("self ") {
                format!("self {}:{}\n", id.0, id.1)
            } else {
                format!("{l}\n")
            }
        })
        .collect()
}

/// A temporary record put at `path` by somebody else, made to name its
/// own identity (`edit` changes the store's record text first).
fn crafted_temp(t: &str, path: &str, edit: &dyn Fn(&str) -> String) {
    use std::os::unix::fs::MetadataExt;
    write(path, b"", 0o644);
    let m = std::fs::metadata(path).unwrap();
    let text = edit(&std::fs::read_to_string(format!("{t}/current")).unwrap());
    std::fs::write(path, with_self(&text, (m.dev(), m.ino()))).unwrap();
}

/// `gen` line text naming the directory `g` (and its two files) with their
/// real device/inode, and the given change times and digest.
fn gen_line(g: &str, ctimes: &str, digest: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    let id = |p: String| {
        let m = std::fs::metadata(p).unwrap();
        format!("{}:{}", m.dev(), m.ino())
    };
    let name = g.rsplit('/').next().unwrap();
    format!(
        "gen {name} {} {} {} {digest} {ctimes}\n",
        id(g.to_string()),
        id(format!("{g}/cert.pem")),
        id(format!("{g}/key.pem"))
    )
}

/// The change times (ns) of a generation directory and its two files.
fn ctimes(g: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    let c = |p: String| {
        let m = std::fs::metadata(p).unwrap();
        m.ctime() as i128 * 1_000_000_000 + m.ctime_nsec() as i128
    };
    format!(
        "{},{},{}",
        c(g.to_string()),
        c(format!("{g}/cert.pem")),
        c(format!("{g}/key.pem"))
    )
}

/// Phase 4-2-R4 (P42-R3-B01): a temporary record counts only when it is
/// complete, names its own identity and names its new generation exactly
/// as it is (identity, change times, contents). Otherwise it and what it
/// names are kept, and the uninstall refuses with nothing removed: a copy
/// of the store's record, a cut record, a record naming a third party's
/// generation (with its real device/inode: as after an inode number was
/// reused, by the change times; with the real change times, by the
/// contents), a record naming one of the store's generations otherwise.
#[test]
fn r4_a_temporary_record_that_is_not_the_stores_is_kept() {
    type Put = fn(&str);
    let cases: Vec<(&str, Put)> = vec![
        ("a copy of the record", |t| {
            let c = std::fs::read(format!("{t}/current")).unwrap();
            write(&format!("{t}/.current-g000009.tmp"), &c, 0o644);
        }),
        ("a cut record", |t| {
            crafted_temp(t, &format!("{t}/.current-g000009.tmp"), &|x| {
                x[..x.len() / 2].to_string()
            });
        }),
        ("a third party's generation, other change times", |t| {
            third_party_gen(&format!("{t}/g000009"));
            let line = gen_line(&format!("{t}/g000009"), "1,2,3", &"a".repeat(64));
            crafted_temp(t, &format!("{t}/.current-g000009.tmp"), &|x| {
                format!("{x}{line}")
            });
        }),
        ("a third party's generation, its own change times", |t| {
            third_party_gen(&format!("{t}/g000009"));
            let g = format!("{t}/g000009");
            let line = gen_line(&g, &ctimes(&g), &"a".repeat(64));
            crafted_temp(t, &format!("{t}/.current-g000009.tmp"), &|x| {
                format!("{x}{line}")
            });
        }),
        ("one of the store's generations named otherwise", |t| {
            crafted_temp(t, &format!("{t}/.current-g000009.tmp"), &|x| {
                x.lines()
                    .map(|l| {
                        if l.starts_with("gen g000001 ") {
                            let mut w: Vec<&str> = l.split(' ').collect();
                            w[6] = "1,2,3";
                            format!("{}\n", w.join(" "))
                        } else {
                            format!("{l}\n")
                        }
                    })
                    .collect()
            });
        }),
    ];
    for (what, put) in cases {
        let (d, cfg) = two_gens("r4-temp");
        let t = format!("{d}/tls");
        put(&t);
        let before = all(&d);
        assert!(tls::check_store(&cfg.tls_dir).is_err(), "{what}");
        assert!(clear_store(&cfg.tls_dir).is_err(), "{what}");
        assert_eq!(all(&d), before, "{what}: something was removed");
        // a stage leaves them in place and uses a number above
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let StageOutcome::Switched { generation, .. } = stage(&cfg).unwrap() else {
            panic!("{what}")
        };
        assert_eq!(generation, "g000010", "{what}");
        for n in before.iter().filter(|n| n.contains("g000009")) {
            assert!(all(&d).contains(n), "{what}: {n} removed by the stage");
        }
        assert!(
            tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
            "{what}"
        );
    }
}

/// Phase 4-2-R4 (P42-R3-B01): a stage that crashed with its new record
/// complete (not yet renamed): the uninstall's check accounts for it and
/// the uninstall removes it all.
#[test]
fn r4_a_crashed_stage_is_undone_by_the_uninstall() {
    let (d, cfg) = two_gens("r4-crash-un");
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg2 = cfg.clone();
    let crashed = std::panic::catch_unwind(move || {
        let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
        let _ = tls::stage(&cfg2, now(), me(), &mut |s| {
            if s == Step::BeforeSwitch {
                panic!("crash")
            }
            Ok(())
        });
    });
    assert!(crashed.is_err());
    assert!(all(&d).contains(&".current-g000003.tmp".to_string()));
    assert!(tls::check_store(&cfg.tls_dir).is_ok());
    clear_store(&cfg.tls_dir).unwrap();
    assert_eq!(all(&d), vec!["lock"]);
}

const REMOVAL_STEPS: [Step; 8] = [
    Step::BeforeDropRecord,
    Step::AfterDropRecord,
    Step::AfterKeyUnlink,
    Step::AfterCertUnlink,
    Step::AfterGenDirSync,
    Step::AfterGenRmdir,
    Step::BeforeCleanRecord,
    Step::AfterCleanRecord,
];

const PRUNE_STEPS: [Step; 7] = [
    Step::BeforePrune,
    Step::AfterKeyUnlink,
    Step::AfterCertUnlink,
    Step::AfterGenDirSync,
    Step::AfterGenRmdir,
    Step::BeforeCleanRecord,
    Step::AfterCleanRecord,
];

/// A hook that fails (`crash = false`) or panics at the first `step`.
fn at_first(step: Step, crash: bool) -> impl FnMut(Step) -> std::io::Result<()> {
    let mut done = false;
    move |s| {
        if s == step && !done {
            done = true;
            if crash {
                panic!("crash at {s:?}");
            }
            return Err(std::io::Error::other("injected"));
        }
        Ok(())
    }
}

/// Phase 4-2-R4 (P42-R3-B02): an uninstall that fails or crashes at any
/// step of removing the generations: running it again completes, and
/// only the lock file is left. Once the removals are recorded as begun, no
/// generation is loaded any more.
#[test]
fn r4_an_interrupted_uninstall_completes_when_run_again() {
    for crash in [false, true] {
        for step in REMOVAL_STEPS {
            let (d, cfg) = two_gens("r4-un");
            let dir = cfg.tls_dir.clone();
            let r = std::panic::catch_unwind(move || {
                let mut h = at_first(step, crash);
                clear_store_with(&dir, &mut h)
            });
            match (crash, &r) {
                (true, Err(_)) | (false, Ok(Err(_))) => {}
                _ => panic!("{step:?} crash={crash}: {r:?}"),
            }
            let begun = step != Step::BeforeDropRecord;
            if all(&d).contains(&"current".to_string()) {
                assert_eq!(
                    tls::load_current(&cfg.tls_dir, me(), now()).is_err(),
                    begun,
                    "{step:?}"
                );
            }
            assert!(tls::check_store(&cfg.tls_dir).is_ok(), "{step:?} {crash}");
            clear_store(&cfg.tls_dir).unwrap();
            assert_eq!(all(&d), vec!["lock"], "{step:?} crash={crash}");
        }
    }
}

/// Phase 4-2-R4 (P42-R3-B02): a stage that fails or crashes while it
/// removes an older generation (after its durable switch): the generation
/// in use loads; the next stage, or the uninstall, completes the removal.
#[test]
fn r4_an_interrupted_prune_completes_later() {
    for crash in [false, true] {
        for step in PRUNE_STEPS {
            for then_uninstall in [false, true] {
                let (d, cfg) = two_gens("r4-prune");
                let (c, k) = cert(&[NAME], None);
                put_source(&d, &c, &k, 0o600);
                let cfg2 = cfg.clone();
                let r = std::panic::catch_unwind(move || {
                    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
                    let mut h = at_first(step, crash);
                    tls::stage(&cfg2, now(), me(), &mut h)
                });
                if !crash {
                    // the switch succeeded; the failed removal is counted
                    let Ok(Ok(StageOutcome::Switched { prune_failed, .. })) = &r else {
                        panic!("{step:?}: {r:?}")
                    };
                    assert_eq!(*prune_failed, 1, "{step:?}");
                }
                let what = format!("{step:?} crash={crash} uninstall={then_uninstall}");
                assert_eq!(current_gen(&d), "g000003", "{what}");
                assert!(
                    tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
                    "{what}"
                );
                assert!(tls::check_store(&cfg.tls_dir).is_ok(), "{what}");
                if then_uninstall {
                    clear_store(&cfg.tls_dir).unwrap();
                    assert_eq!(all(&d), vec!["lock"], "{what}");
                } else {
                    let (c, k) = cert(&[NAME], None);
                    put_source(&d, &c, &k, 0o600);
                    let StageOutcome::Switched {
                        generation,
                        prune_failed,
                        ..
                    } = stage(&cfg).unwrap()
                    else {
                        panic!("{what}")
                    };
                    assert_eq!(
                        (generation.as_str(), prune_failed),
                        ("g000004", 0),
                        "{what}"
                    );
                    assert_eq!(
                        all(&d),
                        vec!["current", "g000003", "g000004", "lock"],
                        "{what}"
                    );
                }
            }
        }
    }
}

/// Phase 4-2-R4 (P42-R3-B02): a generation partly removed by a crash
/// that somebody else changed since (a key re-created, an extra file, the
/// certificate replaced with the same contents, the directory replaced),
/// and a kept (not `drop`) generation with a file missing: kept, the
/// uninstall refuses with nothing removed.
#[test]
fn r4_a_partly_removed_generation_changed_by_somebody_else_is_kept() {
    type Put = fn(&str);
    let cases: Vec<(&str, Put)> = vec![
        ("a key re-created", |g| {
            write(&format!("{g}/key.pem"), b"not the store's", 0o600)
        }),
        ("an extra file", |g| {
            write(&format!("{g}/notes.txt"), b"x", 0o600)
        }),
        ("the certificate replaced (same contents)", |g| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let p = format!("{g}/cert.pem");
            let b = std::fs::read(&p).unwrap();
            std::fs::remove_file(&p).unwrap();
            write(&p, &b, 0o600);
        }),
        ("the directory replaced (same contents)", |g| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            let b = std::fs::read(format!("{g}/cert.pem")).unwrap();
            std::fs::remove_dir_all(g).unwrap();
            mkdir(g, 0o700);
            write(&format!("{g}/cert.pem"), &b, 0o600);
        }),
    ];
    for (what, put) in cases {
        let (d, cfg) = two_gens("r4-partial");
        let dir = cfg.tls_dir.clone();
        let r = std::panic::catch_unwind(move || {
            let mut h = at_first(Step::AfterKeyUnlink, true);
            clear_store_with(&dir, &mut h)
        });
        assert!(r.is_err());
        // the first generation recorded (the one in use) lost its key
        let g = format!("{d}/tls/g000002");
        assert!(!std::path::Path::new(&format!("{g}/key.pem")).exists());
        put(&g);
        let before = all(&d);
        let inner: Vec<String> = std::fs::read_dir(&g)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(tls::check_store(&cfg.tls_dir).is_err(), "{what}");
        assert!(clear_store(&cfg.tls_dir).is_err(), "{what}");
        assert_eq!(all(&d), before, "{what}");
        let after: Vec<String> = std::fs::read_dir(&g)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(after, inner, "{what}");
    }
    // a kept generation may not be partly there
    let (d, cfg) = two_gens("r4-partial-kept");
    std::fs::remove_file(format!("{d}/tls/g000001/key.pem")).unwrap();
    let before = all(&d);
    assert!(tls::check_store(&cfg.tls_dir).is_err());
    assert!(clear_store(&cfg.tls_dir).is_err());
    assert_eq!(all(&d), before);
}

const KILL_ENV: &str = "NWTEST_R4_KILL";

fn step_named(n: &str) -> Step {
    let steps = [
        Step::BeforeWrite,
        Step::BeforeFileSync,
        Step::BeforeCurrentWrite,
        Step::BeforeSwitch,
        Step::BeforeDirSync,
        Step::AfterCommit,
        Step::BeforePrune,
    ];
    steps
        .into_iter()
        .chain(REMOVAL_STEPS)
        .chain(RESOLVE_STEPS)
        .find(|s| format!("{s:?}") == n)
        .unwrap()
}

/// The child of [`r4_sigkill_at_each_step_is_recovered`]: runs one
/// operation on the store named by [`KILL_ENV`] and is killed with SIGKILL
/// at the step it names. Does nothing in a normal run.
#[test]
fn r4_kill_child() {
    let Ok(spec) = std::env::var(KILL_ENV) else {
        return;
    };
    let v: Vec<&str> = spec.splitn(3, '|').collect();
    let (op, step, d) = (v[0], step_named(v[1]), v[2].to_string());
    let mut kill = |s: Step| {
        if s == step {
            let _ = rustix::process::kill_process(
                rustix::process::getpid(),
                rustix::process::Signal::KILL,
            );
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        Ok(())
    };
    let cfg = files_cfg(&d);
    if op == "clear" {
        let _ = clear_store_with(&cfg.tls_dir, &mut kill);
    } else {
        let _ = tls::stage(&cfg, now(), me(), &mut kill);
    }
    panic!("not killed at {step:?}");
}

/// Run [`r4_kill_child`] on the store of `d`; it must die of SIGKILL.
fn killed_at(op: &str, step: Step, d: &str) {
    use std::os::unix::process::ExitStatusExt;
    let _g = FORK_GUARD.write().unwrap_or_else(|e| e.into_inner());
    let st = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "r4_kill_child",
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(KILL_ENV, format!("{op}|{step:?}|{d}"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert_eq!(st.signal(), Some(9), "{op} {step:?}: {st:?}");
}

/// Phase 4-2-R4 (P42-R3-B01/B02): a real process crash (SIGKILL, not a
/// power loss) at each step of the uninstall's removal and of a stage, on
/// the file system the tests run on: the record left accounts for what is
/// left, and running it again completes, except for a stage killed before
/// its new record was complete, whose generation no record names (kept;
/// the uninstall names it and refuses until it is moved away).
#[test]
fn r4_sigkill_at_each_step_is_recovered() {
    for step in REMOVAL_STEPS {
        let (d, cfg) = two_gens("r4-kill-un");
        killed_at("clear", step, &d);
        assert!(tls::check_store(&cfg.tls_dir).is_ok(), "{step:?}");
        clear_store(&cfg.tls_dir).unwrap();
        assert_eq!(all(&d), vec!["lock"], "{step:?}");
    }
    for step in [
        Step::BeforeCurrentWrite,
        Step::BeforeSwitch,
        Step::AfterCommit,
        Step::BeforePrune,
        Step::AfterKeyUnlink,
        Step::AfterGenRmdir,
        Step::BeforeCleanRecord,
    ] {
        let (d, cfg) = two_gens("r4-kill-stage");
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        killed_at("stage", step, &d);
        assert!(
            tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
            "{step:?}"
        );
        if step == Step::BeforeCurrentWrite {
            // no record names g000003: kept, named by the refusal
            assert_eq!(current_gen(&d), "g000002");
            let e = tls::check_store(&cfg.tls_dir).unwrap_err();
            assert!(e.contains("g000003"), "{e}");
            assert!(clear_store(&cfg.tls_dir).is_err());
            assert!(all(&d).contains(&"g000003".to_string()));
            // the administrator moves it away: the rest completes
            std::fs::rename(format!("{d}/tls/g000003"), format!("{d}/moved")).unwrap();
        }
        assert!(tls::check_store(&cfg.tls_dir).is_ok(), "{step:?}");
        clear_store(&cfg.tls_dir).unwrap();
        assert_eq!(all(&d), vec!["lock"], "{step:?}");
    }
}

/// Phase 4-2-R5 (P42-R4-B01): the steps of resolving what a crashed stage
/// left (its complete temporary record and its new generation).
const RESOLVE_STEPS: [Step; 9] = [
    Step::BeforeTempIntent,
    Step::AfterTempIntent,
    Step::AfterTempUnlink,
    Step::AfterKeyUnlink,
    Step::AfterCertUnlink,
    Step::AfterGenDirSync,
    Step::AfterGenRmdir,
    Step::BeforeIntentClean,
    Step::AfterIntentClean,
];

/// Two generations (g000002 in use), then a stage that crashed with its
/// new record complete: `.current-g000003.tmp` and g000003 are left.
fn crashed_stage(name: &str) -> (String, Config) {
    let (d, cfg) = two_gens(name);
    let (c, k) = cert(&[NAME], None);
    put_source(&d, &c, &k, 0o600);
    let cfg2 = cfg.clone();
    let crashed = std::panic::catch_unwind(move || {
        let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
        let _ = tls::stage(&cfg2, now(), me(), &mut |s| {
            if s == Step::BeforeSwitch {
                panic!("crash")
            }
            Ok(())
        });
    });
    assert!(crashed.is_err());
    let a = all(&d);
    assert!(a.contains(&".current-g000003.tmp".to_string()) && a.contains(&"g000003".to_string()));
    (d, cfg)
}

/// The generation in use is the same and loads.
fn in_use_kept(d: &str, cfg: &Config, what: &str) {
    assert_eq!(current_gen(d), "g000002", "{what}");
    assert!(
        tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
        "{what}"
    );
}

/// Phase 4-2-R5 (P42-R4-B01): resolving a crashed stage fails or crashes
/// at each of its steps, from the uninstall and from the next stage: the
/// generation in use is kept, what is left is accounted for, and running
/// it again completes (the removal, once begun, is recorded as `drop`, so
/// a partly removed generation is completed, not refused).
#[test]
fn r5_an_interrupted_resolution_completes_when_run_again() {
    for via_stage in [false, true] {
        for crash in [false, true] {
            for step in RESOLVE_STEPS {
                let what = format!("{step:?} crash={crash} stage={via_stage}");
                let (d, cfg) = crashed_stage("r5-res");
                let cfg2 = cfg.clone();
                let r = std::panic::catch_unwind(move || {
                    let _g = FORK_GUARD.read().unwrap_or_else(|e| e.into_inner());
                    let mut h = at_first(step, crash);
                    if via_stage {
                        tls::stage(&cfg2, now(), me(), &mut h)
                            .map(|_| ())
                            .map_err(|e| e.code())
                    } else {
                        tls::clear_store_with(&cfg2.tls_dir, &mut h)
                    }
                });
                if crash {
                    assert!(r.is_err(), "{what}: {r:?}");
                } else if !via_stage {
                    assert!(matches!(r, Ok(Err(_))), "{what}: {r:?}");
                }
                if via_stage && !crash {
                    // the stage goes on after a failed resolution: a new
                    // generation is in use, the one in use before is kept
                    assert!(
                        tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
                        "{what}"
                    );
                    assert!(all(&d).contains(&"g000002".to_string()), "{what}");
                } else if all(&d).contains(&"current".to_string()) {
                    in_use_kept(&d, &cfg, &what);
                }
                assert!(
                    tls::check_store(&cfg.tls_dir).is_ok(),
                    "{what}: {:?}",
                    all(&d)
                );
                clear_store(&cfg.tls_dir).unwrap();
                assert_eq!(all(&d), vec!["lock"], "{what}");
            }
        }
    }
}

/// Phase 4-2-R5 (P42-R4-B01): a real crash (SIGKILL) at each step of the
/// resolution, and a second SIGKILL while the recovery runs: running it
/// again completes; until then the generation in use loads.
#[test]
fn r5_sigkill_during_the_resolution_and_its_recovery() {
    for step in RESOLVE_STEPS {
        let (d, cfg) = crashed_stage("r5-kill");
        killed_at("clear", step, &d);
        in_use_kept(&d, &cfg, &format!("{step:?}"));
        assert!(
            tls::check_store(&cfg.tls_dir).is_ok(),
            "{step:?}: {:?}",
            all(&d)
        );
        clear_store(&cfg.tls_dir).unwrap();
        assert_eq!(all(&d), vec!["lock"], "{step:?}");
    }
    for (first, second) in [
        (Step::AfterKeyUnlink, Step::AfterGenDirSync),
        (Step::AfterTempIntent, Step::AfterCertUnlink),
        (Step::AfterTempUnlink, Step::AfterGenRmdir),
    ] {
        let what = format!("{first:?} then {second:?}");
        let (d, cfg) = crashed_stage("r5-kill2");
        killed_at("clear", first, &d);
        killed_at("stage", second, &d);
        in_use_kept(&d, &cfg, &what);
        assert!(
            tls::check_store(&cfg.tls_dir).is_ok(),
            "{what}: {:?}",
            all(&d)
        );
        clear_store(&cfg.tls_dir).unwrap();
        assert_eq!(all(&d), vec!["lock"], "{what}");
    }
}

/// Phase 4-2-R5 (P42-R4-B01): somebody else changes the crashed stage's
/// generation, before its removal began (it must be complete) or while it
/// is partly removed (what is left must be as recorded): it is kept, the
/// uninstall names it and refuses, nothing is removed, the generation in
/// use is kept; once the administrator moves it away the rest completes.
#[test]
fn r5_a_resolution_with_a_changed_generation_is_kept() {
    type Change = fn(&str);
    let cases: [(&str, Step, Change); 4] = [
        (
            "a file added to the partly removed generation",
            Step::AfterKeyUnlink,
            |g| std::fs::write(format!("{g}/notes.txt"), b"admin").unwrap(),
        ),
        (
            "its certificate replaced (same content)",
            Step::AfterKeyUnlink,
            |g| {
                let c = std::fs::read(format!("{g}/cert.pem")).unwrap();
                std::fs::remove_file(format!("{g}/cert.pem")).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(20));
                std::fs::write(format!("{g}/cert.pem"), c).unwrap();
            },
        ),
        (
            "a key put back into the partly removed generation",
            Step::AfterKeyUnlink,
            |g| std::fs::write(format!("{g}/key.pem"), b"-----not a key-----").unwrap(),
        ),
        (
            "its key replaced before the removal began",
            Step::BeforeTempIntent,
            |g| {
                let k = std::fs::read(format!("{g}/key.pem")).unwrap();
                std::fs::remove_file(format!("{g}/key.pem")).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(20));
                std::fs::write(format!("{g}/key.pem"), k).unwrap();
            },
        ),
    ];
    for (what, step, change) in cases {
        let (d, cfg) = crashed_stage("r5-third");
        let mut h = at_first(step, false);
        assert!(clear_store_with(&cfg.tls_dir, &mut h).is_err(), "{what}");
        let g = format!("{d}/tls/g000003");
        change(&g);
        let before = all(&d);
        let e = tls::check_store(&cfg.tls_dir).unwrap_err();
        assert!(e.contains("g000003"), "{what}: {e}");
        assert!(clear_store(&cfg.tls_dir).is_err(), "{what}");
        assert_eq!(all(&d), before, "{what}: something was removed");
        assert!(std::path::Path::new(&g).exists(), "{what}");
        in_use_kept(&d, &cfg, what);
        // a stage leaves it in place too
        let (c, k) = cert(&[NAME], None);
        put_source(&d, &c, &k, 0o600);
        let _ = stage(&cfg);
        assert!(
            std::path::Path::new(&g).exists(),
            "{what}: removed by a stage"
        );
        assert!(
            tls::load_current(&cfg.tls_dir, me(), now()).is_ok(),
            "{what}"
        );
        std::fs::rename(&g, format!("{d}/moved")).unwrap();
        assert!(
            tls::check_store(&cfg.tls_dir).is_ok(),
            "{what}: {:?}",
            all(&d)
        );
        clear_store(&cfg.tls_dir).unwrap();
        assert_eq!(all(&d), vec!["lock"], "{what}");
    }
}
