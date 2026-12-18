//! Phase 2-3 (Phase 2-2-R1 audit A01 / A03): the full selection never
//! records an incomplete listing as complete, a damaged manifest is never
//! treated as empty, and a manifest whose save cannot be confirmed
//! durable keeps every file of the previous manifest. Local fixtures
//! only; all CVE ids are synthetic (CVE-2099-*).

use nagiwrap_dbgen::raw;
use serde_json::json;
use std::cell::Cell;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

const T0: i64 = 4_070_908_800; // 2099-01-01T00:00:00Z

fn tmp(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nagiwrap-dbgen-p23-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        name
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    d
}

fn vex(cve: &str, pkg: &str, evr: &str) -> String {
    let id = format!("red_hat_enterprise_linux_9:{}-0:{}.x86_64", pkg, evr);
    json!({
        "document": {"title": "synthetic"},
        "product_tree": {"branches": [{"product": {
            "product_id": "red_hat_enterprise_linux_9",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9::appstream"}}}]},
        "vulnerabilities": [{"cve": cve, "product_status": {"fixed": [id]}}]
    })
    .to_string()
}

/// An archive with documents 2099/cve-2099-000N.json (N = 1..=n).
fn archive(d: &Path, n: u32) -> PathBuf {
    let a = d.join("archive");
    fs::create_dir_all(a.join("2099")).unwrap();
    for i in 1..=n {
        fs::write(
            a.join(format!("2099/cve-2099-{:04}.json", i)),
            vex(&format!("CVE-2099-{:04}", i), "httpd", "2.4.62-1.el9"),
        )
        .unwrap();
    }
    a
}

/// What `select-vex` does: select, then save over the current manifest.
fn select_and_save(
    a: &Path,
    rawd: &Path,
    list: &dyn Fn(&Path) -> Result<Vec<PathBuf>, String>,
) -> Result<raw::SourceRaw, String> {
    let s = raw::select_vex_with(a, rawd, T0, list)?;
    let mut all = raw::read_manifest_or_new(rawd)?;
    all.retain(|x| x.name != s.name);
    all.push(s.clone());
    raw::commit_manifest(rawd, &all).map_err(|e| e.to_string())?;
    Ok(s)
}

#[test]
fn a01_a_listing_failure_fails_the_selection_and_keeps_the_manifest() {
    let d = tmp("list");
    let a = archive(&d, 3);
    let rawd = d.join("raw");
    let good = select_and_save(&a, &rawd, &raw::list_dir).unwrap();
    assert_eq!(good.status, "ok");
    assert_eq!(good.files.len(), 3);
    let manifest = fs::read(rawd.join(raw::MANIFEST)).unwrap();
    // the year directory cannot be listed completely (an entry error in
    // the middle of the listing): no selection, nothing saved
    let year = a.join("2099");
    let broken = |p: &Path| -> Result<Vec<PathBuf>, String> {
        if p == year {
            Err(format!("{}: listing failed: Other", p.display()))
        } else {
            raw::list_dir(p)
        }
    };
    let e = select_and_save(&a, &rawd, &broken).unwrap_err();
    assert!(e.contains("listing failed"), "{}", e);
    assert_eq!(fs::read(rawd.join(raw::MANIFEST)).unwrap(), manifest);
    // the archive root cannot be listed either
    let root_broken = |p: &Path| -> Result<Vec<PathBuf>, String> {
        if p == a {
            Err("archive: listing failed: Other".into())
        } else {
            raw::list_dir(p)
        }
    };
    assert!(select_and_save(&a, &rawd, &root_broken).is_err());
    assert_eq!(fs::read(rawd.join(raw::MANIFEST)).unwrap(), manifest);
    // a rerun once the listing works gives the complete selection again
    let again = select_and_save(&a, &rawd, &raw::list_dir).unwrap();
    assert_eq!(again.status, "ok");
    assert_eq!(again.files, good.files);
}

#[test]
fn a01_a_name_that_is_not_utf8_is_an_error_not_a_skip() {
    let d = tmp("utf8");
    let a = archive(&d, 1);
    let rawd = d.join("raw");
    let year = a.join("2099");
    let odd = |p: &Path| -> Result<Vec<PathBuf>, String> {
        let mut v = raw::list_dir(p)?;
        if p == year {
            v.push(year.join(std::ffi::OsStr::from_bytes(b"cve-2099-\xff.json")));
        }
        Ok(v)
    };
    let e = raw::select_vex_with(&a, &rawd, T0, &odd).unwrap_err();
    assert!(e.contains("not UTF-8"), "{}", e);
    // in the archive root too (a year directory with an odd name)
    let odd_root = |p: &Path| -> Result<Vec<PathBuf>, String> {
        let mut v = raw::list_dir(p)?;
        if p == a {
            v.push(a.join(std::ffi::OsStr::from_bytes(b"20\xff9")));
        }
        Ok(v)
    };
    assert!(raw::select_vex_with(&a, &rawd, T0, &odd_root).is_err());
}

#[test]
fn a01_an_unreadable_year_directory_fails_the_real_listing() {
    let d = tmp("perm");
    let a = archive(&d, 2);
    let rawd = d.join("raw");
    let year = a.join("2099");
    fs::set_permissions(&year, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read_dir(&year).is_ok(); // root reads it anyway
    let r = raw::select_vex(&a, &rawd, T0);
    fs::set_permissions(&year, fs::Permissions::from_mode(0o755)).unwrap();
    if !readable {
        assert!(r.is_err(), "{:?}", r.map(|s| s.status));
    }
    assert_eq!(raw::select_vex(&a, &rawd, T0).unwrap().files.len(), 2);
}

#[test]
fn a01_a_damaged_manifest_is_not_treated_as_empty() {
    let d = tmp("damaged");
    let rawd = d.join("raw");
    fs::create_dir_all(&rawd).unwrap();
    // no manifest yet: a new raw directory
    assert!(raw::read_manifest_or_new(&rawd).unwrap().is_empty());
    fs::write(rawd.join(raw::MANIFEST), "{\"format\":").unwrap();
    assert!(raw::read_manifest_or_new(&rawd).is_err());
    let a = archive(&d, 1);
    let e = select_and_save(&a, &rawd, &raw::list_dir).unwrap_err();
    assert!(!e.is_empty());
    // the damaged manifest is left for the operator, not overwritten
    assert_eq!(
        fs::read_to_string(rawd.join(raw::MANIFEST)).unwrap(),
        "{\"format\":"
    );
}

#[test]
fn a03_a_failed_directory_sync_keeps_every_file_and_says_so() {
    let d = tmp("sync");
    let a = archive(&d, 2);
    let rawd = d.join("raw");
    let s0 = select_and_save(&a, &rawd, &raw::list_dir).unwrap();
    assert_eq!(s0.files.len(), 2);
    // a new manifest that no longer lists document 2
    let mut s1 = s0.clone();
    let dropped = s1.files.pop().unwrap();
    let calls = Cell::new(0);
    let failing = |_: &Path| -> std::io::Result<()> {
        calls.set(calls.get() + 1);
        Err(std::io::Error::other("injected"))
    };
    let e = raw::commit_manifest_with(&rawd, std::slice::from_ref(&s1), &failing).unwrap_err();
    assert_eq!(calls.get(), 1);
    assert!(matches!(e, raw::ManifestError::NotDurable(_)), "{:?}", e);
    assert!(e.to_string().contains("no file was removed"), "{}", e);
    // the rename happened (the new manifest is in place) ...
    assert_eq!(raw::read_manifest(&rawd).unwrap(), vec![s1.clone()]);
    // ... but the file only the previous manifest lists is kept
    assert!(rawd.join(&dropped.path).exists());
    // a rerun with a working sync confirms the save and only then prunes
    assert_eq!(
        raw::commit_manifest(&rawd, std::slice::from_ref(&s1)).unwrap(),
        1
    );
    assert!(!rawd.join(&dropped.path).exists());
}

#[test]
fn a03_a_failure_before_the_rename_leaves_the_previous_manifest() {
    let d = tmp("before");
    let a = archive(&d, 1);
    let rawd = d.join("raw");
    let s0 = select_and_save(&a, &rawd, &raw::list_dir).unwrap();
    let before = fs::read(rawd.join(raw::MANIFEST)).unwrap();
    let blocker = rawd.join(format!("{}.tmp", raw::MANIFEST));
    fs::create_dir(&blocker).unwrap();
    let never = |_: &Path| -> std::io::Result<()> { panic!("no sync before a rename") };
    let e = raw::commit_manifest_with(&rawd, &[], &never).unwrap_err();
    assert!(matches!(e, raw::ManifestError::NotWritten(_)), "{:?}", e);
    assert_eq!(fs::read(rawd.join(raw::MANIFEST)).unwrap(), before);
    assert!(rawd.join(&s0.files[0].path).exists());
    fs::remove_dir(&blocker).unwrap();
}

#[test]
fn a03_a_leftover_temporary_file_or_symlink_is_replaced_not_followed() {
    let d = tmp("leftover");
    let rawd = d.join("raw");
    fs::create_dir_all(&rawd).unwrap();
    let tmpf = rawd.join(format!("{}.tmp", raw::MANIFEST));
    // a leftover from an interrupted run
    fs::write(&tmpf, "partial").unwrap();
    raw::write_manifest(&rawd, &[]).unwrap();
    assert!(!tmpf.exists());
    // a symlink at the temporary name is removed, its target untouched
    let target = d.join("outside.txt");
    fs::write(&target, "keep").unwrap();
    std::os::unix::fs::symlink(&target, &tmpf).unwrap();
    raw::write_manifest(&rawd, &[]).unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    assert!(fs::symlink_metadata(&tmpf).is_err());
    assert!(raw::read_manifest(&rawd).unwrap().is_empty());
}
