//! Phase 4-2 (found on the real OS, D1): the ledger directory is created
//! 0755 whatever the umask, so the dedicated service users can traverse
//! it to the TLS store and the view directory below it; the ledger files
//! themselves stay 0600.
//!
//! The only test in this binary: the umask is process-wide, so no other
//! test may create files while it is narrowed.

use nagiwrap::ledger::Store;
use std::os::unix::fs::PermissionsExt;

#[test]
fn a_new_ledger_directory_is_0755_under_a_restrictive_umask() {
    let base = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nagiwrap-ledgerdir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = base.join("ledger");
    let old = rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let r = Store::open_or_create(dir.to_str().unwrap(), false);
    rustix::process::umask(old);
    let store = r.unwrap();
    drop(store);
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755, "{mode:o}");
    // an existing directory is opened as it is (never changed)
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    drop(Store::open_or_create(dir.to_str().unwrap(), false).unwrap());
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o700, "{mode:o}");
    let _ = std::fs::remove_dir_all(&base);
}
