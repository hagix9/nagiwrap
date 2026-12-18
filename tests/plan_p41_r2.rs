//! Phase 4-1-R2: plan, status and guide share one state derivation and
//! one start table; an asset scan that cannot be completed is never
//! "not installed" (R1-NB03). Fixture hosts only; nothing touches a real
//! host, and no command creates a ledger or a lock file.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::Unavail;

fn json(h: &FixtureHost, args: &[&str]) -> (i32, serde_json::Value) {
    let o = run_with(h, &TrustAnchors::embedded(), args);
    let v = serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("JSON: {e}\n{}", o.stdout));
    (o.code, v)
}

fn check<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("check {id} missing"))
}

#[test]
fn clean_host_shows_the_start_table_and_unimplemented_operations() {
    let h = FixtureHost::rocky9();
    let (code, s) = json(&h, &["status", "--json"]);
    assert_eq!(code, 0);
    assert_eq!(s["install_state"], "not_installed");
    assert_eq!(s["unrecorded_assets"], "absent");
    assert_eq!(s["operations"]["apply"], "begin");
    assert_eq!(s["operations"]["rollback"], "no_op");
    assert_eq!(s["operations"]["uninstall"], "no_op");
    assert_eq!(s["formal_operations"], "available");
    let (_, p) = json(&h, &["plan", "--json"]);
    assert_eq!(p["install_state"], s["install_state"]);
    let ops = check(&p, "next-operations");
    assert_eq!(ops["status"], "info");
    assert!(ops["detail_en"]
        .as_str()
        .unwrap()
        .contains("apply=begin rollback=no_op uninstall=no_op"));
    let t = run_with(&h, &TrustAnchors::embedded(), &["status"]);
    assert!(t.stdout.contains("開始判定: apply=begin"), "{}", t.stdout);
    assert!(
        t.stdout.contains("nagiwrap apply を明示的に"),
        "{}",
        t.stdout
    );
    assert!(!t.stdout.contains("まだ実装されていません"), "{}", t.stdout);
    let e = run_with(&h, &TrustAnchors::embedded(), &["status", "--lang", "en"]);
    assert!(
        e.stdout.contains("Start decisions: apply=begin"),
        "{}",
        e.stdout
    );
}

#[test]
fn an_unconfirmable_asset_scan_is_unknown_everywhere() {
    for setup in [
        |h: &mut FixtureHost| {
            h.set("/etc/systemd/system/nagiwrap-web.socket", Node::Denied);
        },
        // (the TLS store lies below the ledger directory, whose
        // presence alone makes the ledger state unknown; its own scan
        // is covered in ledger_p41_r2.rs)
        |h: &mut FixtureHost| {
            h.set(
                "/etc/systemd/system/nagiwrap-view@.service",
                Node::Err(Unavail::Untrusted),
            );
        },
    ] {
        let mut h = FixtureHost::rocky9();
        setup(&mut h);
        let (code, s) = json(&h, &["status", "--json"]);
        assert_eq!(code, 3, "{s}");
        assert_eq!(s["install_state"], "unknown");
        assert_eq!(s["unrecorded_assets"], "unknown");
        // nothing may start from an unconfirmed state
        assert_eq!(s["operations"]["apply"], "refuse");
        assert_eq!(s["operations"]["rollback"], "refuse");
        let (_, p) = json(&h, &["plan", "--json"]);
        assert_eq!(p["install_state"], "unknown");
        assert_eq!(check(&p, "existing-installation")["status"], "unknown");
        assert_ne!(p["decision"], "ready");
        let t = run_with(&h, &TrustAnchors::embedded(), &["status"]);
        assert!(t.stdout.contains("資産なしとは扱いません"), "{}", t.stdout);
        let g = run_with(&h, &TrustAnchors::embedded(), &["guide"]);
        assert_eq!(g.code, 0);
        assert!(g.stdout.contains("確認できませんでした"), "{}", g.stdout);
    }
}

#[test]
fn orphaned_assets_require_a_recovery_decision() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/systemd/system/nagiwrap-cmd.socket", "[Socket]\n");
    let (code, s) = json(&h, &["status", "--json"]);
    assert_eq!(code, 2);
    assert_eq!(s["install_state"], "orphaned_assets");
    for op in ["apply", "rollback", "uninstall"] {
        assert_eq!(s["operations"][op], "recovery_required");
    }
    let t = run_with(&h, &TrustAnchors::embedded(), &["status"]);
    // never asks for manual ledger/lock edits or a recovery command
    assert!(t.stdout.contains("手動で作成・編集しないでください"));
    assert!(!t.stdout.contains("rm "));
    // Phase 4-2-R5 (R4-NB03): what exists is named, and what to check
    assert!(
        t.stdout
            .contains("  - /etc/systemd/system/nagiwrap-cmd.socket: exists without a ledger"),
        "{}",
        t.stdout
    );
    assert!(t.stdout.contains("第三者の物かを確認し"), "{}", t.stdout);
    assert!(s["reasons"].as_array().unwrap().iter().any(|r| r
        .as_str()
        .unwrap()
        .starts_with("/etc/systemd/system/nagiwrap-cmd.socket")));
}

/// Phase 4-2-R5 (R4-NB03): a runtime directory present before a fresh
/// apply is named by status (the apply refuses: orphaned assets).
#[test]
fn an_orphaned_runtime_directory_is_named() {
    let mut h = FixtureHost::rocky9();
    h.dir("/run/nagiwrap-web", 0o755, 0, 0);
    let (_, s) = json(&h, &["status", "--json"]);
    assert_eq!(s["install_state"], "orphaned_assets");
    let t = run_with(&h, &TrustAnchors::embedded(), &["status"]);
    assert!(
        t.stdout
            .contains("  - /run/nagiwrap-web: exists without a ledger"),
        "{}",
        t.stdout
    );
}
