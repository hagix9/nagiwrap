//! Phase 5-1B: embedded snapshot, two-axis judgments and freshness.
//! Fixture hosts only; no network, DB store, production key or VM.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::facts;
use nagiwrap::report;
use nagiwrap::snapshot::{
    self, evaluate_mitigation, MitigationState, ProtectionState, SnapshotState,
};
use nagiwrap::vuln;
use serde_json::Value;

const SNAP_NOW: &str = "2026-12-17T00:00:00Z";

fn host_at(now: &str) -> FixtureHost {
    let mut h = FixtureHost::rocky9();
    h.now = nagiwrap::parse::parse_utc(now).unwrap();
    h
}

fn snap_finding<'a>(v: &'a Value, id: &str, target: &str) -> Option<&'a Value> {
    v["findings"]
        .as_array()?
        .iter()
        .find(|f| f["kind"] == "snapshot" && f["id"] == id && f["target"] == target)
}

fn protected_facets() -> Vec<(&'static str, &'static str)> {
    vec![
        ("apache", "blocked"),
        ("publication", "listening"),
        ("sign_in", "available"),
        ("cgi", "available"),
        ("commands", "available"),
    ]
}

#[test]
fn embedded_snapshot_is_valid_and_has_required_metadata() {
    let s = snapshot::parse(snapshot::EMBEDDED_JSON).expect("embedded snapshot parses");
    assert_eq!(s.sha256.len(), 64);
    assert_eq!(s.stale_after_days, 90);
    assert!(!s.scope.complete);
    assert!(s.scope.description.contains("Nagios"));
    assert!(s.scope.components.iter().any(|x| x == "nagiwrap"));
    assert!(s
        .scope
        .components
        .iter()
        .any(|x| x == "nagiwrap-runtime-dependencies"));
    assert!(s.vulnerabilities.len() >= 10);
    assert!(s.vulnerabilities.contains_key("CVE-2026-48548"));
    assert!(s.vulnerabilities.contains_key("CVE-2026-109619"));
    assert!(s.doc.records.len() >= 50);
    assert!(s.sources.iter().any(|x| x.name == "nagiwrap-curated"));
    assert!(s.sources.iter().any(|x| x.name == "cisa-kev"));
    assert!(s.self_check.runtime_dependency_count >= 50);
    assert_eq!(
        s.self_check.runtime_dependency_count as usize,
        s.self_check.runtime_dependencies.len()
    );
    assert_eq!(s.self_check.dependency_lockfile_sha256.len(), 64);
    assert!(s.self_check.known_advisories.is_empty());
    assert!(s
        .vulnerabilities
        .values()
        .all(|v| !v.countermeasures.is_empty()));

    let now = nagiwrap::parse::parse_utc(SNAP_NOW).unwrap();
    let db = snapshot::embedded(now);
    assert_eq!(db.origin, vuln::DbOrigin::EmbeddedSnapshot);
    assert_eq!(db.snapshot_state, Some(SnapshotState::Fresh));
    assert_eq!(db.state, vuln::DbState::Valid);
    assert!(db.doc.is_some());
    // Freshness boundaries.
    let stale = snapshot::embedded(s.baseline_at + s.stale_after_days as i64 * 86_400 + 1);
    assert_eq!(stale.snapshot_state, Some(SnapshotState::Stale));
    assert_eq!(stale.state, vuln::DbState::Valid);
    let early = snapshot::embedded(s.baseline_at - 7200);
    assert_eq!(early.state, vuln::DbState::TimeAnomaly);
    assert_eq!(early.snapshot_state, Some(SnapshotState::TimeAnomaly));
}

#[test]
fn damaged_or_invalid_snapshot_is_unavailable_and_never_safe() {
    let now = nagiwrap::parse::parse_utc(SNAP_NOW).unwrap();
    for bad in [
        "{".to_string(),
        snapshot::EMBEDDED_JSON.replacen("\"schema_version\": 1", "\"schema_version\": 99", 1),
        snapshot::EMBEDDED_JSON.replacen("\"complete\": false", "\"complete\": true", 1),
        snapshot::EMBEDDED_JSON.replacen("\"records\": [", "\"records\": [] , \"x\": [", 1),
    ] {
        assert!(snapshot::parse(&bad).is_err());
        let db = snapshot::load_text(&bad, now);
        assert_eq!(db.origin, vuln::DbOrigin::EmbeddedSnapshot);
        assert_eq!(db.state, vuln::DbState::Unverifiable);
        assert_eq!(db.reason_code, Some("snapshot_unavailable"));
        assert_eq!(db.snapshot_state, Some(SnapshotState::Unavailable));
        assert!(db.doc.is_none());
        // Report on a real fixture with this broken input: no safe result.
        let h = host_at(SNAP_NOW);
        let f = facts::collect(&h);
        let names = facts::Names::load(&h);
        let a = vuln::judge(&f.vuln_input(), &db);
        let v = report::scan_with_protection(
            &f,
            &names,
            &db,
            &a,
            false,
            &ProtectionState::unavailable(),
        );
        assert_eq!(v["snapshot"]["available"], false);
        assert_eq!(v["summary"]["exit_code"], 2);
        assert!(v["findings"].as_array().unwrap().iter().any(|x| {
            x["id"] == "NW-SNAPSHOT-UNAVAILABLE" && x["current"]["judgment"] == "unverified"
        }));
        assert!(v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| { x["kind"] != "snapshot" || x["current"]["judgment"] == "unverified" }));
    }
}

#[test]
fn scan_uses_embedded_snapshot_without_db_key_or_network() {
    let h = host_at(SNAP_NOW);
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(v["db"]["origin"], "embedded_snapshot");
    assert_eq!(v["snapshot"]["freshness"], "fresh");
    assert_eq!(v["snapshot"]["baseline_at"], "2026-12-06T12:52:22Z");
    assert_eq!(v["snapshot"]["scope"]["complete"], false);
    assert!(
        v["snapshot"]["self_check"]["runtime_dependency_count"]
            .as_u64()
            .unwrap()
            >= 50
    );
    assert_eq!(code, 1); // affected Nagios/PHP findings take precedence
    let nagios = snap_finding(&v, "CVE-2026-48548", "nagios").expect("Nagios CVE finding");
    assert_eq!(nagios["current"]["judgment"], "affected");
    assert_eq!(nagios["current"]["reason"], "older_than_fixed_version");
    assert_eq!(nagios["mitigation"]["state"], "not_mitigated");
    assert!(nagios["summary"].as_str().unwrap().contains("cmd.cgi"));
    assert!(nagios["references"].as_array().unwrap().len() >= 2);
    // Fixed record proves the EVR/backport path and separation of axes.
    let fixed = snap_finding(&v, "CVE-2024-24795", "httpd").expect("fixed httpd record");
    assert_eq!(fixed["current"]["judgment"], "fixed");
    assert_eq!(fixed["mitigation"]["state"], "not_applicable");
    // Absence of complete coverage is explicitly unverified, never safe.
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["id"] == "NW-SNAPSHOT-NOT-COVERED"
            && f["current"]["judgment"] == "unverified"
            && f["current"]["reason"] == "snapshot_scope_incomplete_for_package"
    }));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["id"] != "NW-DB-VULNERABILITIES"));
    assert!(
        v["vulnerability_summary"]["known_vulnerabilities"]
            .as_u64()
            .unwrap()
            >= 2
    );
    assert_eq!(
        v["vulnerability_summary"]["mitigation"]["not_mitigated"]
            .as_u64()
            .unwrap(),
        v["vulnerability_summary"]["known_vulnerabilities"]
            .as_u64()
            .unwrap()
    );
}

#[test]
fn two_axes_are_separate_and_capture_countermeasure_conditions() {
    let s = snapshot::parse(snapshot::EMBEDDED_JSON).unwrap();
    let protected = ProtectionState::from_current("protected", &protected_facets());
    let unprotected = ProtectionState::from_current("not_installed", &[]);
    let unknown = ProtectionState::unavailable();

    let m = evaluate_mitigation(Some(&s), "CVE-2026-48548", "affected", &protected);
    assert_eq!(m.state, MitigationState::Mitigated);
    assert!(!m.rules.is_empty());
    assert!(m.rules[0].verified_scope.contains("cmd.cgi"));
    // Daemon-side defect is only partially mitigated even when protected.
    let m = evaluate_mitigation(Some(&s), "CVE-2026-48553", "affected", &protected);
    assert_eq!(m.state, MitigationState::PartiallyMitigated);
    assert!(!m.rules[0].residual.is_empty());
    // Public PHP path is mitigated while the package judgment stays affected.
    let m = evaluate_mitigation(Some(&s), "CVE-2026-109619", "affected", &protected);
    assert_eq!(m.state, MitigationState::Mitigated);
    // Unprotected and unknown protection are never "mitigated".
    let m = evaluate_mitigation(Some(&s), "CVE-2026-48548", "affected", &unprotected);
    assert_eq!(m.state, MitigationState::NotMitigated);
    let m = evaluate_mitigation(Some(&s), "CVE-2026-48548", "affected", &unknown);
    assert_eq!(m.state, MitigationState::Unverified);
    // Missing command path makes the cmd.cgi countermeasure only partial.
    let partial = ProtectionState::from_current(
        "protected_cmd_unavailable",
        &[
            ("apache", "blocked"),
            ("publication", "listening"),
            ("sign_in", "available"),
            ("cgi", "available"),
            ("commands", "unavailable"),
        ],
    );
    let m = evaluate_mitigation(Some(&s), "CVE-2026-48548", "affected", &partial);
    assert_eq!(m.state, MitigationState::PartiallyMitigated);
    // Fixed packages need no countermeasure.
    let m = evaluate_mitigation(Some(&s), "CVE-2024-24795", "fixed", &protected);
    assert_eq!(m.state, MitigationState::NotApplicable);

    // Full scan with synthetic protection state keeps package and mitigation
    // axes independent.
    let h = host_at(SNAP_NOW);
    let f = facts::collect(&h);
    let names = facts::Names::load(&h);
    let db = snapshot::embedded(h.now);
    let a = vuln::judge(&f.vuln_input(), &db);
    let v = report::scan_with_protection(&f, &names, &db, &a, false, &protected);
    let ng = snap_finding(&v, "CVE-2026-48548", "nagios").unwrap();
    assert_eq!(ng["current"]["judgment"], "affected");
    assert_eq!(ng["mitigation"]["state"], "mitigated");
    let daemon = snap_finding(&v, "CVE-2026-48553", "nagios").unwrap();
    assert_eq!(daemon["current"]["judgment"], "affected");
    assert_eq!(daemon["mitigation"]["state"], "partially_mitigated");
    let php = snap_finding(&v, "CVE-2026-109619", "php-fpm").unwrap();
    assert_eq!(php["current"]["judgment"], "affected");
    assert_eq!(php["mitigation"]["state"], "mitigated");
    // Protection removed is reflected, not cached from an earlier state.
    let v = report::scan_with_protection(&f, &names, &db, &a, false, &unprotected);
    let ng = snap_finding(&v, "CVE-2026-48548", "nagios").unwrap();
    assert_eq!(ng["current"]["judgment"], "affected");
    assert_eq!(ng["mitigation"]["state"], "not_mitigated");
}

#[test]
fn stale_snapshot_keeps_known_affected_but_is_not_current_safety() {
    let h = host_at("2027-03-10T00:00:00Z"); // beyond 2026-12-06 + 90 days
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(v["snapshot"]["freshness"], "stale");
    let ng = snap_finding(&v, "CVE-2026-48548", "nagios").unwrap();
    assert_eq!(ng["current"]["judgment"], "affected");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| { f["id"] == "NW-SNAPSHOT-STALE" && f["current"]["judgment"] == "unverified" }));
    assert_eq!(code, 1); // risk still takes precedence; stale is visible
    assert_eq!(v["vulnerability_summary"]["freshness"], "stale");
    // A host with no snapshot risk must still not exit 0 when stale.
    let mut empty = FixtureHost::empty();
    empty.now = nagiwrap::parse::parse_utc("2027-03-10T00:00:00Z").unwrap();
    let (code, v) = json(&empty, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(v["snapshot"]["freshness"], "stale");
    assert_ne!(code, 0);
    assert_eq!(v["summary"]["exit_code"], code);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| { f["id"] == "NW-SNAPSHOT-STALE" && f["current"]["judgment"] == "unverified" }));
}

#[test]
fn time_anomaly_is_unverified_and_previous_affected_is_reference_only() {
    let h = host_at("2026-12-01T00:00:00Z"); // before baseline
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(v["snapshot"]["freshness"], "time_anomaly");
    let ng = snap_finding(&v, "CVE-2026-48548", "nagios").unwrap();
    assert_eq!(ng["current"]["judgment"], "unverified");
    assert_eq!(ng["current"]["reason"], "snapshot_time_anomaly");
    assert_eq!(ng["previous"]["judgment"], "affected");
    assert_eq!(
        ng["previous"]["note"],
        "reference_only_not_used_for_exit_code"
    );
    assert_eq!(code, 2);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["id"] == "NW-SNAPSHOT-TIME-ANOMALY" && f["current"]["judgment"] == "unverified"
    }));
}

#[test]
fn out_of_scope_os_and_wrong_distribution_are_never_safe() {
    // Unsupported OS: no snapshot judgments, explicit scope unverified.
    let mut h = host_at(SNAP_NOW);
    h.file("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(code, 2);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["id"] == "NW-SNAPSHOT-SCOPE" && f["current"]["reason"] == "snapshot_os_not_in_scope"
    }));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["kind"] != "snapshot"));

    // RHEL must not inherit Rocky records (U02): every package/record is
    // unverified and the distribution coverage gap is explicit.
    let mut h = host_at(SNAP_NOW);
    h.file("/etc/os-release", "ID=rhel\nVERSION_ID=\"9.6\"\n");
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(code, 2);
    assert!(v["findings"].as_array().unwrap().iter().any(|f| {
        f["id"] == "NW-SNAPSHOT-NOT-COVERED"
            && f["current"]["reason"] == "distribution_not_covered_by_snapshot"
    }));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| { f["kind"] != "snapshot" || f["current"]["judgment"] == "unverified" }));
}

#[test]
fn scan_and_assess_agree_on_snapshot_package_judgments() {
    let h = host_at(SNAP_NOW);
    let d = tmpdir("snap-assess");
    let p = d.join("export.json");
    let o = run_with(
        &h,
        &TrustAnchors::empty(),
        &["scan", "--export", p.to_str().unwrap()],
    );
    assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
    let (_, scan) = json(&h, &TrustAnchors::empty(), &["scan"]);
    let mut online = FixtureHost::empty();
    online.now = h.now;
    let (_, assessed) = json(
        &online,
        &TrustAnchors::empty(),
        &["assess", p.to_str().unwrap()],
    );
    let _ = std::fs::remove_file(&p);
    let snap_scan: Vec<(String, String, String, String)> = scan["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "snapshot")
        .map(|f| {
            (
                f["id"].as_str().unwrap().into(),
                f["target"].as_str().unwrap().into(),
                f["current"]["judgment"].as_str().unwrap().into(),
                f["current"]["reason"].as_str().unwrap().into(),
            )
        })
        .collect();
    let snap_assess: Vec<(String, String, String, String)> = assessed["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "snapshot")
        .map(|f| {
            (
                f["id"].as_str().unwrap().into(),
                f["target"].as_str().unwrap().into(),
                f["current"]["judgment"].as_str().unwrap().into(),
                f["current"]["reason"].as_str().unwrap().into(),
            )
        })
        .collect();
    assert!(!snap_scan.is_empty());
    assert_eq!(snap_scan, snap_assess);
    assert_eq!(
        assessed["snapshot"]["baseline_at"],
        scan["snapshot"]["baseline_at"]
    );
    assert_eq!(assessed["snapshot"]["freshness"], "fresh");
    // Assess cannot observe local protection state: countermeasure axis is
    // unverified, while package judgments stay the same.
    let a = assessed["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "snapshot" && f["id"] == "CVE-2026-48548")
        .unwrap();
    assert_eq!(a["mitigation"]["state"], "unverified");
}

#[test]
fn status_and_scan_share_the_snapshot_summary() {
    let h = host_at(SNAP_NOW);
    let (_, s) = json(&h, &TrustAnchors::empty(), &["status"]);
    assert_eq!(s["vulnerability"]["data_source"], "embedded_snapshot");
    assert_eq!(s["vulnerability"]["snapshot"]["freshness"], "fresh");
    assert_eq!(
        s["vulnerability"]["known_vulnerabilities"],
        s["vulnerability"]["known_vulnerabilities"]
    );
    assert!(s["vulnerability"]["mitigation"].is_object());
    let t = run_with(&h, &TrustAnchors::empty(), &["status"]);
    assert!(t.stdout.contains("脆弱性の確認"));
    assert!(t.stdout.contains("既知の脆弱性"));
    assert!(t.stdout.contains("同梱スナップショット"));
    let g = run_with(&h, &TrustAnchors::empty(), &["guide"]);
    assert!(g.stdout.contains("同梱スナップショット"));
    assert!(g.stdout.contains("既知の脆弱性"));
    assert!(!g.stdout.contains("脆弱性 DB の信頼の起点"));
    // Snapshot mode never asks the user to manage a DB, key or URL.
    assert!(!g.stdout.contains("db import"), "{}", g.stdout);
    assert!(!g.stdout.contains("db update"), "{}", g.stdout);
    assert!(!g.stdout.contains("db status"), "{}", g.stdout);
    // Stale and clock-anomaly snapshot modes explain the condition without
    // proposing DB/key setup and without stopping protection.
    let stale = host_at("2027-03-10T00:00:00Z");
    let g = run_with(&stale, &TrustAnchors::empty(), &["guide"]);
    assert!(g.stdout.contains("古くなっています"), "{}", g.stdout);
    assert!(!g.stdout.contains("db import"), "{}", g.stdout);
    let early = host_at("2026-12-01T00:00:00Z");
    let g = run_with(&early, &TrustAnchors::empty(), &["guide"]);
    assert!(g.stdout.contains("時刻"), "{}", g.stdout);
    assert!(g.stdout.contains("保護機能は動作を続けています"));
    assert!(!g.stdout.contains("db import"), "{}", g.stdout);
}
