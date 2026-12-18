//! Phase 2-1: RPM vulnerability judgment from the signed DB (record
//! statuses, EVR comparison and backports, coverage, sources, OS support,
//! conflicts, arch / minor / distribution) and scan/assess equality.
//! Fixture host rocky9: Rocky 9.6, nagios 4.5.9-1.el9, httpd
//! 2.4.62-4.el9, php-fpm 8.0.30-3.el9 (x86_64). Synthetic IDs only.

mod common;
use common::*;
use nagiwrap::host::Cmd;
use serde_json::{json, Value};

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";

fn scan_with(s: &DbSpec) -> (i32, Value) {
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    json(&h, &anchors(true), &["scan"])
}

fn with_records(recs: Vec<Value>) -> DbSpec {
    let mut s = DbSpec::new(G, E);
    s.records = recs;
    s
}

fn f<'a>(v: &'a Value, id: &str) -> &'a Value {
    finding(v, id)
}

#[test]
fn record_statuses() {
    let (code, v) = scan_with(&with_records(vec![
        record(
            "T-FIXED-NEWER",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.10-1.el9"),
            "test-src",
        ),
        record(
            "T-FIXED-SAME",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.9-1.el9"),
            "test-src",
        ),
        record("T-NOFIX", "el9", "httpd", "affected", None, "test-src"),
        record("T-NA", "el9", "httpd", "not_affected", None, "test-src"),
        record("T-UNKNOWN", "el9", "php-fpm", "unknown", None, "test-src"),
        record("T-NOTINST", "el9", "mod_ssl", "affected", None, "test-src"),
    ]));
    let j = |id| judgment(&v, id);
    assert_eq!(j("T-FIXED-NEWER"), "affected");
    assert_eq!(
        f(&v, "T-FIXED-NEWER")["current"]["reason"],
        "older_than_fixed_version"
    );
    assert_eq!(j("T-FIXED-SAME"), "fixed");
    assert_eq!(j("T-NOFIX"), "affected");
    assert_eq!(
        f(&v, "T-NOFIX")["current"]["reason"],
        "vendor_affected_no_fix"
    );
    assert!(f(&v, "T-NOFIX")["fixed_evr"].is_null());
    assert_eq!(j("T-NA"), "not_affected");
    assert_eq!(j("T-UNKNOWN"), "unverified");
    assert_eq!(
        f(&v, "T-UNKNOWN")["current"]["reason"],
        "vendor_status_unknown"
    );
    assert_eq!(j("T-NOTINST"), "not_affected");
    assert_eq!(f(&v, "T-NOTINST")["current"]["reason"], "not_installed");
    assert_eq!(code, 1);
    // text output names the missing fix
    let mut h = FixtureHost::rocky9();
    install_bundle(
        &mut h,
        &with_records(vec![record(
            "T-NOFIX", "el9", "httpd", "affected", None, "test-src",
        )])
        .bundle(),
    );
    let t = run_with(&h, &anchors(true), &["scan", "--lang", "ja"]);
    assert!(t.stdout.contains("修正版の公開なし"), "{}", t.stdout);
}

#[test]
fn only_unknown_or_safe_records_never_exit_0_with_unknown() {
    let (code, _) = scan_with(&with_records(vec![record(
        "T-U", "el9", "nagios", "unknown", None, "test-src",
    )]));
    assert_eq!(code, 2);
}

#[test]
fn evr_boundaries_and_backports() {
    // (installed nagios is 4.5.9-1.el9)
    for (fixed, want) in [
        ("4.5.9-1.el9", "fixed"),
        ("4.5.9-1.el9_0.1", "affected"), // backport release of the same version
        ("4.5.9-0.el9", "fixed"),
        ("4.5.9-1.el9~rc1", "fixed"),  // ~ sorts before
        ("4.5.9-1.el9^1", "affected"), // ^ sorts after
        ("4.5.10-0.el9", "affected"),  // numeric segment, not string order
        ("4.5.8-99.el9", "fixed"),
        ("1:4.5.0-1.el9", "affected"), // epoch dominates
        ("0:4.5.9-1.el9", "fixed"),
    ] {
        let (_, v) = scan_with(&with_records(vec![record(
            "T",
            "el9",
            "nagios",
            "fixed",
            Some(fixed),
            "test-src",
        )]));
        assert_eq!(judgment(&v, "T"), want, "fixed in {}", fixed);
    }
    // EL7-style release tags of the same upstream version
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmQuery,
        Ok((Some(1), rpm_q(&[("httpd", "2.4.6", "99.el7.centos.1")]))),
    );
    h.file("/etc/os-release", "ID=\"centos\"\nVERSION_ID=\"7\"\n");
    for (fixed, want) in [
        ("2.4.6-99.el7", "fixed"),
        ("2.4.6-99.el7.centos.2", "affected"),
        ("2.4.6-100.el7", "affected"),
    ] {
        install_bundle(
            &mut h,
            &with_records(vec![record(
                "T",
                "el7",
                "httpd",
                "fixed",
                Some(fixed),
                "test-src",
            )])
            .bundle(),
        );
        assert_eq!(
            judgment(&json(&h, &anchors(true), &["scan"]).1, "T"),
            want,
            "{}",
            fixed
        );
    }
}

#[test]
fn db_absent_or_unusable_is_never_safe() {
    // missing
    let (code, v) = json(
        &FixtureHost::rocky9(),
        &anchors(true),
        &["scan", "--db-dir", DB_DIR],
    );
    assert_eq!(v["db"]["state"], "missing");
    assert_eq!(
        f(&v, "NW-DB-VULNERABILITIES")["current"]["reason"],
        "db_missing"
    );
    assert_eq!(code, 2);
    // expired / time anomaly: covered in db_export.rs; partial below
}

#[test]
fn failed_source_records_become_unverified() {
    let mut s = with_records(vec![
        record(
            "T-A",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.10-1.el9"),
            "src-b",
        ),
        record("T-B", "el9", "httpd", "not_affected", None, "src-b"),
    ]);
    s.sources.push(source("src-b", "stale"));
    let (code, v) = scan_with(&s);
    assert_eq!(v["db"]["state"], "partial");
    assert_eq!(judgment(&v, "T-A"), "unverified");
    assert_eq!(f(&v, "T-A")["current"]["reason"], "source_failed");
    // a past "affected" stays visible as reference
    assert_eq!(f(&v, "T-A")["previous"]["judgment"], "affected");
    assert_eq!(judgment(&v, "T-B"), "unverified");
    assert!(
        f(&v, "T-B").get("previous").is_none(),
        "past not_affected only on request"
    );
    assert_eq!(f(&v, "NW-DB-SOURCE-FAILED")["target"], "src-b");
    assert_eq!(code, 2);
}

#[test]
fn coverage_and_os_mismatch() {
    // installed packages outside the coverage are unverified, not safe
    let mut s = with_records(vec![]);
    s.coverage = vec![
        json!({"os": "el9", "distribution": "rocky", "vendor": vendor_for("nagios"),
               "packages": ["nagios", "nagios-common"], "sources": ["test-src"]}),
    ];
    let (code, v) = scan_with(&s);
    let nc: Vec<&Value> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["id"] == "NW-DB-NOT-COVERED")
        .collect();
    let targets: Vec<&str> = nc.iter().map(|x| x["target"].as_str().unwrap()).collect();
    assert!(
        targets.contains(&"httpd") && targets.contains(&"php-fpm"),
        "{:?}",
        targets
    );
    assert!(!targets.contains(&"nagios"));
    assert_eq!(nc[0]["current"]["reason"], "package_not_covered_by_db");
    assert_eq!(code, 2);
    // no coverage for the host's OS at all
    let mut s = with_records(vec![record(
        "T",
        "el8",
        "nagios",
        "fixed",
        Some("9.9-1.el8"),
        "test-src",
    )]);
    s.coverage.retain(|c| c["os"] != "el9");
    let (code, v) = scan_with(&s);
    assert_eq!(
        f(&v, "NW-DB-VULNERABILITIES")["current"]["reason"],
        "os_not_covered_by_db"
    );
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["id"] != "T"),
        "el8 record does not apply to el9"
    );
    assert_eq!(code, 2);
    // complete coverage and no record: no vulnerability known (exit 0 only
    // when everything else is clean, which the rocky9 fixture is not: the
    // DB part alone has no unverified finding)
    let (_, v) = scan_with(&with_records(vec![]));
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["kind"] != "db"),
        "{}",
        v["findings"]
    );
    // coverage source failed: covered packages are unverified
    let mut s = with_records(vec![]);
    s.sources.push(source("cov-src", "failed"));
    for c in s.coverage.iter_mut() {
        c["sources"] = json!(["test-src", "cov-src"]);
    }
    let (code, v) = scan_with(&s);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["id"] == "NW-DB-COVERAGE-SOURCE-FAILED" && x["target"] == "nagios"));
    assert_eq!(code, 2);
}

#[test]
fn package_information_missing_or_untrusted() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Err(nagiwrap::host::Unavail::Timeout));
    install_bundle(
        &mut h,
        &with_records(vec![record(
            "T",
            "el9",
            "nagios",
            "not_affected",
            None,
            "test-src",
        )])
        .bundle(),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(
        f(&v, "NW-DB-VULNERABILITIES")["current"]["reason"],
        "package_info_unavailable"
    );
    assert_eq!(judgment(&v, "T"), "unverified");
    assert_ne!(code, 0);
}

#[test]
fn os_support_eol_els_unknown() {
    let set = |status: &str| {
        let mut s = with_records(vec![]);
        for o in s.os_support.iter_mut() {
            o["status"] = status.into();
        }
        s
    };
    let (code, v) = scan_with(&set("eol"));
    assert_eq!(
        f(&v, "NW-DB-OS-SUPPORT")["current"]["reason"],
        "os_eol_vendor_fixes_may_be_missing"
    );
    assert_eq!(code, 2);
    let (_, v) = scan_with(&set("unknown"));
    assert_eq!(
        f(&v, "NW-DB-OS-SUPPORT")["current"]["reason"],
        "os_support_unknown_in_db"
    );
    let (_, v) = scan_with(&set("els"));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["id"] != "NW-DB-OS-SUPPORT"));
    // no entry for the OS: unknown
    let mut s = with_records(vec![]);
    s.os_support.clear();
    let (_, v) = scan_with(&s);
    assert_eq!(
        f(&v, "NW-DB-OS-SUPPORT")["current"]["judgment"],
        "unverified"
    );
    // a distribution-specific entry wins over the generic one
    let mut s = set("supported");
    s.os_support.push(json!({"os": "el9", "distribution": "rocky", "status": "eol", "eol_at": "2026-01-01T00:00:00Z", "note": "test"}));
    let (_, v) = scan_with(&s);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["id"] == "NW-DB-OS-SUPPORT"));
}

#[test]
fn conflicting_sources_use_the_most_severe() {
    let mut s = with_records(vec![
        record(
            "T-1",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.9-1.el9"),
            "test-src",
        ),
        record("T-1", "el9", "nagios", "affected", None, "src-b"),
        record("T-2", "el9", "httpd", "not_affected", None, "test-src"),
        record("T-2", "el9", "httpd", "unknown", None, "src-b"),
        record("T-3", "el9", "php-fpm", "not_affected", None, "test-src"),
        record(
            "T-3",
            "el9",
            "php-fpm",
            "fixed",
            Some("8.0.30-3.el9"),
            "src-b",
        ),
    ]);
    s.sources.push(source("src-b", "ok"));
    let (code, v) = scan_with(&s);
    assert_eq!(judgment(&v, "T-1"), "affected");
    assert_eq!(f(&v, "T-1")["conflict"], true);
    assert_eq!(f(&v, "T-1")["sources"], json!(["src-b", "test-src"]));
    assert_eq!(judgment(&v, "T-2"), "unverified");
    assert_eq!(f(&v, "T-2")["conflict"], true);
    assert_eq!(judgment(&v, "T-3"), "fixed");
    assert_eq!(code, 1);
}

#[test]
fn arch_minor_and_distribution_filters() {
    // arch: a record for another arch does not judge the installed one
    let mut r = record("T-ARCH", "el9", "nagios", "not_affected", None, "test-src");
    r["arch"] = "aarch64".into();
    let (_, v) = scan_with(&with_records(vec![r]));
    assert_eq!(judgment(&v, "T-ARCH"), "unverified");
    assert_eq!(f(&v, "T-ARCH")["current"]["reason"], "arch_not_covered");
    let mut r = record(
        "T-ARCH2",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.10-1.el9"),
        "test-src",
    );
    r["arch"] = "x86_64".into();
    let (_, v) = scan_with(&with_records(vec![r]));
    assert_eq!(judgment(&v, "T-ARCH2"), "affected");
    // multilib: an i686 instance without a record is not judged safe
    let mut h = FixtureHost::rocky9();
    let out = format!(
        "nagios\t(none)\t4.5.9\t1.el9\ti686\tFedora Project\n{}",
        rpm_q(&[("nagios", "4.5.9", "1.el9")])
    );
    h.cmd(Cmd::RpmQuery, Ok((Some(1), out)));
    let mut r = record("T-ML", "el9", "nagios", "not_affected", None, "test-src");
    r["arch"] = "x86_64".into();
    install_bundle(&mut h, &with_records(vec![r]).bundle());
    assert_eq!(
        judgment(&json(&h, &anchors(true), &["scan"]).1, "T-ML"),
        "unverified"
    );
    // minor: 9.6 host; a record for 9.4 only does not apply and leaves the
    // installed package unverified (review NB-3: never "no finding");
    // with a record for 9.6 that one decides
    let mut r4 = record("T-MINOR", "el9", "nagios", "affected", None, "test-src");
    r4["minor"] = "4".into();
    let (code, v) = scan_with(&with_records(vec![r4.clone()]));
    assert_eq!(judgment(&v, "T-MINOR"), "unverified");
    assert_eq!(f(&v, "T-MINOR")["current"]["reason"], "minor_not_covered");
    assert_ne!(code, 0);
    let mut r4na = r4.clone();
    r4na["status"] = "not_affected".into();
    let (code, v) = scan_with(&with_records(vec![r4na]));
    assert_eq!(judgment(&v, "T-MINOR"), "unverified");
    assert_ne!(code, 0);
    let mut r6 = r4.clone();
    r6["minor"] = "6".into();
    r6["status"] = "not_affected".into();
    let (_, v) = scan_with(&with_records(vec![r4.clone(), r6.clone()]));
    assert_eq!(judgment(&v, "T-MINOR"), "not_affected");
    r6["status"] = "affected".into();
    let (_, v) = scan_with(&with_records(vec![r6]));
    assert_eq!(judgment(&v, "T-MINOR"), "affected");
    // distribution: a CentOS-only record does not apply to Rocky, which
    // stays unverified
    let mut rc = record("T-DIST", "el9", "nagios", "not_affected", None, "test-src");
    rc["distribution"] = "centos".into();
    let (code, v) = scan_with(&with_records(vec![rc.clone()]));
    assert_eq!(judgment(&v, "T-DIST"), "unverified");
    assert_eq!(
        f(&v, "T-DIST")["current"]["reason"],
        "distribution_not_covered"
    );
    assert_ne!(code, 0);
    // a package that is not installed cannot be affected: no finding
    let mut rh = record("T-DIST-H", "el9", "mod_ssl", "affected", None, "test-src");
    rh["distribution"] = "centos".into();
    let (_, v) = scan_with(&with_records(vec![rh]));
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["id"] != "T-DIST-H"));
    // A Rocky record about the installed nagios: the fixture's nagios is
    // an EPEL build (vendor "Fedora Project"), so the Rocky statement is
    // about another build (Phase 2-2, P2-2-O08): unverified, never the
    // record's own judgment.
    rc["distribution"] = "rocky".into();
    rc["status"] = "affected".into();
    let (_, v) = scan_with(&with_records(vec![rc.clone()]));
    assert_eq!(judgment(&v, "T-DIST"), "unverified");
    assert_eq!(f(&v, "T-DIST")["current"]["reason"], "rpm_origin_differs");
    // the same statement as an EPEL record applies
    rc["distribution"] = serde_json::Value::Null;
    rc["repository"] = "epel".into();
    let (_, v) = scan_with(&with_records(vec![rc]));
    assert_eq!(judgment(&v, "T-DIST"), "affected");
}

#[test]
fn kev_urgency_advisory_and_rationale_are_reported() {
    let mut r = record(
        "T-KEV",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.10-1.el9"),
        "test-src",
    );
    r["advisory"] = "TESTSA-2026:0001".into();
    r["repository"] = "epel".into();
    r["rationale"] = "synthetic test record".into();
    let mut s = with_records(vec![r]);
    s.vulns
        .push(json!({"cve": "T-KEV", "kev": true, "urgency": "critical", "summary": null}));
    let (_, v) = scan_with(&s);
    let x = f(&v, "T-KEV");
    assert_eq!(x["kev"], true);
    assert_eq!(x["urgency"], "critical");
    assert_eq!(x["advisory"], "TESTSA-2026:0001");
    assert_eq!(x["repository"], "epel");
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    let t = run_with(&h, &anchors(true), &["scan", "--lang", "en"]);
    assert!(
        t.stdout.contains("in KEV")
            && t.stdout.contains("TESTSA-2026:0001")
            && t.stdout.contains("synthetic test record")
    );
}

#[test]
fn scan_and_assess_agree_on_every_rule() {
    let mut s = with_records(vec![
        record(
            "T-1",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.10-1.el9"),
            "test-src",
        ),
        record("T-1", "el9", "nagios", "not_affected", None, "src-b"),
        record("T-2", "el9", "httpd", "unknown", None, "test-src"),
        record(
            "T-3",
            "el9",
            "php-fpm",
            "fixed",
            Some("8.0.30-3.el9"),
            "src-c",
        ),
        record("T-4", "el9", "mod_ssl", "affected", None, "test-src"),
    ]);
    s.sources.push(source("src-b", "ok"));
    s.sources.push(source("src-c", "failed"));
    s.coverage =
        vec![json!({"os": "el9", "packages": ["nagios", "httpd"], "sources": ["test-src"]})];
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    let (_, scan) = json(&h, &anchors(true), &["scan"]);
    let p = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("judgment-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let mut online = FixtureHost::empty();
    install_bundle(&mut online, &s.bundle());
    let (_, a) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    let db = |fs: &Value| -> Vec<Value> {
        let mut v: Vec<Value> = fs
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x["kind"] == "db")
            .cloned()
            .collect();
        v.sort_by_key(|x| x.to_string());
        v
    };
    assert_eq!(db(&scan["findings"]), db(&a["results"][0]["findings"]));
    assert!(!db(&scan["findings"]).is_empty());
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn db_files_writable_by_others_are_not_trusted() {
    // P2-1-B01 (AT-R1-NB01 for the DB): a DB directory or store file that
    // anybody but root could change (group/world write, another owner)
    // could be swapped for an older signed DB with its state, which the
    // signature does not detect. The fixture reads as root (strict rules).
    let s = with_records(vec![record(
        "T",
        "el9",
        "nagios",
        "not_affected",
        None,
        "test-src",
    )]);
    let store = store_for(&s.bundle());
    let path = format!("{}/{}", DB_DIR, nagiwrap::dbsig::STORE);
    for (mode, uid) in [(0o664, 0), (0o646, 0), (0o644, 1000)] {
        let mut h = FixtureHost::rocky9();
        install_bundle(&mut h, &s.bundle());
        h.file_m(&path, &store, mode, uid, 0);
        let (code, v) = json(&h, &anchors(true), &["scan"]);
        assert_eq!(v["db"]["state"], "unverifiable", "{:o} {}", mode, uid);
        assert_eq!(v["db"]["reason_code"], "db_files_not_trusted");
        assert_eq!(code, 2);
    }
    for (mode, uid) in [(0o775, 0), (0o757, 0), (0o755, 1000)] {
        let mut h = FixtureHost::rocky9();
        install_bundle(&mut h, &s.bundle());
        h.dir(DB_DIR, mode, uid, 0);
        assert_eq!(
            json(&h, &anchors(true), &["scan"]).1["db"]["reason_code"],
            "db_files_not_trusted",
            "{:o} {}",
            mode,
            uid
        );
    }
    // root-owned and not writable by others: trusted as root's
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    let v = json(&h, &anchors(true), &["scan"]).1;
    assert_eq!(v["db"]["state"], "valid");
    assert_eq!(v["db"]["trust"], "root");
}

/// P2-1-B05: a record condition the host value of which is unknown never
/// applies (minor release absent from the host's VERSION_ID, as on
/// CentOS 7, "7"). Generic and specific records are judged together and
/// the most severe judgment wins. scan and assess (method B) agree.
#[test]
fn unknown_host_minor_never_counts_as_a_match() {
    let host = || {
        let mut h = FixtureHost::rocky9();
        h.file(
            "/etc/os-release",
            "NAME=\"Rocky Linux\"\nVERSION_ID=\"9\"\nID=\"rocky\"\n",
        );
        h
    };
    let minor = |cve: &str, pkg: &str, status: &str, fixed: Option<&str>, m: &str| {
        let mut r = record(cve, "el9", pkg, status, fixed, "test-src");
        r["minor"] = m.into();
        r
    };
    let s = with_records(vec![
        // only a minor-specific record: cannot tell
        minor("T-ONLY", "nagios", "not_affected", None, "6"),
        // generic "fixed" + specific record that cannot be told: unverified
        record(
            "T-MIX",
            "el9",
            "nagios",
            "fixed",
            Some("4.5.0-1.el9"),
            "test-src",
        ),
        minor("T-MIX", "nagios", "not_affected", None, "6"),
        // generic "affected" wins over the unknown one
        record("T-AFF", "el9", "httpd", "affected", None, "test-src"),
        minor("T-AFF", "httpd", "not_affected", None, "6"),
        // not installed: no finding
        minor("T-NI", "mod_ssl", "affected", None, "6"),
        // generic only: applies as before
        record(
            "T-GEN",
            "el9",
            "php-fpm",
            "fixed",
            Some("8.0.30-3.el9"),
            "test-src",
        ),
    ]);
    let mut h = host();
    install_bundle(&mut h, &s.bundle());
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "T-ONLY"), "unverified");
    assert_eq!(f(&v, "T-ONLY")["current"]["reason"], "minor_unknown");
    assert_eq!(judgment(&v, "T-MIX"), "unverified");
    assert_eq!(f(&v, "T-MIX")["current"]["reason"], "minor_unknown");
    assert_eq!(judgment(&v, "T-AFF"), "affected");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["id"] != "T-NI"));
    assert_eq!(judgment(&v, "T-GEN"), "fixed");
    assert_eq!(code, 1);
    // without the affected record nothing makes it "safe": exit is not 0
    let s2 = with_records(vec![
        minor("T-ONLY", "nagios", "not_affected", None, "6"),
        record(
            "T-GEN",
            "el9",
            "php-fpm",
            "fixed",
            Some("8.0.30-3.el9"),
            "test-src",
        ),
    ]);
    let mut h2 = host();
    install_bundle(&mut h2, &s2.bundle());
    assert_ne!(json(&h2, &anchors(true), &["scan"]).0, 0);
    // method B: export on the host, assess elsewhere: same DB findings
    let p = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("judgment-b05-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let mut online = FixtureHost::empty();
    install_bundle(&mut online, &s.bundle());
    let (_, a) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    for id in ["T-ONLY", "T-MIX", "T-AFF", "T-GEN"] {
        let af = a["results"][0]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["id"] == id)
            .unwrap()
            .clone();
        assert_eq!(af["current"], f(&v, id)["current"], "{}", id);
    }
    std::fs::remove_file(&p).unwrap();
}
