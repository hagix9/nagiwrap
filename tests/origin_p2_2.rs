//! Phase 2-2: RPM origin (vendor) in the judgment (Owner ruling P2-2-O08)
//! and Nagios installed without RPM (P2-2-O07). Fixture host rocky9:
//! Rocky 9.6, nagios 4.5.9-1.el9 (vendor "Fedora Project", EPEL), httpd
//! 2.4.62-4.el9 (vendor of Rocky). Synthetic IDs only.

mod common;
use common::*;
use nagiwrap::host::Cmd;
use serde_json::Value;

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";

fn db(recs: Vec<Value>) -> DbSpec {
    let mut s = DbSpec::new(G, E);
    s.records = recs;
    s
}

fn rec(
    id: &str,
    pkg: &str,
    status: &str,
    fixed: Option<&str>,
    dist: Option<&str>,
    repo: Option<&str>,
) -> Value {
    let mut r = record(id, "el9", pkg, status, fixed, "test-src");
    r["distribution"] = dist.into();
    r["repository"] = repo.into();
    r
}

/// The rocky9 fixture with httpd from another vendor (or none).
fn host_with_httpd_vendor(vendor: &str) -> FixtureHost {
    let mut h = FixtureHost::rocky9();
    let text = rpm_q(&[
        ("nagios", "4.5.9", "1.el9"),
        ("httpd", "2.4.62", "4.el9"),
        ("php-fpm", "8.0.30", "3.el9"),
    ])
    .replace(
        "httpd\t(none)\t2.4.62\t4.el9\tx86_64\tRocky Enterprise Software Foundation",
        &format!("httpd\t(none)\t2.4.62\t4.el9\tx86_64\t{}", vendor),
    );
    h.cmd(Cmd::RpmQuery, Ok((Some(1), text)));
    h
}

fn scan(h: &mut FixtureHost, s: &DbSpec) -> Value {
    install_bundle(h, &s.bundle());
    json(h, &anchors(true), &["scan"]).1
}

fn find<'a>(v: &'a Value, id: &str, target: &str) -> Option<&'a Value> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id && f["target"] == target)
}

fn j(v: &Value, id: &str, target: &str) -> (String, String) {
    let f = find(v, id, target)
        .unwrap_or_else(|| panic!("{} {} missing: {:#}", id, target, v["findings"]));
    (
        f["current"]["judgment"].as_str().unwrap().into(),
        f["current"]["reason"].as_str().unwrap().into(),
    )
}

#[test]
fn distribution_records_apply_only_to_builds_of_that_vendor() {
    let recs = vec![
        rec(
            "T-ROCKY-FIX",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            Some("rocky"),
            None,
        ),
        rec(
            "T-ROCKY-NA",
            "httpd",
            "not_affected",
            None,
            Some("rocky"),
            None,
        ),
        rec(
            "T-ROCKY-OLD",
            "httpd",
            "fixed",
            Some("2.4.62-9.el9"),
            Some("rocky"),
            None,
        ),
    ];
    // vendor of Rocky: the records apply
    let v = scan(&mut FixtureHost::rocky9(), &db(recs.clone()));
    assert_eq!(j(&v, "T-ROCKY-FIX", "httpd").0, "fixed");
    assert_eq!(j(&v, "T-ROCKY-NA", "httpd").0, "not_affected");
    assert_eq!(j(&v, "T-ROCKY-OLD", "httpd").0, "affected");
    // a third-party build: never fixed / not affected from Rocky's data
    let v = scan(
        &mut host_with_httpd_vendor("Example Builds Ltd."),
        &db(recs.clone()),
    );
    for id in ["T-ROCKY-FIX", "T-ROCKY-NA", "T-ROCKY-OLD"] {
        assert_eq!(
            j(&v, id, "httpd"),
            ("unverified".into(), "rpm_origin_differs".into()),
            "{}",
            id
        );
    }
    // no vendor (locally built RPM): unknown origin
    let v = scan(&mut host_with_httpd_vendor("(none)"), &db(recs));
    assert_eq!(
        j(&v, "T-ROCKY-FIX", "httpd"),
        ("unverified".into(), "rpm_origin_unknown".into())
    );
}

#[test]
fn epel_records_need_an_epel_build_and_generic_records_any_build() {
    // nagios is an EPEL build in the fixture
    let v = scan(
        &mut FixtureHost::rocky9(),
        &db(vec![
            rec(
                "T-EPEL",
                "nagios",
                "fixed",
                Some("4.5.9-1.el9"),
                None,
                Some("epel"),
            ),
            rec(
                "T-GENERIC",
                "httpd",
                "fixed",
                Some("2.4.62-1.el9"),
                None,
                None,
            ),
            rec(
                "T-OTHER-REPO",
                "httpd",
                "fixed",
                Some("2.4.62-1.el9"),
                None,
                Some("example-repo"),
            ),
        ]),
    );
    assert_eq!(j(&v, "T-EPEL", "nagios").0, "fixed");
    // a record that states no origin applies to any build
    assert_eq!(j(&v, "T-GENERIC", "httpd").0, "fixed");
    // a repository whose vendor is not known here: never guessed
    assert_eq!(
        j(&v, "T-OTHER-REPO", "httpd"),
        ("unverified".into(), "rpm_origin_unknown".into())
    );
    // a RHEL record on a Rocky host: distribution first
    let v = scan(
        &mut FixtureHost::rocky9(),
        &db(vec![rec(
            "T-RHEL",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            Some("rhel"),
            None,
        )]),
    );
    assert_eq!(
        j(&v, "T-RHEL", "httpd"),
        ("unverified".into(), "distribution_not_covered".into())
    );
}

#[test]
fn old_export_files_have_no_vendor_and_stay_unverified() {
    let mut src = FixtureHost::rocky9();
    let p = std::env::temp_dir().join(format!("nagiwrap-origin-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(
        run(&src, &["scan", "--export", p.to_str().unwrap()]).code,
        0
    );
    let v2: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(v2["schema_version"], 3);
    assert_eq!(v2["nagios_non_rpm"], false);
    assert_eq!(v2["packages"][0]["vendor"], "Fedora Project");
    // the same file as schema 1 (written by an earlier version)
    let mut v1 = v2.clone();
    v1["schema_version"] = 1.into();
    v1.as_object_mut().unwrap().remove("nagios_non_rpm");
    for pk in v1["packages"].as_array_mut().unwrap() {
        pk.as_object_mut().unwrap().remove("vendor");
        pk.as_object_mut().unwrap().remove("module");
    }
    std::fs::remove_file(&p).unwrap();
    std::fs::write(&p, v1.to_string()).unwrap();
    let recs = vec![
        rec(
            "T-ROCKY",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            Some("rocky"),
            None,
        ),
        rec(
            "T-GENERIC",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            None,
            None,
        ),
    ];
    install_bundle(&mut src, &db(recs).bundle());
    let (_, v) = json(&src, &anchors(true), &["assess", p.to_str().unwrap()]);
    let r = &v["results"][0];
    assert_eq!(r["status"], "judged", "{:#}", v);
    let fs: &Vec<Value> = r["findings"].as_array().unwrap();
    let get = |id: &str| {
        fs.iter()
            .find(|f| f["id"] == id && f["target"] == "httpd")
            .unwrap()["current"]
            .clone()
    };
    assert_eq!(get("T-ROCKY")["reason"], "rpm_origin_unknown");
    assert_eq!(get("T-GENERIC")["judgment"], "fixed");
    // whether there is a non-RPM Nagios is unknown in a schema 1 file
    assert!(fs.iter().any(|f| f["id"] == "NW-DB-NAGIOS-NON-RPM"
        && f["current"]["reason"] == "nagios_non_rpm_install_unknown"));
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn nagios_installed_from_source_is_never_judged() {
    let mut h = FixtureHost::rocky9();
    h.file_m("/usr/local/nagios/bin/nagios", "ELF", 0o755, 0, 0);
    // even a DB that says the RPM nagios is fixed
    let v = scan(
        &mut h,
        &db(vec![rec(
            "T-N",
            "nagios",
            "fixed",
            Some("4.5.0-1.el9"),
            None,
            None,
        )]),
    );
    assert_eq!(
        j(&v, "NW-DB-NAGIOS-NON-RPM", "nagios"),
        (
            "unverified".into(),
            "nagios_non_rpm_install_not_judged".into()
        )
    );
    assert_ne!(v["summary"]["exit_code"], 0);
    // the export carries it, assess on another machine says the same
    let p = std::env::temp_dir().join(format!("nagiwrap-nonrpm-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let ex: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(ex["nagios_non_rpm"], true);
    let mut online = FixtureHost::empty();
    install_bundle(&mut online, &db(vec![]).bundle());
    let (_, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    let fs = v["results"][0]["findings"].as_array().unwrap();
    assert!(fs.iter().any(|f| f["id"] == "NW-DB-NAGIOS-NON-RPM"
        && f["current"]["reason"] == "nagios_non_rpm_install_not_judged"));
    std::fs::remove_file(&p).unwrap();
    // no source install: no such finding
    let v = scan(&mut FixtureHost::rocky9(), &db(vec![]));
    assert!(find(&v, "NW-DB-NAGIOS-NON-RPM", "nagios").is_none());
}
