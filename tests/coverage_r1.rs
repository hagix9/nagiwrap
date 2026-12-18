//! Phase 2-2-R1 regression tests of the judgment: P2-2-B01 (coverage per
//! OS major release, distribution and RPM origin; data of one distribution
//! never makes another distribution's builds fixed or not affected) and
//! P2-2-B02 (a record of one module stream never applies to another).
//! Fixture tests on an in-memory host and on synthetic export files; not
//! real-host tests on EL7–EL10.

mod common;
use common::*;
use nagiwrap::host::{Cmd, Host, PACKAGES};
use nagiwrap::parse::Pkg;
use nagiwrap::vuln::VulnInput;
use serde_json::{json, Value};
use std::path::PathBuf;

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";
const RH: &str = "Red Hat, Inc.";
const ROCKY: &str = "Rocky Enterprise Software Foundation";
const CENTOS: &str = "CentOS";
const EPEL: &str = "Fedora Project";

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("nagiwrap-cov-r1");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let p = d.join(format!("{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&p);
    p
}

/// A record with every condition explicit.
#[allow(clippy::too_many_arguments)]
fn rec(
    cve: &str,
    os: &str,
    pkg: &str,
    status: &str,
    fixed: Option<&str>,
    src: &str,
    dist: Option<&str>,
    repo: Option<&str>,
    stream: Option<&str>,
) -> Value {
    json!({"cve": cve, "os": os, "minor": null, "distribution": dist, "package": pkg,
           "repository": repo, "arch": null, "stream": stream, "status": status,
           "fixed_evr": fixed, "advisory": null, "source": src, "rationale": null})
}

fn src(name: &str, status: &str, completeness: &str) -> Value {
    let mut s = source(name, status);
    s["completeness"] = completeness.into();
    s
}

fn cov(os: &str, dist: &str, vendor: &str, pkgs: &[&str], srcs: &[&str]) -> Value {
    json!({"os": os, "distribution": dist, "vendor": vendor, "packages": pkgs, "sources": srcs})
}

/// The DB as the generator builds it from the real sources: Red Hat VEX
/// complete for RHEL builds of Red Hat only; Rocky and EPEL fixes only.
fn generator_like_db(records: Vec<Value>) -> DbSpec {
    let mut s = DbSpec::new(G, E);
    s.sources = vec![
        src("rhel-vex", "ok", "complete"),
        src("rocky-apollo", "ok", "fixes_only"),
        src("epel-bodhi", "ok", "fixes_only"),
    ];
    let os_pkgs: Vec<&str> = PACKAGES
        .iter()
        .copied()
        .filter(|p| !p.starts_with("nagios"))
        .collect();
    s.coverage = ALL_OS
        .iter()
        .map(|o| cov(o, "rhel", RH, &os_pkgs, &["rhel-vex"]))
        .collect();
    s.os_support = vec![
        json!({"os": "el7", "distribution": "rhel", "status": "unknown", "eol_at": null, "note": "ELS needs a contract"}),
        json!({"os": "el7", "distribution": "centos", "status": "eol", "eol_at": "2024-06-30T00:00:00Z", "note": null}),
        json!({"os": "el8", "distribution": null, "status": "supported", "eol_at": null, "note": null}),
        json!({"os": "el9", "distribution": null, "status": "supported", "eol_at": null, "note": null}),
        json!({"os": "el10", "distribution": null, "status": "supported", "eol_at": null, "note": null}),
    ];
    s.records = records;
    for r in &s.records {
        let id = r["cve"].as_str().unwrap();
        if s.vulns.iter().all(|v| v["cve"] != id) {
            s.vulns
                .push(json!({"cve": id, "kev": false, "urgency": "unknown", "summary": null}));
        }
    }
    s
}

/// (name, version, release, vendor, module)
type P<'a> = (&'a str, &'a str, &'a str, Option<&'a str>, Option<&'a str>);

fn input(os: (&str, &str), pkgs: &[P]) -> VulnInput {
    VulnInput {
        collected_at: nagiwrap::parse::parse_utc("2026-12-01T00:00:00Z").unwrap(),
        os_id: Some(os.0.into()),
        os_version_id: Some(os.1.into()),
        arch: Some("x86_64".into()),
        packages_ok: true,
        packages: pkgs
            .iter()
            .map(|(n, v, r, vend, m)| Pkg {
                name: n.to_string(),
                epoch: None,
                version: v.to_string(),
                release: r.to_string(),
                arch: "x86_64".into(),
                vendor: vend.map(String::from),
                module: m.map(String::from),
            })
            .collect(),
        queried: PACKAGES.iter().map(|s| s.to_string()).collect(),
        nagios_non_rpm: Some(false),
    }
}

/// `assess` of one synthetic export against `db`: (exit code, findings).
fn assess(db: &DbSpec, inp: &VulnInput, name: &str) -> (i32, Value) {
    let p = tmp(name);
    std::fs::write(&p, nagiwrap::export::render(inp).unwrap()).unwrap();
    let mut h = FixtureHost::empty();
    install_bundle(&mut h, &db.bundle());
    let (code, v) = json(&h, &anchors(true), &["assess", p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    (code, v["results"][0]["findings"].clone())
}

/// (judgment, reason) of the finding `id` for `target`.
fn jr(fs: &Value, id: &str, target: &str) -> Option<(String, String)> {
    fs.as_array().unwrap().iter().find_map(|f| {
        (f["id"] == id && f["target"] == target).then(|| {
            (
                f["current"]["judgment"].as_str().unwrap_or("").to_string(),
                f["current"]["reason"].as_str().unwrap_or("").to_string(),
            )
        })
    })
}

fn not_covered(fs: &Value, target: &str) -> Option<String> {
    jr(fs, "NW-DB-NOT-COVERED", target).map(|x| x.1)
}

fn os_support(fs: &Value, tag: &str) -> Option<String> {
    jr(fs, "NW-DB-OS-SUPPORT", tag).map(|x| x.1)
}

/// No finding of `target` claims safety (fixed or not affected).
fn never_safe(fs: &Value, target: &str) {
    for f in fs.as_array().unwrap() {
        if f["kind"] == "db" && f["target"] == target {
            let j = f["current"]["judgment"].as_str().unwrap();
            assert!(j != "fixed" && j != "not_affected", "{:#}", f);
        }
    }
}

fn httpd(dist_vendor: Option<&str>) -> P<'_> {
    ("httpd", "2.4.62", "4.el9", dist_vendor, Some(""))
}

// ------------------------------------------------------------ P2-2-B01

#[test]
fn b01_rhel_data_never_covers_a_rocky_host() {
    let recs = vec![
        rec(
            "CVE-T-NA",
            "el9",
            "httpd",
            "not_affected",
            None,
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
        rec(
            "CVE-T-FIX",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
    ];
    let db = generator_like_db(recs);
    // control: the same build on RHEL, from Red Hat, is judged by the data
    let (_, fs) = assess(
        &db,
        &input(("rhel", "9.6"), &[httpd(Some(RH))]),
        "rhel.json",
    );
    assert_eq!(jr(&fs, "CVE-T-NA", "httpd").unwrap().0, "not_affected");
    assert_eq!(jr(&fs, "CVE-T-FIX", "httpd").unwrap().0, "fixed");
    assert_eq!(not_covered(&fs, "httpd"), None);
    // Rocky: neither the Red Hat "not affected" nor the Red Hat fix is
    // used, and the absence of other records is not safety
    let (code, fs) = assess(
        &db,
        &input(("rocky", "9.6"), &[httpd(Some(ROCKY))]),
        "rocky.json",
    );
    never_safe(&fs, "httpd");
    assert_eq!(
        jr(&fs, "CVE-T-NA", "httpd").unwrap(),
        ("unverified".into(), "distribution_not_covered".into())
    );
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    assert_ne!(code, 0);
    // no record at all: RHEL covered (no finding), Rocky unverified
    let db = generator_like_db(vec![]);
    let (_, fs) = assess(
        &db,
        &input(("rhel", "9.6"), &[httpd(Some(RH))]),
        "rhel0.json",
    );
    assert_eq!(not_covered(&fs, "httpd"), None);
    let (code, fs) = assess(
        &db,
        &input(("rocky", "9.6"), &[httpd(Some(ROCKY))]),
        "rocky0.json",
    );
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    assert_ne!(code, 0);
}

#[test]
fn b01_no_rocky_fix_is_not_safety() {
    // Rocky publishes only fixes: a Rocky fix for php says nothing about
    // httpd, and a Rocky host without a Rocky record stays unverified
    let db = generator_like_db(vec![rec(
        "CVE-T-PHP",
        "el9",
        "php-fpm",
        "fixed",
        Some("8.0.30-3.el9"),
        "rocky-apollo",
        Some("rocky"),
        None,
        Some(""),
    )]);
    let (code, fs) = assess(
        &db,
        &input(
            ("rocky", "9.6"),
            &[
                httpd(Some(ROCKY)),
                ("php-fpm", "8.0.30", "3.el9", Some(ROCKY), Some("")),
            ],
        ),
        "rocky-nofix.json",
    );
    // the Rocky fix is used where it applies ...
    assert_eq!(jr(&fs, "CVE-T-PHP", "php-fpm").unwrap().0, "fixed");
    // ... but neither package is covered: unverified, never "no finding"
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    assert_eq!(
        not_covered(&fs, "php-fpm").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    assert_ne!(code, 0);
    // a DB that claims coverage from a fixes-only source is refused
    let mut bad = generator_like_db(vec![]);
    bad.coverage
        .push(cov("el9", "rocky", ROCKY, &["httpd"], &["rocky-apollo"]));
    let e = nagiwrap::dbdoc::parse(&bad.doc()).unwrap_err();
    assert!(e.contains("coverage"), "{}", e);
    // a coverage entry with no distribution is not schema 3
    let mut bad = generator_like_db(vec![]);
    bad.coverage[0]
        .as_object_mut()
        .unwrap()
        .remove("distribution");
    assert!(nagiwrap::dbdoc::parse(&bad.doc()).is_err());
    // the schema 2 DB of Phase 2-2 is refused (not read as covered)
    let mut old: Value = serde_json::from_str(&generator_like_db(vec![]).doc()).unwrap();
    old["schema"] = 2.into();
    assert!(nagiwrap::dbdoc::parse(&old.to_string()).is_err());
}

#[test]
fn b01_centos7_eol_and_rhel7_els_unknown() {
    let db = generator_like_db(vec![]);
    // CentOS 7: end of life and no CentOS coverage; no module information
    // is needed on EL7 (no modules)
    let (code, fs) = assess(
        &db,
        &input(
            ("centos", "7"),
            &[("httpd", "2.4.6", "99.el7.centos.1", Some(CENTOS), None)],
        ),
        "centos7.json",
    );
    assert_eq!(
        os_support(&fs, "el7").as_deref(),
        Some("os_eol_vendor_fixes_may_be_missing")
    );
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    assert_ne!(code, 0);
    // RHEL 7: covered by the Red Hat data, but ELS is never presumed
    let (code, fs) = assess(
        &db,
        &input(
            ("rhel", "7.9"),
            &[("httpd", "2.4.6", "99.el7_9.1", Some(RH), None)],
        ),
        "rhel7.json",
    );
    assert_eq!(
        os_support(&fs, "el7").as_deref(),
        Some("os_support_unknown_in_db")
    );
    assert_eq!(not_covered(&fs, "httpd"), None);
    assert_ne!(code, 0);
}

#[test]
fn b01_rpm_origin_unknown_or_different() {
    let db = generator_like_db(vec![rec(
        "CVE-T-FIX",
        "el9",
        "httpd",
        "fixed",
        Some("2.4.62-1.el9"),
        "rhel-vex",
        Some("rhel"),
        None,
        Some(""),
    )]);
    for (vendor, why) in [
        (None, "rpm_origin_unknown"),
        (Some("Example Corp"), "rpm_origin_differs"),
    ] {
        let (code, fs) = assess(
            &db,
            &input(("rhel", "9.6"), &[httpd(vendor)]),
            "origin.json",
        );
        never_safe(&fs, "httpd");
        assert_eq!(
            jr(&fs, "CVE-T-FIX", "httpd").unwrap(),
            ("unverified".into(), why.into())
        );
        assert_eq!(not_covered(&fs, "httpd").as_deref(), Some(why));
        assert_ne!(code, 0);
    }
    // one of two instances of another origin is enough
    let mut inp = input(("rhel", "9.6"), &[httpd(Some(RH))]);
    let mut other = inp.packages[0].clone();
    // a second x86_64 build of another origin (Phase 2-3: a build of
    // another arch is "arch_not_covered_by_db" first; see
    // `a02_builds_of_other_architectures_are_never_judged_by_x86_64_data`)
    other.release = "1.example".into();
    other.vendor = Some("Example Corp".into());
    inp.packages.push(other);
    let (_, fs) = assess(&db, &inp, "origin2.json");
    never_safe(&fs, "httpd");
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("rpm_origin_differs")
    );
}

#[test]
fn b01_no_epel_data_and_no_cve_record() {
    // EPEL Nagios: never covered (EPEL publishes fixes only); no EPEL
    // record is not safety, on RHEL as on Rocky
    let db = generator_like_db(vec![]);
    for (os, v, why) in [
        ("rhel", RH, "package_not_covered_by_db"),
        ("rocky", ROCKY, "distribution_not_covered_by_db"),
    ] {
        let (code, fs) = assess(
            &db,
            &input(
                (os, "9.6"),
                &[
                    ("nagios", "4.5.9", "1.el9", Some(EPEL), Some("")),
                    httpd(Some(v)),
                ],
            ),
            "epel.json",
        );
        assert_eq!(not_covered(&fs, "nagios").as_deref(), Some(why));
        assert_ne!(code, 0);
    }
    // an EPEL fix applies to the EPEL build
    let db = generator_like_db(vec![rec(
        "CVE-T-NAG",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.9-1.el9"),
        "epel-bodhi",
        None,
        Some("epel"),
        Some(""),
    )]);
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "9.6"),
            &[("nagios", "4.5.9", "1.el9", Some(EPEL), Some(""))],
        ),
        "epel-fix.json",
    );
    assert_eq!(jr(&fs, "CVE-T-NAG", "nagios").unwrap().0, "fixed");
    assert_eq!(
        not_covered(&fs, "nagios").as_deref(),
        Some("distribution_not_covered_by_db")
    );
}

#[test]
fn b01_partial_stale_or_failed_sources() {
    for st in ["partial", "stale", "failed"] {
        let mut db = generator_like_db(vec![rec(
            "CVE-T-FIX",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        )]);
        db.sources[0]["status"] = st.into();
        let (code, fs) = assess(&db, &input(("rhel", "9.6"), &[httpd(Some(RH))]), "src.json");
        never_safe(&fs, "httpd");
        assert_eq!(
            jr(&fs, "CVE-T-FIX", "httpd").unwrap(),
            ("unverified".into(), "source_failed".into()),
            "{}",
            st
        );
        assert_eq!(
            jr(&fs, "NW-DB-COVERAGE-SOURCE-FAILED", "httpd")
                .map(|x| x.1)
                .as_deref(),
            Some("coverage_source_failed_records_may_be_missing"),
            "{}",
            st
        );
        assert_ne!(code, 0);
    }
}

// ------------------------------------------------------------ P2-2-B02

fn php(v: &str, r: &str, module: Option<&str>) -> P<'static> {
    let v: &'static str = Box::leak(v.to_string().into_boxed_str());
    let r: &'static str = Box::leak(r.to_string().into_boxed_str());
    let m: Option<&'static str> = module.map(|m| &*Box::leak(m.to_string().into_boxed_str()));
    ("php", v, r, Some(RH), m)
}

fn php_rec(cve: &str, status: &str, fixed: Option<&str>, stream: Option<&str>) -> Value {
    rec(
        cve,
        "el8",
        "php",
        status,
        fixed,
        "rhel-vex",
        Some("rhel"),
        None,
        stream,
    )
}

const P81: &str = "8.1.27-1.module+el8.10.0+1+aaaa";
const P82: &str = "8.2.13-1.module+el8.10.0+1+bbbb";

#[test]
fn b02_a_fix_of_one_stream_never_applies_to_another() {
    // single-stream data: the php 8.1 fix only
    let db = generator_like_db(vec![php_rec(
        "CVE-T-1",
        "fixed",
        Some(P81),
        Some("php:8.1"),
    )]);
    let os = ("rhel", "8.10");
    // the 8.2 build is newer by EVR, but the 8.1 fix says nothing about it
    let (code, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.2.13", "1.module+el8.10.0+1+bbbb", Some("php:8.2"))],
        ),
        "p82.json",
    );
    never_safe(&fs, "php");
    assert_eq!(
        jr(&fs, "CVE-T-1", "php").unwrap(),
        ("unverified".into(), "module_stream_not_covered".into())
    );
    assert_eq!(
        not_covered(&fs, "php").as_deref(),
        Some("module_stream_not_covered_by_db")
    );
    assert_ne!(code, 0);
    // the 8.1 build: judged by the 8.1 data
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.1.27", "1.module+el8.10.0+1+aaaa", Some("php:8.1"))],
        ),
        "p81.json",
    );
    assert_eq!(jr(&fs, "CVE-T-1", "php").unwrap().0, "fixed");
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.1.20", "1.module+el8.9.0+1+aaaa", Some("php:8.1"))],
        ),
        "p81o.json",
    );
    assert_eq!(jr(&fs, "CVE-T-1", "php").unwrap().0, "affected");
    // modular builds are never covered by the absence of records (the
    // streams a source names do not prove that it covers every stream)
    assert_eq!(
        not_covered(&fs, "php").as_deref(),
        Some("module_stream_not_covered_by_db")
    );
}

#[test]
fn b02_multi_stream_data_and_mixed_statuses() {
    let db = generator_like_db(vec![
        php_rec("CVE-T-1", "fixed", Some(P81), Some("php:8.1")),
        php_rec("CVE-T-1", "affected", None, Some("php:8.2")),
        php_rec("CVE-T-2", "fixed", Some(P82), Some("php:8.2")),
        php_rec("CVE-T-2", "fixed", Some(P81), Some("php:8.1")),
        php_rec("CVE-T-3", "not_affected", None, Some("php:8.2")),
        php_rec("CVE-T-4", "unknown", None, Some("php:8.2")),
        php_rec(
            "CVE-T-5",
            "fixed",
            Some("8.2.99-1.module+el8.10.0+1+cccc"),
            Some("php:8.2"),
        ),
    ]);
    let os = ("rhel", "8.10");
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.2.13", "1.module+el8.10.0+1+bbbb", Some("php:8.2"))],
        ),
        "mix.json",
    );
    let j = |c: &str| jr(&fs, c, "php").unwrap().0;
    assert_eq!(j("CVE-T-1"), "affected");
    assert_eq!(j("CVE-T-2"), "fixed");
    assert_eq!(j("CVE-T-3"), "not_affected");
    assert_eq!(j("CVE-T-4"), "unverified");
    assert_eq!(j("CVE-T-5"), "affected");
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.1.27", "1.module+el8.10.0+1+aaaa", Some("php:8.1"))],
        ),
        "mix81.json",
    );
    let j = |c: &str| jr(&fs, c, "php").unwrap();
    assert_eq!(j("CVE-T-1").0, "fixed");
    assert_eq!(j("CVE-T-2").0, "fixed");
    // records of the 8.2 stream only: never applied to 8.1
    assert_eq!(
        j("CVE-T-3"),
        ("unverified".into(), "module_stream_not_covered".into())
    );
    assert_eq!(
        j("CVE-T-5"),
        ("unverified".into(), "module_stream_not_covered".into())
    );
}

#[test]
fn b02_stream_unknown_and_non_modular_builds() {
    let db = generator_like_db(vec![
        php_rec("CVE-T-1", "fixed", Some(P81), Some("php:8.1")),
        php_rec("CVE-T-6", "fixed", Some("8.0.30-1.el8"), Some("")),
    ]);
    let os = ("rhel", "8.10");
    // the module of the build is not known (schema 2 export, or rpm without
    // MODULARITYLABEL): never fixed, even at the fixed EVR
    let (code, fs) = assess(
        &db,
        &input(os, &[php("8.1.27", "1.module+el8.10.0+1+aaaa", None)]),
        "unk.json",
    );
    never_safe(&fs, "php");
    assert_eq!(
        jr(&fs, "CVE-T-1", "php").unwrap(),
        ("unverified".into(), "module_stream_unknown".into())
    );
    assert_eq!(
        not_covered(&fs, "php").as_deref(),
        Some("module_stream_unknown")
    );
    assert_ne!(code, 0);
    // a non-modular build: the record about non-modular builds applies, the
    // module stream record does not; the package is covered
    let (_, fs) = assess(
        &db,
        &input(os, &[php("8.0.30", "1.el8", Some(""))]),
        "nonmod.json",
    );
    assert_eq!(jr(&fs, "CVE-T-6", "php").unwrap().0, "fixed");
    assert_eq!(
        jr(&fs, "CVE-T-1", "php").unwrap(),
        ("unverified".into(), "module_stream_not_covered".into())
    );
    assert_eq!(not_covered(&fs, "php"), None);
    // a record about non-modular builds never applies to a modular one
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[php("8.1.27", "1.module+el8.10.0+1+aaaa", Some("php:8.1"))],
        ),
        "mod.json",
    );
    assert_eq!(
        jr(&fs, "CVE-T-6", "php").unwrap(),
        ("unverified".into(), "module_stream_not_covered".into())
    );
}

#[test]
fn b02_other_packages_of_the_same_aggregation() {
    // httpd and mod_http2 in the httpd:2.4 module stream on EL8
    let db = generator_like_db(vec![
        rec(
            "CVE-T-H",
            "el8",
            "httpd",
            "fixed",
            Some("2.4.37-65.module+el8.10.0+1"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some("httpd:2.4"),
        ),
        rec(
            "CVE-T-H",
            "el8",
            "mod_http2",
            "fixed",
            Some("1.15.7-10.module+el8.10.0+1"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some("httpd:2.4"),
        ),
    ]);
    let os = ("rhel", "8.10");
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[
                (
                    "httpd",
                    "2.4.37",
                    "65.module+el8.10.0+1",
                    Some(RH),
                    Some("httpd:2.4"),
                ),
                (
                    "mod_http2",
                    "1.15.7",
                    "10.module+el8.10.0+1",
                    Some(RH),
                    Some("httpd:2.4"),
                ),
            ],
        ),
        "h24.json",
    );
    assert_eq!(jr(&fs, "CVE-T-H", "httpd").unwrap().0, "fixed");
    assert_eq!(jr(&fs, "CVE-T-H", "mod_http2").unwrap().0, "fixed");
    // the same versions from a non-modular build: not this stream
    let (_, fs) = assess(
        &db,
        &input(
            os,
            &[(
                "httpd",
                "2.4.37",
                "65.module+el8.10.0+1",
                Some(RH),
                Some(""),
            )],
        ),
        "h24n.json",
    );
    never_safe(&fs, "httpd");
}

// ------------------------------------------------ scan and assess agree

/// scan on the host, and scan --export then assess: the same judgments.
fn scan_and_assess(h: &FixtureHost, name: &str) -> (Value, Value) {
    let (_, sv) = json(h, &anchors(true), &["scan"]);
    let p = tmp(name);
    assert_eq!(run(h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let (_, av) = json(h, &anchors(true), &["assess", p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    let pick = |fs: &Value| -> Vec<(String, String, String, String)> {
        let mut v: Vec<_> = fs
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["kind"] == "db")
            .map(|f| {
                (
                    f["id"].as_str().unwrap().to_string(),
                    f["target"].as_str().unwrap().to_string(),
                    f["current"]["judgment"].as_str().unwrap().to_string(),
                    f["current"]["reason"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let s = pick(&sv["findings"]);
    let a = pick(&av["results"][0]["findings"]);
    assert!(!s.is_empty());
    assert_eq!(s, a);
    (sv, av)
}

#[test]
fn scan_and_assess_agree_on_coverage_and_streams() {
    // Rocky 9 host, RHEL-only coverage, a Red Hat record, a php module
    let db = generator_like_db(vec![
        rec(
            "CVE-T-FIX",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
        rec(
            "CVE-T-PHP",
            "el9",
            "php-fpm",
            "fixed",
            Some("8.0.30-1.module+el9.6.0+1"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some("php:8.2"),
        ),
    ]);
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &db.bundle());
    let (sv, _) = scan_and_assess(&h, "agree-rocky.json");
    let fs = &sv["findings"];
    assert_eq!(
        not_covered(fs, "httpd").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    never_safe(fs, "httpd");
    // module labels collected on the host
    let rpm = h.run(Cmd::RpmQuery).unwrap().stdout;
    let labels = rpm_q_as_module(&rpm, |n| {
        if n == "php-fpm" {
            "php:8.2:9060020250101:abcd1234"
        } else {
            "(none)"
        }
    });
    h.cmd(Cmd::RpmQueryModule, Ok((Some(1), labels)));
    let (sv, _) = scan_and_assess(&h, "agree-mod.json");
    let fs = &sv["findings"];
    assert_eq!(
        not_covered(fs, "php-fpm").as_deref(),
        Some("distribution_not_covered_by_db")
    );
    never_safe(fs, "php-fpm");
    // module query failed: every module unknown, never a silent "not modular"
    h.cmd(
        Cmd::RpmQueryModule,
        Err(nagiwrap::host::Unavail::CommandNotFound),
    );
    let (sv, _) = scan_and_assess(&h, "agree-nomod.json");
    let fs = &sv["findings"];
    never_safe(fs, "httpd");
    never_safe(fs, "php-fpm");
}

#[test]
fn scan_and_assess_agree_on_a_covered_rhel_host() {
    // the same fixture host as RHEL 9 with Red Hat builds: covered, the
    // Red Hat fix applies, the absence of other records is "no finding"
    let db = generator_like_db(vec![rec(
        "CVE-T-FIX",
        "el9",
        "httpd",
        "fixed",
        Some("2.4.62-1.el9"),
        "rhel-vex",
        Some("rhel"),
        None,
        Some(""),
    )]);
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "NAME=\"Red Hat Enterprise Linux\"\nVERSION_ID=\"9.6\"\nID=\"rhel\"\nPRETTY_NAME=\"Red Hat Enterprise Linux 9.6 (Plow)\"\n");
    let rpm = h.run(Cmd::RpmQuery).unwrap().stdout.replace(ROCKY, RH);
    h.cmd(Cmd::RpmQuery, Ok((Some(1), rpm)));
    install_bundle(&mut h, &db.bundle());
    let (sv, _) = scan_and_assess(&h, "agree-rhel.json");
    let fs = &sv["findings"];
    assert_eq!(jr(fs, "CVE-T-FIX", "httpd").unwrap().0, "fixed");
    assert_eq!(not_covered(fs, "httpd"), None);
    // EPEL nagios stays unverified
    assert_eq!(
        not_covered(fs, "nagios").as_deref(),
        Some("package_not_covered_by_db")
    );
}

#[test]
fn module_query_runs_only_on_el8_and_later() {
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/os-release",
        "NAME=\"CentOS Linux\"\nVERSION_ID=\"7\"\nID=\"centos\"\nPRETTY_NAME=\"CentOS Linux 7 (Core)\"\n",
    );
    let p = tmp("el7.json");
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    assert!(!h.ran.borrow().contains(&Cmd::RpmQueryModule));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    // not collected on EL7: unknown in the file, "not modular" in the judgment
    assert!(v["packages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["module"].is_null()));
    std::fs::remove_file(&p).unwrap();
    // EL9: collected; a malformed module answer leaves every module unknown
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQueryModule, Ok((Some(1), "garbage\n".into())));
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    assert!(h.ran.borrow().contains(&Cmd::RpmQueryModule));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert!(v["packages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["module"].is_null()));
    std::fs::remove_file(&p).unwrap();
    // the default fixture: every build "not modular"
    let h = FixtureHost::rocky9();
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert!(v["packages"]
        .as_array()
        .unwrap()
        .iter()
        .all(|x| x["module"] == ""));
    std::fs::remove_file(&p).unwrap();
}

// ------------------------------------------------------------ Phase 2-3 (A02)

#[test]
fn a02_builds_of_other_architectures_are_never_judged_by_x86_64_data() {
    // records without arch are about the x86_64 / noarch builds
    let db = generator_like_db(vec![
        rec(
            "CVE-T-FIX",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
        rec(
            "CVE-T-NA",
            "el9",
            "httpd",
            "not_affected",
            None,
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
    ]);
    // the x86_64 build alone: judged
    let (_, fs) = assess(
        &db,
        &input(("rhel", "9.6"), &[httpd(Some(RH))]),
        "arch0.json",
    );
    assert_eq!(jr(&fs, "CVE-T-FIX", "httpd").unwrap().0, "fixed");
    assert_eq!(jr(&fs, "CVE-T-NA", "httpd").unwrap().0, "not_affected");
    assert_eq!(not_covered(&fs, "httpd"), None);
    // an i686 build next to it (multilib), or alone: never fixed or not
    // affected from data about the x86_64 builds
    for keep_x86 in [true, false] {
        let mut inp = input(("rhel", "9.6"), &[httpd(Some(RH))]);
        let mut i686 = inp.packages[0].clone();
        i686.arch = "i686".into();
        if keep_x86 {
            inp.packages.push(i686);
        } else {
            inp.packages = vec![i686];
        }
        let (code, fs) = assess(&db, &inp, "arch1.json");
        never_safe(&fs, "httpd");
        assert_eq!(
            not_covered(&fs, "httpd").as_deref(),
            Some("arch_not_covered_by_db")
        );
        assert_eq!(jr(&fs, "CVE-T-FIX", "httpd").unwrap().0, "unverified");
        assert_eq!(jr(&fs, "CVE-T-NA", "httpd").unwrap().0, "unverified");
        assert_ne!(code, 0);
    }
    // a noarch build is one of the supported builds
    let mut inp = input(("rhel", "9.6"), &[httpd(Some(RH))]);
    inp.packages[0].arch = "noarch".into();
    let (_, fs) = assess(&db, &inp, "arch2.json");
    assert_eq!(not_covered(&fs, "httpd"), None);
    assert_eq!(jr(&fs, "CVE-T-FIX", "httpd").unwrap().0, "fixed");
    // a record that names an arch applies to that arch only
    let db = generator_like_db(vec![{
        let mut r = rec(
            "CVE-T-I686",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        );
        r["arch"] = "i686".into();
        r
    }]);
    let (_, fs) = assess(
        &db,
        &input(("rhel", "9.6"), &[httpd(Some(RH))]),
        "arch3.json",
    );
    assert_eq!(
        jr(&fs, "CVE-T-I686", "httpd").unwrap(),
        ("unverified".into(), "arch_not_covered".into())
    );
}

#[test]
fn a02_unknown_records_for_gaps_make_the_package_unverified() {
    // the generator turns a statement it cannot interpret into an
    // "unknown" record (stream null when the module cannot be read); it
    // outranks fixed and not affected of the same CVE
    let db = generator_like_db(vec![
        rec(
            "CVE-T-GAP",
            "el9",
            "httpd",
            "fixed",
            Some("2.4.62-1.el9"),
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
        rec(
            "CVE-T-GAP",
            "el9",
            "httpd",
            "unknown",
            None,
            "rhel-vex",
            Some("rhel"),
            None,
            None,
        ),
        rec(
            "CVE-T-GAP2",
            "el9",
            "httpd",
            "not_affected",
            None,
            "rhel-vex",
            Some("rhel"),
            None,
            Some(""),
        ),
        rec(
            "CVE-T-GAP2",
            "el9",
            "httpd",
            "unknown",
            None,
            "rhel-vex",
            Some("rhel"),
            None,
            None,
        ),
    ]);
    let (_, fs) = assess(&db, &input(("rhel", "9.6"), &[httpd(Some(RH))]), "gap.json");
    assert_eq!(
        jr(&fs, "CVE-T-GAP", "httpd").unwrap(),
        ("unverified".into(), "vendor_status_unknown".into())
    );
    assert_eq!(
        jr(&fs, "CVE-T-GAP2", "httpd").unwrap(),
        ("unverified".into(), "vendor_status_unknown".into())
    );
    never_safe(&fs, "httpd");
}

// ------------------------------------------------- O01 (Owner ruling, Phase 3-1)
//
// The real Rocky Linux 8 RPMs carry the vendor `Rocky` (Rocky 9 / 10:
// `Rocky Enterprise Software Foundation`). Only on Rocky Linux 8, only for
// statements about Rocky Linux 8 and only the exact string `Rocky` is
// accepted as the Rocky origin. EVR, arch and module stream stay checked.

fn rocky_fix(os: &str, release: &str) -> Value {
    rec(
        "CVE-T-RF",
        os,
        "httpd",
        "fixed",
        Some(&format!("2.4.37-60.{}", release)),
        "rocky-apollo",
        Some("rocky"),
        None,
        Some(""),
    )
}

fn httpd8<'a>(vendor: Option<&'a str>, release: &'a str, module: Option<&'a str>) -> P<'a> {
    ("httpd", "2.4.37", release, vendor, module)
}

#[test]
fn o01_rocky8_vendor_rocky_is_the_rocky_origin() {
    let db = generator_like_db(vec![rocky_fix("el8", "el8")]);
    for vendor in ["Rocky", ROCKY] {
        let (_, fs) = assess(
            &db,
            &input(
                ("rocky", "8.10"),
                &[httpd8(Some(vendor), "65.el8", Some(""))],
            ),
            "o01-r8.json",
        );
        assert_eq!(
            jr(&fs, "CVE-T-RF", "httpd").unwrap().0,
            "fixed",
            "vendor {:?}: {:#}",
            vendor,
            fs
        );
    }
    // the EVR is still compared: an older build is affected
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "8.10"),
            &[httpd8(Some("Rocky"), "50.el8", Some(""))],
        ),
        "o01-r8-old.json",
    );
    assert_eq!(jr(&fs, "CVE-T-RF", "httpd").unwrap().0, "affected");
    // the module stream is still compared: a modular build is never judged
    // by a statement about non-modular builds
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "8.10"),
            &[httpd8(
                Some("Rocky"),
                "65.module+el8.10.0+1+abcd",
                Some("httpd:2.4"),
            )],
        ),
        "o01-r8-mod.json",
    );
    never_safe(&fs, "httpd");
    assert_eq!(jr(&fs, "CVE-T-RF", "httpd").unwrap().0, "unverified");
}

#[test]
fn o01_rocky_is_not_accepted_elsewhere_or_partially() {
    // Rocky Linux 9: `Rocky` is not the vendor of Rocky 9 builds
    let db9 = generator_like_db(vec![rocky_fix("el9", "el9")]);
    let (_, fs) = assess(
        &db9,
        &input(
            ("rocky", "9.6"),
            &[("httpd", "2.4.37", "65.el9", Some("Rocky"), Some(""))],
        ),
        "o01-r9.json",
    );
    never_safe(&fs, "httpd");
    assert_eq!(
        jr(&fs, "CVE-T-RF", "httpd").unwrap(),
        ("unverified".into(), "rpm_origin_differs".into())
    );
    // Rocky Linux 8: only the exact string
    let db = generator_like_db(vec![rocky_fix("el8", "el8")]);
    for vendor in [
        "rocky",
        "ROCKY",
        "Rock",
        "Rocky ",
        " Rocky",
        "Rocky\n",
        "Rocky Linux",
        "RockyX",
        "Rocky Enterprise",
        "Rocky Enterprise Software Foundation ",
        "R\u{043e}cky", // look-alike (Cyrillic o)
        "",
    ] {
        let (_, fs) = assess(
            &db,
            &input(
                ("rocky", "8.10"),
                &[httpd8(Some(vendor), "65.el8", Some(""))],
            ),
            "o01-partial.json",
        );
        never_safe(&fs, "httpd");
        // an empty value, a control or a non-ASCII character makes the package information unusable
        // (the export's validation), which is unverified too
        let why = if vendor.is_empty() || vendor.contains('\n') || !vendor.is_ascii() {
            "package_info_unavailable"
        } else {
            "rpm_origin_differs"
        };
        assert_eq!(
            jr(&fs, "CVE-T-RF", "httpd").unwrap(),
            ("unverified".into(), why.into()),
            "vendor {:?}",
            vendor
        );
    }
    // `Rocky` is never the origin of RHEL, CentOS or EPEL statements
    for (os, dist, src, repo) in [
        (("rhel", "8.10"), "rhel", "rhel-vex", None),
        (("centos", "8"), "centos", "rhel-vex", None),
        (("rocky", "8.10"), "rocky", "epel-bodhi", Some("epel")),
    ] {
        let r = rec(
            "CVE-T-X",
            "el8",
            "httpd",
            "fixed",
            Some("2.4.37-60.el8"),
            src,
            if repo.is_some() { None } else { Some(dist) },
            repo,
            Some(""),
        );
        let (_, fs) = assess(
            &generator_like_db(vec![r]),
            &input(os, &[httpd8(Some("Rocky"), "65.el8", Some(""))]),
            "o01-other.json",
        );
        never_safe(&fs, "httpd");
        assert_eq!(
            jr(&fs, "CVE-T-X", "httpd").unwrap(),
            ("unverified".into(), "rpm_origin_differs".into()),
            "{:?}",
            os
        );
    }
}

#[test]
fn o01_coverage_accepts_rocky_only_on_rocky8() {
    // a complete source for Rocky (synthetic: the real Rocky source is
    // fixes-only and never claims coverage)
    let mut db = generator_like_db(vec![]);
    db.sources.push(src("rocky-complete", "ok", "complete"));
    for o in ["el8", "el9"] {
        db.coverage
            .push(cov(o, "rocky", ROCKY, &["httpd"], &["rocky-complete"]));
    }
    // Rocky 8 + `Rocky`: covered (no NOT-COVERED finding)
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "8.10"),
            &[httpd8(Some("Rocky"), "65.el8", Some(""))],
        ),
        "o01-cov8.json",
    );
    assert_eq!(not_covered(&fs, "httpd"), None, "{:#}", fs);
    // ... but an aarch64 build is not covered by x86_64 data
    let mut inp = input(
        ("rocky", "8.10"),
        &[httpd8(Some("Rocky"), "65.el8", Some(""))],
    );
    inp.packages[0].arch = "aarch64".into();
    let (_, fs) = assess(&db, &inp, "o01-cov8-arch.json");
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("arch_not_covered_by_db")
    );
    // Rocky 9 + `Rocky`: not the Rocky 9 vendor
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "9.6"),
            &[("httpd", "2.4.37", "65.el9", Some("Rocky"), Some(""))],
        ),
        "o01-cov9.json",
    );
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("rpm_origin_differs")
    );
    // Rocky 8 + a partial string: not covered
    let (_, fs) = assess(
        &db,
        &input(
            ("rocky", "8.10"),
            &[httpd8(Some("Rocky Linux"), "65.el8", Some(""))],
        ),
        "o01-cov8p.json",
    );
    assert_eq!(
        not_covered(&fs, "httpd").as_deref(),
        Some("rpm_origin_differs")
    );
}
