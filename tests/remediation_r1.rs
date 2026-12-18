//! Phase 1a-R1 regression tests: P1a-B01 (no silent truncation of the
//! diagnostics, strict package collection), P1a-B02 (conservative
//! dedicated-host judgment) and P1a-NB01..NB04. Fixture tests on an
//! in-memory host; not real-host tests on EL7–EL10.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::{Cmd, Unavail, PACKAGES};
use nagiwrap::parse::{rpm_q_strict, Pkg};
use nagiwrap::vuln::VulnInput;
use serde_json::Value;
use std::path::PathBuf;

const NTA: &TrustAnchors = &TrustAnchors::empty();
const DB_FROM: &str = "2026-11-30T00:00:00Z";
const DB_TO: &str = "2026-12-07T00:00:00Z";

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("nagiwrap-r1");
    std::fs::create_dir_all(&d).unwrap();
    // Explicit mode, independent of the caller's umask (Phase 1b-R1,
    // P1B-T01): with umask 0002 the directory would be group-writable and
    // the export would (correctly) be refused.
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let p = d.join(format!("{}-{}", std::process::id(), name));
    let _ = std::fs::remove_file(&p);
    p
}

/// Complete `rpm -q` output: `rpm_body` and the end-marker line.
fn rpm_lines(lines: &[(String, String, String)]) -> String {
    with_end(&rpm_body(lines))
}

fn with_end(body: &str) -> String {
    format!(
        "{}package {} is not installed\n",
        body,
        nagiwrap::host::RPM_END_SENTINEL
    )
}

/// `rpm -q` lines for the given packages; every other name in PACKAGES
/// answered "not installed" (no end marker).
fn rpm_body(lines: &[(String, String, String)]) -> String {
    let mut s = String::new();
    for (n, v, r) in lines {
        s.push_str(&format!(
            "{}\t(none)\t{}\t{}\tx86_64\t{}\n",
            n,
            v,
            r,
            vendor_for(n)
        ));
    }
    for n in PACKAGES {
        if !lines.iter().any(|(p, _, _)| p == n) {
            s.push_str(&format!("package {} is not installed\n", n));
        }
    }
    s
}

fn l(n: &str, v: &str, r: &str) -> (String, String, String) {
    (n.into(), v.into(), r.into())
}

/// `n` package instances in total; the nagios instance is the last one.
fn instances(n: usize, nagios_version: &str) -> Vec<(String, String, String)> {
    let mut v: Vec<_> = (0..n - 1)
        .map(|i| l("php-common", &format!("8.0.{}", i), "1.el9"))
        .collect();
    v.push(l("nagios", nagios_version, "1.el9"));
    v
}

fn host_with_rpm(out: &str) -> FixtureHost {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Ok((Some(1), out.to_string())));
    install_db(&mut h, DB_FROM, DB_TO, true, &fix_nagios("4.5.9-1.el9_6.1"));
    h
}

/// A host without Nagios carrying the same signed DB bundle as `h`.
fn online_from(h: &FixtureHost) -> FixtureHost {
    let mut o = FixtureHost::empty();
    o.file(
        "/var/lib/nagiwrap/db/db.store",
        &h.content("/var/lib/nagiwrap/db/db.store"),
    );
    o
}

fn online_db(fixes: &str) -> FixtureHost {
    let mut h = FixtureHost::empty();
    install_db(&mut h, DB_FROM, DB_TO, true, fixes);
    h
}

fn db_findings(fs: &Value) -> Vec<(String, String, String)> {
    fs.as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "db")
        .map(|f| {
            (
                f["id"].as_str().unwrap().into(),
                f["current"]["judgment"].as_str().unwrap().into(),
                f["current"]["reason"].as_str().unwrap().into(),
            )
        })
        .collect()
}

/// scan, export and assess the same host; returns (scan JSON, export JSON,
/// assess result JSON, assess exit code).
fn scan_export_assess(h: &FixtureHost, tag: &str) -> (Value, Value, Value, i32) {
    let (_, scan) = json(h, &anchors(true), &["scan"]);
    let p = tmp(tag);
    let o = run(h, &["scan", "--export", p.to_str().unwrap()]);
    let export: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    // V-06: an export that cannot support a judgment exits 3, never 0.
    let complete = export["collection"]["packages"] == "ok" && export["collection"]["os"] == "ok";
    assert_eq!(o.code, if complete { 0 } else { 3 }, "{}", o.stderr);
    let online = online_from(h);
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    (scan, export, v["results"][0].clone(), code)
}

fn never_safe(findings: &[(String, String, String)]) {
    for (id, j, _) in findings {
        assert!(
            j != "not_affected" && j != "fixed",
            "{} judged {} from incomplete information",
            id,
            j
        );
    }
}

// ================================================================= B01

#[test]
fn b01_strict_parser_bounds_63_64_65() {
    for n in [63usize, 64] {
        let out = rpm_body(&instances(n, "4.5.8"));
        assert_eq!(rpm_q_strict(&out, PACKAGES, 64).unwrap().len(), n);
    }
    let out = rpm_body(&instances(65, "4.5.8"));
    assert_eq!(rpm_q_strict(&out, PACKAGES, 64), Err(Unavail::TooLarge));
    let out = rpm_body(&instances(100, "4.5.8"));
    assert_eq!(rpm_q_strict(&out, PACKAGES, 64), Err(Unavail::TooLarge));
}

#[test]
fn b01_64_instances_with_vulnerable_last_is_detected_everywhere() {
    for n in [63usize, 64] {
        let h = host_with_rpm(&rpm_lines(&instances(n, "4.5.8")));
        let (scan, export, r, code) = scan_export_assess(&h, &format!("n{}.json", n));
        assert_eq!(export["collection"]["packages"], "ok");
        assert_eq!(
            export["packages"].as_array().unwrap().len(),
            n,
            "never truncated"
        );
        assert_eq!(judgment(&scan, "TEST-0001"), "affected");
        assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
        assert_eq!(code, 1);
    }
}

#[test]
fn b01_over_the_bound_is_unavailable_never_truncated() {
    // The vulnerable instance sits beyond the bound (65th): truncating to 64
    // would have hidden it. Collection must fail instead.
    for n in [65usize, 80] {
        let h = host_with_rpm(&rpm_lines(&instances(n, "4.5.8")));
        let (scan, export, r, code) = scan_export_assess(&h, &format!("over{}.json", n));
        assert_eq!(export["collection"]["packages"], "unavailable");
        assert_eq!(export["packages"].as_array().unwrap().len(), 0);
        assert_eq!(
            finding(&scan, "NW-DB-VULNERABILITIES")["current"]["reason"],
            "package_info_unavailable"
        );
        assert_eq!(judgment(&scan, "TEST-0001"), "unverified");
        never_safe(&db_findings(&scan["findings"]));
        never_safe(&db_findings(&r["findings"]));
        assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
        assert_eq!(code, 2);
    }
}

#[test]
fn b01_multiple_versions_of_one_name_survive_export() {
    let h = host_with_rpm(&rpm_lines(&[
        l("nagios", "4.5.10", "1.el9"),
        l("nagios", "4.5.8", "1.el9"),
        l("httpd", "2.4.62", "4.el9"),
    ]));
    let (scan, export, r, code) = scan_export_assess(&h, "multi.json");
    let names: Vec<&str> = export["packages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["nagios", "nagios", "httpd"]);
    assert_eq!(judgment(&scan, "TEST-0001"), "affected");
    assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
    assert_eq!(code, 1);
}

#[test]
fn b01_malformed_or_inconsistent_rpm_output_is_never_safe() {
    let good = rpm_body(&[
        l("nagios", "4.5.10", "1.el9"),
        l("httpd", "2.4.62", "4.el9"),
    ]);
    let mut cases: Vec<(&str, String)> = vec![
        ("garbage line", format!("{}this is not rpm output\n", good)),
        (
            "unqueried name",
            format!("{}openssl\t(none)\t3.2.2\t1.el9\tx86_64\tX\n", good),
        ),
        ("bad epoch", good.replace("nagios\t(none)", "nagios\tx1")),
        (
            "dash in release",
            good.replace("1.el9\tx86_64", "1-el9\tx86_64"),
        ),
        (
            "missing name",
            good.replace("package audit is not installed\n", ""),
        ),
        (
            "contradiction",
            format!(
                "{}package nagios is not installed\n",
                good.replace("package nagios-common is not installed\n", "")
            ),
        ),
        (
            "duplicate not-installed",
            format!("{}package audit is not installed\n", good),
        ),
        ("empty", String::new()),
        ("blank line", format!("{}\n", good)),
    ];
    // every case above, as rpm would print it with the end marker last
    for c in cases.iter_mut() {
        c.1 = with_end(&c.1);
    }
    // AT-NB03: cut short (no end marker), including a cut between two
    // instances of the last queried name that hides the vulnerable one
    let mut two = rpm_body(&[
        l("httpd", "2.4.62", "4.el9"),
        l("nagios", "4.5.10", "1.el9"),
    ]);
    two.push_str("nagios\t(none)\t4.5.8\t1.el9\ti686\tFedora Project\n");
    let cut_body = rpm_body(&[
        l("httpd", "2.4.62", "4.el9"),
        l("nagios", "4.5.10", "1.el9"),
    ]);
    cases.push(("no end marker", good.clone()));
    cases.push(("end marker not last", format!("{}{}", with_end(""), good)));
    cases.push((
        "cut end marker",
        format!(
            "{}package {} is not",
            good,
            nagiwrap::host::RPM_END_SENTINEL
        ),
    ));
    cases.push(("cut between instances", cut_body));
    cases.push(("two end markers", with_end(&with_end(&good))));
    for (what, out) in cases {
        let h = host_with_rpm(&out);
        let (scan, export, r, _) = scan_export_assess(&h, "bad.json");
        assert_eq!(export["collection"]["packages"], "unavailable", "{}", what);
        assert_eq!(judgment(&scan, "TEST-0001"), "unverified", "{}", what);
        never_safe(&db_findings(&scan["findings"]));
        never_safe(&db_findings(&r["findings"]));
    }
    // the good output itself is accepted (and nagios 4.5.10 is fixed)
    let (scan, _, _, _) = scan_export_assess(&host_with_rpm(&with_end(&good)), "goodrpm.json");
    assert_eq!(judgment(&scan, "TEST-0001"), "fixed");
    // the complete output with the older second instance is "affected"
    let (scan, _, _, _) = scan_export_assess(&host_with_rpm(&with_end(&two)), "tworpm.json");
    assert_eq!(judgment(&scan, "TEST-0001"), "affected");
}

#[test]
fn b01_killed_rpm_is_unavailable() {
    let mut h = host_with_rpm("");
    h.cmd(
        Cmd::RpmQuery,
        Ok((None, rpm_lines(&[l("nagios", "4.5.10", "1.el9")]))),
    );
    let (_, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "TEST-0001"), "unverified");
}

#[test]
fn b01_scan_export_assess_agree_for_normal_hosts() {
    for (tag, evr, expect) in [
        ("affected", "4.5.9-1.el9_6.1", "affected"),
        ("fixed", "4.5.0-1.el9", "fixed"),
    ] {
        let mut h = FixtureHost::rocky9();
        install_db(&mut h, DB_FROM, DB_TO, true, &fix_nagios(evr));
        let (scan, export, r, _) = scan_export_assess(&h, &format!("agree-{}.json", tag));
        assert_eq!(export["collection"]["packages"], "ok");
        assert_eq!(judgment(&scan, "TEST-0001"), expect);
        assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
    }
    // nagios not installed on the scanned host: not_affected in both
    let mut h = FixtureHost::rocky9();
    h.no_nagios();
    install_db(&mut h, DB_FROM, DB_TO, true, &fix_nagios("4.5.9-1.el9_6.1"));
    let (scan, _, r, _) = scan_export_assess(&h, "agree-none.json");
    assert_eq!(judgment(&scan, "TEST-0001"), "not_affected");
    assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
}

#[test]
fn b01_generated_export_always_reads_back() {
    // render() refuses to produce anything assess would not accept as the
    // same input; normal and unavailable cases both read back.
    let base = VulnInput {
        collected_at: nagiwrap::parse::parse_utc(T0).unwrap(),
        os_id: Some("rocky".into()),
        os_version_id: Some("9.6".into()),
        arch: Some("x86_64".into()),
        packages_ok: true,
        packages: (0..64)
            .map(|i| Pkg {
                name: "php-common".into(),
                epoch: Some("1".into()),
                version: format!("8.0.{}", i),
                release: "1.el9".into(),
                arch: "x86_64".into(),
                vendor: Some(vendor_for("x").into()),
                module: None,
            })
            .collect(),
        queried: PACKAGES.iter().map(|s| s.to_string()).collect(),
        nagios_non_rpm: Some(false),
    };
    let t = nagiwrap::export::render(&base).unwrap();
    assert_eq!(nagiwrap::export::parse(&t).unwrap(), base);
    // 65 instances: explicitly unavailable, still a valid file
    let mut over = base.clone();
    over.packages.push(over.packages[0].clone());
    let t = nagiwrap::export::render(&over).unwrap();
    let back = nagiwrap::export::parse(&t).unwrap();
    assert!(!back.packages_ok && back.packages.is_empty());
    // a package the schema cannot carry: unavailable, not dropped silently
    let mut bad = base.clone();
    bad.packages[3].version = "1;x".into();
    let back = nagiwrap::export::parse(&nagiwrap::export::render(&bad).unwrap()).unwrap();
    assert!(!back.packages_ok && back.packages.is_empty());
}

#[test]
fn b01_export_with_missing_fields_is_rejected_not_guessed() {
    let mut h = FixtureHost::rocky9();
    install_db(&mut h, DB_FROM, DB_TO, true, &fix_nagios("4.5.9-1.el9_6.1"));
    let p = tmp("missing.json");
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let good: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    std::fs::remove_file(&p).unwrap();
    let online = online_db(&fix_nagios("4.5.9-1.el9_6.1"));
    let mut cases = Vec::new();
    let mut v = good.clone();
    v["collection"]
        .as_object_mut()
        .unwrap()
        .remove("packages_queried");
    cases.push(v);
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("packages");
    cases.push(v);
    let mut v = good.clone();
    v["collection"]["packages_queried"] = serde_json::json!([]);
    cases.push(v);
    let mut v = good.clone();
    v["collection"]["packages_queried"] = serde_json::json!(["httpd", "httpd"]);
    cases.push(v);
    for (i, c) in cases.iter().enumerate() {
        let p = tmp(&format!("missing{}.json", i));
        std::fs::write(&p, serde_json::to_string(c).unwrap()).unwrap();
        let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
        assert_eq!(v["results"][0]["status"], "rejected", "case {}", i);
        assert_eq!(code, 3);
        std::fs::remove_file(&p).unwrap();
    }
}

// ================================================================= NB03

#[test]
fn nb03_package_outside_the_collection_is_not_collected() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        DB_FROM,
        DB_TO,
        true,
        "[{\"id\":\"TEST-0100\",\"package\":\"openssl\",\"os\":\"el9\",\"fixed_evr\":\"3.2.2-1.el9\",\"source\":\"test-src\",\"kev\":false}]",
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "TEST-0100"), "unverified");
    assert_eq!(
        finding(&v, "TEST-0100")["current"]["reason"],
        "package_not_collected"
    );
    assert_ne!(code, 0);

    // an export that queried only httpd says nothing about nagios
    let input = VulnInput {
        collected_at: nagiwrap::parse::parse_utc(T0).unwrap(),
        os_id: Some("rocky".into()),
        os_version_id: Some("9.6".into()),
        arch: Some("x86_64".into()),
        packages_ok: true,
        packages: vec![Pkg {
            name: "httpd".into(),
            epoch: None,
            version: "2.4.62".into(),
            release: "4.el9".into(),
            arch: "x86_64".into(),
            vendor: Some(vendor_for("x").into()),
            module: Some("".into()),
        }],
        queried: vec!["httpd".into()],
        nagios_non_rpm: Some(false),
    };
    let p = tmp("queried.json");
    std::fs::write(&p, nagiwrap::export::render(&input).unwrap()).unwrap();
    let online = online_db(&fix_nagios("4.5.9-1.el9_6.1"));
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    let f = &db_findings(&v["results"][0]["findings"])[0];
    assert_eq!(
        (f.1.as_str(), f.2.as_str()),
        ("unverified", "package_not_collected")
    );
    assert_eq!(code, 2);
    std::fs::remove_file(&p).unwrap();
}

// ================================================================= NB01

#[test]
fn nb01_duplicate_keys_are_rejected_at_every_level() {
    let mut h = FixtureHost::rocky9();
    install_db(&mut h, DB_FROM, DB_TO, true, &fix_nagios("4.5.9-1.el9_6.1"));
    let p = tmp("dup-src.json");
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let good = std::fs::read_to_string(&p).unwrap();
    std::fs::remove_file(&p).unwrap();
    assert!(nagiwrap::export::parse(&good).is_ok());
    // insert `"k": other,` in front of the first `"k": v`
    let dup = |kv: &str, other: &str| {
        assert!(good.contains(kv), "{}", kv);
        let key = kv.split(':').next().unwrap();
        good.replacen(kv, &format!("{}: {}, {}", key, other, kv), 1)
    };
    let cases = [
        // the same value twice is rejected too
        dup("\"schema_version\": 3", "3"),
        dup("\"id\": \"rocky\"", "\"centos\""),
        dup("\"packages\": \"ok\"", "\"unavailable\""),
        dup("\"version\": \"4.5.9\"", "\"9.9.9\""),
        dup("\"name\": \"nagiwrap\"", "\"nagiwrap\""),
    ];
    let online = online_db(&fix_nagios("4.5.9-1.el9_6.1"));
    for (i, c) in cases.iter().enumerate() {
        assert_eq!(
            nagiwrap::export::parse(c),
            Err("duplicate key in JSON object".to_string()),
            "case {}",
            i
        );
        let f = tmp(&format!("dup{}.json", i));
        std::fs::write(&f, c).unwrap();
        let (code, v) = json(&online, &anchors(true), &["assess", f.to_str().unwrap()]);
        assert_eq!(v["results"][0]["status"], "rejected");
        assert_eq!(code, 3);
        std::fs::remove_file(&f).unwrap();
    }
}

// ================================================================= NB04

fn two_source_db(h: &mut FixtureHost, fixes: &str) {
    let mut s = spec_from_fixes(DB_FROM, DB_TO, true, fixes);
    s.sources.push(source("test-src-b", "failed"));
    install_bundle(h, &s.bundle());
}

#[test]
fn nb04_failed_source_without_records_is_still_unverified() {
    // The failed source has no records at all: absence is not safety.
    let mut h = FixtureHost::rocky9();
    two_source_db(&mut h, "[]");
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "partial");
    let f = finding(&v, "NW-DB-SOURCE-FAILED");
    assert_eq!(f["target"], "test-src-b");
    assert_eq!(f["current"]["judgment"], "unverified");
    assert_eq!(
        f["current"]["reason"],
        "source_failed_records_may_be_missing"
    );
    assert_eq!(code, 2, "never 0 with a failed source");
    let t = run_with(&h, &anchors(true), &["scan"]);
    assert!(t.stdout.contains("NW-DB-SOURCE-FAILED"));
    assert_eq!(t.code, 2);

    // a fixed record from the healthy source does not make it 0 either
    let mut h = FixtureHost::rocky9();
    two_source_db(&mut h, &fix_nagios("4.5.0-1.el9"));
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "TEST-0001"), "fixed");
    assert_eq!(code, 2);
    // an affected record from the healthy source is still a risk (1)
    let mut h = FixtureHost::rocky9();
    two_source_db(&mut h, &fix_nagios("4.5.9-1.el9_6.1"));
    assert_eq!(json(&h, &anchors(true), &["scan"]).0, 1);

    // assess: same rule
    let p = tmp("nb04.json");
    assert_eq!(
        run(
            &FixtureHost::rocky9(),
            &["scan", "--export", p.to_str().unwrap()]
        )
        .code,
        0
    );
    let mut online = FixtureHost::empty();
    two_source_db(&mut online, "[]");
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    assert!(v["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["id"] == "NW-DB-SOURCE-FAILED"));
    assert_eq!(code, 2);
    std::fs::remove_file(&p).unwrap();
}

// ================================================================= B02

fn dedicated(h: &FixtureHost) -> (String, Vec<String>) {
    let (_, v) = json(h, NTA, &["scan"]);
    let reasons = v["apache"]["dedicated_host_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_string())
        .collect();
    (
        v["apache"]["dedicated_host"].as_str().unwrap().to_string(),
        reasons,
    )
}

fn expect(h: &FixtureHost, want: &str, reason_part: &str) {
    let (d, r) = dedicated(h);
    assert_eq!(d, want, "{:?}", r);
    assert!(
        reason_part.is_empty() || r.iter().any(|x| x.contains(reason_part)),
        "no reason containing {:?} in {:?}",
        reason_part,
        r
    );
}

fn append(h: &mut FixtureHost, path: &str, text: &str) {
    let c = h.content(path) + text;
    h.file(path, &c);
}

/// Set one property of one unit in the `systemctl show` output.
fn unit_prop(h: &mut FixtureHost, unit: &str, key: &str, value: &str) {
    let out = h
        .cmds
        .iter()
        .find(|(c, _)| *c == Cmd::SystemctlShow)
        .and_then(|(_, r)| r.as_ref().ok())
        .map(|(_, s)| s.clone())
        .unwrap();
    let blocks: Vec<String> = out
        .split("\n\n")
        .map(|b| {
            if b.lines().any(|l| l == format!("Id={}", unit)) {
                b.lines()
                    .map(|l| {
                        if l.starts_with(&format!("{}=", key)) {
                            format!("{}={}", key, value)
                        } else {
                            l.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                b.to_string()
            }
        })
        .collect();
    h.cmd(Cmd::SystemctlShow, Ok((Some(0), blocks.join("\n\n"))));
}

fn with_mod_ssl(h: &mut FixtureHost) {
    h.cmd(
        Cmd::RpmQuery,
        Ok((
            Some(1),
            rpm_q(&[
                ("nagios", "4.5.9", "1.el9"),
                ("nagios-common", "4.5.9", "1.el9"),
                ("httpd", "2.4.62", "4.el9"),
                ("httpd-core", "2.4.62", "4.el9"),
                ("mod_ssl", "2.4.62", "4.el9"),
                ("php-fpm", "8.0.30", "3.el9"),
                ("audit", "3.1.5", "4.el9"),
            ]),
        )),
    );
    let mut owned = ROCKY9_OWNED.join("\n");
    owned.push_str("\n/etc/httpd/conf.d/ssl.conf\npackage php is not installed\npackage mod_http2 is not installed\n");
    h.cmd(Cmd::RpmQueryList, Ok((Some(1), owned)));
}

const STOCK_SSL: &str = "Listen 443 https\nSSLPassPhraseDialog exec:/usr/libexec/httpd-ssl-pass-dialog\n<VirtualHost _default_:443>\n#DocumentRoot \"/var/www/html\"\nSSLEngine on\n</VirtualHost>\n";

#[test]
fn b02_stock_host_is_yes() {
    expect(&FixtureHost::rocky9(), "yes", "");
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    h.file("/etc/httpd/conf.d/ssl.conf", STOCK_SSL);
    expect(&h, "yes", "");
}

#[test]
fn b02_custom_alias_inside_known_files_is_no() {
    for (file, line) in [
        (
            "/etc/httpd/conf.d/autoindex.conf",
            "Alias /app \"/opt/app\"\n",
        ),
        (
            "/etc/httpd/conf.d/welcome.conf",
            "AliasMatch ^/x(.*) /srv/x$1\n",
        ),
        (
            "/etc/httpd/conf.d/nagios.conf",
            "Alias /grafana /usr/share/grafana\n",
        ),
        (
            "/etc/httpd/conf/httpd.conf",
            "ScriptAlias /tools/ \"/opt/tools/\"\n",
        ),
        (
            "/etc/httpd/conf.modules.d/00-base.conf",
            "ScriptAliasMatch ^/y /opt/y\n",
        ),
        ("/etc/httpd/conf.d/userdir.conf", "UserDir public_html\n"),
        (
            "/etc/httpd/conf.d/php.conf",
            "RewriteRule ^/app/(.*) http://127.0.0.1:8080/$1 [P,L]\n",
        ),
        (
            "/etc/httpd/conf.d/autoindex.conf",
            "ProxyPass /api http://127.0.0.1:9000/\n",
        ),
    ] {
        let mut h = FixtureHost::rocky9();
        append(&mut h, file, line);
        let (d, r) = dedicated(&h);
        assert_eq!(d, "no", "{} {}: {:?}", file, line, r);
    }
}

#[test]
fn b02_virtual_hosts_in_ssl_conf() {
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    h.file(
        "/etc/httpd/conf.d/ssl.conf",
        &format!(
            "{}<VirtualHost *:8443>\nServerName app.example.invalid\n</VirtualHost>\n",
            STOCK_SSL
        ),
    );
    expect(&h, "no", "VirtualHost");
    // the stock ssl.conf without mod_ssl installed is not a stock file
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf.d/ssl.conf", STOCK_SSL);
    expect(&h, "unknown", "ssl.conf is not from its package");
}

#[test]
fn b02_server_root_listen_include_and_overlong_are_unknown() {
    let mut h = FixtureHost::rocky9();
    let c = h
        .content("/etc/httpd/conf/httpd.conf")
        .replace("ServerRoot \"/etc/httpd\"", "ServerRoot \"/opt/httpd\"");
    h.file("/etc/httpd/conf/httpd.conf", &c);
    expect(&h, "unknown", "ServerRoot");

    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/httpd/conf/httpd.conf",
        "Include /opt/other/*.conf\n",
    );
    expect(&h, "unknown", "Include");

    let mut h = FixtureHost::rocky9();
    append(&mut h, "/etc/httpd/conf/httpd.conf", "Listen 8080\n");
    expect(&h, "unknown", "Listen 8080");

    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/httpd/conf.d/welcome.conf",
        &format!("# {}\n", "x".repeat(20_000)),
    );
    expect(&h, "unknown", "line too long");
}

#[test]
fn b02_too_many_or_unreadable_config_files_are_unknown() {
    let mut h = FixtureHost::rocky9();
    for i in 0..300 {
        h.file(
            &format!("/etc/httpd/conf.modules.d/{:03}-x.conf", i + 100),
            "# nothing\n",
        );
    }
    expect(&h, "unknown", "too many Apache configuration files");

    let mut h = FixtureHost::rocky9();
    h.set("/etc/httpd/conf.d/welcome.conf", Node::Denied);
    expect(&h, "unknown", "apache_config_unreadable");
}

#[test]
fn b02_systemd_start_arguments_and_drop_ins() {
    let mut h = FixtureHost::rocky9();
    unit_prop(
        &mut h,
        "httpd.service",
        "ExecStart",
        "{ path=/usr/sbin/httpd ; argv[]=/usr/sbin/httpd -f /opt/other/httpd.conf -DFOREGROUND ; ignore_errors=no }",
    );
    expect(&h, "unknown", "custom start arguments");

    let mut h = FixtureHost::rocky9();
    unit_prop(&mut h, "httpd.service", "ExecStart", "");
    expect(&h, "unknown", "start command unavailable");

    let mut h = FixtureHost::rocky9();
    unit_prop(
        &mut h,
        "httpd.service",
        "FragmentPath",
        "/etc/systemd/system/httpd.service",
    );
    expect(&h, "unknown", "unit file overridden");

    // drop-in shipped by php-fpm (orders httpd after php-fpm): harmless
    let mut h = FixtureHost::rocky9();
    h.file(
        "/usr/lib/systemd/system/httpd.service.d/php-fpm.conf",
        "[Unit]\nWants=php-fpm.service\n",
    );
    unit_prop(
        &mut h,
        "httpd.service",
        "DropInPaths",
        "/usr/lib/systemd/system/httpd.service.d/php-fpm.conf",
    );
    expect(&h, "yes", "");
    // a drop-in that changes the command line
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/systemd/system/httpd.service.d/override.conf",
        "[Service]\nExecStart=\nExecStart=/usr/sbin/httpd -f /opt/x.conf -DFOREGROUND\n",
    );
    unit_prop(
        &mut h,
        "httpd.service",
        "DropInPaths",
        "/etc/systemd/system/httpd.service.d/override.conf",
    );
    expect(&h, "unknown", "drop-in changes the service");
    // an unreadable drop-in
    let mut h = FixtureHost::rocky9();
    h.set("/etc/systemd/system/httpd.service.d/x.conf", Node::Denied);
    unit_prop(
        &mut h,
        "httpd.service",
        "DropInPaths",
        "/etc/systemd/system/httpd.service.d/x.conf",
    );
    expect(&h, "unknown", "drop-in unreadable");

    // OPTIONS from /etc/sysconfig/httpd (EL7 style EnvironmentFile)
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/sysconfig/httpd",
        "LANG=C\nOPTIONS=\"-f /opt/x.conf\"\n",
    );
    unit_prop(
        &mut h,
        "httpd.service",
        "EnvironmentFiles",
        "/etc/sysconfig/httpd (ignore_errors=no)",
    );
    expect(&h, "unknown", "OPTIONS set in /etc/sysconfig/httpd");
    let mut h = FixtureHost::rocky9();
    h.file("/etc/sysconfig/httpd", "# OPTIONS=\nLANG=C\n");
    unit_prop(
        &mut h,
        "httpd.service",
        "EnvironmentFiles",
        "/etc/sysconfig/httpd (ignore_errors=no)",
    );
    expect(&h, "yes", "");
    let mut h = FixtureHost::rocky9();
    unit_prop(&mut h, "httpd.service", "Environment", "LANG=C OPTIONS=-DX");
    expect(&h, "unknown", "sets OPTIONS");

    // a second Apache instance (httpd@.service)
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/systemd/system/multi-user.target.wants/httpd@app.service",
        "",
    );
    expect(&h, "unknown", "httpd instance unit");
}

#[test]
fn final_b01_truncated_rpm_verify_output_is_unknown() {
    // The end marker is always the last name passed to rpm -V.
    let argv = Cmd::RpmVerify.argv().1;
    assert_eq!(argv.last().copied(), Some(nagiwrap::host::RPM_END_SENTINEL));
    // rpm -V stopped part way (for example by a signal from a process of
    // the same uid): exit 1 with some real lines but without the final
    // marker line. Never read as a complete, shorter result.
    for out in [
        "S.5....T.  c /etc/nagios/nagios.cfg\n".to_string(),
        "package mod_ssl is not installed\n".to_string(),
        // marker not last
        format!(
            "package {} is not installed\nS.5....T.  c /etc/x\n",
            nagiwrap::host::RPM_END_SENTINEL
        ),
    ] {
        for code in [Some(0), Some(1)] {
            let mut h = FixtureHost::rocky9();
            h.cmd(Cmd::RpmVerify, Ok((code, out.clone())));
            expect(&h, "unknown", "rpm_verify_unavailable");
            let (_, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
            assert!(
                v["nagios"]["rpm_verify"]["value"].is_null(),
                "{:?}",
                v["nagios"]["rpm_verify"]
            );
        }
    }
}

#[test]
fn b02_missing_systemd_or_rpm_information_is_never_yes() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::SystemctlShow, Err(Unavail::Timeout));
    expect(&h, "unknown", "systemd_unit_state_unavailable");

    // units readable, but httpd.service absent from the answer
    let mut h = FixtureHost::rocky9();
    unit_prop(&mut h, "httpd.service", "Id", "other.service");
    expect(&h, "unknown", "httpd_unit_state_unavailable");

    for out in [
        Ok((
            Some(1),
            rpmv("S.5....T.  c /etc/httpd/conf.d/welcome.conf\nsomething unexpected\n"),
        )),
        Ok((None, String::new())),
        Err(Unavail::Timeout),
    ] {
        let mut h = FixtureHost::rocky9();
        h.cmd(Cmd::RpmVerify, out);
        expect(&h, "unknown", "rpm_verify_unavailable");
    }
    // a well-formed verify output with "not installed" lines is fine
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("package mod_ssl is not installed\npackage php is not installed\n"),
        )),
    );
    expect(&h, "yes", "");

    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Ok((Some(1), "garbage\n".into())));
    expect(&h, "unknown", "package_info_unavailable");
}

#[test]
fn b02_php_fpm_other_use_and_unverifiable() {
    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/php-fpm.d/www.conf",
        "[shop]\nlisten = /run/php-fpm/shop.sock\n",
    );
    expect(&h, "no", "php-fpm pool [shop]");

    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/php-fpm.conf",
        "[legacy]\nlisten = 127.0.0.1:9001\n",
    );
    expect(&h, "no", "php-fpm pool [legacy]");

    let mut h = FixtureHost::rocky9();
    let c = h
        .content("/etc/php-fpm.d/www.conf")
        .replace("/run/php-fpm/www.sock", "0.0.0.0:9000");
    h.file("/etc/php-fpm.d/www.conf", &c);
    expect(&h, "unknown", "php-fpm www listens on");

    let mut h = FixtureHost::rocky9();
    h.set("/etc/php-fpm.d/www.conf", Node::Denied);
    expect(&h, "unknown", "www.conf unreadable");

    let mut h = FixtureHost::rocky9();
    h.remove("/etc/php-fpm.d/www.conf");
    expect(&h, "unknown", "php-fpm pool directory unavailable");

    let mut h = FixtureHost::rocky9();
    h.remove("/etc/php-fpm.conf");
    expect(&h, "unknown", "php-fpm.conf unreadable");

    let mut h = FixtureHost::rocky9();
    append(&mut h, "/etc/php-fpm.conf", "include=/opt/pools/*.conf\n");
    expect(&h, "unknown", "php-fpm include");
}

#[test]
fn b02_clear_other_use_wins_over_unknown() {
    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/httpd/conf.d/autoindex.conf",
        "Alias /app \"/opt/app\"\n",
    );
    append(
        &mut h,
        "/etc/httpd/conf/httpd.conf",
        "Include /opt/other/*.conf\n",
    );
    let (d, r) = dedicated(&h);
    assert_eq!(d, "no");
    assert!(r.iter().any(|x| x.contains("alias /app")), "{:?}", r);
    assert!(r.iter().any(|x| x.contains("Include")), "{:?}", r);
}

// ============================================ P1a-R1 review (V-01 .. V-06)

#[test]
fn v01_unrecognised_directives_and_files_are_never_yes() {
    // Directives the denylist of the first R1 draft let through.
    for (file, line) in [
        (
            "/etc/httpd/conf.d/welcome.conf",
            "WSGIScriptAlias /app /srv/app.wsgi\n",
        ),
        (
            "/etc/httpd/conf.d/autoindex.conf",
            "JkMount /app/* worker1\n",
        ),
        (
            "/etc/httpd/conf.d/autoindex.conf",
            "Action app-handler /cgi-bin/app.cgi\n",
        ),
        ("/etc/httpd/conf/httpd.conf", "AddHandler cgi-script .cgi\n"),
        (
            "/etc/httpd/conf.d/welcome.conf",
            "<Location /status>\nSetHandler server-status\n</Location>\n",
        ),
        (
            "/etc/httpd/conf.d/welcome.conf",
            "RewriteRule ^/old/(.*) /new/$1 [R,L]\n",
        ),
        (
            "/etc/httpd/conf/httpd.conf",
            "VirtualDocumentRoot /srv/%0\n",
        ),
    ] {
        let mut h = FixtureHost::rocky9();
        append(&mut h, file, line);
        let (d, r) = dedicated(&h);
        assert_ne!(d, "yes", "{} {}: {:?}", file, line, r);
    }
    // A conf.modules.d or conf.d file that no package ships.
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf.modules.d/99-app.conf", "# empty\n");
    expect(
        &h,
        "unknown",
        "conf.modules.d/99-app.conf is not a stock file",
    );
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/httpd/conf.d/99-app.conf",
        "WSGIScriptAlias /app /srv/app.wsgi\n",
    );
    let (d, r) = dedicated(&h);
    assert_ne!(d, "yes", "{:?}", r);
}

#[test]
fn v01_v02_modified_or_unverifiable_rpm_files_are_unknown() {
    // Changed size/digest of a stock file: its content is not the stock one.
    for flags in ["S.5....T.", "..?......", ".......T.", "missing"] {
        let mut h = FixtureHost::rocky9();
        h.cmd(
            Cmd::RpmVerify,
            Ok((
                Some(1),
                rpmv(&format!("{}  c /etc/httpd/conf.d/welcome.conf\n", flags)),
            )),
        );
        let (d, r) = dedicated(&h);
        if flags.contains('S') || flags.contains('5') || flags.contains('?') {
            assert_eq!(d, "unknown", "{}: {:?}", flags, r);
            // a digest rpm could not check is reported as not verifiable
            // (Phase 1b P1B-F05); still unknown, never "yes"
            let want = if flags.contains('?') {
                "not verifiable"
            } else {
                "modified"
            };
            assert!(r.iter().any(|x| x.contains(want)), "{:?}", r);
        } else {
            // only the timestamp, or a removed file: content is not changed
            assert_eq!(d, "yes", "{}: {:?}", flags, r);
        }
    }
    // rpm -V failing with nothing on stdout is a failure, never "clean".
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmVerify, Ok((Some(1), String::new())));
    expect(&h, "unknown", "rpm_verify_unavailable");
    // Killed rpm -V
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmVerify, Ok((None, String::new())));
    expect(&h, "unknown", "rpm_verify_unavailable");
}

#[test]
fn v04_running_httpd_manager_environment_and_extra_ports() {
    // A running httpd with arguments other than the stock unit's.
    let mut h = FixtureHost::rocky9();
    h.file(
        "/proc/1234/cmdline",
        "/usr/sbin/httpd\0-f\0/opt/other/httpd.conf\0-DFOREGROUND\0",
    );
    expect(&h, "unknown", "httpd running with non-stock arguments");
    let mut h = FixtureHost::rocky9();
    h.set("/proc/1234/cmdline", Node::Denied);
    expect(&h, "unknown", "httpd command line unreadable");

    // OPTIONS from the systemd manager environment.
    for env in ["OPTIONS=-DAPP\n", "LANG=C\nOPTIONS=\"-f /x\"\n"] {
        let mut h = FixtureHost::rocky9();
        h.cmd(Cmd::SystemctlShowEnvironment, Ok((Some(0), env.into())));
        expect(&h, "unknown", "systemd manager environment sets OPTIONS");
    }
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::SystemctlShowEnvironment,
        Ok((Some(0), "OPTIONS=\nLANG=C\n".into())),
    );
    expect(&h, "yes", "");
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::SystemctlShowEnvironment, Ok((Some(1), String::new())));
    expect(&h, "unknown", "systemd_manager_environment_unavailable");

    // httpd listening on a port the stock configuration does not use.
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::SsListen,
        Ok((
            Some(0),
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1234,fd=4))\nLISTEN 0 511 *:8081 *:* users:((\"httpd\",pid=1234,fd=5))\n".into(),
        )),
    );
    expect(&h, "unknown", "httpd also listens on port 8081");
}

#[test]
fn v05_quoted_environment_options_in_the_unit() {
    for env in [
        "\"OPTIONS=-f /opt/other.conf\"",
        "LANG=C \"OPTIONS=-DAPP -DX\"",
        "OPTIONS=-DAPP",
    ] {
        let mut h = FixtureHost::rocky9();
        unit_prop(&mut h, "httpd.service", "Environment", env);
        expect(&h, "unknown", "httpd.service sets OPTIONS");
    }
    for env in ["", "LANG=C", "\"OPTIONS=\"", "NOOPTIONS=x"] {
        let mut h = FixtureHost::rocky9();
        unit_prop(&mut h, "httpd.service", "Environment", env);
        let (d, r) = dedicated(&h);
        assert_eq!(d, "yes", "{:?}: {:?}", env, r);
    }
}

#[test]
fn v06_export_without_package_information_exits_incomplete() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Ok((None, String::new())));
    let p = tmp("v06.json");
    let o = run(&h, &["scan", "--export", p.to_str().unwrap()]);
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert!(o.stderr.contains("warning") || o.stderr.contains("警告"));
    // The file is still written and records what was missing; assess of it
    // is never a "safe" result.
    let export: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert_eq!(export["collection"]["packages"], "unavailable");
    let online = online_from(&h);
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    std::fs::remove_file(&p).unwrap();
    never_safe(&db_findings(&v["results"][0]["findings"]));
    assert_ne!(code, 0);
}

#[test]
fn n1_stock_named_files_need_package_ownership_and_safe_values() {
    // The re-review's bypasses: stock-looking names, files no package owns,
    // and allowed directives with values that enable other use.
    for (file, text) in [
        (
            "/etc/httpd/conf.modules.d/99-proxy.conf",
            "<Directory \"/usr/share/nagios/html\">\nAllowOverride All\n</Directory>\n",
        ),
        (
            "/etc/httpd/conf.modules.d/02-cgi.conf",
            "<Directory \"/var/www/html\">\nOptions +ExecCGI\nAddType application/x-httpd-cgi .cgi\n</Directory>\n",
        ),
        (
            "/etc/httpd/conf.modules.d/10-base.conf",
            "LoadModule app_module /opt/app/mod_app.so\n",
        ),
    ] {
        let mut h = FixtureHost::rocky9();
        h.file(file, text);
        let (d, r) = dedicated(&h);
        assert_eq!(d, "unknown", "{}: {:?}", file, r);
        assert!(
            r.iter().any(|x| x.contains("not owned by a verified package")),
            "{:?}",
            r
        );
    }
    // The same values inside an owned file (i.e. even if rpm -V missed it)
    // are unknown too.
    for line in [
        "<Directory \"/usr/share/nagios/html\">\nAllowOverride All\n</Directory>\n",
        "AddType application/x-httpd-cgi .cgi\n",
        "LoadModule app_module /opt/app/mod_app.so\n",
        "LoadModule app_module modules/../../opt/mod_app.so\n",
    ] {
        let mut h = FixtureHost::rocky9();
        append(&mut h, "/etc/httpd/conf.modules.d/00-base.conf", line);
        let (d, r) = dedicated(&h);
        assert_eq!(d, "unknown", "{:?}: {:?}", line, r);
    }
    // A stock file no package owns any more (e.g. a stale copy).
    let mut h = FixtureHost::rocky9();
    let owned: Vec<&str> = ROCKY9_OWNED
        .iter()
        .copied()
        .filter(|p| !p.ends_with("welcome.conf"))
        .collect();
    h.cmd(Cmd::RpmQueryList, Ok((Some(0), owned.join("\n") + "\n")));
    expect(
        &h,
        "unknown",
        "welcome.conf is not owned by a verified package",
    );
    // AT-NB03: rpm -ql cut short (exit 1, only the first part of the list):
    // a shorter list can only remove ownership, so the result is unknown,
    // never "yes" (no end marker is needed for this direction). The list
    // ends with /usr/sbin/httpd, which is not a configuration file: every
    // cut below drops at least one stock configuration file.
    assert_eq!(ROCKY9_OWNED.last(), Some(&"/usr/sbin/httpd"));
    for keep in [0usize, 1, ROCKY9_OWNED.len() / 2, ROCKY9_OWNED.len() - 2] {
        let mut h = FixtureHost::rocky9();
        let cut: String = ROCKY9_OWNED[..keep]
            .iter()
            .map(|p| format!("{}\n", p))
            .collect();
        h.cmd(Cmd::RpmQueryList, Ok((Some(1), cut)));
        let (d, r) = dedicated(&h);
        assert_ne!(d, "yes", "{}: {:?}", keep, r);
    }
    // rpm -ql failing, killed, or printing something unexpected.
    for r in [
        Ok((Some(1), String::new())),
        Ok((None, String::new())),
        Ok((
            Some(0),
            "/etc/httpd/conf/httpd.conf\nerror: something\n".into(),
        )),
        Ok((Some(1), "package nginx is not installed\n".into())),
        Err(Unavail::CommandFailed(1)),
    ] {
        let mut h = FixtureHost::rocky9();
        h.cmd(Cmd::RpmQueryList, r);
        expect(&h, "unknown", "rpm_file_list_unavailable");
    }
    // Stock values stay "yes".
    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/httpd/conf.modules.d/00-base.conf",
        "LoadModule php7_module modules/libphp7.so\n<Directory />\nAllowOverride none\n</Directory>\n",
    );
    expect(&h, "yes", "");
}

#[test]
fn b1_owned_file_replaced_by_a_symlink_is_never_vouched_for() {
    // rpm -V reports only "L" for a file replaced by a symlink; the
    // per-file exceptions (userdir.conf, php.conf) must not then apply to
    // whatever the link points to.
    for (file, text) in [
        (
            "/etc/httpd/conf.d/userdir.conf",
            "<Directory /usr/share/nagios/html>\nAllowOverride All\n</Directory>\n",
        ),
        (
            "/etc/httpd/conf.d/php.conf",
            "AddHandler cgi-script .cgi\nOptions +ExecCGI\n",
        ),
        (
            "/etc/httpd/conf.d/php.conf",
            "SetHandler proxy:fcgi://127.0.0.1:9001\n",
        ),
    ] {
        let mut h = FixtureHost::rocky9();
        append(&mut h, file, text);
        h.cmd(
            Cmd::RpmVerify,
            Ok((Some(1), rpmv(&format!("....L....  c {}\n", file)))),
        );
        let (d, r) = dedicated(&h);
        assert_eq!(d, "unknown", "{} {:?}: {:?}", file, text, r);
        assert!(r.iter().any(|x| x.contains("modified")), "{:?}", r);
    }
    // The owned name itself must be a regular file (lstat).
    let mut h = FixtureHost::rocky9();
    h.set("/etc/httpd/conf.d/welcome.conf", Node::Symlink);
    expect(&h, "unknown", "welcome.conf is not a regular file");
}

#[test]
fn nb1_includes_send_as_is_and_exec_cgi_outside_nagios_conf() {
    for line in [
        "AddType httpd/send-as-is .asis\n",
        "<Directory /var/www/html>\nOptions +Includes\n</Directory>\n",
        "<Directory /var/www/html>\nOptions IncludesNOEXEC\n</Directory>\n",
        "<Directory /var/www/html>\nOptions ExecCGI\n</Directory>\n",
        "<Directory /var/www/html>\nOptions All\n</Directory>\n",
    ] {
        let mut h = FixtureHost::rocky9();
        append(&mut h, "/etc/httpd/conf.d/autoindex.conf", line);
        let (d, r) = dedicated(&h);
        assert_eq!(d, "unknown", "{:?}: {:?}", line, r);
    }
    // stock values stay "yes"
    let mut h = FixtureHost::rocky9();
    append(
        &mut h,
        "/etc/httpd/conf/httpd.conf",
        "<Directory /var/www/html>\nOptions Indexes FollowSymLinks\n</Directory>\nAddType text/html .shtml\nAddOutputFilter INCLUDES .shtml\n",
    );
    append(
        &mut h,
        "/etc/httpd/conf.d/userdir.conf",
        "<Directory \"/home/*/public_html\">\nOptions MultiViews SymLinksIfOwnerMatch IncludesNoExec\n</Directory>\n",
    );
    expect(&h, "yes", "");
}

// ============================================================ FINAL-B01

/// FINAL-B01: when the rpm helper refuses (privilege separation failed,
/// for example a broken split-gid drop), times out or produces too much
/// output, the rpm information is unknown everywhere: scan, the export and
/// assess of that export never judge "fixed" or "not affected" from it,
/// and the export does not turn it into collected data.
#[test]
fn final_b01_refused_rpm_stays_unknown_through_export_and_assess() {
    for e in [
        Unavail::PrivilegeDrop,
        Unavail::Timeout,
        Unavail::OutputTooLarge,
    ] {
        let mut h = host_with_rpm("");
        h.cmd(Cmd::RpmQuery, Err(e.clone()));
        h.cmd(Cmd::RpmVerify, Err(e.clone()));
        h.cmd(Cmd::RpmQueryList, Err(e.clone()));
        let (scan, export, r, code) = scan_export_assess(&h, "refused.json");
        assert_eq!(export["collection"]["packages"], "unavailable", "{:?}", e);
        assert!(
            export["packages"].as_array().is_none_or(|a| a.is_empty()),
            "{:?}",
            e
        );
        assert_eq!(judgment(&scan, "TEST-0001"), "unverified", "{:?}", e);
        never_safe(&db_findings(&scan["findings"]));
        never_safe(&db_findings(&r["findings"]));
        assert_ne!(
            code, 0,
            "assess of an incomplete export must not succeed ({:?})",
            e
        );
        // rpm -V: unavailable with the reason, never "verified"
        let v = &scan["nagios"]["rpm_verify"];
        assert_eq!(v["status"], "unavailable", "{:?} {}", e, v);
        assert_eq!(v["reason"], e.code(), "{:?} {}", e, v);
        // the rest of the scan continues
        assert_eq!(scan["os"]["id"], "rocky", "{}", scan["os"]);
        assert_eq!(scan["nagios"]["installed"], "yes", "{:?}", e);
        assert!(
            !unverified(&scan).iter().any(|u| u == "nagios.cfg"),
            "{:?}",
            e
        );
    }
}

/// FINAL-B01 §5.2: a refusal of one path (here "untrusted_path", as a
/// privileged scan gives for a directory on a filesystem outside the
/// allowlist, such as Nagios data on NFS) makes only the items that need
/// it unknown; the rest of the diagnosis (OS, packages, Nagios and Apache
/// configuration, vulnerability judgments) continues as before.
#[test]
fn final_b01_untrusted_path_makes_only_its_items_unknown() {
    let good = rpm_lines(&[
        l("nagios", "4.5.10", "1.el9"),
        l("httpd", "2.4.62", "4.el9"),
    ]);
    let base = host_with_rpm(&good);
    let (_, before) = json(&base, &anchors(true), &["scan"]);
    // (the fixture does not walk parent directories: the refused path is
    // the one a privileged scan would refuse, for example a file below a
    // directory on NFS)
    for p in ["/var/log/nagios/nagios.log", "/etc/nagios/cgi.cfg"] {
        let mut h = host_with_rpm(&good);
        h.set(p, Node::Err(Unavail::Untrusted));
        let o = run_with(&h, &anchors(true), &["scan", "--json"]);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        // The scan completes and prints every section. A file the
        // judgments need (cgi.cfg) makes the result "incomplete" (exit 3,
        // as for any unreadable input); one they do not need (the log)
        // changes nothing.
        let base_code = run_with(&base, &anchors(true), &["scan", "--json"]).code;
        let want = if p.ends_with("cgi.cfg") { 3 } else { base_code };
        assert_eq!(o.code, want, "{}", p);
        let unv: Vec<String> = v["unverified"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| {
                format!(
                    "{}={}",
                    u["item"].as_str().unwrap(),
                    u["reason"].as_str().unwrap()
                )
            })
            .collect();
        assert!(
            unv.iter().any(|u| u.ends_with("=untrusted_path")),
            "{}: {:?}",
            p,
            unv
        );
        for k in ["os", "packages"] {
            assert_eq!(v[k], before[k], "{}: {} changed", p, k);
        }
        assert_eq!(v["nagios"]["installed"], "yes", "{}", p);
        assert!(!unverified(&v).iter().any(|u| u == "nagios.cfg"), "{}", p);
        assert_eq!(
            judgment(&v, "TEST-0001"),
            judgment(&before, "TEST-0001"),
            "{}",
            p
        );
        assert_eq!(judgment(&v, "TEST-0001"), "fixed");
        assert!(v["apache"].is_object(), "{}", p);
    }
}

fn unverified(v: &Value) -> Vec<String> {
    v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["item"].as_str().unwrap().to_string())
        .collect()
}
