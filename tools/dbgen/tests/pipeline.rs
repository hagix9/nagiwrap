//! End-to-end tests of the generator with synthetic fixture data (never
//! real vendor documents): raw files -> build -> test-key signature ->
//! the product's `db import` -> `assess` of export files. All CVE ids are
//! in the reserved-looking range CVE-2099-*, all advisories are fictitious.

use nagiwrap_dbgen::{build, raw, sign, sources};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

const SEED: &str = "pipeline-test-seed";
const GEN: &str = "2099-01-10T00:00:00Z";

fn t(s: &str) -> i64 {
    nagiwrap::parse::parse_utc(s).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nagiwrap-dbgen-test-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        name
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    d
}

// ------------------------------------------------------------ fixtures

fn tree() -> Value {
    let p = |id: &str, cpe: &str| json!({"product": {"product_id": id, "name": id, "product_identification_helper": {"cpe": cpe}}});
    json!({"branches": [{"branches": [
        p("red_hat_enterprise_linux_7", "cpe:/o:redhat:enterprise_linux:7::server"),
        p("red_hat_enterprise_linux_8", "cpe:/a:redhat:enterprise_linux:8::appstream"),
        p("red_hat_enterprise_linux_9", "cpe:/a:redhat:enterprise_linux:9::appstream"),
        p("red_hat_enterprise_linux_9_eus", "cpe:/a:redhat:rhel_eus:9.4::appstream"),
    ]}]})
}

#[allow(clippy::too_many_arguments)]
fn vex(
    cve: &str,
    sev: &str,
    fixed: &[&str],
    affected: &[&str],
    not_aff: &[&str],
    under: &[&str],
    rem: Value,
) -> String {
    json!({
        "document": {"title": format!("{} synthetic fixture", cve), "aggregate_severity": {"text": sev}},
        "product_tree": tree(),
        "vulnerabilities": [{
            "cve": cve,
            "product_status": {"fixed": fixed, "known_affected": affected, "known_not_affected": not_aff, "under_investigation": under},
            "remediations": rem,
            "flags": [{"label": "vulnerable_code_not_present", "product_ids": not_aff}],
        }]
    })
    .to_string()
}

fn fixture_vex() -> Vec<(String, String)> {
    vec![
        // httpd: fixed in RHEL 9 with a backported release, no fix planned in RHEL 8
        // (the httpd:2.4 module stream, written as the real VEX data writes it),
        // an EUS stream (contract) that is ignored.
        ("vex/2099/cve-2099-0001.json".into(), vex(
            "CVE-2099-0001", "Important",
            &["red_hat_enterprise_linux_9:httpd-0:2.4.57-11.el9_4.1.x86_64",
              "red_hat_enterprise_linux_9:httpd-core-0:2.4.57-11.el9_4.1.x86_64",
              "red_hat_enterprise_linux_9_eus:httpd-0:2.4.57-5.el9_4.9.x86_64"],
            &["red_hat_enterprise_linux_8:httpd::httpd:2.4"], &[], &[],
            json!([
                {"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2099:0001",
                 "product_ids": ["red_hat_enterprise_linux_9:httpd-0:2.4.57-11.el9_4.1.x86_64",
                                 "red_hat_enterprise_linux_9:httpd-core-0:2.4.57-11.el9_4.1.x86_64"]},
                {"category": "no_fix_planned", "details": "Out of support scope", "product_ids": ["red_hat_enterprise_linux_8:httpd::httpd:2.4"]}
            ]))),
        // php in RHEL 8: two module streams disagree -> unknown.
        ("vex/2099/cve-2099-0002.json".into(), vex(
            "CVE-2099-0002", "Moderate",
            &["red_hat_enterprise_linux_8:php-0:7.4.30-1.module+el8.9.0+1+aaaa.x86_64::php:7.4"],
            &["red_hat_enterprise_linux_8:php::php:8.2"], &[], &[],
            json!([{"category": "none_available", "details": "Affected", "product_ids": ["red_hat_enterprise_linux_8:php::php:8.2"]}]))),
        // apr: not affected in RHEL 9, under investigation in RHEL 8.
        ("vex/2099/cve-2099-0003.json".into(), vex(
            "CVE-2099-0003", "Low", &[], &[],
            &["red_hat_enterprise_linux_9:apr"], &["red_hat_enterprise_linux_8:apr"], json!([]))),
        // a package outside the product (ignored) and a build of another arch only (unknown)
        ("vex/2099/cve-2099-0005.json".into(), vex(
            "CVE-2099-0005", "Critical",
            &["red_hat_enterprise_linux_9:openssl-1:3.0.7-1.el9.x86_64",
              "red_hat_enterprise_linux_9:httpd-0:2.4.57-1.el9.s390x"], &[], &[], &[], json!([]))),
    ]
}

fn fixture_rocky() -> String {
    json!({"total": 1, "advisories": [
        {"kind": "Security", "name": "RLSA-2099:0001", "severity": "Important",
         "cves": [{"cve": "CVE-2099-0001"}],
         "packages": [
            {"nevra": "httpd-2.4.57-11.el9_4.1.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64", "module_name": null, "module_stream": null},
            {"nevra": "httpd-2.4.57-11.el9_4.1.src.rpm", "product_name": "Rocky Linux 9 x86_64"}
         ]},
        {"kind": "Bug Fix", "name": "RLBA-2099:0002", "cves": [{"cve": "CVE-2099-0009"}],
         "packages": [{"nevra": "apr-1.7.0-12.el9.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}]}
    ]})
    .to_string()
}

fn fixture_bodhi() -> String {
    json!({"pages": 1, "updates": [
        {"type": "security", "status": "stable", "pushed": true, "alias": "FEDORA-EPEL-2099-0abc1234",
         "release": {"name": "EPEL-8"},
         "bugs": [{"security": true, "title": "CVE-2099-0004 nagios: synthetic issue"}],
         "builds": [{"nvr": "nagios-4.5.9-1.el8", "epoch": 0}]},
        {"type": "security", "status": "testing", "pushed": true, "alias": "FEDORA-EPEL-2099-0def5678",
         "release": {"name": "EPEL-9"},
         "bugs": [{"security": true, "title": "CVE-2099-0004 nagios"}],
         "builds": [{"nvr": "nagios-4.5.9-1.el9", "epoch": 0}]}
    ]})
    .to_string()
}

fn fixture_kev() -> String {
    json!({"catalogVersion": "2099.01.09", "vulnerabilities": [{"cveID": "CVE-2099-0001"}, {"cveID": "CVE-2000-0001"}]}).to_string()
}

/// Write the raw directory and its manifest. `tweak` may change the
/// source list before the manifest is written.
fn raw_dir(name: &str, tweak: impl FnOnce(&Path, &mut Vec<raw::SourceRaw>)) -> PathBuf {
    let d = tmp(name);
    let w = |rel: &str, text: &str| -> raw::FileRef {
        let p = d.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        raw::FileRef {
            path: rel.into(),
            sha256: raw::sha256_hex(text.as_bytes()),
        }
    };
    let at = Some(t("2099-01-09T12:00:00Z"));
    let mk = |n: &str, k: &str, files: Vec<raw::FileRef>| raw::SourceRaw {
        name: n.into(),
        kind: k.into(),
        url: format!("https://example.invalid/{}", n),
        status: "ok".into(),
        fetched_at: at,
        source_updated_at: at,
        files,
        errors: vec![],
        pending: Some(vec![]),
    };
    let vexf = fixture_vex().iter().map(|(p, x)| w(p, x)).collect();
    let mut srcs = vec![
        mk("cisa-kev", "cisa_kev", vec![w("kev.json", &fixture_kev())]),
        mk(
            "epel-bodhi",
            "epel",
            vec![w("epel/p1.json", &fixture_bodhi())],
        ),
        mk("rhel-vex", "vendor_advisory", vexf),
        mk(
            "rocky-apollo",
            "distribution",
            vec![w("rocky/p1.json", &fixture_rocky())],
        ),
    ];
    tweak(&d, &mut srcs);
    raw::write_manifest(&d, &srcs).unwrap();
    d
}

fn params(serial: u64) -> build::Params {
    build::Params {
        serial,
        generated_at: t(GEN),
        validity_days: 7,
        signing_epoch: 1,
    }
}

fn rec<'a>(doc: &'a Value, cve: &str, os: &str, pkg: &str, src: &str) -> Option<&'a Value> {
    doc["records"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["cve"] == cve && r["os"] == os && r["package"] == pkg && r["source"] == src)
}

fn bundle_of(doc: &str, rev_seq: u64, revoked: &[u64]) -> String {
    let keys = sign::TestKeys::new(SEED);
    let g = t(GEN);
    let cert = keys.cert(1, g - 86_400, g + 90 * 86_400);
    let rev = keys.revocations(rev_seq, g, revoked, 0);
    let dsig = keys.signer(1).sign(doc.as_bytes(), "nagiwrap test DB");
    sign::assemble((doc, &dsig), &[cert], (&rev.0, &rev.1))
}

// ---------------------------------------------------------------- host

/// Real filesystem host with a fixed clock (the DB directory and the
/// export files are real files; nothing else is read).
struct ClockHost(i64);

use nagiwrap::host::{Cmd, CmdOut, Host, Meta, PathTrust, RealHost, StoreFile, Unavail};

impl Host for ClockHost {
    fn lstat(&self, p: &str) -> Result<Meta, Unavail> {
        RealHost.lstat(p)
    }
    fn read_text(&self, p: &str, m: u64) -> Result<String, Unavail> {
        RealHost.read_text(p, m)
    }
    fn read_text_diag(&self, p: &str, m: u64) -> Result<(String, PathTrust), Unavail> {
        RealHost.read_text_diag(p, m)
    }
    fn lstat_diag(&self, p: &str) -> Result<(Meta, PathTrust), Unavail> {
        RealHost.lstat_diag(p)
    }
    fn list_dir(&self, p: &str) -> Result<Vec<String>, Unavail> {
        RealHost.list_dir(p)
    }
    fn read_db_store(&self, d: &str) -> Result<StoreFile, Unavail> {
        RealHost.read_db_store(d)
    }
    fn run(&self, _c: Cmd) -> Result<CmdOut, Unavail> {
        Err(Unavail::NotFound)
    }
    fn check_passwords(&self, t: &str) -> nagiwrap::auth::Checks {
        RealHost.check_passwords(t)
    }
    fn now(&self) -> i64 {
        self.0
    }
}

fn run(host: &dyn Host, args: &[&str]) -> (i32, String, String) {
    let anchors = sign::TestKeys::new(SEED).anchors();
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let env = |k: &str| (k == "LANG").then(|| "C".to_string());
    let code = nagiwrap::run(&args, host, &anchors, &env, &mut o, &mut e);
    (
        code,
        String::from_utf8(o).unwrap(),
        String::from_utf8(e).unwrap(),
    )
}

fn export(dir: &Path, name: &str, os: (&str, &str), pkgs: &[(&str, &str, &str)]) -> String {
    export_at(dir, name, os, pkgs, "2099-01-10T06:00:00Z")
}

fn export_at(
    dir: &Path,
    name: &str,
    os: (&str, &str),
    pkgs: &[(&str, &str, &str)],
    at: &str,
) -> String {
    let queried: Vec<&str> = nagiwrap::host::PACKAGES.to_vec();
    let p = dir.join(name);
    // RPM vendor as the distribution (or EPEL for Nagios) builds it
    let vendor = |n: &str| {
        if n.starts_with("nagios") {
            "Fedora Project"
        } else {
            match os.0 {
                "rhel" => "Red Hat, Inc.",
                "rocky" => "Rocky Enterprise Software Foundation",
                "centos" => "CentOS",
                _ => "Example",
            }
        }
    };
    // module stream as `rpm -q --qf %{MODULARITYLABEL}` gives it: a build
    // with ".module+el" in its release comes from a module stream (httpd
    // 2.4, or php by its version), every other build is not modular
    let module = |n: &str, v: &str, r: &str| -> String {
        if !r.contains(".module+el") {
            return String::new();
        }
        if n.starts_with("php") {
            let mm: Vec<&str> = v.split('.').take(2).collect();
            format!("php:{}", mm.join("."))
        } else {
            "httpd:2.4".into()
        }
    };
    let v = json!({
        "schema": "nagiwrap-diagnostics", "schema_version": 3,
        "generator": {"name": "nagiwrap", "version": "0.1.0"},
        "collected_at": at,
        "os": {"id": os.0, "version_id": os.1, "arch": "x86_64"},
        "collection": {"os": "ok", "packages": "ok", "packages_queried": queried},
        "packages": pkgs.iter().map(|(n, v, r)| json!({"name": n, "epoch": null, "version": v, "release": r, "arch": "x86_64", "vendor": vendor(n), "module": module(n, v, r)})).collect::<Vec<_>>(),
        "nagios_non_rpm": false,
    });
    fs::write(&p, v.to_string()).unwrap();
    p.to_str().unwrap().to_string()
}

fn finding<'a>(v: &'a Value, id: &str, target: &str) -> Option<&'a Value> {
    v["results"][0]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["id"] == id && f["target"] == target)
}

// ---------------------------------------------------------------- tests

#[test]
fn records_follow_vendor_statements() {
    let d = raw_dir("records", |_, _| {});
    let b = build::build(&d, &params(1), &[]).unwrap();
    let doc: Value = serde_json::from_str(&b.doc).unwrap();
    // backported fix in the main stream, the EUS stream is never used
    let r = rec(&doc, "CVE-2099-0001", "el9", "httpd", "rhel-vex").unwrap();
    assert_eq!(r["status"], "fixed");
    assert_eq!(r["fixed_evr"], "0:2.4.57-11.el9_4.1");
    assert_eq!(r["advisory"], "RHSA-2099:0001");
    assert_eq!(r["distribution"], "rhel");
    // no fix planned stays affected with the vendor's reason
    let r = rec(&doc, "CVE-2099-0001", "el8", "httpd", "rhel-vex").unwrap();
    assert_eq!(r["status"], "affected");
    assert!(r["rationale"].as_str().unwrap().contains("no fix planned"));
    // the main stream build is not modular
    let r = rec(&doc, "CVE-2099-0001", "el9", "httpd", "rhel-vex").unwrap();
    assert_eq!(r["stream"], "");
    // P2-2-B02: one record per module stream, each keeping its stream; the
    // 7.4 fix is never a statement about 8.2 (formerly merged to unknown)
    let php: Vec<&Value> = doc["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["cve"] == "CVE-2099-0002" && r["package"] == "php")
        .collect();
    let mut got: Vec<(String, String, String)> = php
        .iter()
        .map(|r| {
            (
                r["stream"].as_str().unwrap().to_string(),
                r["status"].as_str().unwrap().to_string(),
                r["fixed_evr"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            (
                "php:7.4".into(),
                "fixed".into(),
                "0:7.4.30-1.module+el8.9.0+1+aaaa".into()
            ),
            ("php:8.2".into(), "affected".into(), "".into()),
        ]
    );
    assert_eq!(
        rec(&doc, "CVE-2099-0003", "el9", "apr", "rhel-vex").unwrap()["status"],
        "not_affected"
    );
    assert_eq!(
        rec(&doc, "CVE-2099-0003", "el8", "apr", "rhel-vex").unwrap()["status"],
        "unknown"
    );
    // a foreign package is ignored; a product package fixed only for
    // another architecture is not known for x86_64 (Phase 2-3, A02:
    // formerly no record, which a complete source turns into "no finding")
    let r5: Vec<&Value> = doc["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["cve"] == "CVE-2099-0005")
        .collect();
    assert_eq!(r5.len(), 1, "{:?}", r5);
    assert_eq!(
        (r5[0]["package"].as_str(), r5[0]["status"].as_str()),
        (Some("httpd"), Some("unknown"))
    );
    // Rocky: its own distribution, only Security advisories, no source RPMs
    let r = rec(&doc, "CVE-2099-0001", "el9", "httpd", "rocky-apollo").unwrap();
    assert_eq!(
        (r["distribution"].as_str(), r["status"].as_str()),
        (Some("rocky"), Some("fixed"))
    );
    assert!(doc["records"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["cve"] != "CVE-2099-0009"));
    // EPEL: repository epel, no distribution, only stable pushed updates
    let r = rec(&doc, "CVE-2099-0004", "el8", "nagios", "epel-bodhi").unwrap();
    assert_eq!(
        (r["repository"].as_str(), r["distribution"].as_str()),
        (Some("epel"), None)
    );
    assert!(rec(&doc, "CVE-2099-0004", "el9", "nagios", "epel-bodhi").is_none());
    // KEV only for CVEs that have records
    let kev: Vec<&Value> = doc["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["kev"] == true)
        .collect();
    assert_eq!(kev.len(), 1);
    assert_eq!(kev[0]["cve"], "CVE-2099-0001");
    assert_eq!(kev[0]["urgency"], "important");
    // OS support: CentOS 7 end of life, RHEL 7 never presumed ELS
    let sup = |os: &str, d: &str| {
        doc["os_support"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["os"] == os && s["distribution"] == d)
            .unwrap()["status"]
            .clone()
    };
    assert_eq!(sup("el7", "centos"), "eol");
    assert_eq!(sup("el7", "rhel"), "unknown");
    // P2-2-B01: coverage only for RHEL builds of Red Hat (the VEX data is
    // complete only there), never for Rocky or CentOS
    for c in doc["coverage"].as_array().unwrap() {
        assert_eq!(
            (c["distribution"].as_str(), c["vendor"].as_str()),
            (Some("rhel"), Some("Red Hat, Inc.")),
            "{}",
            c
        );
        assert_eq!(c["sources"], json!(["rhel-vex"]));
    }
    let comp = |n: &str| {
        doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == n)
            .unwrap()["completeness"]
            .clone()
    };
    assert_eq!(comp("rhel-vex"), "complete");
    assert_eq!(comp("rocky-apollo"), "fixes_only");
    assert_eq!(comp("epel-bodhi"), "fixes_only");
    assert_eq!(comp("cisa-kev"), "reference");
    // nagios is never covered (absence of an EPEL record is not safety)
    for c in doc["coverage"].as_array().unwrap() {
        assert!(c["packages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| !p.as_str().unwrap().starts_with("nagios")));
    }
}

#[test]
fn same_input_gives_the_same_bytes() {
    let d1 = raw_dir("repro1", |_, _| {});
    let d2 = raw_dir("repro2", |_, s| s.reverse());
    let a = build::build(&d1, &params(5), &[]).unwrap();
    let b = build::build(&d2, &params(5), &[]).unwrap();
    assert_eq!(a.doc, b.doc, "source order in the manifest must not matter");
    let c = build::build(&d1, &params(6), &[]).unwrap();
    assert_ne!(a.doc, c.doc);
    assert_eq!(a.content_sha256, c.content_sha256, "serial is not content");
    // the digest of a written document equals the build's
    assert_eq!(
        build::content_sha256_of(&a.doc).unwrap().2,
        a.content_sha256
    );
}

#[test]
fn duplicates_and_contradictions() {
    let d = raw_dir("dup", |d, s| {
        let vex = s.iter_mut().find(|x| x.name == "rhel-vex").unwrap();
        // the same document twice (duplicate statements collapse)
        let (_, x) = &fixture_vex()[0];
        let p = d.join("vex/2099/copy.json");
        fs::write(&p, x).unwrap();
        vex.files.push(raw::FileRef {
            path: "vex/2099/copy.json".into(),
            sha256: raw::sha256_hex(x.as_bytes()),
        });
        // a contradicting document: apr in RHEL 9 affected
        let y = vex_contra();
        fs::write(d.join("vex/2099/contra.json"), &y).unwrap();
        vex.files.push(raw::FileRef {
            path: "vex/2099/contra.json".into(),
            sha256: raw::sha256_hex(y.as_bytes()),
        });
    });
    let b = build::build(&d, &params(1), &[]).unwrap();
    let doc: Value = serde_json::from_str(&b.doc).unwrap();
    let n = doc["records"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| {
            r["cve"] == "CVE-2099-0001"
                && r["os"] == "el9"
                && r["package"] == "httpd"
                && r["source"] == "rhel-vex"
        })
        .count();
    assert_eq!(n, 1);
    let r = rec(&doc, "CVE-2099-0003", "el9", "apr", "rhel-vex").unwrap();
    assert_eq!(
        r["status"], "unknown",
        "a contradiction is never resolved conveniently"
    );
}

fn vex_contra() -> String {
    vex(
        "CVE-2099-0003",
        "Low",
        &[],
        &["red_hat_enterprise_linux_9:apr"],
        &[],
        &[],
        json!([]),
    )
}

#[test]
fn malformed_tampered_and_oversize_input() {
    // malformed document: the source becomes partial, the error is kept
    let d = raw_dir("bad", |d, s| {
        let vex = s.iter_mut().find(|x| x.name == "rhel-vex").unwrap();
        let x = "{\"document\": [1, 2";
        fs::write(d.join("vex/2099/bad.json"), x).unwrap();
        vex.files.push(raw::FileRef {
            path: "vex/2099/bad.json".into(),
            sha256: raw::sha256_hex(x.as_bytes()),
        });
    });
    let b = build::build(&d, &params(1), &[]).unwrap();
    let s = b.sources.iter().find(|x| x.name == "rhel-vex").unwrap();
    assert_eq!(s.status, "partial");
    assert!(s.errors.iter().any(|e| e.starts_with("vex/2099/bad.json")));
    let doc: Value = serde_json::from_str(&b.doc).unwrap();
    assert_eq!(
        doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "rhel-vex")
            .unwrap()["status"],
        "partial"
    );
    // a raw file changed after the fetch: no DB at all
    let d = raw_dir("tamper", |_, _| {});
    fs::write(d.join("kev.json"), "{\"vulnerabilities\": []}").unwrap();
    let e = build::build(&d, &params(1), &[]).err().unwrap();
    assert!(e.contains("kev.json"), "{}", e);
    // a path outside the raw directory is refused
    let d = raw_dir("escape", |_, s| {
        s[0].files[0].path = "../kev.json".into();
    });
    assert!(build::build(&d, &params(1), &[]).is_err());
    // oversize pages are refused before parsing
    assert!(sources::parse_rocky(&" ".repeat(sources::MAX_PAGE + 1))
        .err()
        .unwrap()
        .contains("too large"));
    assert!(sources::parse_kev(&" ".repeat(sources::MAX_KEV + 1))
        .unwrap_err()
        .contains("too large"));
    // deep nesting is refused
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert!(sources::parse_vex(&deep).is_err());
}

#[test]
fn failed_sources_are_marked_and_never_hidden() {
    // KEV failed: no KEV flag is set from stale data, the failure is in the DB
    let d = raw_dir("kevfail", |_, s| {
        let k = s.iter_mut().find(|x| x.name == "cisa-kev").unwrap();
        k.status = "failed".into();
        k.errors = vec!["network error".into()];
    });
    let b = build::build(&d, &params(1), &[]).unwrap();
    let doc: Value = serde_json::from_str(&b.doc).unwrap();
    assert!(doc["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .all(|v| v["kev"] == false));
    assert_eq!(
        doc["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["name"] == "cisa-kev")
            .unwrap()["status"],
        "failed"
    );
    // the main vendor source failed: no DB is built
    let d = raw_dir("vexfail", |_, s| {
        s.iter_mut().find(|x| x.name == "rhel-vex").unwrap().status = "failed".into();
    });
    assert!(build::build(&d, &params(1), &[])
        .err()
        .unwrap()
        .contains("rhel-vex"));
    let d = raw_dir("vexmissing", |_, s| s.retain(|x| x.name != "rhel-vex"));
    assert!(build::build(&d, &params(1), &[]).is_err());
}

#[test]
fn alerts_are_never_confirmed_judgments() {
    let d = raw_dir("alerts", |_, _| {});
    let a = build::parse_alerts(&json!({"format": "nagiwrap-dbgen-alerts", "version": 1, "alerts": [
        {"id": "NAGIWRAP-ALERT-2099-0001", "urgency": "critical", "summary": "synthetic early warning",
         "os": ["el9"], "packages": ["httpd"], "rationale": "public report, vendor data pending"}
    ]}).to_string()).unwrap();
    let b = build::build(&d, &params(1), &a).unwrap();
    let doc: Value = serde_json::from_str(&b.doc).unwrap();
    let r = rec(
        &doc,
        "NAGIWRAP-ALERT-2099-0001",
        "el9",
        "httpd",
        "nagiwrap-alerts",
    )
    .unwrap();
    assert_eq!(r["status"], "unknown");
    let v = doc["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["cve"] == "NAGIWRAP-ALERT-2099-0001")
        .unwrap();
    assert_eq!(
        (v["urgency"].as_str(), v["kev"].as_bool()),
        (Some("critical"), Some(false))
    );
    // invalid alerts are refused as a whole
    for bad in [
        json!({"id": "CVE-2099-1", "urgency": "critical", "summary": "x", "os": ["el9"], "packages": ["httpd"], "rationale": "x"}),
        json!({"id": "NAGIWRAP-ALERT-1", "urgency": "urgent", "summary": "x", "os": ["el9"], "packages": ["httpd"], "rationale": "x"}),
        json!({"id": "NAGIWRAP-ALERT-1", "urgency": "low", "summary": "x", "os": ["el6"], "packages": ["httpd"], "rationale": "x"}),
        json!({"id": "NAGIWRAP-ALERT-1", "urgency": "low", "summary": "x", "os": ["el9"], "packages": ["openssl"], "rationale": "x"}),
        json!({"id": "NAGIWRAP-ALERT-1", "urgency": "low", "summary": "x", "os": ["el9"], "packages": ["httpd"], "rationale": "x", "extra": 1}),
    ] {
        let t =
            json!({"format": "nagiwrap-dbgen-alerts", "version": 1, "alerts": [bad]}).to_string();
        assert!(build::parse_alerts(&t).is_err(), "{}", t);
    }
}

#[test]
fn signed_db_is_imported_and_judged_by_the_product() {
    let d = raw_dir("e2e", |_, _| {});
    let b = build::build(&d, &params(1), &[]).unwrap();
    let w = tmp("e2e-work");
    let bundle = w.join("db1.bundle");
    fs::write(&bundle, bundle_of(&b.doc, 1, &[])).unwrap();
    let dbd = w.join("db");
    fs::create_dir(&dbd).unwrap();
    fs::set_permissions(&dbd, fs::Permissions::from_mode(0o755)).unwrap();
    let dbs = dbd.to_str().unwrap();
    let host = ClockHost(t("2099-01-10T08:00:00Z"));
    // the generator's own check agrees with the product
    let roots = vec![sign::TestKeys::new(SEED).root.public_line()];
    sign::verify(&fs::read_to_string(&bundle).unwrap(), &roots, host.0).unwrap();
    let (code, out, err) = run(
        &host,
        &["db", "import", bundle.to_str().unwrap(), "--db-dir", dbs],
    );
    assert_eq!(code, 0, "{}{}", out, err);
    let (code, out, _) = run(
        &host,
        &["db", "verify", bundle.to_str().unwrap(), "--db-dir", dbs],
    );
    assert_eq!(code, 0, "{}", out);
    let (code, out, _) = run(&host, &["db", "status", "--db-dir", dbs, "--json"]);
    let st: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(code, 0, "{:#}", st);
    assert_eq!(st["db"]["serial"], 1, "{:#}", st);

    let ex = |n: &str, os: (&str, &str), p: &[(&str, &str, &str)]| export(&w, n, os, p);
    let assess = |f: &str| -> (i32, Value) {
        let (c, o, e) = run(&host, &["assess", f, "--db-dir", dbs, "--json"]);
        (
            c,
            serde_json::from_str(&o).unwrap_or_else(|_| panic!("{}{}", o, e)),
        )
    };
    // RHEL 9 with the backported release: fixed although upstream 2.4.57 is old
    let (_, v) = assess(&ex(
        "rhel9-fixed.json",
        ("rhel", "9.4"),
        &[("httpd", "2.4.57", "11.el9_4.1")],
    ));
    assert_eq!(
        finding(&v, "CVE-2099-0001", "httpd").unwrap()["current"]["judgment"],
        "fixed",
        "{:#}",
        v
    );
    // RHEL 9 one release older: affected, KEV flagged
    let (code, v) = assess(&ex(
        "rhel9-old.json",
        ("rhel", "9.4"),
        &[("httpd", "2.4.57", "11.el9_4")],
    ));
    let f = finding(&v, "CVE-2099-0001", "httpd").unwrap();
    assert_eq!(f["current"]["judgment"], "affected", "{:#}", v);
    assert_eq!(f["kev"], true);
    assert_eq!(f["advisory"], "RHSA-2099:0001");
    assert_ne!(code, 0);
    // RHEL 8, no fix planned: affected (no fix exists), not "unknown"
    let (_, v) = assess(&ex(
        "rhel8.json",
        ("rhel", "8.10"),
        &[
            ("httpd", "2.4.37", "65.module+el8.10.0+1"),
            ("php", "7.4.30", "1.module+el8.9.0+1+aaaa"),
        ],
    ));
    assert_eq!(
        finding(&v, "CVE-2099-0001", "httpd").unwrap()["current"]["judgment"],
        "affected",
        "{:#}",
        v
    );
    // P2-2-B02: the php:7.4 build at the 7.4 fix is fixed (formerly the two
    // streams were merged to unknown) ...
    assert_eq!(
        finding(&v, "CVE-2099-0002", "php").unwrap()["current"]["judgment"],
        "fixed",
        "{:#}",
        v
    );
    // ... and a php:8.2 build, although its EVR is above the 7.4 fix, is
    // judged by the 8.2 statement only: affected, never fixed
    let (_, v) = assess(&ex(
        "rhel8-php82.json",
        ("rhel", "8.10"),
        &[("php", "8.2.13", "1.module+el8.10.0+1+bbbb")],
    ));
    assert_eq!(
        finding(&v, "CVE-2099-0002", "php").unwrap()["current"]["judgment"],
        "affected",
        "{:#}",
        v
    );
    // Rocky 9 uses its own advisory
    let (_, v) = assess(&ex(
        "rocky9.json",
        ("rocky", "9.4"),
        &[("httpd", "2.4.57", "11.el9_4.1")],
    ));
    let fs_ = v["results"][0]["findings"].as_array().unwrap();
    let f = fs_
        .iter()
        .find(|f| f["id"] == "CVE-2099-0001" && f["target"] == "httpd")
        .unwrap();
    assert_eq!(f["current"]["judgment"], "fixed", "{:#}", v);
    // CentOS 7: end of life, never safe
    let (_, v) = assess(&ex(
        "centos7.json",
        ("centos", "7"),
        &[("httpd", "2.4.6", "99.el7.centos.1")],
    ));
    let txt = v.to_string();
    assert!(
        txt.contains("os_eol_vendor_fixes_may_be_missing"),
        "{:#}",
        v
    );
    // RHEL 7: ELS never presumed
    let (_, v) = assess(&ex(
        "rhel7.json",
        ("rhel", "7.9"),
        &[("httpd", "2.4.6", "99.el7_9.1")],
    ));
    assert!(
        v.to_string().contains("os_support_unknown_in_db"),
        "{:#}",
        v
    );
    // EPEL nagios on EL8 older than the fix: affected
    let (_, v) = assess(&ex(
        "epel8.json",
        ("rocky", "8.10"),
        &[("nagios", "4.5.8", "1.el8")],
    ));
    let f = finding(&v, "CVE-2099-0004", "nagios");
    assert!(f.is_some(), "{:#}", v);
}

/// Real-data run (not part of the normal test set: needs a generated DB).
/// `NAGIWRAP_DBGEN_REAL_DOC` = a document built by `nagiwrap-dbgen build`,
/// `NAGIWRAP_DBGEN_REAL_OUT` = a new file for the judgment summary. The DB
/// is signed with the test key, imported with the product and every
/// example export is judged; each line names the advisory and the source
/// so that a person can trace the judgment.
#[test]
#[ignore]
fn real_data_import_and_judgment() {
    let (Ok(docf), Ok(outf)) = (
        std::env::var("NAGIWRAP_DBGEN_REAL_DOC"),
        std::env::var("NAGIWRAP_DBGEN_REAL_OUT"),
    ) else {
        panic!("set NAGIWRAP_DBGEN_REAL_DOC and NAGIWRAP_DBGEN_REAL_OUT");
    };
    let doc = fs::read_to_string(&docf).unwrap();
    let d: Value = serde_json::from_str(&doc).unwrap();
    let gen = t(d["generated_at"].as_str().unwrap());
    let keys = sign::TestKeys::new(SEED);
    let cert = keys.cert(1, gen - 86_400, gen + 90 * 86_400);
    let rev = keys.revocations(1, gen, &[], 0);
    let dsig = keys
        .signer(d["signing_epoch"].as_u64().unwrap())
        .sign(doc.as_bytes(), "nagiwrap test DB");
    let bundle_text = sign::assemble((&doc, &dsig), &[cert], (&rev.0, &rev.1));
    let w = tmp("real");
    let bundle = w.join("db.bundle");
    fs::write(&bundle, &bundle_text).unwrap();
    let dbd = w.join("db");
    fs::create_dir(&dbd).unwrap();
    fs::set_permissions(&dbd, fs::Permissions::from_mode(0o755)).unwrap();
    let dbs = dbd.to_str().unwrap();
    let host = ClockHost(gen + 3600);
    let mut rep = String::new();
    rep.push_str(&format!("bundle_bytes {}\n", bundle_text.len()));
    let t0 = std::time::Instant::now();
    let (code, out, err) = run(
        &host,
        &["db", "import", bundle.to_str().unwrap(), "--db-dir", dbs],
    );
    assert_eq!(code, 0, "{}{}", out, err);
    rep.push_str(&format!("import_ms {}\n", t0.elapsed().as_millis()));
    let (_, out, _) = run(&host, &["db", "status", "--db-dir", dbs, "--json"]);
    let st: Value = serde_json::from_str(&out).unwrap();
    let mut dbst = st["db"].clone();
    dbst["dir"] = json!("<TMP>/db");
    rep.push_str(&format!("db_status {}\n", dbst));
    type Case<'a> = (
        &'a str,
        (&'a str, &'a str),
        Vec<(&'a str, &'a str, &'a str)>,
    );
    let cases: Vec<Case> = vec![
        (
            "rhel9-old-httpd",
            ("rhel", "9.6"),
            vec![
                ("httpd", "2.4.62", "4.el9"),
                ("httpd-core", "2.4.62", "4.el9"),
                ("mod_ssl", "2.4.62", "4.el9"),
                ("php", "8.0.30", "1.el9_2"),
            ],
        ),
        (
            "rhel9-latest-httpd",
            ("rhel", "9.8"),
            vec![
                ("httpd", "2.4.62", "13.el9_8.9"),
                ("httpd-core", "2.4.62", "13.el9_8.9"),
            ],
        ),
        (
            "rhel9-unknown-minor",
            ("rhel", "9"),
            vec![("httpd", "2.4.62", "13.el9_8.9")],
        ),
        (
            "rhel8-php-module",
            ("rhel", "8.10"),
            vec![
                ("php", "7.4.33", "2.module+el8.10.0+21000+aaaaaaaa"),
                ("php-cli", "7.4.33", "2.module+el8.10.0+21000+aaaaaaaa"),
                ("httpd", "2.4.37", "65.module+el8.10.0+22000+bbbbbbbb"),
            ],
        ),
        (
            "rocky9-httpd",
            ("rocky", "9.4"),
            vec![
                ("httpd", "2.4.57", "11.el9_4.1"),
                ("apr", "1.7.0", "12.el9_3"),
            ],
        ),
        (
            "rocky10-httpd",
            ("rocky", "10.0"),
            vec![("httpd", "2.4.63", "1.el10")],
        ),
        (
            "rocky8-epel-nagios",
            ("rocky", "8.10"),
            vec![
                ("nagios", "4.4.6", "4.el8"),
                ("nagios-common", "4.4.6", "4.el8"),
            ],
        ),
        (
            "centos7-eol",
            ("centos", "7"),
            vec![
                ("httpd", "2.4.6", "99.el7.centos.1"),
                ("nagios", "4.4.5", "1.el7"),
            ],
        ),
        (
            "rhel7-els-unknown",
            ("rhel", "7.9"),
            vec![("httpd", "2.4.6", "99.el7_9.1")],
        ),
    ];
    let mut full = String::new();
    for (name, os, pkgs) in cases {
        let f = export_at(
            &w,
            &format!("{}.json", name),
            os,
            &pkgs,
            &nagiwrap::parse::fmt_utc(gen + 1800),
        );
        let t1 = std::time::Instant::now();
        let (code, out, err) = run(&host, &["assess", &f, "--db-dir", dbs, "--json"]);
        let ms = t1.elapsed().as_millis();
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{}{}", out, err));
        let Some(fs_) = v["results"][0]["findings"].as_array() else {
            rep.push_str(&format!(
                "\n== {} os={}:{} exit={} not judged: {}\n",
                name, os.0, os.1, code, v["results"][0]
            ));
            continue;
        };
        let mut counts: std::collections::BTreeMap<String, u32> = Default::default();
        for f in fs_ {
            *counts
                .entry(f["current"]["judgment"].as_str().unwrap_or("?").to_string())
                .or_default() += 1;
        }
        rep.push_str(&format!(
            "\n== {} os={}:{} exit={} assess_ms={} counts={:?}\n",
            name, os.0, os.1, code, ms, counts
        ));
        // every finding, one line each (before/after comparison, Phase 2-2-R1)
        for f in fs_ {
            full.push_str(&format!(
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                name,
                f["id"].as_str().unwrap_or(""),
                f["target"].as_str().unwrap_or(""),
                f["current"]["judgment"].as_str().unwrap_or(""),
                f["current"]["reason"].as_str().unwrap_or(""),
                f["installed"],
                f["fixed_evr"],
                f["sources"]
            ));
        }
        let mut shown = 0;
        for f in fs_ {
            let j = f["current"]["judgment"].as_str().unwrap_or("");
            let interesting = f["kind"] != "db"
                || f["kev"] == true
                || matches!(
                    j,
                    "affected" | "unverified" | "investigating" | "possibly_affected"
                );
            if f["current"]["reason"] == "not_installed" || !interesting || shown >= 12 {
                continue;
            }
            shown += 1;
            rep.push_str(&format!(
                "  {} {} {} reason={} installed={} fixed={} advisory={} sources={} kev={}\n",
                f["id"].as_str().unwrap_or(""),
                f["target"].as_str().unwrap_or(""),
                j,
                f["current"]["reason"].as_str().unwrap_or(""),
                f["installed"],
                f["fixed_evr"],
                f["advisory"],
                f["sources"],
                f["kev"]
            ));
        }
    }
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&outf)
        .and_then(|mut x| std::io::Write::write_all(&mut x, rep.as_bytes()))
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(format!("{}.full.tsv", outf))
        .and_then(|mut x| std::io::Write::write_all(&mut x, full.as_bytes()))
        .unwrap();
}

#[test]
fn revocation_only_bundle_from_the_generator() {
    // A leaked signing key (epoch 1) is revoked before any new DB exists:
    // the generator's revocation-only bundle is imported by the product,
    // the DB of epoch 1 is no longer used, a DB of epoch 2 restores it.
    let d = raw_dir("rev", |_, _| {});
    let b = build::build(&d, &params(1), &[]).unwrap();
    let w = tmp("rev-work");
    let dbd = w.join("db");
    fs::create_dir(&dbd).unwrap();
    fs::set_permissions(&dbd, fs::Permissions::from_mode(0o755)).unwrap();
    let dbs = dbd.to_str().unwrap();
    let host = ClockHost(t("2099-01-10T08:00:00Z"));
    let f1 = w.join("db1.bundle");
    fs::write(&f1, bundle_of(&b.doc, 1, &[])).unwrap();
    assert_eq!(
        run(
            &host,
            &["db", "import", f1.to_str().unwrap(), "--db-dir", dbs]
        )
        .0,
        0
    );
    let keys = sign::TestKeys::new(SEED);
    let (rev, sig) = keys.revocations(2, t("2099-01-10T07:00:00Z"), &[1], 0);
    let rf = w.join("rev2.bundle");
    fs::write(
        &rf,
        nagiwrap::dbsig::encode_revocation_bundle((rev.as_bytes(), &sig)),
    )
    .unwrap();
    let (code, out, err) = run(
        &host,
        &[
            "db",
            "import",
            rf.to_str().unwrap(),
            "--db-dir",
            dbs,
            "--json",
        ],
    );
    let v: Value = serde_json::from_str(&out).unwrap_or_else(|_| panic!("{}{}", out, err));
    assert_eq!(v["detail"]["db_in_use_revoked"], true, "{:#}", v);
    assert_eq!(code, 2);
    let (_, out, _) = run(&host, &["db", "status", "--db-dir", dbs, "--json"]);
    let st: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(st["db"]["reason_code"], "key_revoked", "{:#}", st);
    // a new DB signed by epoch 2 (its bundle carries the older list 1)
    let mut p2 = params(2);
    p2.signing_epoch = 2;
    let b2 = build::build(&d, &p2, &[]).unwrap();
    let g = t(GEN);
    let cert = keys.cert(2, g - 86_400, g + 90 * 86_400);
    let rev1 = keys.revocations(1, g, &[], 0);
    let dsig = keys.signer(2).sign(b2.doc.as_bytes(), "nagiwrap test DB");
    let f2 = w.join("db2.bundle");
    fs::write(
        &f2,
        sign::assemble((&b2.doc, &dsig), &[cert], (&rev1.0, &rev1.1)),
    )
    .unwrap();
    assert_eq!(
        run(
            &host,
            &["db", "import", f2.to_str().unwrap(), "--db-dir", dbs]
        )
        .0,
        0
    );
    let (code, out, _) = run(&host, &["db", "status", "--db-dir", dbs, "--json"]);
    let st: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, st["db"]["serial"].as_u64()),
        (0, Some(2)),
        "{:#}",
        st
    );
    assert_eq!(
        st["state"]["revocation_seq"], 2,
        "the newer list stays in force"
    );
    // the old DB of the revoked key cannot come back
    let (code, out, _) = run(
        &host,
        &[
            "db",
            "import",
            f1.to_str().unwrap(),
            "--db-dir",
            dbs,
            "--json",
        ],
    );
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        (code, v["detail"]["reason_code"].as_str()),
        (2, Some("key_revoked"))
    );
}

// ------------------------------------------- formal distribution gate
// Phase 4-8-R1 (O-19/O-20/O-22): formal distribution may contain only
// rhel-vex, cisa-kev and the self-authored nagiwrap-alerts. Development
// builds keep every source; there is no option to extend the release list.

struct TestDir(PathBuf);
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn only_approved(_d: &Path, srcs: &mut Vec<raw::SourceRaw>) {
    srcs.retain(|s| matches!(s.name.as_str(), "rhel-vex" | "cisa-kev"));
}

#[test]
fn formal_release_build_refuses_unapproved_sources() {
    let d = raw_dir("rel-gate-dev", |_, _| {});
    assert!(build::build(&d, &params(1), &[]).is_ok());
    let e = build::build_release(&d, &params(1), &[]).err().unwrap();
    assert!(
        e.contains("unapproved source") && e.contains("epel-bodhi"),
        "{}",
        e
    );

    // Also when the unapproved source is failed (it is still recorded in
    // the document's source list) or renamed to an unknown source.
    let failed = raw_dir("rel-gate-failed", |_, srcs| {
        srcs.iter_mut()
            .filter(|s| s.name == "epel-bodhi")
            .for_each(|s| s.status = "failed".into());
        srcs.retain(|s| s.name != "rocky-apollo");
    });
    let e = build::build_release(&failed, &params(1), &[])
        .err()
        .unwrap();
    assert!(
        e.contains("unapproved source") && e.contains("epel-bodhi"),
        "{}",
        e
    );

    let renamed = raw_dir("rel-gate-unknown", |_, srcs| {
        srcs.retain(|s| s.name == "rhel-vex" || s.name == "epel-bodhi");
        srcs.iter_mut()
            .filter(|s| s.name == "epel-bodhi")
            .for_each(|s| s.name = "unknown-source".into());
    });
    let e = build::build_release(&renamed, &params(1), &[])
        .err()
        .unwrap();
    assert!(
        e.contains("unapproved source") && e.contains("unknown-source"),
        "{}",
        e
    );

    // Only rhel-vex + cisa-kev (and optional self-authored alerts) build,
    // and the release build is byte-identical to the development build.
    let ok = raw_dir("rel-gate-ok", only_approved);
    let a = build::build(&ok, &params(1), &[]).unwrap();
    let b = build::build_release(&ok, &params(1), &[]).unwrap();
    assert_eq!(a.doc, b.doc);
    assert_eq!(
        b.sources
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>(),
        vec!["cisa-kev", "rhel-vex"]
    );
    let alerts = build::parse_alerts(
        &json!({"format": "nagiwrap-dbgen-alerts", "version": 1, "alerts": [
            {"id": "NAGIWRAP-ALERT-2099-0001", "urgency": "critical", "summary": "synthetic",
             "os": ["el9"], "packages": ["httpd"], "rationale": "pending"}
        ]})
        .to_string(),
    )
    .unwrap();
    let w = build::build_release(&ok, &params(1), &alerts).unwrap();
    assert!(w.sources.iter().any(|s| s.name == "nagiwrap-alerts"));
}

#[test]
fn formal_release_verify_refuses_unapproved_signed_db() {
    let roots = vec![sign::TestKeys::new(SEED).root.public_line()];
    let now = t("2099-01-10T08:00:00Z");
    // a validly signed development DB with an unapproved source passes the
    // normal verifier but is refused by the release verifier
    let d = raw_dir("rel-verify-dev", |_, _| {});
    let dev = build::build(&d, &params(1), &[]).unwrap();
    let dev_bundle = bundle_of(&dev.doc, 1, &[]);
    sign::verify(&dev_bundle, &roots, now).unwrap();
    let e = sign::verify_release(&dev_bundle, &roots, now).unwrap_err();
    assert!(
        e.contains("unapproved source") && e.contains("epel-bodhi"),
        "{}",
        e
    );

    // the approved DB passes both
    let ok = raw_dir("rel-verify-ok", only_approved);
    let good = build::build_release(&ok, &params(1), &[]).unwrap();
    let good_bundle = bundle_of(&good.doc, 1, &[]);
    sign::verify(&good_bundle, &roots, now).unwrap();
    sign::verify_release(&good_bundle, &roots, now).unwrap();
}

#[test]
fn formal_release_cli_gate_has_no_bypass_argument() {
    use std::process::Command;
    let bin = env!("CARGO_BIN_EXE_nagiwrap-dbgen");
    let w = TestDir(tmp("rel-cli"));
    let d = raw_dir("rel-cli-dev", |_, _| {});
    let out = w.0.join("dev.doc");
    let run = |args: &[&str]| {
        Command::new(bin)
            .current_dir(&w.0)
            .args(args)
            .output()
            .unwrap()
    };
    // unapproved manifest: exit 1 and no output file, with or without an
    // extra argument that tries to allow a source
    for extra in [&[][..], &["--allow-source", "epel-bodhi"][..]] {
        let mut args = vec![
            "build-release".to_string(),
            "--raw".into(),
            d.to_str().unwrap().into(),
            "--serial".into(),
            "1".into(),
            "--generated-at".into(),
            GEN.into(),
            "--epoch".into(),
            "1".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        let r = Command::new(bin)
            .current_dir(&w.0)
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(r.status.code(), Some(1), "{:?}", r);
        assert!(String::from_utf8_lossy(&r.stderr).contains("unapproved source"));
        assert!(!out.exists());
    }

    // approved manifest: build-release writes output, verify-release accepts
    let ok = raw_dir("rel-cli-ok", only_approved);
    let ok_out = w.0.join("ok.doc");
    let r = run(&[
        "build-release",
        "--raw",
        ok.to_str().unwrap(),
        "--serial",
        "1",
        "--generated-at",
        GEN,
        "--epoch",
        "1",
        "--out",
        ok_out.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let r = run(&[
        "test-public",
        "--seed",
        SEED,
        "--out",
        w.0.join("pub").to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let root_pub = w.0.join("pub").join("test-root.pub");
    let bundle = w.0.join("ok.bundle");
    let r = run(&[
        "sign-test",
        "--doc",
        ok_out.to_str().unwrap(),
        "--seed",
        SEED,
        "--epoch",
        "1",
        "--rev-seq",
        "1",
        "--out",
        bundle.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let r = run(&[
        "verify-release",
        "--bundle",
        bundle.to_str().unwrap(),
        "--root-pub",
        root_pub.to_str().unwrap(),
        "--now",
        "2099-01-10T08:00:00Z",
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);

    // a signed development DB: verify passes, verify-release fails
    let r = run(&[
        "build",
        "--raw",
        d.to_str().unwrap(),
        "--serial",
        "1",
        "--generated-at",
        GEN,
        "--epoch",
        "1",
        "--out",
        out.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let dev_bundle = w.0.join("dev.bundle");
    let r = run(&[
        "sign-test",
        "--doc",
        out.to_str().unwrap(),
        "--seed",
        SEED,
        "--epoch",
        "1",
        "--rev-seq",
        "1",
        "--out",
        dev_bundle.to_str().unwrap(),
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let r = run(&[
        "verify",
        "--bundle",
        dev_bundle.to_str().unwrap(),
        "--root-pub",
        root_pub.to_str().unwrap(),
        "--now",
        "2099-01-10T08:00:00Z",
    ]);
    assert_eq!(r.status.code(), Some(0), "{:?}", r);
    let r = run(&[
        "verify-release",
        "--bundle",
        dev_bundle.to_str().unwrap(),
        "--root-pub",
        root_pub.to_str().unwrap(),
        "--now",
        "2099-01-10T08:00:00Z",
    ]);
    assert_eq!(r.status.code(), Some(1), "{:?}", r);
    assert!(String::from_utf8_lossy(&r.stderr).contains("unapproved source"));
}
