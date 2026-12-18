//! Phase 2-2-R1 (P2-2-B03): the VEX delta. Every changed document is
//! evaluated again, failures and the documents beyond the limit stay
//! pending, the baseline advances only over a completely read
//! `changes.csv`, an interrupted run leaves a usable state and a rerun
//! continues from it. Local fixtures only (a fake fetcher): no network.
//! All CVE ids are synthetic (CVE-2099-*).

use nagiwrap_dbgen::{build, raw};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

fn t(s: &str) -> i64 {
    nagiwrap::parse::parse_utc(s).unwrap()
}

const T0: &str = "2099-01-01T00:00:00Z";
const GEN: &str = "2099-01-10T00:00:00Z";

fn iso(s: &str) -> String {
    s.replace('Z', "+00:00")
}

fn tmp(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nagiwrap-dbgen-delta-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        name
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    d
}

/// A VEX document: `pkg` fixed in RHEL 9 at `evr`. `pkg` outside the
/// product (openssl) makes a document that does not concern the product.
fn vex(cve: &str, pkg: &str, evr: &str) -> String {
    let id = format!("red_hat_enterprise_linux_9:{}-0:{}.x86_64", pkg, evr);
    json!({
        "document": {"title": format!("{} synthetic", cve), "aggregate_severity": {"text": "Moderate"}},
        "product_tree": {"branches": [{"branches": [{"product": {
            "product_id": "red_hat_enterprise_linux_9", "name": "RHEL 9",
            "product_identification_helper": {"cpe": "cpe:/a:redhat:enterprise_linux:9::appstream"}}}]}]},
        "vulnerabilities": [{
            "cve": cve,
            "product_status": {"fixed": [id.clone()]},
            "remediations": [{"category": "vendor_fix", "url": "https://access.redhat.com/errata/RHSA-2099:0001", "product_ids": [id]}],
        }]
    })
    .to_string()
}

fn doc(n: u32) -> String {
    format!("2099/cve-2099-{:04}.json", n)
}

fn cve(n: u32) -> String {
    format!("CVE-2099-{:04}", n)
}

/// A fake fetcher: URL -> answer; records every request.
#[derive(Default)]
struct Fake {
    answers: RefCell<BTreeMap<String, Result<Vec<u8>, String>>>,
    calls: RefCell<Vec<String>>,
}

impl Fake {
    fn csv(&self, lines: &[(u32, &str)]) {
        let body: Vec<String> = lines
            .iter()
            .map(|(n, at)| format!("\"{}\",\"{}\"", doc(*n), iso(at)))
            .collect();
        self.csv_raw(&body.join("\n"));
    }
    fn csv_raw(&self, body: &str) {
        self.answers.borrow_mut().insert(
            format!("{}changes.csv", raw::VEX_BASE),
            Ok(body.as_bytes().to_vec()),
        );
    }
    fn doc(&self, n: u32, text: &str) {
        self.answers.borrow_mut().insert(
            format!("{}{}", raw::VEX_BASE, doc(n)),
            Ok(text.as_bytes().to_vec()),
        );
    }
    fn fail(&self, n: u32) {
        self.answers.borrow_mut().insert(
            format!("{}{}", raw::VEX_BASE, doc(n)),
            Err("connection reset".into()),
        );
    }
    fn docs_fetched(&self) -> Vec<String> {
        self.calls
            .borrow()
            .iter()
            .filter(|u| !u.ends_with("changes.csv"))
            .map(|u| u.trim_start_matches(raw::VEX_BASE).to_string())
            .collect()
    }
}

impl raw::Get for Fake {
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String> {
        self.calls.borrow_mut().push(url.to_string());
        match self.answers.borrow().get(url) {
            Some(Ok(b)) if b.len() > max => Err("larger than the limit".into()),
            Some(r) => r.clone(),
            None => Err("HTTP 404".into()),
        }
    }
}

/// An archive copy with the given documents, selected at T0.
fn selected(name: &str, docs: &[(u32, String)]) -> (PathBuf, raw::SourceRaw) {
    let d = tmp(name);
    let a = d.join("archive");
    fs::create_dir_all(&a).unwrap();
    for (n, text) in docs {
        let p = a.join(doc(*n));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
    }
    let rawd = d.join("raw");
    let s = raw::select_vex(&a, &rawd, t(T0)).unwrap();
    raw::write_manifest(&rawd, std::slice::from_ref(&s)).unwrap();
    (rawd, s)
}

/// The selected documents (document paths).
fn docs_of(s: &raw::SourceRaw) -> Vec<String> {
    s.files
        .iter()
        .map(|f| raw::doc_of(&f.path).unwrap())
        .collect()
}

/// The fixed EVR the stored copy of `n` states.
fn stored_evr(rawd: &Path, s: &raw::SourceRaw, n: u32) -> Option<String> {
    let f = s
        .files
        .iter()
        .find(|f| raw::doc_of(&f.path).as_deref() == Some(doc(n).as_str()))?;
    let text = raw::read_checked(rawd, f, 1 << 20).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    let id = v["vulnerabilities"][0]["product_status"]["fixed"][0]
        .as_str()
        .unwrap()
        .to_string();
    Some(
        id.split("-0:")
            .nth(1)
            .unwrap()
            .trim_end_matches(".x86_64")
            .into(),
    )
}

fn delta(f: &Fake, rawd: &Path, prev: &raw::SourceRaw, max: usize) -> raw::SourceRaw {
    let s = raw::vex_delta(f, rawd, prev, t(GEN), max);
    raw::write_manifest(rawd, std::slice::from_ref(&s)).unwrap();
    s
}

fn records(rawd: &Path) -> Value {
    let p = build::Params {
        serial: 1,
        generated_at: t(GEN),
        validity_days: 7,
        signing_epoch: 1,
    };
    let b = build::build(rawd, &p, &[]).unwrap();
    let v: Value = serde_json::from_str(&b.doc).unwrap();
    json!({"records": v["records"], "vulnerabilities": v["vulnerabilities"]})
}

// ---------------------------------------------------------------- tests

#[test]
fn a_document_that_now_concerns_the_product_enters_the_selection() {
    // formerly: a known document outside the selection was never fetched
    let (rawd, s0) = selected("in", &[(1, vex(&cve(1), "openssl", "3.0.7-1.el9"))]);
    assert!(s0.files.is_empty() && s0.status == "ok");
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z")]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-1.el9"));
    let s = delta(&f, &rawd, &s0, 100);
    assert_eq!(docs_of(&s), vec![doc(1)]);
    assert_eq!(stored_evr(&rawd, &s, 1).as_deref(), Some("2.4.62-1.el9"));
    assert_eq!(
        (s.status.as_str(), s.pending.clone().unwrap().len()),
        ("ok", 0)
    );
    assert_eq!(s.source_updated_at, Some(t("2099-01-02T00:00:00Z")));
}

#[test]
fn a_document_that_no_longer_concerns_the_product_leaves_it() {
    let (rawd, s0) = selected("out", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    assert_eq!(docs_of(&s0), vec![doc(1)]);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z")]);
    f.doc(1, &vex(&cve(1), "openssl", "3.0.7-1.el9"));
    let s = delta(&f, &rawd, &s0, 100);
    assert!(s.files.is_empty());
    assert_eq!(s.status, "ok");
    // the old copy is removed from disk only after the manifest was saved
    assert_eq!(raw::prune_vex(&rawd, std::slice::from_ref(&s)), 1);
}

#[test]
fn a_network_failure_keeps_the_document_pending_and_a_rerun_recovers() {
    let (rawd, s0) = selected(
        "net",
        &[
            (1, vex(&cve(1), "httpd", "2.4.62-1.el9")),
            (2, vex(&cve(2), "httpd", "2.4.62-1.el9")),
        ],
    );
    let f = Fake::default();
    f.csv(&[
        (1, "2099-01-02T00:00:00Z"),
        (2, "2099-01-03T00:00:00Z"),
        (3, "2099-01-04T00:00:00Z"),
    ]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-2.el9"));
    f.fail(2);
    f.doc(3, &vex(&cve(3), "php", "8.0.30-1.el9"));
    let s1 = delta(&f, &rawd, &s0, 100);
    assert_eq!(s1.status, "partial");
    assert_eq!(s1.pending.clone().unwrap(), vec![doc(2)]);
    // the older copy of 2 stays until the document is read again
    assert_eq!(stored_evr(&rawd, &s1, 2).as_deref(), Some("2.4.62-1.el9"));
    assert_eq!(stored_evr(&rawd, &s1, 1).as_deref(), Some("2.4.62-2.el9"));
    assert_eq!(stored_evr(&rawd, &s1, 3).as_deref(), Some("8.0.30-1.el9"));
    assert!(!s1.errors.is_empty());
    // the baseline advanced over the listed changes; 2 is kept as pending
    assert_eq!(s1.source_updated_at, Some(t("2099-01-04T00:00:00Z")));
    // rerun: the network works again, nothing new in changes.csv
    f.doc(2, &vex(&cve(2), "httpd", "2.4.62-3.el9"));
    f.calls.borrow_mut().clear();
    let s2 = delta(&f, &rawd, &s1, 100);
    assert_eq!(s2.status, "ok");
    assert!(s2.pending.clone().unwrap().is_empty());
    assert_eq!(stored_evr(&rawd, &s2, 2).as_deref(), Some("2.4.62-3.el9"));
    // pending first; then only the change at the baseline second (>=)
    assert_eq!(f.docs_fetched(), vec![doc(2), doc(3)]);
}

#[test]
fn the_limit_leaves_the_rest_pending() {
    let (rawd, s0) = selected("limit", &[]);
    let f = Fake::default();
    f.csv(&[
        (3, "2099-01-04T00:00:00Z"),
        (1, "2099-01-02T00:00:00Z"),
        (2, "2099-01-03T00:00:00Z"),
    ]);
    for n in 1..=3 {
        f.doc(n, &vex(&cve(n), "httpd", "2.4.62-1.el9"));
    }
    let s1 = delta(&f, &rawd, &s0, 1);
    // oldest change first; never "ok" while work is left
    assert_eq!(docs_of(&s1), vec![doc(1)]);
    assert_eq!(s1.pending.clone().unwrap(), vec![doc(2), doc(3)]);
    assert_eq!(s1.status, "partial");
    assert!(s1.errors.iter().any(|e| e.contains("limit")));
    let s2 = delta(&f, &rawd, &s1, 1);
    assert_eq!(docs_of(&s2), vec![doc(1), doc(2)]);
    assert_eq!(s2.pending.clone().unwrap(), vec![doc(3)]);
    let s3 = delta(&f, &rawd, &s2, 10);
    assert_eq!(docs_of(&s3), vec![doc(1), doc(2), doc(3)]);
    assert_eq!(s3.status, "ok");
}

#[test]
fn updates_within_the_same_second_are_not_missed() {
    let (rawd, s0) = selected("same", &[]);
    let f = Fake::default();
    let at = "2099-01-02T00:00:00Z";
    f.csv(&[(1, at)]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-1.el9"));
    let s1 = delta(&f, &rawd, &s0, 100);
    assert_eq!(s1.source_updated_at, Some(t(at)));
    // a second document changed in the same second, listed only later
    f.csv(&[(1, at), (2, at)]);
    f.doc(2, &vex(&cve(2), "httpd", "2.4.62-1.el9"));
    let s2 = delta(&f, &rawd, &s1, 100);
    assert_eq!(docs_of(&s2), vec![doc(1), doc(2)]);
    assert_eq!(s2.status, "ok");
}

#[test]
fn duplicate_and_out_of_order_notifications() {
    let (rawd, s0) = selected("dup", &[]);
    let f = Fake::default();
    f.csv(&[
        (2, "2099-01-05T00:00:00Z"),
        (1, "2099-01-02T00:00:00Z"),
        (2, "2099-01-03T00:00:00Z"),
        (1, "2099-01-04T00:00:00Z"),
    ]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-1.el9"));
    f.doc(2, &vex(&cve(2), "httpd", "2.4.62-1.el9"));
    let s = delta(&f, &rawd, &s0, 100);
    // each document once, by its newest change; the newest time is the
    // baseline whatever the order of the lines
    assert_eq!(f.docs_fetched(), vec![doc(1), doc(2)]);
    assert_eq!(s.source_updated_at, Some(t("2099-01-05T00:00:00Z")));
    assert_eq!(s.status, "ok");
}

#[test]
fn a_malformed_or_missing_changes_csv_changes_nothing() {
    let (rawd, s0) = selected("csv", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    let good = format!("\"{}\",\"{}\"", doc(1), iso("2099-01-02T00:00:00Z"));
    let cases: Vec<(&str, Option<String>)> = vec![
        ("fetch failure", None),
        ("empty", Some(String::new())),
        (
            "cut off",
            Some(format!("{}\n\"{}\",\"2099-01-0", good, doc(2))),
        ),
        ("header", Some(format!("path,time\n{}", good))),
        (
            "bad path",
            Some(format!(
                "{}\n\"../etc/x.json\",\"{}\"",
                good,
                iso("2099-01-02T00:00:00Z")
            )),
        ),
        (
            "bad time",
            Some(format!(
                "{}\n\"{}\",\"2099-01-02T00:00:00+09:00\"",
                good,
                doc(2)
            )),
        ),
        ("extra field", Some(format!("{},\"x\"", good))),
        ("blank line", Some(format!("{}\n\n{}", good, good))),
        ("not UTF-8", Some("\u{0}".into())),
    ];
    for (what, body) in cases {
        let f = Fake::default();
        match &body {
            None => {}
            Some(b) if what == "not UTF-8" => {
                let _ = b;
                f.answers.borrow_mut().insert(
                    format!("{}changes.csv", raw::VEX_BASE),
                    Ok(vec![b'"', 0xff, b'"']),
                );
            }
            Some(b) => f.csv_raw(b),
        }
        f.doc(1, &vex(&cve(1), "httpd", "9.9-1.el9"));
        let s = raw::vex_delta(&f, &rawd, &s0, t(GEN), 100);
        assert_eq!(s.status, "stale", "{}", what);
        assert_eq!(s.files, s0.files, "{}", what);
        assert_eq!(s.pending, s0.pending, "{}", what);
        assert_eq!(s.source_updated_at, s0.source_updated_at, "{}", what);
        assert!(f.docs_fetched().is_empty(), "{}", what);
        assert!(!s.errors.is_empty(), "{}", what);
    }
    // the real format: no header, quoted fields, no final newline
    let f = Fake::default();
    f.csv_raw(&good);
    f.doc(1, &vex(&cve(1), "httpd", "9.9-1.el9"));
    assert_eq!(raw::vex_delta(&f, &rawd, &s0, t(GEN), 100).status, "ok");
}

#[test]
fn a_parse_failure_or_an_oversize_document_stays_pending() {
    let (rawd, s0) = selected("parse", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z"), (2, "2099-01-02T00:00:00Z")]);
    // mentions a product package, but is not a valid document
    f.doc(
        1,
        "{\"x\": \"red_hat_enterprise_linux_9:httpd-0:1-1.el9.x86_64\"",
    );
    let big = format!(
        "{{\"pad\": \"{}\", \"x\": \"red_hat_enterprise_linux_9:httpd\"}}",
        "a".repeat(nagiwrap_dbgen::sources::MAX_VEX_SCAN)
    );
    f.doc(2, &big);
    let s = delta(&f, &rawd, &s0, 100);
    assert_eq!(s.status, "partial");
    assert_eq!(s.pending.clone().unwrap(), vec![doc(1), doc(2)]);
    // the earlier copy of 1 is kept (never silently dropped)
    assert_eq!(stored_evr(&rawd, &s, 1).as_deref(), Some("2.4.62-1.el9"));
}

#[test]
fn a_failed_manifest_save_leaves_the_previous_state_usable() {
    let (rawd, s0) = selected("save", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    let before = records(&rawd);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z"), (2, "2099-01-02T00:00:00Z")]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-2.el9"));
    f.doc(2, &vex(&cve(2), "php", "8.0.30-1.el9"));
    let s1 = raw::vex_delta(&f, &rawd, &s0, t(GEN), 100);
    // the save fails (its temporary file cannot be created)
    let blocker = rawd.join(format!("{}.tmp", raw::MANIFEST));
    fs::create_dir(&blocker).unwrap();
    fs::write(blocker.join("x"), "x").unwrap();
    assert!(raw::write_manifest(&rawd, std::slice::from_ref(&s1)).is_err());
    // the old manifest and its files are intact: same build as before
    let m = raw::read_manifest(&rawd).unwrap();
    assert_eq!(m[0], s0);
    assert_eq!(records(&rawd), before);
    // rerun from the old state once the save works again
    fs::remove_dir_all(&blocker).unwrap();
    let prev = raw::read_manifest(&rawd).unwrap().remove(0);
    let s2 = delta(&f, &rawd, &prev, 100);
    assert_eq!(s2.status, "ok");
    assert_eq!(docs_of(&s2), vec![doc(1), doc(2)]);
    assert_eq!(stored_evr(&rawd, &s2, 1).as_deref(), Some("2.4.62-2.el9"));
    assert!(!rawd.join(format!("{}.tmp", raw::MANIFEST)).exists());
}

#[test]
fn a_full_selection_and_the_delta_agree() {
    let v1 = vec![
        (1, vex(&cve(1), "httpd", "2.4.62-1.el9")),
        (2, vex(&cve(2), "openssl", "3.0.7-1.el9")),
        (3, vex(&cve(3), "php", "8.0.30-1.el9")),
    ];
    let v2 = vec![
        (1, vex(&cve(1), "httpd", "2.4.62-2.el9")),
        (2, vex(&cve(2), "httpd", "2.4.62-5.el9")),
        (3, vex(&cve(3), "openssl", "3.0.7-2.el9")),
        (4, vex(&cve(4), "php", "8.0.30-4.el9")),
    ];
    let (full, _) = selected("full", &v2);
    let (rawd, s0) = selected("incr", &v1);
    let f = Fake::default();
    f.csv(&[
        (1, "2099-01-02T00:00:00Z"),
        (2, "2099-01-02T00:00:00Z"),
        (3, "2099-01-03T00:00:00Z"),
        (4, "2099-01-03T00:00:00Z"),
    ]);
    for (n, text) in &v2 {
        f.doc(*n, text);
    }
    // in two runs (limit 3, then the rest)
    let s1 = delta(&f, &rawd, &s0, 3);
    assert_eq!(s1.status, "partial");
    let s2 = delta(&f, &rawd, &s1, 3);
    assert_eq!(s2.status, "ok");
    assert_eq!(records(&rawd), records(&full));
    assert_eq!(
        docs_of(&s2),
        docs_of(&raw::read_manifest(&full).unwrap()[0])
    );
}

#[test]
fn an_unreadable_archive_document_is_pending_from_the_start() {
    // formerly a document of the archive that could not be parsed was only
    // an error text: nothing ever processed it again
    let (rawd, s0) = selected(
        "sel",
        &[
            (1, vex(&cve(1), "httpd", "2.4.62-1.el9")),
            (
                2,
                "{\"x\": \"red_hat_enterprise_linux_9:httpd-0:1-1.el9.x86_64\"".into(),
            ),
        ],
    );
    assert_eq!(s0.status, "partial");
    assert_eq!(s0.pending.clone().unwrap(), vec![doc(2)]);
    let f = Fake::default();
    f.csv(&[(1, "2098-12-01T00:00:00Z")]);
    f.doc(2, &vex(&cve(2), "httpd", "2.4.62-1.el9"));
    let s = delta(&f, &rawd, &s0, 100);
    assert_eq!(s.status, "ok");
    assert_eq!(docs_of(&s), vec![doc(1), doc(2)]);
    // a change older than the baseline is not fetched again
    assert_eq!(f.docs_fetched(), vec![doc(2)]);
}

#[test]
fn manifests_of_an_older_dbgen_and_inconsistent_manifests() {
    let (rawd, mut s0) = selected("legacy", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    // a selection without the pending list: the delta refuses to continue
    s0.pending = None;
    raw::write_manifest(&rawd, std::slice::from_ref(&s0)).unwrap();
    let prev = raw::read_manifest(&rawd).unwrap().remove(0);
    assert_eq!(prev.pending, None);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z")]);
    let s = raw::vex_delta(&f, &rawd, &prev, t(GEN), 100);
    assert_eq!(s.status, "stale");
    assert!(f.calls.borrow().is_empty());
    // the build still reads it (the reproducible input of an earlier DB)
    records(&rawd);
    // "ok" with pending documents is a contradiction
    let mut bad = prev.clone();
    bad.pending = Some(vec![doc(9)]);
    raw::write_manifest(&rawd, &[bad.clone()]).unwrap();
    assert!(raw::read_manifest(&rawd).is_err());
    // invalid pending entries
    for p in ["../x.json", "2099/a/b.json", "x.json", "2099/.json"] {
        bad.status = "partial".into();
        bad.pending = Some(vec![p.to_string()]);
        raw::write_manifest(&rawd, &[bad.clone()]).unwrap();
        assert!(raw::read_manifest(&rawd).is_err(), "{}", p);
    }
}

#[test]
fn a_partial_delta_is_marked_in_the_db() {
    let (rawd, s0) = selected("db", &[]);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z")]);
    f.fail(1);
    let s = delta(&f, &rawd, &s0, 100);
    assert_eq!(s.status, "partial");
    let p = build::Params {
        serial: 1,
        generated_at: t(GEN),
        validity_days: 7,
        signing_epoch: 1,
    };
    let b = build::build(&rawd, &p, &[]).unwrap();
    let v: Value = serde_json::from_str(&b.doc).unwrap();
    let src = v["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "rhel-vex")
        .unwrap()
        .clone();
    // the product reads a source that is not "ok" as failed: its coverage
    // and its records are "unverified"
    assert_eq!(src["status"], "partial");
}

#[test]
fn a_change_dated_in_the_future_is_not_believed() {
    // the baseline would jump to 2199 and hide every later change
    let (rawd, s0) = selected("future", &[]);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z"), (2, "2199-01-01T00:00:00Z")]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-1.el9"));
    let s = raw::vex_delta(&f, &rawd, &s0, t(GEN), 100);
    assert_eq!(s.status, "stale");
    assert_eq!(s.source_updated_at, s0.source_updated_at);
    assert!(f.docs_fetched().is_empty());
    // within a day of the run's own clock: accepted
    let f = Fake::default();
    f.csv(&[(1, "2099-01-10T12:00:00Z")]);
    f.doc(1, &vex(&cve(1), "httpd", "2.4.62-1.el9"));
    assert_eq!(raw::vex_delta(&f, &rawd, &s0, t(GEN), 100).status, "ok");
}

#[test]
fn pruning_never_follows_symlinks() {
    let (rawd, s0) = selected("prune", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    // files outside the raw directory, reachable through symlinks
    let outside = rawd.parent().unwrap().join("outside");
    fs::create_dir_all(outside.join("2099")).unwrap();
    fs::write(outside.join("2099/keep.json"), "{}").unwrap();
    std::os::unix::fs::symlink(outside.join("2099"), rawd.join("vex/2098")).unwrap();
    // an unlisted file of the raw directory is removed, the listed one kept
    fs::write(rawd.join("vex/2099/stale.json"), "{}").unwrap();
    assert_eq!(raw::prune_vex(&rawd, std::slice::from_ref(&s0)), 1);
    assert!(outside.join("2099/keep.json").exists());
    assert_eq!(docs_of(&s0), vec![doc(1)]);
    raw::read_checked(&rawd, &s0.files[0], 1 << 20).unwrap();
    // a symlinked vex directory is not followed at all
    let other = tmp("prune-other");
    fs::create_dir_all(other.join("raw")).unwrap();
    std::os::unix::fs::symlink(&outside, other.join("raw/vex")).unwrap();
    fs::create_dir_all(outside.join("2097")).unwrap();
    fs::write(outside.join("2097/x.json"), "{}").unwrap();
    assert_eq!(raw::prune_vex(&other.join("raw"), &[]), 0);
    assert!(outside.join("2097/x.json").exists());
}

#[test]
fn a_document_missing_upstream_stays_pending_until_a_new_full_selection() {
    // Phase 2-3 (R1-NB01): HTTP 404 is never taken as "removed" or "not
    // affected"; the earlier copy stays, the source stays partial, and
    // only a new selection from a complete archive settles it
    let (rawd, s0) = selected("gone", &[(1, vex(&cve(1), "httpd", "2.4.62-1.el9"))]);
    let f = Fake::default();
    f.csv(&[(1, "2099-01-02T00:00:00Z")]); // no answer for 1: HTTP 404
    let s1 = delta(&f, &rawd, &s0, 100);
    assert_eq!(s1.status, "partial");
    assert_eq!(s1.pending.clone().unwrap(), vec![doc(1)]);
    assert_eq!(stored_evr(&rawd, &s1, 1).as_deref(), Some("2.4.62-1.el9"));
    assert!(
        s1.errors.iter().any(|e| e.contains("select-vex")),
        "{:?}",
        s1.errors
    );
    // the next day: still 404, still pending (no automatic removal)
    let s2 = delta(&f, &rawd, &s1, 100);
    assert_eq!(
        (s2.status.as_str(), s2.pending.clone().unwrap()),
        ("partial", vec![doc(1)])
    );
    assert_eq!(stored_evr(&rawd, &s2, 1).as_deref(), Some("2.4.62-1.el9"));
    // the DB built from it marks the source partial (coverage unverified)
    let v = records(&rawd);
    assert!(v["records"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["cve"] == cve(1)));
    // a new full selection from an archive without the document settles it
    let d = rawd.parent().unwrap().join("archive2");
    fs::create_dir_all(d.join("2099")).unwrap();
    let s3 = raw::select_vex(&d, &rawd, t(GEN)).unwrap();
    assert_eq!((s3.status.as_str(), s3.files.len()), ("ok", 0));
    assert!(s3.pending.clone().unwrap().is_empty());
}
