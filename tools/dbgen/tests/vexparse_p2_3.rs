//! Phase 2-3 (Phase 2-2-R1 audit A02): a VEX statement about another
//! product, release, product line or architecture is left out, but a
//! statement about a product package that cannot be interpreted is never
//! skipped: it becomes an "unknown" statement (the package is unverified
//! for that CVE), never an absence that a complete source would turn into
//! "not affected". Synthetic documents only (CVE-2099-*).

use nagiwrap_dbgen::model::Status;
use nagiwrap_dbgen::sources::{self, parse_vex, vex_may_mention, Scope};
use nagiwrap_dbgen::{build, raw};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const RHEL9: &str = "cpe:/a:redhat:enterprise_linux:9::appstream";

/// A document whose product tree defines `products` (id, CPE or none)
/// and whose product_status is `status`.
fn doc(products: &[(&str, Option<&str>)], status: Value) -> String {
    let branches: Vec<Value> = products
        .iter()
        .map(|(id, cpe)| {
            let mut p = json!({"product_id": id, "name": id});
            if let Some(c) = cpe {
                p["product_identification_helper"] = json!({"cpe": c});
            }
            json!({"product": p})
        })
        .collect();
    json!({
        "document": {"title": "synthetic"},
        "product_tree": {"branches": branches},
        "vulnerabilities": [{"cve": "CVE-2099-0001", "product_status": status}]
    })
    .to_string()
}

fn rhel9(status: Value) -> String {
    doc(&[("rhel9", Some(RHEL9))], status)
}

/// (os, package, stream, status, gap?) of every statement.
fn stmts(text: &str) -> Vec<(String, String, Option<String>, Status, bool)> {
    let i = parse_vex(text).unwrap();
    let mut v: Vec<_> = i
        .stmts
        .iter()
        .map(|s| {
            (
                s.os.clone(),
                s.package.clone(),
                s.stream.clone(),
                s.status,
                s.rationale
                    .as_deref()
                    .is_some_and(|r| r.contains("could not be interpreted")),
            )
        })
        .collect();
    v.sort_by(|a, b| format!("{:?}", a).cmp(&format!("{:?}", b)));
    v
}

fn gaps(text: &str) -> Vec<(String, u64)> {
    parse_vex(text)
        .unwrap()
        .gaps
        .into_iter()
        .map(|(k, n)| (k.to_string(), n))
        .collect()
}

#[test]
fn product_scopes() {
    for (cpe, want) in [
        (RHEL9, Scope::In("el9".into())),
        (
            "cpe:/o:redhat:enterprise_linux:8::baseos",
            Scope::In("el8".into()),
        ),
        ("cpe:/o:redhat:rhel_els:7", Scope::In("el7".into())),
        // other product lines, releases and products: out of scope
        ("cpe:/a:redhat:enterprise_linux:9::sap", Scope::Out),
        ("cpe:/a:redhat:enterprise_linux:9.2::appstream", Scope::Out),
        ("cpe:/o:redhat:rhel_eus:9.2::baseos", Scope::Out),
        ("cpe:/o:redhat:enterprise_linux:6::server", Scope::Out),
        ("cpe:/a:redhat:openshift:4.16::el9", Scope::Out),
        ("cpe:/a:example:other:1", Scope::Out),
        // a release that is not stated or not understood: unknown
        ("cpe:/o:redhat:enterprise_linux", Scope::Unknown),
        ("cpe:/o:redhat:enterprise_linux:*", Scope::Unknown),
        ("cpe:/o:redhat:enterprise_linux:9.x", Scope::Unknown),
        (
            "cpe:2.3:o:redhat:enterprise_linux:9:*:*:*:*:*:*:*",
            Scope::Unknown,
        ),
        ("not a cpe", Scope::Unknown),
        ("cpe:/o:redhat:enterprise_linux:9:a:b:c:d", Scope::Unknown),
    ] {
        assert_eq!(sources::cpe_scope(cpe), want, "{}", cpe);
    }
}

#[test]
fn out_of_scope_records_are_left_out() {
    let text = doc(
        &[
            ("rhel9", Some(RHEL9)),
            ("sap", Some("cpe:/a:redhat:enterprise_linux:9::sap")),
            ("eus", Some("cpe:/a:redhat:enterprise_linux:9.2::appstream")),
            ("el6", Some("cpe:/o:redhat:enterprise_linux:6::server")),
            ("ocp", Some("cpe:/a:redhat:openshift:4.16::el9")),
        ],
        json!({
            "fixed": [
                "sap:httpd-0:2.4.62-1.el9.x86_64",
                "eus:httpd-0:2.4.53-7.el9_2.x86_64",
                "el6:httpd-0:2.2.15-1.el6.x86_64",
                "ocp:httpd-0:2.4.62-1.el9.x86_64",
                // packages that are not product packages
                "rhel9:openssl-1:3.0.7-1.el9.x86_64",
                "rhel9:httpd-devel-0:2.4.62-1.el9.x86_64",
                "rhel9:php-pecl-zip-0:1.22.3-1.el9.x86_64",
            ],
            "known_not_affected": ["ocp:httpd", "rhel9:openssl", "rhel9:mod_security"]
        }),
    );
    assert!(stmts(&text).is_empty());
    assert!(gaps(&text).is_empty());
}

#[test]
fn a_statement_with_an_undeterminable_product_is_a_gap() {
    for products in [
        vec![("rhel9", None)],                                   // no CPE
        vec![("rhel9", Some("cpe:/o:redhat:enterprise_linux"))], // no release
        vec![("rhel9", Some("garbage"))],                        // unreadable
        vec![],                                                  // not defined
    ] {
        let text = doc(
            &products,
            json!({"known_not_affected": ["rhel9:httpd"], "fixed": ["rhel9:php-0:8.0.30-1.el9.x86_64"]}),
        );
        let s = stmts(&text);
        // every supported major release: unknown, never not affected
        assert_eq!(s.len(), 8, "{:?}", s);
        for (_, p, stream, st, gap) in &s {
            assert!(["httpd", "php"].contains(&p.as_str()));
            assert_eq!(*st, Status::Unknown);
            assert!(*gap);
            assert_eq!(stream.as_deref(), Some(""));
        }
        assert_eq!(gaps(&text), vec![("product_scope_unknown".into(), 8)]);
    }
}

#[test]
fn unreadable_target_statements_are_gaps_not_skips() {
    // an invalid module: unknown for every build of the package (stream
    // null), never widened into a fix for every build
    let s = stmts(&rhel9(
        json!({"fixed": ["rhel9:php-0:8.2.13-1.module+el9.x86_64::php:8 2"]}),
    ));
    assert_eq!(
        s,
        vec![("el9".into(), "php".into(), None, Status::Unknown, true)]
    );
    // a NEVRA that cannot be read
    for id in [
        "rhel9:httpd-0:2.4.62-1.el9",          // no arch
        "rhel9:httpd",                         // no version for a fix
        "rhel9:httpd-0x:2.4.62-1.el9.x86_64",  // bad epoch
        "rhel9:httpd-0:2.4.62-1.el9.x86_64::", // empty module
    ] {
        let s = stmts(&rhel9(json!({"fixed": [id]})));
        assert_eq!(s.len(), 1, "{}: {:?}", id, s);
        assert_eq!((s[0].3, s[0].4), (Status::Unknown, true), "{}", id);
    }
    // a version where only a package name belongs (RHEL 7 ELS does this)
    let s = stmts(&rhel9(
        json!({"known_not_affected": ["rhel9:httpd-tools-0:2.4.6-99.el7_9.8.x86_64"]}),
    ));
    assert_eq!(
        s,
        vec![(
            "el9".into(),
            "httpd-tools".into(),
            Some("".into()),
            Status::Unknown,
            true
        )]
    );
    // product_status keys that are not used for judgments
    for key in [
        "first_fixed",
        "recommended",
        "first_affected",
        "last_affected",
    ] {
        let s = stmts(&rhel9(json!({key: ["rhel9:httpd-0:2.4.62-1.el9.x86_64"]})));
        assert_eq!(s.len(), 1, "{}", key);
        assert_eq!((s[0].3, s[0].4), (Status::Unknown, true), "{}", key);
    }
    // a fix only for other architectures
    let s = stmts(&rhel9(json!({"fixed": [
        "rhel9:httpd-0:2.4.62-1.el9.i686", "rhel9:httpd-0:2.4.62-1.el9.src"]})));
    assert_eq!(
        s,
        vec![(
            "el9".into(),
            "httpd".into(),
            Some("".into()),
            Status::Unknown,
            true
        )]
    );
    assert_eq!(
        gaps(&rhel9(
            json!({"fixed": ["rhel9:httpd-0:2.4.62-1.el9.aarch64"]})
        )),
        vec![("fixed_for_other_arch_only".into(), 1)]
    );
    // a whole product stated affected / fixed: every product package
    let s = stmts(&rhel9(json!({"known_affected": ["rhel9"]})));
    assert_eq!(s.len(), sources::os_packages().len());
    assert!(s
        .iter()
        .all(|x| x.3 == Status::Unknown && x.4 && x.2.is_none()));
    // ... but "the whole product is not affected" needs no record
    assert!(stmts(&rhel9(json!({"known_not_affected": ["rhel9"]}))).is_empty());
}

#[test]
fn usable_statements_stay_as_they_were() {
    // x86_64 and noarch fixes are used; other arches next to them are not
    // gaps
    let s = stmts(&rhel9(json!({
        "fixed": ["rhel9:httpd-0:2.4.62-1.el9.x86_64", "rhel9:httpd-0:2.4.62-1.el9.i686",
                  "rhel9:httpd-0:2.4.62-1.el9.src", "rhel9:httpd-filesystem-0:2.4.62-1.el9.noarch",
                  "rhel9:php-common-0:8.2.13-1.module+el9.4.0+1.x86_64::php:8.2"],
        "known_not_affected": ["rhel9:mod_ssl"],
        "known_affected": ["rhel9:apr"],
        "under_investigation": ["rhel9:audit"]
    })));
    let got: Vec<(String, Option<String>, Status, bool)> =
        s.into_iter().map(|x| (x.1, x.2, x.3, x.4)).collect();
    assert_eq!(
        got,
        vec![
            ("apr".into(), Some("".into()), Status::Affected, false),
            ("audit".into(), Some("".into()), Status::Unknown, false),
            ("httpd".into(), Some("".into()), Status::Fixed, false),
            (
                "mod_ssl".into(),
                Some("".into()),
                Status::NotAffected,
                false
            ),
            (
                "php-common".into(),
                Some("php:8.2".into()),
                Status::Fixed,
                false
            ),
        ]
    );
}

#[test]
fn malformed_product_status_fails_the_document() {
    for st in [
        json!({"fixed_somehow": ["rhel9:httpd-0:2.4.62-1.el9.x86_64"]}),
        json!({"fixed": "rhel9:httpd-0:2.4.62-1.el9.x86_64"}),
        json!({"fixed": [42]}),
        json!({"fixed": [null]}),
    ] {
        assert!(parse_vex(&rhel9(st.clone())).is_err(), "{}", st);
    }
}

#[test]
fn the_pre_filter_keeps_every_document_with_a_statement_or_a_gap() {
    let cases = [
        rhel9(json!({"fixed": ["rhel9:httpd-0:2.4.62-1.el9.x86_64"]})),
        rhel9(json!({"fixed": ["rhel9:httpd-0:2.4.62-1.el9"]})),
        rhel9(json!({"known_not_affected": ["rhel9:httpd::httpd:2.4"]})),
        rhel9(json!({"recommended": ["rhel9:mod_ssl-1:2.4.62-1.el9.x86_64"]})),
        // a stream id with a space, an escaped quote and a very long one
        doc(
            &[("Red Hat X 9", None)],
            json!({"known_not_affected": ["Red Hat X 9:httpd"]}),
        ),
        doc(
            &[("a\"b", None)],
            json!({"known_not_affected": ["a\"b:php"]}),
        ),
        doc(
            &[],
            json!({"known_not_affected": [format!("{}:apr", "x".repeat(300))]}),
        ),
        doc(&[], json!({"known_affected": ["audit"]})),
    ];
    for text in &cases {
        let i = parse_vex(text).unwrap();
        assert!(!i.stmts.is_empty(), "{}", text);
        assert!(vex_may_mention(text.as_bytes()), "{}", text);
    }
    // a document about other packages only may be dropped
    let other = rhel9(json!({"fixed": ["rhel9:openssl-1:3.0.7-1.el9.x86_64"]}));
    assert!(parse_vex(&other).unwrap().stmts.is_empty());
}

fn tmp(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nagiwrap-dbgen-p23v-{}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst),
        name
    ));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn gaps_reach_the_db_as_unknown_records_and_statistics() {
    let d = tmp("build");
    let a = d.join("archive/2099");
    fs::create_dir_all(&a).unwrap();
    fs::write(
        a.join("cve-2099-0001.json"),
        rhel9(
            json!({"fixed": ["rhel9:httpd-0:2.4.62-1.el9.x86_64", "rhel9:mod_ssl-1:2.4.62"],
                     "known_not_affected": ["rhel9:php::php:8 2"]}),
        ),
    )
    .unwrap();
    let rawd = d.join("raw");
    let s = raw::select_vex(&d.join("archive"), &rawd, 4_070_908_800).unwrap();
    assert_eq!(s.files.len(), 1);
    raw::write_manifest(&rawd, &[s]).unwrap();
    let b = build::build(
        &rawd,
        &build::Params {
            serial: 1,
            generated_at: 4_071_686_400,
            validity_days: 7,
            signing_epoch: 1,
        },
        &[],
    )
    .unwrap();
    let v: Value = serde_json::from_str(&b.doc).unwrap();
    let recs: Vec<(String, String, Value)> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["package"].as_str().unwrap().to_string(),
                r["status"].as_str().unwrap().to_string(),
                r["stream"].clone(),
            )
        })
        .collect();
    assert_eq!(
        recs,
        vec![
            ("httpd".into(), "fixed".into(), json!("")),
            ("mod_ssl".into(), "unknown".into(), json!("")),
            ("php".into(), "unknown".into(), Value::Null),
        ]
    );
    assert_eq!(b.stats.get("gaps.rhel-vex.nevra_invalid"), Some(&1));
    assert_eq!(b.stats.get("gaps.rhel-vex.module_invalid"), Some(&1));
}

// ------------------------------------- P2-3-A01 (Phase 3-1): the pre-filter

/// `parse_vex` keeps something (a statement or a gap) => the pre-filter
/// keeps the document.
fn kept_by_both(text: &str) {
    let i = parse_vex(text).unwrap();
    assert!(!i.stmts.is_empty(), "parse_vex keeps nothing: {}", text);
    assert!(
        vex_may_mention(text.as_bytes()),
        "the pre-filter drops a document parse_vex keeps: {}",
        text
    );
}

#[test]
fn a01_product_wide_statements_are_never_dropped_by_the_pre_filter() {
    let cpes = [
        "cpe:/a:redhat:enterprise_linux:9::appstream",
        "cpe:/o:redhat:enterprise_linux:9::baseos",
        "cpe:/o:redhat:enterprise_linux:8",
        "cpe:/o:redhat:enterprise_linux:10::crb",
        "cpe:/o:redhat:enterprise_linux:7::server",
        "cpe:/o:redhat:rhel_els:7",
    ];
    for cpe in cpes {
        for state in [
            "fixed",
            "known_affected",
            "under_investigation",
            "recommended",
        ] {
            for id in [
                "rhel",
                "red_hat_enterprise_linux_9",
                "AppStream-9.4.0.Z.MAIN",
            ] {
                let t = doc(&[(id, Some(cpe))], json!({ state: [id] }));
                kept_by_both(&t);
                assert!(gaps(&t).iter().any(|(w, _)| w == sources::GAP_PRODUCT_WIDE));
            }
        }
    }
    // a JSON-escaped slash in the CPE (`cpe:\/o:...`) is the same CPE
    let t = rhel9(json!({"known_affected": ["rhel9"]})).replace("cpe:/", "cpe:\\/");
    assert!(t.contains("cpe:\\/"));
    kept_by_both(&t);
    // an escaped CPE (`\u...`) cannot be read from the bytes: a candidate
    let t = rhel9(json!({"known_affected": ["rhel9"]})).replace("redhat", "\\u0072edhat");
    kept_by_both(&t);
    // the product-wide id among statements about other packages
    let t = rhel9(json!({"fixed": ["rhel9:openssl-1:3.0.7-1.el9.x86_64", "rhel9"]}));
    kept_by_both(&t);
}

#[test]
fn a01_ids_without_a_package_name_unknown_ids_and_unreadable_targets() {
    let cases = [
        // a product id of an undeterminable stream (no CPE / an unreadable
        // CPE / not defined at all) with a product package
        doc(
            &[("x", None)],
            json!({"fixed": ["x:httpd-0:2.4.62-1.el9.x86_64"]}),
        ),
        doc(
            &[("x", Some("not a cpe"))],
            json!({"known_affected": ["x:php"]}),
        ),
        doc(&[], json!({"known_affected": ["nowhere:mod_ssl"]})),
        doc(&[], json!({"under_investigation": ["nowhere:apr-util"]})),
        // a bare id that is a product package (no stream)
        doc(&[], json!({"known_affected": ["httpd-tools"]})),
        doc(&[("php-fpm", None)], json!({"fixed": ["php-fpm"]})),
        // a module that cannot be represented, a NEVRA that cannot be read,
        // a version where only a name belongs
        rhel9(json!({"known_affected": ["rhel9:php::"]})),
        rhel9(json!({"known_affected": ["rhel9:php::bad module!"]})),
        rhel9(json!({"fixed": ["rhel9:httpd-0"]})),
        rhel9(json!({"fixed": ["rhel9:audit-3"]})),
        rhel9(json!({"known_affected": ["rhel9:httpd-2.4.62-1.el9"]})),
        // fixed for another architecture only
        rhel9(json!({"fixed": ["rhel9:httpd-0:2.4.62-1.el9.aarch64"]})),
        // an unsupported status
        rhel9(json!({"first_fixed": ["rhel9:httpd-0:2.4.62-1.el9.x86_64"]})),
    ];
    for t in &cases {
        kept_by_both(t);
    }
}

#[test]
fn a01_the_pre_filter_agrees_with_parse_vex_on_generated_documents() {
    // every combination of stream definition, status and product id shape:
    // whenever parse_vex keeps something, the pre-filter keeps the document
    let streams: [(&str, Option<&str>); 6] = [
        ("s", Some("cpe:/a:redhat:enterprise_linux:9::appstream")),
        ("s", Some("cpe:/o:redhat:rhel_els:7")),
        ("s", Some("cpe:/o:redhat:enterprise_linux:9.4::baseos")),
        ("s", Some("cpe:/a:redhat:openshift:4.14::el9")),
        ("s", Some("garbage")),
        ("s", None),
    ];
    let comps = [
        "",
        "httpd",
        "httpd-0:2.4.62-1.el9.x86_64",
        "httpd-0:2.4.62-1.el9.src",
        "httpd-tools-0:2.4.62-1.el9.noarch",
        "httpd::httpd:2.4",
        "php::",
        "php-fpm-0:8.2.13-1.module+el9.4.0+1+aaaa.x86_64::php:8.2",
        "openssl",
        "httpdx",
        "apr-util-1",
    ];
    let mut kept = 0;
    for (sid, cpe) in streams {
        for state in [
            "fixed",
            "known_affected",
            "known_not_affected",
            "under_investigation",
            "last_affected",
        ] {
            for c in comps {
                for defined in [true, false] {
                    let id = if c.is_empty() {
                        sid.to_string()
                    } else {
                        format!("{}:{}", sid, c)
                    };
                    let prods: Vec<(&str, Option<&str>)> =
                        if defined { vec![(sid, cpe)] } else { vec![] };
                    let t = doc(&prods, json!({ state: [id] }));
                    let i = parse_vex(&t).unwrap();
                    if !i.stmts.is_empty() {
                        kept += 1;
                        assert!(vex_may_mention(t.as_bytes()), "{}", t);
                    }
                }
            }
        }
    }
    assert!(kept > 100, "{}", kept);
}
