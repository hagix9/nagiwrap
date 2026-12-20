//! DB state handling, text/JSON/exit-code consistency, export/assess, the
//! real-filesystem safe reader, and static read-only / no-network checks.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::{Host, RealHost, Unavail};
use nagiwrap::report::{render_scan, Lang};
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("nagiwrap-tests");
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

// ------------------------------------------------------------- DB states

#[test]
fn db_missing() {
    let (code, v) = json(
        &FixtureHost::rocky9(),
        &anchors(true),
        &["scan", "--db-dir", DB_DIR],
    );
    assert_eq!(v["db"]["state"], "missing");
    assert_eq!(
        finding(&v, "NW-DB-VULNERABILITIES")["current"]["reason"],
        "db_missing"
    );
    assert_eq!(code, 2);
}

#[test]
fn db_valid_affected_and_fixed_with_backport_ordering() {
    let mut h = FixtureHost::rocky9();
    // installed 4.5.9-1.el9 < fixed 4.5.9-1.el9_6.1 (rpmvercmp, not string order)
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9_6.1"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "valid");
    assert_eq!(judgment(&v, "TEST-0001"), "affected");
    assert_eq!(code, 1);
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.9-0.9.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "TEST-0001"), "fixed");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["id"] != "NW-DB-VULNERABILITIES"));
    assert_eq!(code, 0, "{}", v["summary"]);
    // "4.5.10" > "4.5.9" numerically (a string comparison would say otherwise)
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.10-1.el9"),
    );
    assert_eq!(
        judgment(&json(&h, &anchors(true), &["scan"]).1, "TEST-0001"),
        "affected"
    );
}

#[test]
fn db_expired_is_never_safe() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-01T00:00:00Z",
        "2026-11-08T00:00:00Z",
        true,
        &fix_nagios("4.5.10-1.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan", "--show-previous"]);
    assert_eq!(v["db"]["state"], "expired");
    let f = finding(&v, "TEST-0001");
    assert_eq!(f["current"]["judgment"], "unverified");
    assert_eq!(f["current"]["reason"], "db_expired");
    assert_eq!(f["previous"]["judgment"], "affected");
    assert_eq!(code, 2, "previous judgment must not drive the exit code");
    // Phase 2-1 (§8): a past "affected" is never hidden, even without
    // --show-previous; it is reference only and the exit code stays 2.
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(finding(&v, "TEST-0001")["previous"]["judgment"], "affected");
    assert_eq!(
        finding(&v, "TEST-0001")["previous"]["note"],
        "reference_only_not_used_for_exit_code"
    );
    assert_eq!(code, 2);
    // also when the previous judgment was "fixed": still not safe, and the
    // past "fixed" is shown only with --show-previous
    install_db(
        &mut h,
        "2026-11-01T00:00:00Z",
        "2026-11-08T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(code, 2);
    assert!(finding(&v, "TEST-0001").get("previous").is_none());
    let (_, v) = json(&h, &anchors(true), &["scan", "--show-previous"]);
    assert_eq!(finding(&v, "TEST-0001")["previous"]["judgment"], "fixed");
    assert_eq!(
        finding(&v, "TEST-0001")["current"]["judgment"],
        "unverified"
    );
}

#[test]
fn db_unverifiable_signature() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    let (code, v) = json(&h, &anchors(false), &["scan"]);
    assert_eq!(v["db"]["state"], "unverifiable");
    assert_eq!(code, 2);
    // The production build has no trust anchor at all.
    let (code, v) = json(&h, &TrustAnchors::empty(), &["scan"]);
    assert_eq!(v["db"]["state"], "unverifiable");
    assert_eq!(code, 2);
}

#[test]
fn db_time_anomaly() {
    let mut h = FixtureHost::rocky9();
    // DB generated "in the future" relative to the host clock.
    install_db(
        &mut h,
        "2026-12-03T00:00:00Z",
        "2026-12-10T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "time_anomaly");
    assert_eq!(judgment(&v, "TEST-0001"), "unverified");
    assert_eq!(code, 2);
}

#[test]
fn db_partial_source_failed() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        false,
        &fix_nagios("4.5.0-1.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "partial");
    assert_eq!(
        finding(&v, "TEST-0001")["current"]["reason"],
        "source_failed"
    );
    assert_eq!(code, 2);
}

#[test]
fn db_downgrade_and_malformed() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    // An accepted serial 8 is recorded: the installed serial 7 is a downgrade.
    let b = spec_from_fixes(
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    )
    .bundle();
    let mut st = state_for(&b);
    st.accepted.push(nagiwrap::dbsig::Accepted {
        serial: 8,
        sha256: [0; 32],
        epoch: 1,
    });
    h.file(
        "/var/lib/nagiwrap/db/db.store",
        &nagiwrap::dbsig::encode_store(&st, &b),
    );
    let v = json(&h, &anchors(true), &["scan"]).1;
    assert_eq!(v["db"]["state"], "unverifiable");
    assert_eq!(v["db"]["reason_code"], "serial_rollback");
    install_bundle(&mut h, &b);
    // A changed byte in the bundle (outside the signed data it is ignored,
    // inside it breaks the signature or the encoding).
    let b = spec_from_fixes(
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    )
    .bundle();
    let i = b.find("\"data\":\"").unwrap() + 20;
    let mut t = b.into_bytes();
    t[i] = if t[i] == b'A' { b'B' } else { b'A' };
    install_bundle(&mut h, &String::from_utf8(t).unwrap());
    assert_eq!(
        json(&h, &anchors(true), &["scan"]).1["db"]["state"],
        "unverifiable"
    );
}

// ------------------------------------------------------------- consistency

fn scenarios() -> Vec<FixtureHost> {
    let mut v = vec![FixtureHost::rocky9()];
    let mut h = FixtureHost::rocky9();
    h.passwd(&[("canaryadmin", "nagiosadmin")]);
    v.push(h);
    let mut h = FixtureHost::rocky9();
    h.remove("/etc/os-release");
    v.push(h);
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    v.push(h);
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-01T00:00:00Z",
        "2026-11-08T00:00:00Z",
        true,
        &fix_nagios("4.5.10-1.el9"),
    );
    v.push(h);
    let mut h = FixtureHost::rocky9();
    h.no_nagios();
    v.push(h);
    v
}

#[test]
fn text_json_exit_code_agree() {
    for h in scenarios() {
        let (code, v) = json(&h, &anchors(true), &["scan", "--show-previous"]);
        assert_eq!(code as i64, v["summary"]["exit_code"].as_i64().unwrap());
        for l in [Lang::Ja, Lang::En] {
            let text = run_with(
                &h,
                &anchors(true),
                &[
                    "scan",
                    "--show-previous",
                    "--lang",
                    if l == Lang::Ja { "ja" } else { "en" },
                ],
            );
            assert_eq!(text.code, code);
            assert_eq!(text.stdout, render_scan(&v, l));
            let label = if l == Lang::Ja {
                "終了コード"
            } else {
                "exit code"
            };
            assert!(text.stdout.contains(&format!("{}: {}", label, code)));
            for f in v["findings"].as_array().unwrap() {
                assert!(text.stdout.contains(f["id"].as_str().unwrap()));
            }
        }
        // exit-code rule: 1 if any risk; else 3 if incomplete; else 2 if unverified; else 0
        let js: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["current"]["judgment"].as_str().unwrap())
            .collect();
        let expect = if js
            .iter()
            .any(|j| ["affected", "possibly_affected", "investigating"].contains(j))
        {
            1
        } else if !v["summary"]["incomplete"].as_array().unwrap().is_empty() {
            3
        } else if js.contains(&"unverified") {
            2
        } else {
            0
        };
        assert_eq!(code, expect);
    }
}

#[test]
fn language_selection() {
    let h = FixtureHost::rocky9();
    assert!(run(&h, &["scan"]).stdout.contains("読み取り専用の診断です"));
    assert!(run(&h, &["scan", "--lang", "en"])
        .stdout
        .contains("Read-only diagnostics"));
    assert_eq!(
        nagiwrap::env_lang(&|k| (k == "LANG").then(|| "en_US.UTF-8".to_string())),
        Lang::En
    );
    assert_eq!(
        nagiwrap::env_lang(&|k| (k == "LANG").then(|| "ja_JP.UTF-8".to_string())),
        Lang::Ja
    );
    assert_eq!(
        nagiwrap::env_lang(&|k| match k {
            "LC_ALL" => Some("C".into()),
            "LANG" => Some("en_US".into()),
            _ => None,
        }),
        Lang::Ja
    );
    assert_eq!(nagiwrap::env_lang(&|_| None), Lang::Ja);
}

#[test]
fn cli_usage_and_unimplemented() {
    let h = FixtureHost::rocky9();
    assert_eq!(
        run(&h, &["--version"]).stdout.trim(),
        format!("nagiwrap {}", nagiwrap::VERSION)
    );
    assert_eq!(run(&h, &["--help"]).code, 0);
    // No arguments: the guide (a read-only scan, so a fresh host here).
    assert_eq!(run(&FixtureHost::rocky9(), &[]).code, 0);
    let o = run(&h, &["verify"]);
    assert_eq!(o.code, 64);
    assert!(o.stderr.contains("未実装"));
    assert!(h.ran.borrow().is_empty(), "verify must not touch the host");
    // Phase 4-2: the formal operations change only the real system, as
    // root; against a fixture host they refuse before reading anything.
    for c in ["apply", "rollback", "uninstall"] {
        let o = run(&h, &[c]);
        assert_eq!(o.code, 2, "{c}: {}", o.stdout);
        assert!(o.stdout.contains("何も変更していません"), "{}", o.stdout);
        assert!(h.ran.borrow().is_empty(), "{} must not touch the host", c);
        let o = run(&h, &[c, "--json"]);
        assert_eq!(o.code, 2);
        assert!(
            o.stdout.contains("\"outcome\": \"refused\""),
            "{}",
            o.stdout
        );
        let o = run(&h, &[c, "--force"]);
        assert_eq!(o.code, 64, "no override option exists");
    }
    // Phase 4-1: plan and status are implemented (read-only). On the
    // fixture host (Phase 4-2: the formal units are built in) plan cannot
    // be ready while the group-writable FIFO stays unknown, and status
    // reports not installed; neither writes anything.
    let o = run(&h, &["plan"]);
    assert_eq!(o.code, 3, "{}", o.stdout);
    assert!(o.stdout.contains("判定:"));
    assert!(o.stdout.contains("[? ] fifo-trust"));
    let o = run(&h, &["plan", "--json"]);
    assert_eq!(o.code, 3, "{}", o.stdout);
    assert!(o.stdout.contains("\"decision\": \"unknown\""));
    let o = run(&h, &["status"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains("not_installed"));
    h.ran.borrow_mut().clear();
    // db export is not implemented; db alone is a usage error; db update
    // without --url is a usage error (no built-in source URL, Phase 2-2)
    // and connects nowhere. Nothing is read or run.
    for args in [
        vec!["db", "update"],
        vec!["db", "export"],
        vec!["db"],
        vec!["db", "bogus"],
    ] {
        let o = run(&h, &args);
        assert_eq!(o.code, 64, "{:?}", args);
        assert!(h.ran.borrow().is_empty());
        assert!(o.stdout.is_empty());
    }
    assert!(run(&h, &["db", "export"]).stderr.contains("未実装"));
    assert!(run(&h, &["db", "update"])
        .stderr
        .contains("既定の取得元がありません"));
    assert_eq!(run(&h, &["db", "verify"]).code, 64);
    assert_eq!(run(&h, &["db", "import", "a", "b"]).code, 64);
    assert_eq!(run(&h, &["db", "status", "extra"]).code, 64);
    assert_eq!(run(&h, &["db", "status", "--show-previous"]).code, 64);
    assert_eq!(run(&h, &["scan", "--bogus"]).code, 64);
    assert_eq!(run(&h, &["scan", "--lang", "fr"]).code, 64);
    assert_eq!(run(&h, &["frobnicate"]).code, 64);
    assert_eq!(run(&h, &["assess"]).code, 64);
    assert_eq!(run(&h, &["scan", "--export", "x", "--json"]).code, 64);
}

// ------------------------------------------------------------- export / assess

#[test]
fn export_contains_only_allowed_fields() {
    let h = FixtureHost::rocky9();
    let p = tmp("export1.json");
    let o = run(&h, &["scan", "--export", p.to_str().unwrap()]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let text = std::fs::read_to_string(&p).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), 8, "schema 2 adds nagios_non_rpm");
    for forbidden in [
        "canaryadmin",
        "/etc/nagios",
        "nagios.cmd",
        "localhost",
        "$2",
        "passwd",
        "apache:",
        "127.0.0.1",
        "Rocky Linux 9.6 (Blue Onyx)",
    ] {
        assert!(!text.contains(forbidden), "{} in export", forbidden);
    }
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // never overwrites
    let o = run(&h, &["scan", "--export", p.to_str().unwrap()]);
    assert_eq!(o.code, 70);
    assert_eq!(std::fs::read_to_string(&p).unwrap(), text);
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn export_refuses_symlink_target() {
    let h = FixtureHost::rocky9();
    let target = tmp("victim.txt");
    std::fs::write(&target, "keep").unwrap();
    let link = tmp("link.json");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        run(&h, &["scan", "--export", link.to_str().unwrap()]).code,
        70
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
    // dangling symlink too
    std::fs::remove_file(&target).unwrap();
    assert_eq!(
        run(&h, &["scan", "--export", link.to_str().unwrap()]).code,
        70
    );
    assert!(!target.exists());
    std::fs::remove_file(&link).unwrap();
}

#[test]
fn assess_matches_scan_judgment() {
    let mut src = FixtureHost::rocky9();
    install_db(
        &mut src,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9_6.1"),
    );
    let p = tmp("export2.json");
    assert_eq!(
        run(&src, &["scan", "--export", p.to_str().unwrap()]).code,
        0
    );
    let (_, scan) = json(&src, &anchors(true), &["scan"]);

    // Online side: no Nagios, same DB.
    let mut online = FixtureHost::empty();
    install_db(
        &mut online,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9_6.1"),
    );
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    let r = &v["results"][0];
    assert_eq!(r["status"], "judged");
    let db_findings = |fs: &serde_json::Value| -> Vec<(String, String)> {
        fs.as_array()
            .unwrap()
            .iter()
            .filter(|f| f["kind"] == "db")
            .map(|f| {
                (
                    f["id"].as_str().unwrap().into(),
                    f["current"]["judgment"].as_str().unwrap().into(),
                )
            })
            .collect()
    };
    assert_eq!(db_findings(&scan["findings"]), db_findings(&r["findings"]));
    assert_eq!(r["collected_at"], T0);
    assert_eq!(
        r["note"],
        "result_describes_state_at_collection_time_not_current_server_state"
    );
    assert_eq!(code, 1);
    // host configuration is not in the export: reported as unverified
    assert_eq!(r["findings"][0]["id"], "NW-HOST-CONFIG");
    assert_eq!(r["findings"][0]["current"]["judgment"], "unverified");
    // re-judge the same old file with a newer DB
    install_db(
        &mut online,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    let (code, v) = json(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    assert_eq!(
        v["results"][0]["findings"][1]["current"]["judgment"],
        "fixed"
    );
    assert_eq!(code, 2);
    // text mentions the collection time and that it is not the current state
    let t = run_with(&online, &anchors(true), &["assess", p.to_str().unwrap()]);
    assert!(t.stdout.contains(T0) && t.stdout.contains("現在のサーバーの状態ではありません"));
    std::fs::remove_file(&p).unwrap();
}

#[test]
fn assess_rejects_bad_files_individually() {
    let good = tmp("good.json");
    assert_eq!(
        run(
            &FixtureHost::rocky9(),
            &["scan", "--export", good.to_str().unwrap()]
        )
        .code,
        0
    );
    let bad = tmp("bad.json");
    std::fs::write(
        &bad,
        "{\"schema\":\"nagiwrap-diagnostics\",\"schema_version\":99}",
    )
    .unwrap();
    let scanjson = tmp("scan.json");
    std::fs::write(
        &scanjson,
        run(&FixtureHost::rocky9(), &["scan", "--json"]).stdout,
    )
    .unwrap();
    let missing = tmp("missing.json");
    let online = FixtureHost::empty();
    let (code, v) = json(
        &online,
        &anchors(true),
        &[
            "assess",
            good.to_str().unwrap(),
            bad.to_str().unwrap(),
            scanjson.to_str().unwrap(),
            missing.to_str().unwrap(),
        ],
    );
    let st: Vec<&str> = v["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["status"].as_str().unwrap())
        .collect();
    assert_eq!(st, ["judged", "rejected", "rejected", "rejected"]);
    assert_eq!(code, 3);
    // a future collection time is rejected
    let txt = std::fs::read_to_string(&good)
        .unwrap()
        .replace(T0, "2027-01-01T00:00:00Z");
    let fut = tmp("future.json");
    std::fs::write(&fut, txt).unwrap();
    let (_, v) = json(&online, &anchors(true), &["assess", fut.to_str().unwrap()]);
    assert_eq!(v["results"][0]["status"], "rejected");
    for p in [good, bad, scanjson, fut] {
        std::fs::remove_file(p).unwrap();
    }
}

// ------------------------------------------------------------- real filesystem reader

#[test]
fn real_host_safe_reads() {
    let f = tmp("plain.txt");
    std::fs::write(&f, "hello").unwrap();
    assert_eq!(
        RealHost.read_text(f.to_str().unwrap(), 100).unwrap(),
        "hello"
    );
    assert_eq!(
        RealHost.read_text(f.to_str().unwrap(), 3),
        Err(Unavail::TooLarge)
    );
    let l = tmp("plain.link");
    std::os::unix::fs::symlink(&f, &l).unwrap();
    assert_eq!(
        RealHost.read_text(l.to_str().unwrap(), 100),
        Err(Unavail::Symlink)
    );
    let fifo = tmp("fifo");
    let st = std::process::Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(st.success());
    // Must return immediately without blocking on the FIFO.
    assert_eq!(
        RealHost.read_text(fifo.to_str().unwrap(), 100),
        Err(Unavail::NotRegular)
    );
    assert_eq!(
        RealHost.lstat(fifo.to_str().unwrap()).unwrap().kind,
        nagiwrap::host::Kind::Fifo
    );
    let d = f.parent().unwrap().to_str().unwrap().to_string();
    assert_eq!(RealHost.read_text(&d, 100), Err(Unavail::NotRegular));
    assert_eq!(
        RealHost.read_text("/nonexistent/x", 100),
        Err(Unavail::NotFound)
    );
    for p in [f, l, fifo] {
        std::fs::remove_file(p).unwrap();
    }
}

// ------------------------------------------------------------- static checks

/// Every source file of the product: `src/*.rs` and, since Phase 3-2,
/// the web base in `src/web/*.rs` (named `web/<file>`). Any other
/// directory under `src` fails the checks, so a new module is never
/// skipped silently.
fn sources() -> Vec<(String, String)> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut v = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.is_dir() {
            assert_eq!(name, "web", "unexpected source directory src/{}", name);
            for e in std::fs::read_dir(&p).unwrap() {
                let q = e.unwrap().path();
                assert!(
                    q.is_file() && q.extension().is_some_and(|x| x == "rs"),
                    "{:?}",
                    q
                );
                v.push((
                    format!("web/{}", q.file_name().unwrap().to_string_lossy()),
                    std::fs::read_to_string(&q).unwrap(),
                ));
            }
            continue;
        }
        v.push((name, std::fs::read_to_string(&p).unwrap()));
    }
    assert!(v.iter().any(|(n, _)| n == "web/server.rs"));
    v
}

/// The text of `src` between the first `from` and the next `to` after it.
fn between<'a>(src: &'a str, from: &str, to: &str) -> &'a str {
    let i = src
        .find(from)
        .unwrap_or_else(|| panic!("{} not found", from));
    let j = i + src[i..]
        .find(to)
        .unwrap_or_else(|| panic!("{} not found after {}", to, from));
    &src[i..j]
}

#[test]
fn write_apis_only_in_export() {
    // P1a-R1: the only writer is `safefs::create_new` (B03), called only
    // from export.rs. Everything else, including the rest of safefs.rs,
    // has no write API at all.
    let write_apis = [
        "fs::write",
        ".write(true)",
        "create_new",
        "remove_file",
        "set_permissions",
        "fs::rename",
        "create_dir",
        "File::create",
        "OpenOptions::new().append",
        "unix::fs::symlink(",
        "fs::hard_link",
        "OFlags::CREATE",
        "OFlags::WRONLY",
        "OFlags::RDWR",
        "OFlags::TRUNC",
        "OFlags::APPEND",
        "unlinkat",
        "renameat",
        "mkdirat",
        "symlinkat",
        "fs::linkat",
        "fchmod",
        "fchown",
        "set_len",
        // the cleanup trait's default methods truncate and unlink (R1-B01)
        "Cleanup",
    ];
    for (name, src) in sources() {
        let checked: &str = match name.as_str() {
            // dbstore.rs: the DB writer (Phase 2-1), called only from the
            // `db import` path of lib.rs (checked below)
            "dbstore.rs" => continue,
            // sysops.rs: the formal operations' writer (Phase 4-2). It
            // never replaces (`linkat` of a private temporary, `mkdirat`,
            // `symlinkat`) and removes only after an identity check; its
            // only production instance is used by `formal_cmd` (below).
            "sysops.rs" => {
                // Phase 4-3-R2 (P43R1-B01): one replacement, the refresh's
                // update of a managed file (`replace_file`): its new version
                // written beside it under a name created `O_EXCL`, renamed
                // over it only while both are the recorded objects
                assert_eq!(
                    src.matches("renameat(").count(),
                    1,
                    "sysops.rs renames elsewhere"
                );
                assert!(src.contains("fn replace_file("));
                let src = src.replacen("renameat(", "", 1);
                for w in [
                    "fs::write",
                    "fs::rename",
                    "renameat",
                    "remove_file",
                    "set_len",
                    "OFlags::TRUNC",
                    "OFlags::APPEND",
                ] {
                    assert!(!src.contains(w), "{} uses {}", name, w);
                }
                continue;
            }
            // el7.rs (Phase 4-2-EL7): the EL7 view root and store writer,
            // under the formal writer's rules (never replacing: `linkat` of a
            // private temporary, `mkdirat`; removing only after its record or
            // skeleton matched); its writing functions are called only from
            // `RealSys` (sysops.rs, checked below)
            "el7.rs" => {
                for w in [
                    "fs::write",
                    "fs::rename",
                    "renameat",
                    "remove_file",
                    "set_len",
                    "OFlags::TRUNC",
                    "OFlags::APPEND",
                ] {
                    assert!(!src.contains(w), "{} uses {}", name, w);
                }
                continue;
            }
            // export.rs may call the creator, and nothing else that writes
            "export.rs" => {
                for w in write_apis.iter().filter(|w| **w != "create_new") {
                    assert!(!src.contains(w), "{} uses {}", name, w);
                }
                assert_eq!(src.matches("safefs::create_new").count(), 1);
                continue;
            }
            // Phase 3-2: the TLS generation store (P3-1-B04). Its only
            // entry is `tls::stage`, called only by `do_stage` in
            // web/cli.rs (`tls reload` and the root stage step; checked
            // below). Before the store section nothing writes.
            "web/tls.rs" => {
                let i = src.find("// ------------------------------------------------------------------ store")
                    .expect("store section");
                &src[..i]
            }
            // Phase 3-4: the synthetic compromised CGI tries one write
            // open (the acceptance expects the refusal).
            "cgiprobe.rs" => {
                assert_eq!(src.matches(".write(true)").count(), 1);
                &src.replace(".write(true)", "")
            }
            // Phase 3-4: the view's self-check tries a write open of
            // /dev/null and requires EPERM (it must fail): that attempt is
            // the only write flag in viewd.rs.
            // Phase 3-4-R3: create_lock_file creates the one serialization
            // lock file (0600, before the filters) — exactly one CREATE and
            // one RDWR in the file, nothing else writes.
            "viewd.rs" => {
                let probe = "open(\"/dev/null\", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())";
                assert!(src.contains(probe), "the write-open probe");
                assert_eq!(src.matches("OFlags::CREATE").count(), 1, "lock create");
                assert_eq!(src.matches("OFlags::RDWR").count(), 1, "lock create");
                let rest = src
                    .replace(probe, "")
                    .replace("OFlags::CREATE", "")
                    .replace("OFlags::RDWR", "");
                for x in write_apis {
                    assert!(!rest.contains(x), "{} uses {} outside the probe", name, x);
                }
                continue;
            }
            // Phase 4-1: the ledger store writes only its own temporary
            // file (one O_WRONLY) and its lock file (one O_RDWR), the
            // same pattern as the DB store; unlinkat only removes that
            // temporary file. Test fixtures below the test module use
            // fs::write on their own files and are not scanned.
            "ledger.rs" => {
                // Phase 4-1-R2: the unit tests moved out of the crate
                // (tests/ledger_unit_p41_r2.rs); the whole file is product.
                assert!(!src.contains("#[cfg(test)]"), "no test code in ledger.rs");
                let prod = src.as_str();
                assert_eq!(
                    prod.matches("OFlags::WRONLY").count(),
                    1,
                    "ledger temp write"
                );
                assert_eq!(prod.matches("OFlags::RDWR").count(), 1, "ledger lock");
                assert_eq!(prod.matches("unlinkat").count(), 2, "ledger temp cleanup");
                // Phase 4-2: the new ledger directory's mode (0755, like
                // the DB store sharing it), once, on the directory fd
                assert_eq!(prod.matches("fchmod").count(), 1, "ledger directory mode");
                assert_eq!(
                    prod.matches("OFlags::CREATE").count(),
                    2,
                    "ledger temp+lock create"
                );
                &prod
                    .replace("OFlags::WRONLY", "")
                    .replace("OFlags::RDWR", "")
                    .replace("OFlags::CREATE", "")
                    .replace("renameat", "")
                    .replace("mkdirat", "")
                    .replace("unlinkat", "")
                    .replace("fchmod", "")
            }
            // Phase 3-5: the cmd helper is the one FIFO writer. Exactly one
            // write-open (the configured command FIFO in `fifo_write`),
            // one remove_file and one set_permissions, both only for the
            // stale-socket/0660 handling of its own IPC socket in the
            // non-activated fallback listener.
            "cmdd.rs" => {
                // Phase 3-5-R1 (P35-B02): the one write-open is the
                // verified FIFO open (`OFlags::WRONLY` in
                // `open_fifo_verified`, the only place it may appear).
                // Only the product code before the test module is
                // scanned (the FIFO fixtures below it use remove_file /
                // set_permissions on their own temporary files).
                let prod = src
                    .split("\n#[cfg(test)]\nmod tests")
                    .next()
                    .expect("product code before tests");
                assert_eq!(prod.matches("OFlags::WRONLY").count(), 1, "FIFO write open");
                assert_eq!(prod.matches("remove_file").count(), 1, "stale socket");
                assert_eq!(prod.matches("set_permissions").count(), 1, "socket mode");
                assert!(
                    between(prod, "\nfn open_fifo_verified(", "\nfn fifo_write(")
                        .contains("OFlags::WRONLY"),
                    "the write open is the verified FIFO one"
                );
                // the self-check's RDWR probe must be refused (it must fail)
                let probe = "rustix::fs::OFlags::RDWR";
                assert_eq!(prod.matches(probe).count(), 1, "RDWR probe");
                &prod
                    .replace("OFlags::WRONLY", "")
                    .replace("remove_file", "")
                    .replace("set_permissions", "")
                    .replace(probe, "")
            }
            // Phase 3-2: the web's status file (`tls-status`), written only
            // by `StatusWriter` (the web reports the generation in use).
            "web/server.rs" => {
                let w = between(&src, "pub struct StatusWriter", "pub struct WebStatus");
                let rest = src.replacen(w, "", 1);
                for x in write_apis {
                    assert!(
                        !rest.contains(x),
                        "{} uses {} outside StatusWriter",
                        name,
                        x
                    );
                }
                continue;
            }
            // Phase 3-2: the test-mode port file, through the safe creator
            // only (exactly one call).
            "web/cli.rs" => {
                for w in write_apis.iter().filter(|w| **w != "create_new") {
                    assert!(!src.contains(w), "{} uses {}", name, w);
                }
                assert_eq!(src.matches("create_new").count(), 1);
                assert_eq!(src.matches("crate::safefs::create_new(&pf,").count(), 1);
                continue;
            }
            // Phase 3-2-R1: the unit tests of web/statics.rs build their
            // fixture files; they follow the marker and are test-only
            // modules. The product code before it writes nothing.
            "web/statics.rs" => {
                let i = src
                    .find("\n/// Unit tests only: hold the blocking read")
                    .expect("test marker");
                let rest = &src[i..];
                assert!(rest.contains("#[cfg(test)]\nmod gate {"));
                assert!(rest.contains("#[cfg(test)]\nmod tests {"));
                assert_eq!(
                    rest.matches("\nmod ").count(),
                    2,
                    "only the two test modules follow the marker"
                );
                assert!(
                    rest.lines()
                        .all(|l| !l.starts_with("pub fn ") && !l.starts_with("fn ")),
                    "no product function after the marker"
                );
                &src[..i]
            }
            // Phase 3-3: sandbox.rs names write system calls only as the
            // numbers its filters refuse (`libc::SYS_unlinkat` and so on);
            // with those numbers removed it contains no write API
            "sandbox.rs" => {
                let mut rest = String::new();
                let mut it = src.split("libc::SYS_");
                rest.push_str(it.next().unwrap_or(""));
                for part in it {
                    let tail =
                        part.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
                    rest.push_str(tail);
                }
                for w in write_apis {
                    assert!(!rest.contains(w), "{} uses {}", name, w);
                }
                continue;
            }
            // safefs.rs: write calls only inside the creator at the end
            "safefs.rs" => {
                let i = src
                    .find("/// Create a new file and write")
                    .expect("creator present");
                assert!(
                    src[i..]
                        .lines()
                        .all(|l| !l.starts_with("pub fn ") || l.starts_with("pub fn create_new")),
                    "the creator functions must be the last public functions"
                );
                &src[..i]
            }
            // R1 IA-01 / R2 B-02: when host SSI is absent, viewns's
            // __view-ns-init shadows the HTML parent with a private tmpfs and
            // creates empty placeholder mountpoints inside that private tmpfs
            // for the read-only bind mounts. Exactly one O_CREAT|O_EXCL|
            // O_WRONLY placeholder file and one mkdir placeholder are allowed,
            // both only inside shadow_html_without_ssi() after its tmpfs mount
            // succeeds; no other write API and no extra flag outside that
            // audited combination is allowed. The exception is removed only
            // from the shadow slice, never from the rest of the product code.
            "viewns.rs" => {
                let prod = src
                    .split("\n#[cfg(test)]\nmod tests")
                    .next()
                    .expect("product code before tests");
                let start = prod
                    .find("\n    fn shadow_html_without_ssi()")
                    .expect("shadow_html_without_ssi present");
                let end = prod[start..]
                    .find("\n    pub(super) fn init(")
                    .map(|i| start + i)
                    .expect("shadow_html_without_ssi end");
                let shadow = &prod[start..end];
                let outside = format!("{}{}", &prod[..start], &prod[end..]);
                assert_eq!(
                    prod.matches("OFlags::CREATE").count(),
                    1,
                    "only the shadow placeholder may use OFlags::CREATE"
                );
                assert_eq!(
                    prod.matches("OFlags::WRONLY").count(),
                    1,
                    "only the shadow placeholder may use OFlags::WRONLY"
                );
                assert_eq!(
                    prod.matches("mkdir(").count(),
                    1,
                    "only the shadow placeholder may call mkdir"
                );
                assert_eq!(shadow.matches("OFlags::CREATE").count(), 1);
                assert_eq!(shadow.matches("OFlags::WRONLY").count(), 1);
                assert_eq!(shadow.matches("mkdir(").count(), 1);
                assert_eq!(
                    shadow
                        .matches("OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC")
                        .count(),
                    1,
                    "the placeholder flags must match the single audited combination"
                );
                let mount_at = shadow.find("mount(").expect("tmpfs mount");
                let create_at = shadow.find("OFlags::CREATE").expect("placeholder create");
                let mkdir_at = shadow.find("mkdir(").expect("placeholder mkdir");
                assert!(
                    mount_at < create_at && mount_at < mkdir_at,
                    "placeholder creation and mkdir must follow the private tmpfs mount"
                );
                let mount_stmt = &shadow[mount_at..create_at.min(mkdir_at)];
                assert!(
                    mount_stmt.contains("\"tmpfs\",\n            SSI_PARENT,"),
                    "the placeholder mount must be the private HTML parent tmpfs"
                );
                assert!(
                    mount_stmt.contains(".map_err(|_| \"ssi_isolation\")?;"),
                    "the private tmpfs mount must propagate failure before placeholders"
                );
                assert!(
                    !outside.contains("mkdir("),
                    "viewns.rs calls mkdir( outside shadow_html_without_ssi()"
                );
                let shadow_rest = shadow
                    .replace("OFlags::CREATE", "")
                    .replace("OFlags::WRONLY", "");
                let rest = format!("{}{}{}", &prod[..start], shadow_rest, &prod[end..]);
                for w in write_apis {
                    assert!(
                        !rest.contains(w),
                        "{} uses {} outside the shadow tmpfs placeholders",
                        name,
                        w
                    );
                }
                continue;
            }
            _ => &src,
        };
        for w in write_apis {
            assert!(!checked.contains(w), "{} uses {}", name, w);
        }
    }
    // The formal operations' writer: `RealSys` appears only in sysops.rs
    // and in lib.rs's dispatch to `formal_cmd` (apply, rollback,
    // uninstall), and `sysops::` is used only by lib.rs and install.rs.
    for (name, src) in sources() {
        let n = src.matches("RealSys").count();
        match name.as_str() {
            "sysops.rs" => {}
            "lib.rs" => {
                assert_eq!(n, 3, "lib.rs uses RealSys only for the three operations");
                assert_eq!(src.matches("&sysops::RealSys").count(), 3);
                let d = between(&src, "\npub fn run(", "\n}\n");
                assert_eq!(d.matches("&sysops::RealSys").count(), 3);
                assert_eq!(d.matches("formal_cmd(").count(), 3);
            }
            _ => assert_eq!(n, 0, "{} uses RealSys", name),
        }
        if !["lib.rs", "install.rs", "sysops.rs"].contains(&name.as_str()) {
            assert!(!src.contains("sysops::"), "{} uses sysops", name);
        }
        // Phase 4-2-EL7: the EL7 writer's functions only through RealSys
        if name != "sysops.rs" && name != "el7.rs" {
            for f in [
                "el7::build_root(",
                "el7::clear_root(",
                "el7::write_store(",
                "el7::clear_store(",
                "el7::set_dir_mode(",
            ] {
                assert!(!src.contains(f), "{} calls {}", name, f);
            }
        }
    }
    // The TLS store writer has one caller: `do_stage` (web/cli.rs), which
    // `tls reload` and the root stage step use.
    for (name, src) in sources() {
        let n = src.matches("tls::stage(").count();
        if name == "web/cli.rs" {
            assert_eq!(n, 1);
            assert!(between(&src, "\nfn do_stage(", "\n}\n").contains("tls::stage("));
            assert_eq!(src.matches("do_stage(&cfg,").count(), 2);
        } else {
            assert_eq!(n, 0, "{} calls the TLS store writer", name);
        }
    }
    // The DB writer is called from exactly two places: `db import` and
    // `db update` (Phase 2-2: through `import_any`, which also takes
    // revocation-only bundles; the plain DB entry points are not called
    // from the CLI). The update's call is inside `fn db_update`.
    let lib = sources()
        .into_iter()
        .find(|(n, _)| n == "lib.rs")
        .unwrap()
        .1;
    assert_eq!(lib.matches("dbstore::import_any(").count(), 2);
    let up = lib.find("\nfn db_update(").unwrap();
    let up_end = up + lib[up..].find("\nfn emit(").unwrap();
    assert_eq!(lib[up..up_end].matches("dbstore::import_any(").count(), 1);
    assert_eq!(lib.matches("dbstore::import(").count(), 0);
    for (name, src) in sources() {
        if name != "lib.rs" && name != "dbstore.rs" {
            assert!(
                !src.contains("dbstore::import"),
                "{} calls the DB writer",
                name
            );
        }
    }
    // No other path to the writer (review NB-6): no `use` of dbstore items
    // (an alias would escape the text checks) and a fixed public surface.
    for (name, src) in sources() {
        if name == "dbstore.rs" {
            let pubs: Vec<&str> = src
                .lines()
                .filter_map(|l| l.trim_start().strip_prefix("pub fn "))
                .map(|l| l.split('(').next().unwrap())
                .collect();
            assert_eq!(
                pubs,
                [
                    "check",
                    "import",
                    "import_with",
                    "import_any",
                    "import_any_with"
                ]
            );
            assert!(!src.contains("pub(crate) fn") && !src.contains("pub use"));
            continue;
        }
        let flat: String = src.split_whitespace().collect();
        assert!(
            !flat.contains("dbstore::{"),
            "{} imports dbstore items",
            name
        );
        assert!(
            !flat.contains("dbstore::*"),
            "{} imports dbstore items",
            name
        );
        assert!(
            !flat.contains("dbstore::import_with")
                && !flat.contains("dbstore::import_any_with")
                && !flat.contains("dbstore::importas")
                && !flat.contains("dbstore::import_anyas"),
            "{} reaches the DB writer",
            name
        );
        assert!(
            !flat.contains("dbstoreas") && !flat.contains("dbstore::write"),
            "{} aliases dbstore",
            name
        );
    }
    let i = lib.find("dbstore::import_any(").unwrap();
    let before = &lib[..i];
    let j = before
        .rfind("if sub == \"verify\"")
        .expect("import is the else branch of verify");
    assert!(before[j..].contains("} else {"));
}

#[test]
fn commands_only_in_host_and_no_shell() {
    for (name, src) in sources() {
        if name == "privsep.rs" {
            // The unprivileged helper (Phase 1b-R1): it starts only this
            // executable (`exe`) or the fixed program of `Cmd::argv`.
            for (i, _) in src.match_indices("Command::new(") {
                let arg = &src[i + "Command::new(".len()..];
                assert!(
                    arg.starts_with("exe)") || arg.starts_with("prog)"),
                    "privsep.rs spawns something else"
                );
            }
        } else if name == "cgiprobe.rs" {
            // Phase 3-4: the synthetic compromised CGI tries to start a
            // command (the acceptance expects the refusal).
            assert_eq!(src.matches("Command::new(").count(), 1);
            assert!(src.contains("Command::new(\"/usr/bin/id\")"));
        } else if name == "ledger.rs" {
            // Phase 4-1-R2: the ledger product code spawns nothing; its
            // tests live in ledger_tests.rs.
            assert_eq!(src.matches("Command::new(").count(), 0);
        } else if name == "cmdd.rs" {
            // Phase 3-5-R1: the FIFO tests create their fixture FIFOs with
            // the fixed `mkfifo` program (exactly one call, test code
            // only); the product code spawns nothing.
            assert_eq!(src.matches("Command::new(").count(), 1);
            assert!(src.contains("Command::new(\"mkfifo\")"));
        } else if name == "viewd.rs" {
            // Phase 3-4: the view starts only this binary (`/proc/self/exe`,
            // the CGI runner helper) and the held CGI descriptor (`fd_path`,
            // resolved through /proc/self/fd: no path is opened again).
            // Phase 3-4-R3: the supervisor starts only this binary too
            // (`exe`, from current_exe()) as the executor.
            assert_eq!(src.matches("Command::new(exe)").count(), 1);
            for (i, _) in src.match_indices("Command::new(") {
                let arg = &src[i + "Command::new(".len()..];
                assert!(
                    arg.starts_with("\"/proc/self/exe\")")
                        || arg.starts_with("fd_path)")
                        || arg.starts_with("exe)"),
                    "viewd.rs spawns something else: {}",
                    arg
                );
            }
        } else if name == "viewns.rs" {
            // Phase 4-4-B-R1: the EL8 view start starts only this binary
            // (`/proc/self/exe`, the PID 1 of its namespace)
            assert_eq!(src.matches("Command::new(").count(), 1);
            assert!(src.contains("Command::new(\"/proc/self/exe\")"));
        } else if name != "host.rs" {
            assert!(!src.contains("Command::new"), "{} spawns a command", name);
        }
        // Phase 4-2-EL7-R1 (P42-EL7-B03): host.rs runs rpm-python with
        // `-c` once, and only with the fixed verification script (a
        // constant of el7.rs; no shell, no text from outside)
        let src = if name == "host.rs" {
            assert_eq!(src.matches("\"-c\"").count(), 1);
            assert!(src.contains("vec![\"-E\", \"-s\", \"-B\", \"-c\", crate::el7::RPM_VERIFY_PY]"));
            src.replace("\"-c\"", "")
        } else {
            src
        };
        for s in ["\"sh\"", "\"/bin/sh\"", "\"bash\"", "\"-c\""] {
            assert!(!src.contains(s), "{} references a shell", name);
        }
    }
}

/// Network use (Phase 2-2, Owner ruling P2-2-O01): only `src/update.rs`
/// uses the HTTP/TLS client, only `db update` calls it, and no other
/// network crate is in the build. No source makes outbound connections
/// itself.
///
/// Phase 3-2 (the approved web base: Tokio, Hyper 1 server, rustls,
/// tokio-rustls): the web only accepts on listeners. `TcpListener` only
/// in web/listen.rs, web/server.rs and web/cli.rs; Hyper only in the web
/// files that serve; rustls only in update.rs and the web TLS / server
/// files. No outbound API anywhere in the web, no client feature of Hyper.
#[test]
fn network_only_in_db_update() {
    // Phase 3-3: the auth IPC. The web only accepts on a UNIX listener it
    // was given (web/authipc.rs, never `connect`); the auth role connects
    // once per connection, before its filters, to the configured
    // `auth_ipc` path (authd.rs, exactly one call, in `connect_all`).
    // Phase 3-3-R2: watchdog.rs connects once, before the auth filters, to
    // systemd's notify socket (P3-3-R1-B01; a path or an abstract name) and
    // only writes WATCHDOG=1 on it afterwards. Nothing else uses UNIX
    // sockets, and nothing connects anywhere else.
    for (name, src) in sources() {
        let src = match name.as_str() {
            "web/authipc.rs" => {
                assert!(!src.contains("connect("), "{} connects", name);
                src.replace("UnixStream", "")
            }
            "pubcheck.rs" => {
                // Phase 4-2: apply's publication check connects only to
                // the loopback address (a constant, never a name), once
                // per request, from `connect`.
                assert_eq!(src.matches("TcpStream::connect_timeout(").count(), 1);
                assert_eq!(src.matches("connect_timeout(").count(), 1);
                // Phase 4-2-R1 (P42-B03): the restoration check also asks
                // the IPv6 loopback (an Apache may listen on IPv6 only):
                // `connect_on` builds exactly the two loopback constants,
                // and `Ipv6Addr` appears nowhere else.
                let c = between(&src, "\nfn connect_on(", "\n}\n");
                assert!(c.contains("SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port))"));
                assert!(c.contains(
                    "SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))"
                ));
                assert_eq!(src.matches("Ipv6Addr::").count(), 1);
                assert_eq!(src.matches("SocketAddr::V").count(), 2);
                assert!(!src.contains("ToSocketAddrs") && !src.contains("lookup_host"));
                let src = src.replace(
                    "use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};",
                    "",
                ).replace("SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0))", "");
                for n in [
                    "Ipv6Addr",
                    "IpAddr>",
                    "SocketAddr>",
                    "parse::<std::net",
                    "to_socket_addrs",
                ] {
                    assert!(!src.contains(n), "pubcheck.rs uses {}", n);
                }
                // Phase 4-2-EL7-R1 (P42-EL7-B04): apply's CGI execution
                // check connects once to the view helper's socket (a path
                // under the runtime directory, from `view_probe`)
                assert_eq!(src.matches("UnixStream::connect(").count(), 1);
                assert!(between(&src, "\npub fn view_probe(", "\n}\n")
                    .contains("UnixStream::connect(path)"));
                assert_eq!(src.matches("UnixStream").count(), 2); // use, connect
                src.replace("TcpStream::connect_timeout(", "")
                    .replace("TcpStream", "")
                    .replace("UnixStream::connect(", "")
                    .replace("UnixStream", "")
            }
            "cgiprobe.rs" => {
                // Phase 3-4: the probe tries to connect (the acceptance
                // expects the refusal).
                assert_eq!(src.matches("UnixStream::connect(").count(), 1);
                src.replace("UnixStream::connect(", "")
                    .replace("UnixStream", "")
            }
            "web/viewipc.rs" => {
                // Phase 3-4: the web connects once to the view socket,
                // before its filters (design `10` §7), from here (`open`,
                // whose body is the one UnixStream::connect); the rest of
                // the module only uses that connection.
                assert_eq!(src.matches("UnixStream::connect(").count(), 1);
                assert_eq!(
                    src.matches("connect(").count(),
                    1,
                    "{} connects elsewhere",
                    name
                );
                src.replace("UnixStream::connect(", "")
                    .replace("UnixStream", "")
            }
            "web/cmdipc.rs" => {
                // Phase 3-5: the web connects to the cmd helper socket,
                // before its filters, from here (`open`, whose body is the
                // one UnixStream::connect); the rest only uses it.
                assert_eq!(src.matches("UnixStream::connect(").count(), 1);
                assert_eq!(
                    src.matches("connect(").count(),
                    1,
                    "{} connects elsewhere",
                    name
                );
                src.replace("UnixStream::connect(", "")
                    .replace("UnixStream", "")
            }
            "cmdd.rs" => {
                // Phase 3-5: the helper accepts on the listener it was
                // given (or bound once before its filters); it never
                // connects anywhere. Phase 4-2-EL7: its unit tests (the last
                // item, test-only) connect to a helper they start.
                let i = src
                    .find("\n#[cfg(test)]\nmod tests {")
                    .expect("test module");
                let (prod, rest) = src.split_at(i);
                assert_eq!(
                    rest.matches("\nmod ").count(),
                    1,
                    "one test module at the end"
                );
                assert!(
                    rest.lines()
                        .all(|l| !l.starts_with("pub fn ") && !l.starts_with("fn ")),
                    "no product function after the test module"
                );
                assert!(!prod.contains("connect("), "{} connects", name);
                prod.replace("UnixStream", "")
            }
            "authd.rs" => {
                assert_eq!(src.matches("UnixStream::connect(").count(), 1);
                assert_eq!(
                    src.matches("connect(").count(),
                    1,
                    "{} connects elsewhere",
                    name
                );
                assert!(between(&src, "\nfn connect_all(", "\n}\n")
                    .contains("UnixStream::connect(path)"));
                src.replace("UnixStream::connect(", "")
                    .replace("UnixStream", "")
            }
            "watchdog.rs" => {
                // exactly two forms: a path and an abstract name (Linux)
                assert_eq!(src.matches("rustix::net::connect(").count(), 1);
                assert_eq!(src.matches("sock.connect(").count(), 1);
                // import, field, unbound, parameter; Phase 4-4-B-R1: the
                // one-message notify (MAINPID= of the EL8 view start) makes
                // its own unbound socket to the same notify name
                assert_eq!(src.matches("UnixDatagram").count(), 5);
                assert_eq!(src.matches("connect_notify(&").count(), 2);
                src.replace("rustix::net::connect(", "")
                    .replace("sock.connect(", "")
                    .replace("UnixDatagram", "")
            }
            _ => src,
        };
        for n in [
            "TcpStream",
            "UdpSocket",
            "ToSocketAddrs",
            "lookup_host",
            "UnixStream",
            "UnixDatagram",
            "reqwest",
            ".connect(",
            "::connect(",
            "hyper::client",
            "hyper_util::client",
        ] {
            assert!(!src.contains(n), "{} uses {}", name, n);
        }
        if !["web/listen.rs", "web/server.rs", "web/cli.rs"].contains(&name.as_str()) {
            assert!(!src.contains("TcpListener"), "{} uses TcpListener", name);
        }
        // Phase 3-3: web/login.rs and web/session.rs read request headers
        // (`hyper::HeaderMap`) only
        if ![
            "web/request.rs",
            "web/respond.rs",
            "web/server.rs",
            "web/login.rs",
            "web/session.rs",
        ]
        .contains(&name.as_str())
        {
            assert!(!src.contains("hyper"), "{} uses hyper", name);
        }
        if ["web/login.rs", "web/session.rs"].contains(&name.as_str()) {
            let used: Vec<&str> = src
                .match_indices("hyper::")
                .map(|(i, _)| {
                    src[i + 7..]
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
                        .next()
                        .unwrap_or("")
                })
                .collect();
            for u in used {
                assert!(
                    u == "HeaderMap" || u.starts_with("HeaderMap::") || u.starts_with("header::"),
                    "{} uses hyper::{}",
                    name,
                    u
                );
            }
        }
        if name != "update.rs" {
            assert!(!src.contains("ureq"), "{} uses ureq", name);
        }
        if !["update.rs", "web/server.rs", "web/tls.rs", "pubcheck.rs"].contains(&name.as_str()) {
            assert!(!src.contains("rustls"), "{} uses rustls", name);
        }
        // the web binds only what it is given or loopback in test mode
        // (outside the unit tests, which check that the parser refuses it)
        if name.starts_with("web/") {
            let code = src.split("#[cfg(test)]").next().unwrap();
            assert!(
                !code.contains("0.0.0.0") && !code.contains("\"::\""),
                "{} binds a wildcard",
                name
            );
        }
        if name != "update.rs" && name != "lib.rs" {
            assert!(
                !src.contains("update::"),
                "{} calls the network module",
                name
            );
        }
    }
    // In lib.rs, the network module is used only inside `fn db_update`,
    // which only the `db update` subcommand reaches.
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    let start = lib.find("\nfn db_update(").expect("fn db_update");
    let end = start
        + lib[start..]
            .find("\nfn emit(")
            .expect("fn emit after db_update");
    for (i, _) in lib.match_indices("update::") {
        assert!(i > start && i < end, "update:: used outside db_update");
    }
    // Phase 4-6 (O02): the fetch child's entry is in the same region of
    // lib.rs, and main.rs reaches it only through the hidden argument
    assert!(lib[start..end].contains("\npub fn db_fetch_child_main(parent: &str) -> i32 {\n    update::fetch_child_main(parent)\n}"));
    let main =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs")).unwrap();
    assert_eq!(main.matches("db_fetch_child_main").count(), 1);
    assert!(main.contains("Some(nagiwrap::privsep::FETCH_ARG) if args.len() == 2 => {\n            std::process::exit(nagiwrap::db_fetch_child_main(&args[1]))"));
    assert_eq!(lib.matches("db_fetch_child_main").count(), 1);
    assert_eq!(lib.matches("db_update(&o,").count(), 1);
    assert!(lib.contains("if sub == \"update\" {\n        return db_update(&o,"));
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock")).unwrap();
    for c in [
        "reqwest",
        "h2",
        "tower",
        "axum",
        "hyper-rustls",
        "hyper-tls",
        "openssl",
        "openssl-sys",
        "native-tls",
        "curl",
        "trust-dns-resolver",
        "hickory-resolver",
        "webpki-roots",
        "webpki-root-certs",
        "rustls-native-certs",
        "rustls-platform-verifier",
        "aws-lc-rs",
        "aws-lc-sys",
        "flate2",
        "brotli-decompressor",
        "cookie_store",
    ] {
        assert!(
            !lock.contains(&format!("name = \"{}\"", c)),
            "network crate {} in Cargo.lock",
            c
        );
    }
    // The approved client is present (and only these versions' lines).
    assert!(lock.contains("name = \"ureq\""));
    assert!(lock.contains("name = \"rustls\""));
    // Phase 3-2: the approved server stack, without client or extra
    // runtime features (no process spawning, no file system runtime).
    let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let line = |k: &str| {
        toml.lines()
            .find(|l| l.starts_with(&format!("{} = ", k)))
            .unwrap_or_else(|| panic!("{}", k))
            .to_string()
    };
    for k in ["tokio", "hyper", "hyper-util", "tokio-rustls"] {
        let l = line(k);
        assert!(l.contains("default-features = false"), "{}", l);
        for f in [
            "\"client",
            "\"full\"",
            "\"process\"",
            "\"fs\"",
            "\"http2\"",
            "\"macros\"",
            "aws",
        ] {
            assert!(!l.contains(f), "{} enables {}", k, f);
        }
    }
    // The TLS check cannot be turned off: the only call says false.
    let up =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/update.rs")).unwrap();
    assert_eq!(up.matches("disable_verification(").count(), 1);
    assert!(up.contains(".disable_verification(false)"));
    assert!(up.contains(".https_only(true)"));
    assert!(!up.contains("RootCerts::WebPki") && !up.contains("PlatformVerifier"));
    assert!(
        !up.contains("std::env::var"),
        "update.rs reads the environment itself"
    );
}

#[test]
fn unsafe_forbidden() {
    for (name, src) in sources() {
        if name == "lib.rs" || name == "main.rs" {
            assert!(src.contains("#![forbid(unsafe_code)]"), "{}", name);
        }
        assert!(!src.contains("unsafe {"), "{}", name);
    }
}

// ------------------------------------------------------------- example outputs

/// Writes sample outputs (fixture host, synthetic DB) under the target tmp dir
/// for documentation and review. Fixture data, not a real-host result.
#[test]
fn example_outputs_are_generated() {
    let mut h = FixtureHost::rocky9();
    h.passwd(&[
        ("canaryadmin", "Strong-Canary-Passphrase-91"),
        ("canaryweak", "nagiosadmin"),
    ]);
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9_6.1"),
    );
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("examples");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    for (name, args) in [
        ("scan-ja.txt", vec!["scan"]),
        ("scan-en.txt", vec!["scan", "--lang", "en"]),
        ("scan.json", vec!["scan", "--json"]),
    ] {
        let o = run_with(&h, &anchors(true), &args);
        assert_eq!(o.code, 1);
        std::fs::write(d.join(name), o.stdout).unwrap();
    }
    let e = d.join("export.json");
    let _ = std::fs::remove_file(&e);
    assert_eq!(run(&h, &["scan", "--export", e.to_str().unwrap()]).code, 0);
    let o = run_with(&h, &anchors(true), &["assess", e.to_str().unwrap()]);
    std::fs::write(d.join("assess-ja.txt"), o.stdout).unwrap();
}

#[test]
fn trust_anchor_warning_only_when_relevant() {
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    let w = |v: &serde_json::Value| {
        v["warnings"]
            .as_array()
            .unwrap()
            .contains(&"db_trust_anchor_not_configured".into())
    };
    assert!(w(&json(&h, &TrustAnchors::empty(), &["scan"]).1));
    assert!(!w(&json(&h, &anchors(true), &["scan"]).1));
}

#[test]
fn oldest_instance_of_a_package_decides() {
    // G1b: multilib / duplicates: an old instance must not be hidden by a new one.
    let mut h = FixtureHost::rocky9();
    let out = format!(
        "nagios\t(none)\t4.4.0\t1.el9\ti686\tFedora Project\n{}",
        rpm_q(&[("nagios", "4.5.10", "1.el9"), ("httpd", "2.4.62", "4.el9")])
    );
    h.cmd(nagiwrap::host::Cmd::RpmQuery, Ok((Some(1), out)));
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.10-1.el9"),
    );
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(judgment(&v, "TEST-0001"), "affected");
    assert_eq!(code, 1);
}

#[test]
fn unreadable_state_record_is_unverifiable() {
    // G1c
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.0-1.el9"),
    );
    for n in [Node::Denied, Node::Symlink] {
        h.set("/var/lib/nagiwrap/db/db.store", n);
        assert_eq!(
            json(&h, &anchors(true), &["scan"]).1["db"]["state"],
            "unverifiable"
        );
    }
}

#[test]
fn fix_with_unknown_source_is_unverified() {
    // G1d (schema 2): a record naming a source that the DB does not list
    // makes the whole DB malformed; nothing from it is used.
    let mut h = FixtureHost::rocky9();
    let mut s = spec_from_fixes(
        "2026-11-30T00:00:00Z",
        "2026-12-07T00:00:00Z",
        true,
        &fix_nagios("4.5.10-1.el9"),
    );
    s.records[0]["source"] = "other-src".into();
    install_bundle(&mut h, &s.bundle());
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "unverifiable");
    assert_eq!(v["db"]["reason_code"], "db_malformed");
    assert_eq!(
        finding(&v, "NW-DB-VULNERABILITIES")["current"]["judgment"],
        "unverified"
    );
    assert_eq!(code, 2);
    // >64 sources is rejected rather than truncated
    let mut s = DbSpec::new("2026-11-30T00:00:00Z", "2026-12-07T00:00:00Z");
    s.sources = (0..65).map(|i| source(&format!("s{}", i), "ok")).collect();
    s.coverage = vec![];
    install_bundle(&mut h, &s.bundle());
    assert_eq!(
        json(&h, &anchors(true), &["scan"]).1["db"]["state"],
        "unverifiable"
    );
}

#[test]
fn export_with_odd_os_id_stays_assessable() {
    // G5
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=\"weird id\"\nVERSION_ID=\"9.6\"\n");
    let p = tmp("odd-os.json");
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    let (_, v) = json(
        &FixtureHost::empty(),
        &anchors(true),
        &["assess", p.to_str().unwrap()],
    );
    assert_eq!(v["results"][0]["status"], "judged");
    std::fs::remove_file(&p).unwrap();
}

/// Phase 3-2-R1 (P3-2-B02): `nagiwrap tls reload` never signals a process
/// itself. The web's main process is reached only through
/// `systemctl reload nagiwrap-web.service` (fixed program and arguments,
/// run by host.rs); the program may be replaced only in test mode, and the
/// web code sends no signal and reads no pid to signal.
#[test]
fn tls_reload_goes_through_the_service_manager_only() {
    for (name, src) in sources() {
        if name.starts_with("web/") {
            for n in [
                "kill_process",
                "Signal::HUP",
                "Signal::TERM",
                "kill(",
                "pidfd",
                "Command::new",
            ] {
                assert!(!src.contains(n), "{} uses {}", name, n);
            }
        }
        let n = src.matches("run_web_control(").count();
        match name.as_str() {
            "host.rs" => assert_eq!(n, 1, "defined once"),
            "web/cli.rs" => assert_eq!(n, 2, "show and reload"),
            _ => assert_eq!(n, 0, "{} runs a web control command", name),
        }
    }
    let host =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/host.rs")).unwrap();
    assert!(host.contains("pub const WEB_SERVICE: &str = \"nagiwrap-web.service\";"));
    // Phase 3-2-R2: the only other program the web role starts is the
    // sandbox probe: this executable with the fixed hidden argument, once,
    // from the start-time isolation check
    assert!(host.contains("pub const SANDBOX_PROBE_EXE: &str = \"/proc/self/exe\";"));
    let probe = between(&host, "pub fn run_sandbox_probe() -> bool {", "\n}\n");
    assert!(probe.contains("Command::new(SANDBOX_PROBE_EXE)"));
    assert!(probe.contains(".arg(crate::sandbox::PROBE_ARG)"));
    assert!(probe.contains(".env_clear()"));
    assert_eq!(probe.matches(".arg").count(), 1);
    for (name, src) in sources() {
        let n = src.matches("run_sandbox_probe()").count();
        match name.as_str() {
            "host.rs" | "web/isolation.rs" => assert_eq!(n, 1, "{}", name),
            _ => assert_eq!(n, 0, "{} runs the sandbox probe", name),
        }
    }
    let sb =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/sandbox.rs")).unwrap();
    assert!(sb.contains("pub const PROBE_ARG: &str = \"__sandbox-probe\";"));
    assert!(host.contains("vec![\"--no-ask-password\", \"reload\", WEB_SERVICE]"));
    // the stand-in program is refused for a privileged process
    let f = between(&host, "pub fn run_web_control(", "\n}\n");
    assert!(f.contains("Some(p) if !crate::safefs::privileged() => p,"));
    assert!(f.contains("Some(_) => return Err(Unavail::PermissionDenied),"));
    assert!(f.contains("None => cmd.argv().0,"));
    // the stand-in comes only from the test section of the configuration
    let cli =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/web/cli.rs")).unwrap();
    assert!(cli.contains("let ctl = cfg.test.as_ref().and_then(|t| t.systemctl.clone());"));
}
