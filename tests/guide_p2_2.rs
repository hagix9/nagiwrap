//! Phase 2-2: `nagiwrap guide` and `nagiwrap` with no arguments (Owner
//! ruling P2-2-O10). Fixture hosts and synthetic test keys and data only.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::report::Lang;
use serde_json::json;

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";

fn guide(h: &FixtureHost, v: &TrustAnchors, extra: &[&str]) -> Out {
    let mut a = vec!["guide"];
    a.extend_from_slice(extra);
    let o = run_with(h, v, &a);
    assert_eq!(o.code, 0, "{}", o.stderr);
    o
}

/// The commands the guide proposes (the `コマンド:` / `Command:` lines).
fn commands(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| {
            l.trim_start()
                .strip_prefix("コマンド: ")
                .or_else(|| l.trim_start().strip_prefix("Command: "))
        })
        .map(str::to_string)
        .collect()
}

/// Every proposed command is an implemented nagiwrap command.
fn all_implemented(text: &str) {
    for c in commands(text) {
        let ok = [
            "nagiwrap scan",
            "nagiwrap guide",
            "nagiwrap db status",
            "nagiwrap db status --json",
            "nagiwrap db import <",
            "nagiwrap db update --url <",
            "nagiwrap apply",
        ]
        .iter()
        .any(|p| c == *p || (p.ends_with('<') && c.starts_with(p)));
        assert!(ok, "unexpected command: {}", c);
    }
}

fn first_problem(text: &str) -> String {
    text.lines()
        .find(|l| l.starts_with("[1] "))
        .unwrap_or("")
        .to_string()
}

#[test]
fn no_arguments_show_the_guide_and_help_is_unchanged() {
    let h = FixtureHost::rocky9();
    let bare = run_with(&h, &anchors(true), &[]);
    let g = guide(&h, &anchors(true), &[]);
    assert_eq!(bare.code, 0);
    assert_eq!(bare.stdout, g.stdout);
    assert!(g.stdout.starts_with("Nagiwrap ガイド（読み取り専用。"));
    let help = run(&h, &["--help"]);
    assert_eq!(help.code, 0);
    assert!(help.stdout.contains("使い方:"));
    assert!(!help.stdout.contains("Nagiwrap ガイド（"));
    // guide options: only --lang and --db-dir
    for bad in [
        vec!["guide", "--json"],
        vec!["guide", "--show-previous"],
        vec!["guide", "--export", "x"],
        vec!["guide", "--url", "https://example.invalid/"],
        vec!["guide", "extra"],
    ] {
        assert_eq!(run(&h, &bad).code, 64, "{:?}", bad);
    }
    assert!(guide(&h, &anchors(true), &["--help"])
        .stdout
        .contains("使い方:"));
}

#[test]
fn first_use_without_a_db() {
    let h = FixtureHost::rocky9();
    let o = guide(&h, &anchors(true), &["--db-dir", DB_DIR]);
    assert!(
        o.stdout.contains("脆弱性 DB がまだ取り込まれていません"),
        "{}",
        o.stdout
    );
    let cmds = commands(&o.stdout);
    assert!(cmds.contains(&"nagiwrap db import <署名済み DB のファイル>".to_string()));
    assert!(cmds
        .iter()
        .any(|c| c.starts_with("nagiwrap db update --url <")));
    // Unverified items are never called safe and "nothing needed" is not said.
    assert!(o.stdout.contains("安全とは判定していません"));
    assert!(!o.stdout.contains("対処は不要"));
    all_implemented(&o.stdout);
    // About one screen.
    assert!(o.stdout.lines().count() <= 30, "{}", o.stdout);
}

#[test]
fn a_development_build_proposes_no_db_command() {
    let h = FixtureHost::rocky9();
    let o = guide(&h, &TrustAnchors::default(), &["--db-dir", DB_DIR]);
    assert!(o.stdout.contains("開発用のビルド"), "{}", o.stdout);
    assert!(!o.stdout.contains("db import"), "{}", o.stdout);
    assert!(!o.stdout.contains("db update"), "{}", o.stdout);
    all_implemented(&o.stdout);
}

#[test]
fn db_problems_are_explained_with_the_right_step() {
    // expired
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-01T00:00:00Z",
        "2026-11-08T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9"),
    );
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("期限が切れています"), "{}", o.stdout);
    assert!(o.stdout.contains("2026-11-08T00:00:00Z"));
    all_implemented(&o.stdout);
    // time anomaly: the DB was generated days after the host clock
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-12-05T00:00:00Z",
        "2026-12-12T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9"),
    );
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("ホストの時刻"), "{}", o.stdout);
    assert!(commands(&o.stdout).contains(&"nagiwrap db status".to_string()));
    // revoked signing key
    let mut h = FixtureHost::rocky9();
    let mut s = DbSpec::new(G, E);
    s.rev = (2, vec![1], 0);
    install_bundle(&mut h, &s.bundle());
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("失効しています"), "{}", o.stdout);
    all_implemented(&o.stdout);
    // damaged store: never "edit or delete"; contact with db status --json
    let mut h = FixtureHost::rocky9();
    h.dir(DB_DIR, 0o755, 0, 0).file(
        &format!("{}/{}", DB_DIR, nagiwrap::dbsig::STORE),
        "nagiwrap-db-store 1\n{broken\n",
    );
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("内部状態が壊れている"), "{}", o.stdout);
    assert!(o.stdout.contains("編集・削除しないでください"));
    assert!(commands(&o.stdout).contains(&"nagiwrap db status --json".to_string()));
    // bad signature (the DB bytes changed after signing)
    let mut h = FixtureHost::rocky9();
    let b = DbSpec::new(G, E).bundle();
    let at = b.find("\"db\":{\"data\":\"").unwrap() + 40;
    let flip = if &b[at..at + 1] == "A" { "B" } else { "A" };
    install_bundle(&mut h, &format!("{}{}{}", &b[..at], flip, &b[at + 1..]));
    let o = guide(&h, &anchors(true), &[]);
    assert!(
        o.stdout.contains("検証できません") || o.stdout.contains("内部状態"),
        "{}",
        o.stdout
    );
    all_implemented(&o.stdout);
}

#[test]
fn affected_items_come_first() {
    let mut h = FixtureHost::rocky9();
    install_db(&mut h, G, E, true, &fix_nagios("4.6.0-1.el9"));
    let o = guide(&h, &anchors(true), &[]);
    assert!(
        first_problem(&o.stdout).contains("影響ありの項目"),
        "{}",
        o.stdout
    );
    assert!(commands(&o.stdout)[0] == "nagiwrap scan");
    all_implemented(&o.stdout);
}

#[test]
fn nagios_missing_not_root_and_incomplete_diagnosis() {
    let mut h = FixtureHost::rocky9();
    h.no_nagios();
    let o = guide(&h, &anchors(true), &[]);
    assert!(
        o.stdout
            .contains("Nagios Core（EPEL の RPM）がこのホストに見つかりません"),
        "{}",
        o.stdout
    );
    let mut h = FixtureHost::rocky9();
    h.file(
        "/proc/self/status",
        "Name:\tnagiwrap\nUid:\t1000\t1000\t1000\t1000\n",
    );
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("root で実行していない"), "{}", o.stdout);
    let mut h = FixtureHost::rocky9();
    h.remove("/etc/os-release");
    let o = guide(&h, &anchors(true), &[]);
    assert!(
        o.stdout.contains("診断に必要な情報を読めませんでした"),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("os_release_unreadable"));
}

#[test]
fn english_and_the_normal_state() {
    let h = FixtureHost::rocky9();
    let o = guide(&h, &anchors(true), &["--db-dir", DB_DIR, "--lang", "en"]);
    assert!(
        o.stdout.starts_with("Nagiwrap guide (read-only"),
        "{}",
        o.stdout
    );
    assert!(o
        .stdout
        .contains("Command: nagiwrap db import <signed DB file>"));
    all_implemented(&o.stdout);
    // The normal state (a synthetic scan result: nothing affected,
    // nothing unverified, valid DB): nothing needed.
    let clean = json!({
        "running_as_root": true,
        "os": {"pretty_name": "Rocky Linux 9.6"},
        "nagios": {"installed": "yes"},
        "db": {"state": "valid", "expires_at": E, "reason_code": null},
        "findings": [],
        "summary": {"judgments": {"not_affected": 5, "fixed": 2}, "incomplete": []},
    });
    let t = nagiwrap::guide::render(&clean, true, Lang::Ja);
    assert!(
        t.contains("問題は見つかりませんでした。対処は不要です。"),
        "{}",
        t
    );
    assert!(commands(&t).is_empty());
    let t = nagiwrap::guide::render(&clean, true, Lang::En);
    assert!(t.contains("Nothing needs to be done."));
    // One unverified item: never "nothing needed".
    let mut one = clean.clone();
    one["summary"]["judgments"]["unverified"] = json!(1);
    let t = nagiwrap::guide::render(&one, true, Lang::Ja);
    assert!(!t.contains("対処は不要"));
    assert!(t.contains("安全とは判定していません"));
    // A partial DB is a problem, not "nothing needed".
    let mut part = clean.clone();
    part["db"]["state"] = json!("partial");
    let t = nagiwrap::guide::render(&part, true, Lang::Ja);
    assert!(t.contains("一部の情報源の取得に失敗"), "{}", t);
    // Offline use is always explained.
    assert!(t.contains("閉域網"));
    assert!(t.contains("nagiwrap scan --export"));
}

#[test]
fn guide_is_read_only_and_uses_no_network() {
    use std::os::unix::fs::PermissionsExt;
    // Real filesystem: a DB directory with a store; nothing is created,
    // changed or removed, and no connection is made even with a proxy set.
    let work = tmpdir("guide-ro");
    let dir = work.join("db");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let f = work.join("b.json");
    std::fs::write(&f, DbSpec::new(G, E).bundle()).unwrap();
    let r = run_real(
        &[
            "db",
            "import",
            f.to_str().unwrap(),
            "--db-dir",
            dir.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(r.0, 0, "{}", r.1);
    let snapshot = || {
        let mut v: Vec<(String, Vec<u8>, u32)> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let m = e.metadata().unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    std::fs::read(e.path()).unwrap_or_default(),
                    m.permissions().mode(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let before = snapshot();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let px = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    for args in [vec!["guide", "--db-dir", dir.to_str().unwrap()], vec![]] {
        let r = run_real(&args, &[("HTTPS_PROXY", &px), ("HTTP_PROXY", &px)]);
        assert_eq!(r.0, 0);
    }
    assert_eq!(snapshot(), before);
    assert!(
        matches!(l.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "the guide connected somewhere"
    );
}

fn run_real(args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let args: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let vars: Vec<(String, String)> = env
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let envf = move |k: &str| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let (mut o, mut e) = (Vec::new(), Vec::new());
    let code = nagiwrap::run(&args, &RealAt(t0()), &anchors(true), &envf, &mut o, &mut e);
    (
        code,
        String::from_utf8(o).unwrap() + &String::from_utf8(e).unwrap(),
    )
}

#[test]
fn guide_code_has_no_write_network_or_update_path() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/guide.rs")).unwrap();
    for n in [
        "dbstore",
        "update::",
        "export::",
        "create_new",
        "std::fs",
        "Command::new",
        "privsep",
        "TcpStream",
        "ureq",
        "set_permissions",
        "safefs",
    ] {
        assert!(!src.contains(n), "guide.rs uses {}", n);
    }
    let lib = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs")).unwrap();
    let s = lib.find("\nfn guide_cmd(").unwrap();
    let e = s + 1 + lib[s + 1..].find("\nfn ").unwrap();
    let body = &lib[s..e];
    for n in ["import_any", "update::", "write_new", "export::"] {
        assert!(!body.contains(n), "guide_cmd uses {}", n);
    }
}

/// Examples of the guide text (evidence/phase2-2/guide-examples.txt), with
/// fixture hosts and synthetic test keys and data. Not a check: run with
/// `--ignored --nocapture` to print them.
#[test]
#[ignore]
fn guide_examples() {
    let show = |title: &str, text: &str| {
        println!("===== {}", title);
        print!("{}", text);
        println!();
    };
    let h = FixtureHost::rocky9();
    show(
        "1. 初回（DB なし、引数なしの nagiwrap）",
        &run_with(&h, &anchors(true), &[]).stdout,
    );
    show(
        "2. 開発用のビルド（信頼の起点なし）",
        &guide(&h, &TrustAnchors::default(), &[]).stdout,
    );
    let mut h = FixtureHost::rocky9();
    install_db(
        &mut h,
        "2026-11-01T00:00:00Z",
        "2026-11-08T00:00:00Z",
        true,
        &fix_nagios("4.5.9-1.el9"),
    );
    show("3. DB の期限切れ", &guide(&h, &anchors(true), &[]).stdout);
    let mut h = FixtureHost::rocky9();
    install_db(&mut h, G, E, true, &fix_nagios("4.6.0-1.el9"));
    show("4. 影響ありの項目", &guide(&h, &anchors(true), &[]).stdout);
    let mut h = FixtureHost::rocky9();
    h.dir(DB_DIR, 0o755, 0, 0).file(
        &format!("{}/{}", DB_DIR, nagiwrap::dbsig::STORE),
        "nagiwrap-db-store 1\n{broken\n",
    );
    show("5. 内部状態の破損", &guide(&h, &anchors(true), &[]).stdout);
    let h = FixtureHost::rocky9();
    show(
        "6. English (no DB)",
        &guide(&h, &anchors(true), &["--lang", "en"]).stdout,
    );
    let clean = json!({
        "running_as_root": true,
        "os": {"pretty_name": "Rocky Linux 9.6"},
        "nagios": {"installed": "yes"},
        "db": {"state": "valid", "expires_at": E, "reason_code": null},
        "findings": [],
        "summary": {"judgments": {"not_affected": 5, "fixed": 2}, "incomplete": []},
    });
    show(
        "7. 問題なし（合成した scan の結果）",
        &nagiwrap::guide::render(&clean, true, Lang::Ja),
    );
    // Phase 2-2-R1: a Rocky host and a DB whose complete information is for RHEL only
    let mut s = DbSpec::new(G, E);
    s.coverage = ALL_OS
        .iter()
        .map(|o| {
            json!({"os": o, "distribution": "rhel", "vendor": "Red Hat, Inc.",
                        "packages": nagiwrap::host::PACKAGES, "sources": ["test-src"]})
        })
        .collect();
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    show(
        "8. DB に情報がない（Rocky のホスト、RHEL だけの DB）",
        &guide(&h, &anchors(true), &[]).stdout,
    );
    show(
        "9. English (no information for the distribution)",
        &guide(&h, &anchors(true), &["--lang", "en"]).stdout,
    );
}

/// Phase 2-2-R1: the new information gaps (coverage per distribution, RPM
/// origin, module streams) are explained in plain words, once, with no
/// internal reason codes and no pointless rerun or setting advice.
#[test]
fn information_gaps_are_explained_in_plain_words() {
    // a Rocky host and a DB whose complete information is for RHEL only
    let mut s = DbSpec::new(G, E);
    s.coverage = ALL_OS
        .iter()
        .map(|o| {
            json!({"os": o, "distribution": "rhel", "vendor": "Red Hat, Inc.",
                        "packages": nagiwrap::host::PACKAGES, "sources": ["test-src"]})
        })
        .collect();
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    let o = guide(&h, &anchors(true), &[]);
    let t = &o.stdout;
    assert!(t.contains("安全とは判定せず未確認にしています"), "{}", t);
    assert!(t.contains("httpd"), "{}", t);
    assert!(t.contains("ディストリビューション"), "{}", t);
    assert!(t.contains("再実行や設定の変更では解消しません"), "{}", t);
    assert_eq!(t.matches("安全とは判定せず未確認にしています").count(), 1);
    for internal in [
        "distribution_not_covered",
        "package_not_covered",
        "module_stream",
        "rpm_origin",
        "coverage",
        "NW-DB-",
    ] {
        assert!(!t.contains(internal), "{}: {}", internal, t);
    }
    all_implemented(t);
    // English
    let o = guide(&h, &anchors(true), &["--lang", "en"]);
    assert!(o.stdout.contains("not judged safe"), "{}", o.stdout);
    assert!(!o.stdout.contains("distribution_not_covered"));
    // a module stream that cannot be confirmed
    let mut s = DbSpec::new(G, E);
    s.records = vec![];
    let mut h = FixtureHost::rocky9();
    h.cmd(
        nagiwrap::host::Cmd::RpmQueryModule,
        Err(nagiwrap::host::Unavail::CommandNotFound),
    );
    install_bundle(&mut h, &s.bundle());
    let o = guide(&h, &anchors(true), &[]);
    assert!(o.stdout.contains("モジュール版"), "{}", o.stdout);
    assert!(!o.stdout.contains("module_stream"));
}

/// Phase 4-6-R1 (P46-B01): an untrusted cgi.cfg is explained with the
/// concrete reason and the apply recovery.
#[test]
fn p46r1_untrusted_cgi_cfg_is_explained_with_apply() {
    let mut h = FixtureHost::rocky9();
    let c = h.content("/etc/nagios/cgi.cfg");
    h.file_m("/etc/nagios/cgi.cfg", &c, 0o664, 0, 0);
    let o = guide(&h, &anchors(true), &[]);
    assert!(
        o.stdout
            .contains("cgi.cfg（/etc/nagios/cgi.cfg）が信頼できない状態です"),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("グループ書込み可能"), "{}", o.stdout);
    assert!(
        o.stdout.contains("コマンド: nagiwrap apply"),
        "{}",
        o.stdout
    );
    all_implemented(&o.stdout);
    let en = guide(&h, &anchors(true), &["--lang", "en"]);
    assert!(
        en.stdout
            .contains("cgi.cfg (/etc/nagios/cgi.cfg) is not trusted"),
        "{}",
        en.stdout
    );
    assert!(en.stdout.contains("group-writable"), "{}", en.stdout);
    assert!(
        en.stdout.contains("Command: nagiwrap apply"),
        "{}",
        en.stdout
    );
}

/// NB05 (Phase 2-2-R1): the explanation of a damaged store is given once.
#[test]
fn a_damaged_store_is_explained_once() {
    let mut h = FixtureHost::rocky9();
    h.dir(DB_DIR, 0o755, 0, 0).file(
        &format!("{}/{}", DB_DIR, nagiwrap::dbsig::STORE),
        "nagiwrap-db-store 1\n{broken\n",
    );
    let o = guide(&h, &anchors(true), &[]);
    assert_eq!(
        o.stdout.matches("編集・削除しないでください").count(),
        1,
        "{}",
        o.stdout
    );
    assert_eq!(
        o.stdout.matches("内部状態が壊れている").count(),
        1,
        "{}",
        o.stdout
    );
}

/// Phase 3-2: the guide and help say plainly that the web path (login,
/// Nagios pages) is not implemented and never propose a web command; the
/// `tls reload` command is listed in the help only, marked as development.
#[test]
fn web_path_is_stated_as_implemented_but_not_installed() {
    // Phase 3-4: the read-only CGI pages exist; Phase 4-2-EL7: the guide
    // states them as the formal apply introduces them (EL7 included).
    let h = FixtureHost::rocky9();
    let ja = guide(&h, &anchors(true), &[]);
    assert!(
        ja.stdout.contains("Web 経由の Nagios の画面:")
            && ja.stdout.contains("読み取り専用の Nagios の CGI")
            && ja.stdout.contains("EL7 は RPM の署名で確認した")
            && ja.stdout.contains("nagiwrap apply で導入"),
        "{}",
        ja.stdout
    );
    assert!(
        ja.stdout.contains("起動回数の上限") && ja.stdout.contains("503"),
        "the recovery advice: {}",
        ja.stdout
    );
    assert!(ja.stdout.lines().count() <= 32, "{}", ja.stdout);
    let en = guide(&h, &anchors(true), &["--lang", "en"]);
    assert!(
        en.stdout.contains("Nagios pages through the web:")
            && en.stdout.contains("verified against the RPM signature")
            && en.stdout.contains("an unverified CGI is never run")
            && en.stdout.contains("503")
    );
    for o in [&ja, &en] {
        assert!(!o.stdout.contains("tls reload") && !o.stdout.contains("__web"));
        all_implemented(&o.stdout);
    }
    // Phase 4-2: the help lists the formal operations (root, explicit)
    // and no longer says that the units are not installed yet
    let help = run(&h, &["--help"]);
    assert!(help.stdout.contains("nagiwrap tls reload"));
    for c in ["nagiwrap apply", "nagiwrap rollback", "nagiwrap uninstall"] {
        assert!(help.stdout.contains(c), "{c}: {}", help.stdout);
    }
    assert!(help.stdout.contains("未実装: verify, db export"));
    assert!(!help.stdout.contains("本番の unit はまだ配置していません"));
    assert!(!help.stdout.contains("__web") && !help.stdout.contains("__tls-stage"));
    let help_en = run(&h, &["--help", "--lang", "en"]);
    assert!(help_en
        .stdout
        .contains("Not implemented: verify, db export"));
    assert!(!help_en
        .stdout
        .contains("no production units are installed yet"));
}
