//! Phase 1b-AT-R1 regression tests (not root).
//!
//! - AT-B01: Nagios files read through a path others than root can change
//!   (`PathTrust::Unverified`) are shown, but never support "not affected"
//!   or a usable administrator. Fixture tests on an in-memory host (the
//!   trust is set per path), plus the real-filesystem reader as an
//!   ordinary user. The privileged relaxed rule itself is verified as root
//!   on the test VMs (`tests/root_r1.rs`, `root_diag_*`).
//! - AT-NB05: the `assess` input is refused when it changes while read.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::{Host, PathTrust, Unavail};
use nagiwrap::safefs::{self, Stage};
use serde_json::Value;
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

const NTA: &TrustAnchors = &TrustAnchors::empty();

fn scan(h: &FixtureHost) -> (i32, Value) {
    json(h, NTA, &["scan"])
}

fn unverified_reason(v: &Value, item: &str) -> Vec<String> {
    v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["item"] == item)
        .map(|u| u["reason"].as_str().unwrap().to_string())
        .collect()
}

fn warnings(v: &Value) -> Vec<String> {
    v["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap().to_string())
        .collect()
}

fn reason(v: &Value, id: &str) -> String {
    finding(v, id)["current"]["reason"]
        .as_str()
        .unwrap()
        .to_string()
}

const UNTRUSTED_WARNING: &str = "nagios_files_read_through_untrusted_path";

// ------------------------------------------------------------ AT-B01

/// Baseline: every path verified. Unchanged behaviour (not affected, a
/// usable administrator, no warning).
#[test]
fn verified_paths_keep_the_safe_judgments() {
    let h = FixtureHost::rocky9();
    let (_, v) = scan(&h);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "not_affected");
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "not_affected");
    assert_eq!(judgment(&v, "NW-AUTH-USERNAME-PASSWORD"), "not_affected");
    assert_eq!(judgment(&v, "NW-AUTH-WEAK-FORMAT"), "not_affected");
    assert_eq!(v["auth"]["usable_admin"], "yes");
    assert_eq!(v["nagios"]["config_path_trusted"], true);
    assert_eq!(v["nagios"]["cgi_config_path_trusted"], true);
    assert_eq!(v["auth"]["passwd"]["path_trusted"], true);
    assert!(!warnings(&v).contains(&UNTRUSTED_WARNING.to_string()));
}

/// EPEL7 layout: nagios.cfg, cgi.cfg and passwd read through a
/// group-writable directory. The content is shown (use_authentication,
/// counts, formats, command_file), no safe judgment is derived from it.
#[test]
fn untrusted_paths_show_information_but_no_safe_judgment() {
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/nagios.cfg")
        .untrusted_path("/etc/nagios/cgi.cfg")
        .untrusted_path("/etc/nagios/passwd");
    let (code, v) = scan(&h);
    // information obtained
    assert_eq!(v["auth"]["use_authentication"], "1");
    assert_eq!(v["auth"]["passwd"]["entries"], 1);
    assert_eq!(v["auth"]["passwd"]["formats"]["bcrypt"], 1);
    assert!(v["nagios"]["command_file"].is_string());
    assert_eq!(v["nagios"]["config_path_trusted"], false);
    assert_eq!(v["nagios"]["cgi_config_path_trusted"], false);
    assert_eq!(v["auth"]["passwd"]["path_trusted"], false);
    // no "not affected" and no usable administrator from it
    for id in [
        "NW-CGI-USE-AUTHENTICATION",
        "NW-AUTH-DEFAULT-PASSWORD",
        "NW-AUTH-USERNAME-PASSWORD",
        "NW-AUTH-WEAK-FORMAT",
    ] {
        assert_eq!(judgment(&v, id), "unverified", "{}", id);
        assert_eq!(reason(&v, id), "path_not_trusted", "{}", id);
    }
    assert_eq!(v["auth"]["usable_admin"], "unknown");
    assert_eq!(v["auth"]["usable_admin_count"], 0);
    assert_eq!(v["apply_prerequisites"]["usable_admin"], "unknown");
    assert_eq!(unverified_reason(&v, "nagios.cfg"), ["path_not_trusted"]);
    assert_eq!(
        unverified_reason(&v, "nagios.cgi_cfg"),
        ["path_not_trusted"]
    );
    assert_eq!(unverified_reason(&v, "auth.passwd"), ["path_not_trusted"]);
    assert!(warnings(&v).contains(&UNTRUSTED_WARNING.to_string()));
    // the files were read, so this is not "incomplete" (3)
    let inc = v["summary"]["incomplete"].as_array().unwrap();
    assert!(!inc
        .iter()
        .any(|x| x == "cgi_cfg_unreadable" || x == "passwd_unreadable"));
    assert_ne!(code, 0, "never OK with unverified items");
    assert_eq!(code, v["summary"]["exit_code"].as_i64().unwrap() as i32);
}

/// Risks found in untrusted content are still reported (a report of a
/// risk is not a safe judgment).
#[test]
fn untrusted_paths_still_report_risks() {
    let mut h = FixtureHost::rocky9();
    let c = h
        .content("/etc/nagios/cgi.cfg")
        .replace("use_authentication=1", "use_authentication=0");
    h.file_m("/etc/nagios/cgi.cfg", &c, 0o664, 0, 0);
    // a weak (DES crypt) entry: classified by its form, never verified
    h.passwd_raw("weakuser:abJnggxhB/yWI\n");
    h.untrusted_path("/etc/nagios/cgi.cfg")
        .untrusted_path("/etc/nagios/passwd");
    let (code, v) = scan(&h);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "affected");
    assert_eq!(judgment(&v, "NW-AUTH-WEAK-FORMAT"), "affected");
    assert_eq!(code, 1);
}

/// Only the file whose path is unverified loses its safe judgment.
#[test]
fn trust_is_per_file() {
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/cgi.cfg");
    let (_, v) = scan(&h);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "unverified");
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "not_affected");
    // the administrator needs cgi.cfg (authorized_for_*) too
    assert_eq!(v["auth"]["usable_admin"], "unknown");
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/passwd");
    let (_, v) = scan(&h);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "not_affected");
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "unverified");
    assert_eq!(v["auth"]["usable_admin"], "unknown");
}

/// Review B1: a passwd missing from a directory others than root can
/// change is not "absent" (somebody may have moved it away for the scan):
/// unverified, never "not affected" (passwd_not_found).
#[test]
fn missing_passwd_below_an_untrusted_path_is_not_absent() {
    let mut h = FixtureHost::rocky9();
    h.remove("/etc/nagios/passwd");
    let (_, v) = scan(&h);
    // baseline: a missing passwd below a verified path is absent
    assert_eq!(reason(&v, "NW-AUTH-DEFAULT-PASSWORD"), "passwd_not_found");
    h.untrusted_path("/etc/nagios/passwd");
    let (code, v) = scan(&h);
    for id in [
        "NW-AUTH-DEFAULT-PASSWORD",
        "NW-AUTH-USERNAME-PASSWORD",
        "NW-AUTH-WEAK-FORMAT",
    ] {
        assert_eq!(judgment(&v, id), "unverified", "{}", id);
        assert_eq!(reason(&v, id), "passwd_unreadable", "{}", id);
    }
    assert_eq!(unverified_reason(&v, "auth.passwd"), ["untrusted_path"]);
    assert_eq!(v["auth"]["usable_admin"], "unknown");
    assert_ne!(code, 0);
}

/// Review N2: the paths named in a nagios.cfg read through an unverified
/// path are not looked up (no metadata oracle on paths chosen by whoever
/// can change it); the paths of the configuration directory still are.
#[test]
fn paths_from_an_untrusted_nagios_cfg_are_not_looked_up() {
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/nagios.cfg");
    let (_, v) = scan(&h);
    let paths = v["nagios"]["paths"].as_array().unwrap();
    let by = |label: &str| paths.iter().find(|p| p["label"] == label).cloned();
    for label in [
        "log_file",
        "status_file",
        "command_file",
        "command_file_dir",
    ] {
        let p = by(label).unwrap_or_else(|| panic!("{} listed", label));
        assert_eq!(p["status"], "unavailable", "{}: {}", label, p);
        assert_eq!(p["reason"], "untrusted_path", "{}: {}", label, p);
    }
    // the configured value itself is shown (it is content, not a lookup)
    assert!(v["nagios"]["command_file"].is_string());
    // fixed paths of the configuration directory are still looked up
    let cd = by("config_dir").unwrap();
    assert_ne!(cd["status"], "unavailable", "{}", cd);
    // with a verified nagios.cfg the paths are looked up as before
    let h = FixtureHost::rocky9();
    let (_, v) = scan(&h);
    let paths = v["nagios"]["paths"].as_array().unwrap();
    let lf = paths.iter().find(|p| p["label"] == "log_file").unwrap();
    assert_ne!(lf["reason"], "untrusted_path", "{}", lf);
}

/// The export never carries configuration or authentication content, so
/// it is identical whatever the trust of those paths.
#[test]
fn export_is_unaffected_by_path_trust() {
    let d = tmp("export");
    let a = format!("{}/a.json", d);
    let b = format!("{}/b.json", d);
    let h = FixtureHost::rocky9();
    assert_eq!(run(&h, &["scan", "--export", &a]).code, 0);
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/nagios.cfg")
        .untrusted_path("/etc/nagios/cgi.cfg")
        .untrusted_path("/etc/nagios/passwd");
    assert_eq!(run(&h, &["scan", "--export", &b]).code, 0);
    let strip = |p: &str| {
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        v["collected_at"] = Value::Null;
        v
    };
    assert_eq!(strip(&a), strip(&b));
}

/// Text output in both languages: the trust is shown, no hash or password
/// appears.
#[test]
fn untrusted_paths_text_and_no_secrets() {
    let mut h = FixtureHost::rocky9();
    h.untrusted_path("/etc/nagios/nagios.cfg")
        .untrusted_path("/etc/nagios/cgi.cfg")
        .untrusted_path("/etc/nagios/passwd");
    let passwd = h.content("/etc/nagios/passwd");
    let hash = passwd.trim().split_once(':').unwrap().1.to_string();
    let ja = run(&h, &["scan", "--lang", "ja"]).stdout;
    let en = run(&h, &["scan", "--lang", "en"]).stdout;
    let js = run(&h, &["scan", "--json"]).stdout;
    assert!(
        ja.contains("cgi.cfg の経路を root だけが変更できる: いいえ"),
        "{}",
        ja
    );
    assert!(ja.contains("passwd の経路を root だけが変更できる: いいえ"));
    assert!(
        en.contains("cgi.cfg path changeable only by root: no"),
        "{}",
        en
    );
    assert!(ja.contains("内容は表示しますが"));
    assert!(en.contains("never used for \"not affected\""));
    for out in [&ja, &en, &js] {
        assert!(!out.contains(&hash), "hash in output");
        assert!(!out.contains(&hash[..20]), "hash fragment in output");
        assert!(
            !out.contains("Strong-Canary-Passphrase-91"),
            "password in output"
        );
    }
}

// ------------------------------------------- AT-B01, real filesystem

fn tmp(tag: &str) -> String {
    let d = format!(
        "{}/nagiwrap-at-r1/{}-{}",
        env!("CARGO_TARGET_TMPDIR"),
        tag,
        std::process::id()
    );
    if Path::new(&d).exists() {
        std::fs::remove_dir_all(&d).unwrap();
    }
    std::fs::create_dir_all(&d).unwrap();
    let parent = Path::new(&d).parent().unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// As an ordinary user the diagnostic reader reads like `read_text` and
/// reports the path as unverified below a user-owned directory.
#[test]
fn ordinary_user_diag_read_reports_trust() {
    if safefs::privileged() {
        return; // the root behaviour is tested on the VMs
    }
    let d = tmp("diag");
    let f = format!("{}/cgi.cfg", d);
    std::fs::write(&f, "use_authentication=1\n").unwrap();
    assert_eq!(
        safefs::read_text_diag(&f, 1024),
        Ok(("use_authentication=1\n".to_string(), PathTrust::Unverified))
    );
    let (m, t) = safefs::lstat_diag(&f).unwrap();
    assert_eq!(m.size, 21);
    assert_eq!(t, PathTrust::Unverified);
    // the other refusals of read_text still apply
    symlink("cgi.cfg", format!("{}/link", d)).unwrap();
    assert_eq!(
        safefs::read_text_diag(&format!("{}/link", d), 1024),
        Err(Unavail::Symlink)
    );
    assert_eq!(safefs::read_text_diag(&f, 4), Err(Unavail::TooLarge));
    assert_eq!(safefs::read_text_diag(&d, 1024), Err(Unavail::NotRegular));
    // a missing file below an unverified path is not "absent" (review B1)
    assert_eq!(
        safefs::read_text_diag(&format!("{}/passwd", d), 1024),
        Err(Unavail::Untrusted)
    );
    assert_eq!(
        safefs::lstat_diag(&format!("{}/passwd", d)).err(),
        Some(Unavail::Untrusted)
    );
    // read_text keeps its answer
    assert_eq!(
        nagiwrap::host::RealHost.read_text(&format!("{}/passwd", d), 1024),
        Err(Unavail::NotFound)
    );
    // nor is a missing intermediate directory (re-review B1-R)
    let nd = format!("{}/nodir/passwd", d);
    assert_eq!(safefs::read_text_diag(&nd, 1024), Err(Unavail::Untrusted));
    assert_eq!(safefs::lstat_diag(&nd).err(), Some(Unavail::Untrusted));
    assert_eq!(
        nagiwrap::host::RealHost.read_text(&nd, 1024),
        Err(Unavail::NotFound)
    );
    // a privileged walk over a user-owned directory is refused, never
    // relaxed (the relaxed directory must be root's)
    assert_eq!(
        safefs::read_text_diag_opts(&f, 1024, true, &mut |_| {}),
        Err(Unavail::Untrusted)
    );
}

/// A file swapped for a FIFO between the check and the open is refused by
/// the diagnostic reader too (never opened).
#[test]
fn diag_read_refuses_a_fifo_swapped_in() {
    let d = tmp("diagfifo");
    let f = format!("{}/nagios.cfg", d);
    std::fs::write(&f, "x").unwrap();
    let fifo = format!("{}/fifo", d);
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let r = safefs::read_text_diag_opts(&f, 64, false, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&fifo, &f).unwrap();
        }
    });
    assert_eq!(r, Err(Unavail::NotRegular));
}

// ------------------------------------------------------------ AT-NB05

#[test]
fn stable_read_refuses_a_file_changed_while_read() {
    let d = tmp("stable");
    let f = format!("{}/diag.json", d);
    std::fs::write(&f, "{}\n").unwrap();
    assert_eq!(safefs::read_text_stable(&f, 1024).as_deref(), Ok("{}\n"));
    let r = safefs::read_text_stable_opts(&f, 1024, false, &mut |s| {
        if s == Stage::Opened {
            let mut o = std::fs::OpenOptions::new().append(true).open(&f).unwrap();
            o.write_all(b"appended\n").unwrap();
        }
    });
    assert_eq!(r, Err(Unavail::Changed));
    // another file renamed over the name while it is read: never the new
    // content; the pinned file loses its name (its change time moves), so
    // the read is refused as changed
    let g = format!("{}/other.json", d);
    std::fs::write(&f, "{}\n").unwrap();
    std::fs::write(&g, "[]\n").unwrap();
    let r = safefs::read_text_stable_opts(&f, 1024, false, &mut |s| {
        if s == Stage::Opened {
            std::fs::rename(&g, &f).unwrap();
        }
    });
    assert!(
        matches!(r.as_deref(), Ok("{}\n") | Err(Unavail::Changed)),
        "{:?}",
        r
    );
}

/// The CLI rejects such an input and states that the input's authenticity
/// is not verified for an accepted one.
#[test]
fn assess_states_that_authenticity_is_not_verified() {
    let d = tmp("assess");
    let f = format!("{}/diag.json", d);
    let h = FixtureHost::rocky9();
    assert_eq!(run(&h, &["scan", "--export", &f]).code, 0);
    let (_, v) = json(&h, NTA, &["assess", &f]);
    assert_eq!(v["results"][0]["status"], "judged");
    assert_eq!(v["results"][0]["input_authenticity"], "not_verified");
    let ja = run(&h, &["assess", "--lang", "ja", &f]).stdout;
    assert!(ja.contains("真正性"));
    assert!(ja.contains("apply などの変更の許可に使わないでください"));
    let en = run(&h, &["assess", "--lang", "en", &f]).stdout;
    assert!(en.contains("authenticity of the export file"));
}
