//! Phase 1b regression tests for the defects found on real EL7–EL10 hosts
//! (P1B-F01..F06). Fixture tests on an in-memory host: they reproduce the
//! command outputs and files seen on the real hosts, they are not real-host
//! tests themselves.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::{Cmd, Unavail, SOCKET_UNITS, UNITS, VERIFY_PACKAGES};
use serde_json::Value;

const NTA: &TrustAnchors = &TrustAnchors::empty();

fn scan(h: &FixtureHost) -> (i32, Value) {
    json(h, NTA, &["scan"])
}

fn dedicated(h: &FixtureHost) -> (String, Vec<String>) {
    let (_, v) = scan(h);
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

fn text(h: &FixtureHost, lang: &str) -> String {
    let o = run(h, &["scan", "--lang", lang]);
    o.stdout
}

// ================================================================= F01

/// Phase 4-2-R1 (found on EL7, systemd 219): `MainPID` is a service
/// property; asked of a socket unit it fails the whole `systemctl show`
/// (exit 1), which made every Nagiwrap unit unconfirmable on EL7 (status
/// `unknown` instead of `not_installed`). The publication-unit query asks
/// only the common properties; the main PIDs have their own query over
/// the service units only.
#[test]
fn r1_publication_queries_ask_socket_units_only_common_properties() {
    let (_, all) = Cmd::FormalUnitsShow.argv();
    for p in [
        "MainPID",
        "ExecStart",
        "FragmentPath",
        "Environment",
        "DropInPaths",
    ] {
        assert!(!all.contains(&p), "{} asked of every publication unit", p);
    }
    let (prog, pids) = Cmd::ServicePidsShow.argv();
    assert_eq!(prog, "/usr/bin/systemctl");
    assert!(pids.contains(&"MainPID"));
    let units: Vec<&&str> = pids
        .iter()
        .filter(|a| a.starts_with("nagiwrap-") || a.starts_with("httpd"))
        .collect();
    assert!(!units.is_empty());
    for u in units {
        assert!(u.ends_with(".service"), "{} asked for MainPID", u);
    }
    // every service of the publication path is asked
    for u in nagiwrap::host::PUBLICATION_UNITS {
        if u.ends_with(".service") {
            assert!(pids.contains(u), "{} missing", u);
        }
    }
}

/// systemd 219 (EL7): asking a socket unit that does not exist for
/// service properties fails the whole `systemctl show`. Socket units are
/// never in the service query and are asked only for common properties.
#[test]
fn f01_socket_units_have_their_own_query() {
    let (_, svc) = Cmd::SystemctlShow.argv();
    let (_, sock) = Cmd::SystemctlShowSocket.argv();
    for s in SOCKET_UNITS {
        assert!(!svc.contains(s), "{} in the service query", s);
        assert!(sock.contains(s));
    }
    for u in UNITS {
        assert!(u.ends_with(".service"), "{} is not a service", u);
    }
    for p in ["ExecStart", "FragmentPath", "Environment", "DropInPaths"] {
        assert!(!sock.contains(&p), "{} asked of a socket unit", p);
    }
    for p in [
        "Id",
        "LoadState",
        "ActiveState",
        "SubState",
        "UnitFileState",
    ] {
        assert!(sock.contains(&p));
    }
    assert!(sock.contains(&"--no-pager") && sock[0] == "show");
}

#[test]
fn f01_socket_state_comes_from_the_socket_query() {
    let (_, v) = scan(&FixtureHost::rocky9());
    assert_eq!(v["apache"]["httpd_socket"]["status"], "ok");
    assert_eq!(v["apache"]["httpd_socket"]["load"], "loaded");
    assert_eq!(v["apache"]["httpd_service"]["active"], "active");

    // EL7 without httpd.socket: the socket is not-found, the services are
    // still known
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::SystemctlShowSocket,
        Ok((
            Some(0),
            "Id=httpd.socket\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n\n"
                .into(),
        )),
    );
    let (_, v) = scan(&h);
    assert_eq!(v["apache"]["httpd_socket"]["load"], "not-found");
    assert_eq!(v["apache"]["httpd_service"]["status"], "ok");
    assert_eq!(v["isolation"]["auditd"]["state"], "active");
}

#[test]
fn f01_failed_socket_query_keeps_the_service_states() {
    for r in [
        Ok((Some(1), String::new())),
        Ok((None, String::new())),
        Err(Unavail::Timeout),
    ] {
        let mut h = FixtureHost::rocky9();
        h.cmd(Cmd::SystemctlShowSocket, r);
        let (_, v) = scan(&h);
        assert_eq!(v["apache"]["httpd_socket"]["status"], "unavailable");
        assert_eq!(v["apache"]["httpd_service"]["status"], "ok");
        assert_eq!(v["nagios"]["service"]["status"], "ok");
        assert_eq!(v["isolation"]["auditd"]["state"], "active");
    }
    // a service unit in the socket output is ignored (only socket units
    // are taken from it)
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::SystemctlShowSocket,
        Ok((
            Some(0),
            "Id=nagios.service\nLoadState=masked\nActiveState=failed\nSubState=failed\nUnitFileState=masked\n\n"
                .into(),
        )),
    );
    let (_, v) = scan(&h);
    assert_eq!(v["nagios"]["service"]["active"], "active");
    assert_eq!(v["apache"]["httpd_socket"]["status"], "unavailable");
}

// ================================================================= F02

const SNIPOLICY: &str = "# vendor default\n<IfDirective SSLVHostSNIPolicy>\nSSLVHostSNIPolicy authonly\n</IfDirective>\n";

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
    owned.push_str("\n/etc/httpd/conf.d/rocky-snipolicy.conf\npackage php is not installed\npackage mod_http2 is not installed\npackage mod_lua is not installed\n");
    h.cmd(Cmd::RpmQueryList, Ok((Some(1), owned)));
}

#[test]
fn f02_rocky_snipolicy_from_mod_ssl_is_stock() {
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    h.file("/etc/httpd/conf.d/rocky-snipolicy.conf", SNIPOLICY);
    expect(&h, "yes", "");
}

#[test]
fn f02_rocky_snipolicy_without_its_package_is_unknown() {
    // the name alone is not enough: mod_ssl not installed
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf.d/rocky-snipolicy.conf", SNIPOLICY);
    expect(&h, "unknown", "rocky-snipolicy.conf");
    // installed, but the file is not owned by a verified package
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    let mut owned = ROCKY9_OWNED.join("\n");
    owned.push_str("\npackage php is not installed\npackage mod_http2 is not installed\n");
    h.cmd(Cmd::RpmQueryList, Ok((Some(1), owned)));
    h.file("/etc/httpd/conf.d/rocky-snipolicy.conf", SNIPOLICY);
    expect(&h, "unknown", "not owned by a verified package");
}

#[test]
fn f02_directives_inside_ifdirective_are_still_checked() {
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    h.file(
        "/etc/httpd/conf.d/rocky-snipolicy.conf",
        "<IfDirective SSLVHostSNIPolicy>\nSSLVHostSNIPolicy authonly\nProxyPass /app http://backend.invalid/\n</IfDirective>\n",
    );
    let (d, r) = dedicated(&h);
    assert_ne!(d, "yes", "{:?}", r);
    // a changed vendor file is not vouched for by rpm -V
    let mut h = FixtureHost::rocky9();
    with_mod_ssl(&mut h);
    h.file("/etc/httpd/conf.d/rocky-snipolicy.conf", SNIPOLICY);
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("S.5....T.  c /etc/httpd/conf.d/rocky-snipolicy.conf\n"),
        )),
    );
    expect(
        &h,
        "unknown",
        "modified: /etc/httpd/conf.d/rocky-snipolicy.conf",
    );
}

// ================================================================= F03

#[test]
fn f03_mod_lua_is_verified() {
    assert!(VERIFY_PACKAGES.contains(&"mod_lua"));
    assert!(Cmd::RpmQueryList.argv().1.contains(&"mod_lua"));
    assert!(Cmd::RpmVerify.argv().1.contains(&"mod_lua"));
}

#[test]
fn f03_lua_module_conf_needs_its_owner() {
    let lua = "LoadModule lua_module modules/mod_lua.so\n";
    // owned by mod_lua (listed by rpm -ql): stock
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf.modules.d/00-lua.conf", lua);
    let mut owned = ROCKY9_OWNED.join("\n");
    owned.push_str("\n/etc/httpd/conf.modules.d/00-lua.conf\npackage mod_ssl is not installed\npackage php is not installed\npackage mod_http2 is not installed\n");
    h.cmd(Cmd::RpmQueryList, Ok((Some(1), owned)));
    expect(&h, "yes", "");
    // not owned: unknown
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf.modules.d/00-lua.conf", lua);
    expect(
        &h,
        "unknown",
        "/etc/httpd/conf.modules.d/00-lua.conf is not owned by a verified package",
    );
}

// ================================================================= F04

#[test]
fn f04_keys_before_the_first_section_are_global() {
    // EL8/EL9 php-fpm.conf: `include=` comes before [global]
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/php-fpm.conf",
        "; comment\ninclude=/etc/php-fpm.d/*.conf\n[global]\npid = /run/php-fpm/php-fpm.pid\nerror_log = /var/log/php-fpm/error.log\n",
    );
    expect(&h, "yes", "");
    let (_, r) = dedicated(&h);
    assert!(!r.iter().any(|x| x.contains("pool []")), "{:?}", r);
    // a pool section in php-fpm.conf is still other use
    append(
        &mut h,
        "/etc/php-fpm.conf",
        "[legacy]\nlisten = 127.0.0.1:9001\n",
    );
    expect(&h, "no", "php-fpm pool [legacy]");
    // a non-stock include before [global] is still unknown
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/php-fpm.conf",
        "include=/opt/pools/*.conf\n[global]\npid = /run/php-fpm/php-fpm.pid\n",
    );
    expect(&h, "unknown", "php-fpm include");
}

fn append(h: &mut FixtureHost, path: &str, text: &str) {
    let c = h.content(path) + text;
    h.file(path, &c);
}

// ================================================================= F05

#[test]
fn f05_permission_denied_lines_are_unreadable_not_changes() {
    let out = "missing     /etc/httpd/conf.d/secret.conf (Permission denied)\n..?......  c /etc/nagios/private/resource.cfg\nS.5....T.  c /etc/nagios/nagios.cfg\n";
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmVerify, Ok((Some(1), rpmv(out))));
    let (_, v) = scan(&h);
    let a = v["nagios"]["rpm_verify"]["value"].as_array().unwrap();
    assert_eq!(a.len(), 3);
    assert_eq!(a[0]["path"], "/etc/httpd/conf.d/secret.conf");
    assert_eq!(a[0]["unreadable"], true);
    assert_eq!(a[1]["unreadable"], true);
    assert_eq!(a[2]["unreadable"], false);

    let ja = text(&h, "ja");
    assert!(ja.contains("RPM 管理ファイルの変更: 1\n"), "{}", ja);
    assert!(
        ja.contains("RPM 管理ファイル（読めないため確認できない）: 2\n"),
        "{}",
        ja
    );
    let en = text(&h, "en");
    assert!(en.contains("changed RPM-managed files: 1\n"), "{}", en);
    assert!(
        en.contains("RPM-managed files not checkable (unreadable): 2\n"),
        "{}",
        en
    );
    // nothing unreadable: no extra line
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((Some(1), rpmv("S.5....T.  c /etc/nagios/nagios.cfg\n"))),
    );
    assert!(!text(&h, "ja").contains("読めないため"));
}

#[test]
fn f05_unreadable_web_config_is_unknown_not_modified() {
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("missing     /etc/httpd/conf.d/welcome.conf (Permission denied)\n"),
        )),
    );
    let (d, r) = dedicated(&h);
    assert_eq!(d, "unknown", "{:?}", r);
    assert!(
        r.iter()
            .any(|x| x == "not verifiable: /etc/httpd/conf.d/welcome.conf"),
        "{:?}",
        r
    );
    assert!(!r.iter().any(|x| x.starts_with("modified")), "{:?}", r);
    // a line with a real change mark and a '?' is a change
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("S.?....T.  c /etc/httpd/conf.d/welcome.conf\n"),
        )),
    );
    expect(&h, "unknown", "modified: /etc/httpd/conf.d/welcome.conf");
    // a removed file (no permission problem) is still not a change
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("missing   c /etc/httpd/conf.d/welcome.conf\n"),
        )),
    );
    expect(&h, "yes", "");
}

// ================================================================= F06

#[test]
fn f06_unreadable_passwd_counts_are_unverified_not_none() {
    let mut h = FixtureHost::rocky9();
    h.set("/etc/nagios/passwd", Node::Denied);
    let (_, v) = scan(&h);
    assert!(v["auth"]["passwd"]["entries"].is_null());
    let ja = text(&h, "ja");
    for k in [
        "エントリ数",
        "ハッシュ形式",
        "既定パスワード",
        "ユーザー名と同じパスワード",
        "弱い形式",
        "検証できないエントリ",
    ] {
        let want = format!("{}: 未確認（passwd を読めない）\n", k);
        assert!(ja.contains(&want), "{} missing in:\n{}", want, ja);
        assert!(!ja.contains(&format!("{}: なし\n", k)), "{}", ja);
    }
    let en = text(&h, "en");
    assert!(
        en.contains("entries: unverified (passwd not readable)\n"),
        "{}",
        en
    );
    // readable passwd: real counts are shown
    let ja = text(&FixtureHost::rocky9(), "ja");
    assert!(ja.contains("エントリ数: 1\n"), "{}", ja);
    assert!(!ja.contains("passwd を読めない"));
}

#[test]
fn f06_unit_states_unavailable_auditd_state_is_unknown() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::SystemctlShow, Ok((Some(1), String::new())));
    let (_, v) = scan(&h);
    let st = &v["isolation"]["auditd"]["state"];
    assert_eq!(st["status"], "unavailable", "{}", st);
    let ja = text(&h, "ja");
    assert!(ja.contains("auditd 状態: "), "{}", ja);
    assert!(!ja.contains("auditd 状態: なし"), "{}", ja);
}
