//! Scenario tests for `scan` on an in-memory host. These are fixture tests,
//! not real-host tests on EL7–EL10.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::{Cmd, Kind, Unavail};

const NTA: &TrustAnchors = &TrustAnchors::empty();

fn unverified_items(v: &serde_json::Value) -> Vec<String> {
    v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["item"].as_str().unwrap().to_string())
        .collect()
}

// ------------------------------------------------------------- OS support

#[test]
fn supported_os_rocky9() {
    let (code, v) = json(&FixtureHost::rocky9(), NTA, &["scan", "--db-dir", DB_DIR]);
    assert_eq!(v["os"]["support"], "supported");
    assert_eq!(v["os"]["eol"], "2032-05-31");
    assert_eq!(v["os"]["eol_passed"], false);
    // No trust anchor in Phase 1a: DB-dependent judgment is unverified.
    assert_eq!(judgment(&v, "NW-DB-VULNERABILITIES"), "unverified");
    assert_eq!(code, 2);
}

#[test]
fn unsupported_os_and_arch() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["support"], "unsupported");
    assert!(v["warnings"]
        .as_array()
        .unwrap()
        .contains(&"os_unsupported".into()));

    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::UnameM, Ok((Some(0), "aarch64\n".into())));
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["support"], "unsupported");
}

#[test]
fn centos7_eol_and_rhel7_planned_els() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=\"centos\"\nVERSION_ID=\"7\"\n");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["support"], "supported");
    assert_eq!(v["os"]["eol_passed"], true);
    let w = v["warnings"].as_array().unwrap();
    assert!(w.contains(&"os_eol_passed".into()));
    assert!(v["os"]["rhel7_els"].is_null());

    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=\"rhel\"\nVERSION_ID=\"7.9\"\n");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["support"], "planned_unverified");
    assert_eq!(v["os"]["rhel7_els"], "unknown");
    h.file(
        "/etc/yum.repos.d/redhat.repo",
        "[rhel-7-server-els-rpms]\nenabled = 1\n",
    );
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["rhel7_els"], "yes");
    h.file(
        "/etc/yum.repos.d/redhat.repo",
        "[rhel-7-server-rpms]\nenabled=1\n",
    );
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["rhel7_els"], "no");
}

#[test]
fn os_release_missing_is_incomplete() {
    let mut h = FixtureHost::rocky9();
    h.remove("/etc/os-release");
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    assert_eq!(v["os"]["support"], "unknown");
    assert!(v["summary"]["incomplete"]
        .as_array()
        .unwrap()
        .contains(&"os_release_unreadable".into()));
}

// ------------------------------------------------------------- Nagios

#[test]
fn nagios_rpm_installed() {
    let (_, v) = json(&FixtureHost::rocky9(), NTA, &["scan"]);
    let n = &v["nagios"];
    assert_eq!(n["installed"], "yes");
    assert_eq!(n["install_type"], "rpm");
    assert_eq!(n["rpm"], "nagios-4.5.9-1.el9.x86_64");
    assert_eq!(n["command_file"], "/var/spool/nagios/cmd/nagios.cmd");
    assert_eq!(n["service"]["active"], "active");
    assert_eq!(n["apache_in_nagios_group"], true);
    assert_eq!(n["query_socket_observed"][0], "/var/spool/nagios/nagios.qh");
    let cf = n["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == "command_file")
        .unwrap();
    assert_eq!(cf["kind"], "fifo");
    assert_eq!(cf["mode"], "0660");
    assert_eq!(cf["owner"], "nagios");
    let pd = n["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["label"] == "private_dir")
        .unwrap();
    assert_eq!(
        (pd["mode"].as_str(), pd["group"].as_str()),
        (Some("0750"), Some("nagios"))
    );
}

#[test]
fn nagios_paths_follow_unit_execstart() {
    // nagios.cfg location is read from the unit, not hard-coded.
    let mut h = FixtureHost::rocky9();
    let cfg = h.content("/etc/nagios/nagios.cfg").replace(
        "/var/spool/nagios/cmd/nagios.cmd",
        "/srv/nag/cmd/nagios.cmd",
    );
    let cgi = h.content("/etc/nagios/cgi.cfg");
    h.file("/opt/nag/etc/nagios.cfg", &cfg)
        .file("/opt/nag/etc/cgi.cfg", &cgi)
        .remove("/etc/nagios/nagios.cfg");
    let show = units(&[(
        "nagios.service",
        "loaded",
        "active",
        "running",
        "enabled",
        "{ path=/usr/sbin/nagios ; argv[]=/usr/sbin/nagios -d /opt/nag/etc/nagios.cfg ; }",
    )]);
    h.cmd(Cmd::SystemctlShow, Ok((Some(0), show)));
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["nagios"]["config_path"], "/opt/nag/etc/nagios.cfg");
    assert_eq!(v["nagios"]["command_file"], "/srv/nag/cmd/nagios.cmd");
}

#[test]
fn nagios_not_installed() {
    let mut h = FixtureHost::rocky9();
    h.no_nagios();
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["nagios"]["installed"], "no");
    assert_eq!(v["nagios"]["install_type"], "not_installed");
    assert_eq!(v["auth"]["checked"], false);
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["kind"] != "local"));
    assert_eq!(code, 2);
}

#[test]
fn nagios_non_rpm() {
    let mut h = FixtureHost::rocky9();
    h.no_nagios();
    h.file("/usr/local/nagios/bin/nagios", "");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["nagios"]["install_type"], "non_rpm");
    assert!(v["warnings"]
        .as_array()
        .unwrap()
        .contains(&"nagios_non_rpm_install_not_supported".into()));
}

#[test]
fn rpm_verify_changes_reported() {
    let mut h = FixtureHost::rocky9();
    h.cmd(
        Cmd::RpmVerify,
        Ok((
            Some(1),
            rpmv("S.5....T.  c /etc/nagios/cgi.cfg\n.M.......    /usr/lib64/nagios/cgi-bin/cmd.cgi\n"),
        )),
    );
    let (_, v) = json(&h, NTA, &["scan"]);
    let rv = v["nagios"]["rpm_verify"]["value"].as_array().unwrap();
    assert_eq!(rv.len(), 2);
    assert_eq!(rv[0]["config"], true);
}

// ------------------------------------------------------------- missing / denied / malformed

#[test]
fn missing_nagios_cfg_is_incomplete() {
    let mut h = FixtureHost::rocky9();
    h.remove("/etc/nagios/nagios.cfg");
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    assert!(unverified_items(&v).contains(&"nagios.cfg".to_string()));
}

#[test]
fn permission_denied_continues_and_lists() {
    let mut h = FixtureHost::rocky9();
    h.set("/etc/nagios/passwd", Node::Denied)
        .set("/etc/nagios/private", Node::Denied);
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    let items = unverified_items(&v);
    assert!(items.contains(&"auth.passwd".to_string()));
    assert!(items.contains(&"nagios.path.private_dir".to_string()));
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "unverified");
    // The rest of the diagnosis still ran.
    assert_eq!(v["os"]["support"], "supported");
    assert_eq!(v["apache"]["php_mode"], "php_fpm");
}

#[test]
fn malformed_config_is_incomplete() {
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/nagios/cgi.cfg",
        "use_authentication=1\nthis line has no equals sign\n",
    );
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "unverified");
    let r = v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["item"] == "nagios.cgi_cfg")
        .unwrap();
    assert_eq!(r["reason"], "parse_error");
}

#[test]
fn huge_file_is_refused_not_read() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/nagios/nagios.cfg", &"a=b\n".repeat(1_100_000));
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    let r = v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["item"] == "nagios.cfg")
        .unwrap();
    assert_eq!(r["reason"], "too_large");
}

#[test]
fn symlinked_passwd_is_not_followed() {
    let mut h = FixtureHost::rocky9();
    h.set("/etc/nagios/passwd", Node::Symlink);
    let (_, v) = json(&h, NTA, &["scan"]);
    let r = v["unverified"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["item"] == "auth.passwd")
        .unwrap();
    assert_eq!(r["reason"], "symlink_not_followed");
}

#[test]
fn systemd_unavailable() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::SystemctlVersion, Err(Unavail::CommandNotFound))
        .cmd(Cmd::SystemctlShow, Err(Unavail::CommandNotFound));
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["os"]["systemd_version"]["status"], "unavailable");
    assert_eq!(v["nagios"]["service"]["status"], "unavailable");
    assert!(v["isolation"]["systemd_directives_by_design"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(unverified_items(&v).contains(&"os.systemd_version".to_string()));
    assert_ne!(v["apache"]["dedicated_host"], "yes");
}

#[test]
fn command_timeout_is_unavailable() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Err(Unavail::Timeout));
    let (code, v) = json(&h, NTA, &["scan", "--db-dir", DB_DIR]);
    assert_eq!(code, 3);
    assert_eq!(judgment(&v, "NW-DB-VULNERABILITIES"), "unverified");
}

// ------------------------------------------------------------- SELinux / auditd

#[test]
fn selinux_states() {
    let mut h = FixtureHost::rocky9();
    let mode = |h: &FixtureHost| json(h, NTA, &["scan"]).1["isolation"]["selinux"]["mode"].clone();
    assert_eq!(mode(&h)["value"], "enforcing");
    h.file("/sys/fs/selinux/enforce", "0\n");
    assert_eq!(mode(&h)["value"], "permissive");
    h.remove("/sys/fs/selinux/enforce")
        .remove("/usr/sbin/semodule");
    assert_eq!(mode(&h)["value"], "disabled");
    h.set("/sys/fs/selinux/enforce", Node::Denied);
    assert_eq!(mode(&h)["status"], "unavailable");
    // SELinux state never makes scan fail by itself, and scan needs no
    // SELinux tools (semodule absent above).
    h.remove("/sys/fs/selinux/enforce");
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 2);
    assert_eq!(v["isolation"]["selinux"]["semodule_present"], "no");
    assert_eq!(v["isolation"]["isolation_established"], false);
}

#[test]
fn auditd_states() {
    let mut h = FixtureHost::rocky9();
    let a = |h: &FixtureHost| json(h, NTA, &["scan"]).1["isolation"]["auditd"].clone();
    assert_eq!(a(&h)["state"], "active");
    let show = h
        .cmds
        .iter()
        .find(|(c, _)| *c == Cmd::SystemctlShow)
        .unwrap()
        .1
        .clone()
        .unwrap()
        .1
        .replace(
            "Id=auditd.service\nLoadState=loaded\nActiveState=active",
            "Id=auditd.service\nLoadState=loaded\nActiveState=inactive",
        );
    h.cmd(Cmd::SystemctlShow, Ok((Some(0), show)));
    assert_eq!(a(&h)["state"], "inactive");
    // absent: no package, no binary. Not an error.
    let rpm = rpm_q(&[
        ("nagios", "4.5.9", "1.el9"),
        ("httpd", "2.4.62", "4.el9"),
        ("php-fpm", "8.0.30", "3.el9"),
    ]);
    h.cmd(Cmd::RpmQuery, Ok((Some(1), rpm)))
        .remove("/usr/sbin/auditd");
    assert_eq!(a(&h)["installed"], "no");
    assert_eq!(json(&h, NTA, &["scan"]).0, 2);
}

// ------------------------------------------------------------- Apache / dedicated host

#[test]
fn dedicated_host_yes() {
    let (_, v) = json(&FixtureHost::rocky9(), NTA, &["scan"]);
    assert_eq!(
        v["apache"]["dedicated_host"], "yes",
        "{}",
        v["apache"]["dedicated_host_reasons"]
    );
    assert_eq!(v["apache"]["auth_user_file"][0], "/etc/nagios/passwd");
    assert_eq!(v["apache"]["listen_ports"]["value"][0], 80);
}

#[test]
fn apache_coexistence_is_not_dedicated() {
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/httpd/conf.d/app.conf",
        "<VirtualHost *:80>\nServerName app.example.invalid\n</VirtualHost>\n",
    );
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["apache"]["dedicated_host"], "no");
    let mut h = FixtureHost::rocky9();
    h.file("/var/www/html/index.html", "x");
    assert_eq!(json(&h, NTA, &["scan"]).1["apache"]["dedicated_host"], "no");
    let mut h = FixtureHost::rocky9();
    h.file("/etc/php-fpm.d/app.conf", "[app]\n");
    assert_eq!(json(&h, NTA, &["scan"]).1["apache"]["dedicated_host"], "no");
}

#[test]
fn dedicated_host_undeterminable() {
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::SsListen, Err(Unavail::CommandFailed(1)));
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["apache"]["dedicated_host"], "unknown");
    assert!(unverified_items(&v).contains(&"apache.dedicated_host".to_string()));
    let mut h = FixtureHost::rocky9();
    h.set("/etc/httpd/conf.d", Node::Denied);
    assert_eq!(
        json(&h, NTA, &["scan"]).1["apache"]["dedicated_host"],
        "unknown"
    );
}

#[test]
fn mod_php_detected() {
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/httpd/conf.modules.d/10-php.conf",
        "LoadModule php5_module modules/libphp5.so\n",
    );
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["apache"]["php_mode"], "mod_php_and_php_fpm");
}

// ------------------------------------------------------------- authentication

#[test]
fn usable_admin_present() {
    let (code, v) = json(&FixtureHost::rocky9(), NTA, &["scan"]);
    assert_eq!(v["auth"]["usable_admin"], "yes");
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "not_affected");
    assert_eq!(judgment(&v, "NW-AUTH-WEAK-FORMAT"), "not_affected");
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "not_affected");
    assert_eq!(code, 2);
}

#[test]
fn default_password_is_affected_and_no_admin() {
    let mut h = FixtureHost::rocky9();
    h.passwd(&[("canaryadmin", "nagiosadmin")]);
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "affected");
    assert_eq!(v["auth"]["passwd"]["default_password"], 1);
    assert_eq!(v["auth"]["usable_admin"], "no");
    assert_eq!(code, 1);
}

#[test]
fn username_as_password() {
    let mut h = FixtureHost::rocky9();
    h.passwd(&[("canaryadmin", "canaryadmin")]);
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(judgment(&v, "NW-AUTH-USERNAME-PASSWORD"), "affected");
    assert_eq!(code, 1);
}

#[test]
fn weak_formats() {
    let mut h = FixtureHost::rocky9();
    // Synthetic strings in the shape of each format; never real hashes.
    h.passwd_raw("canaryadmin:$apr1$testsalt$AAAAAAAAAAAAAAAAAAAAAA\nother:{SHA}AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n");
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(judgment(&v, "NW-AUTH-WEAK-FORMAT"), "affected");
    // Weak formats cannot be verified here: default-password check is unverified, never "not affected".
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "unverified");
    assert_eq!(v["auth"]["usable_admin"], "no");
    assert_eq!(code, 1);
}

#[test]
fn use_authentication_disabled() {
    let mut h = FixtureHost::rocky9();
    let c = h
        .content("/etc/nagios/cgi.cfg")
        .replace("use_authentication=1", "use_authentication=0");
    h.file("/etc/nagios/cgi.cfg", &c);
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(judgment(&v, "NW-CGI-USE-AUTHENTICATION"), "affected");
    assert_eq!(v["auth"]["usable_admin"], "no");
    assert_eq!(code, 1);
}

#[test]
fn external_auth_detected() {
    let mut h = FixtureHost::rocky9();
    let c = h.content("/etc/httpd/conf.d/nagios.conf").replace(
        "AuthType Basic",
        "AuthType Basic\n         AuthBasicProvider ldap",
    );
    h.file("/etc/httpd/conf.d/nagios.conf", &c);
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["auth"]["external_auth"][0], "ldap");
}

#[test]
fn el7_configs_parse() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=\"centos\"\nVERSION_ID=\"7\"\n")
        .file("/etc/nagios/nagios.cfg", EL7_NAGIOS_CFG)
        .file("/etc/nagios/cgi.cfg", EL7_CGI_CFG)
        .file("/etc/httpd/conf.d/nagios.conf", EL7_NAGIOS_CONF)
        .cgi_admin("canaryadmin");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(
        v["nagios"]["command_file"],
        "/var/spool/nagios/cmd/nagios.cmd"
    );
    assert_eq!(v["auth"]["use_authentication"], "1");
}

// ------------------------------------------------------------- secrets

#[test]
fn no_secret_in_any_output() {
    let mut h = FixtureHost::rocky9();
    h.passwd(&[
        ("canaryadmin", "Strong-Canary-Passphrase-91"),
        ("canaryweak", "nagiosadmin"),
    ]);
    let passwd = h.content("/etc/nagios/passwd");
    let hashes: Vec<String> = passwd
        .lines()
        .map(|l| l.split_once(':').unwrap().1.to_string())
        .collect();
    for args in [
        vec!["scan"],
        vec!["scan", "--json"],
        vec!["scan", "--lang", "en"],
        vec!["scan", "--json", "--show-previous"],
    ] {
        let o = run(&h, &args);
        for needle in [
            "Strong-Canary-Passphrase-91",
            "canaryadmin",
            "canaryweak",
            "$2y$",
            "$2b$",
        ] {
            assert!(
                !o.stdout.contains(needle) && !o.stderr.contains(needle),
                "{} leaked with {:?}",
                needle,
                args
            );
        }
        for hsh in &hashes {
            assert!(!o.stdout.contains(hsh.as_str()));
            assert!(!o.stdout.contains(&hsh[7..]), "hash fragment leaked");
        }
    }
}

#[test]
fn terminal_escape_sanitized() {
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/os-release",
        "ID=rocky\nVERSION_ID=\"9.6\"\nPRETTY_NAME=\"Rocky\x1b[31mRED\"\n",
    );
    let o = run(&h, &["scan"]);
    assert!(!o.stdout.contains('\x1b'));
}

// ------------------------------------------------------------- read-only, commands

#[test]
fn only_allowlisted_read_only_commands_run() {
    let h = FixtureHost::rocky9();
    let _ = run(&h, &["scan"]);
    let allowed = [
        Cmd::RpmQuery,
        Cmd::RpmQueryModule,
        Cmd::RpmVerify,
        Cmd::RpmQueryList,
        // Phase 1 coexistence scanner: read-only signed header query of the
        // nagios RPM (the same read-only query already allowed for apply).
        Cmd::RpmEl9Package,
        Cmd::SystemctlVersion,
        Cmd::SystemctlShow,
        Cmd::SystemctlShowSocket,
        Cmd::SystemctlShowEnvironment,
        Cmd::FormalUnitsShow,
        Cmd::GetentPasswd,
        Cmd::GetentGroup,
        Cmd::SsListen,
        Cmd::UnameM,
    ];
    for c in h.ran.borrow().iter() {
        assert!(allowed.contains(c));
        let (prog, args) = c.argv();
        assert!(prog.starts_with("/usr/"));
        for a in args {
            assert!(
                ![
                    "start",
                    "stop",
                    "restart",
                    "enable",
                    "disable",
                    "mask",
                    "-e",
                    "-i",
                    "-U",
                    "--setperms",
                    "--setugids"
                ]
                .contains(&a),
                "{:?}",
                a
            );
        }
    }
    // rpm -V never runs %verifyscript.
    assert!(Cmd::RpmVerify.argv().1.contains(&"--noscripts"));
}

#[test]
fn fifo_is_never_read() {
    let h = FixtureHost::rocky9();
    let _ = run(&h, &["scan"]);
    assert!(!h
        .read
        .borrow()
        .iter()
        .any(|p| p.ends_with("nagios.cmd") || p.ends_with("nagios.qh")));
}

#[test]
fn kind_codes() {
    assert_eq!(Kind::Fifo.code(), "fifo");
}

// ------------------------------------------------------------- vulnerability-review regressions

#[test]
fn empty_rpm_output_is_not_not_installed() {
    // G1a: an empty / truncated rpm -q output must not read as "nothing installed".
    let mut h = FixtureHost::rocky9();
    h.cmd(Cmd::RpmQuery, Ok((Some(0), String::new())));
    let (code, v) = json(&h, NTA, &["scan"]);
    assert_eq!(code, 3);
    assert!(v["summary"]["incomplete"]
        .as_array()
        .unwrap()
        .contains(&"package_query_failed".into()));
}

#[test]
fn relative_auth_user_file_resolved_against_server_root() {
    // G2: a relative AuthUserFile must not turn into "passwd not found".
    let mut h = FixtureHost::rocky9();
    let c = h.content("/etc/httpd/conf.d/nagios.conf").replace(
        "AuthUserFile /etc/nagios/passwd",
        "AuthUserFile conf/nagios.passwd",
    );
    h.file("/etc/httpd/conf.d/nagios.conf", &c);
    let pw = h.content("/etc/nagios/passwd");
    h.remove("/etc/nagios/passwd");
    h.file_m("/etc/httpd/conf/nagios.passwd", &pw, 0o640, 0, 48);
    h.passwd(&[("canaryadmin", "nagiosadmin")]);
    let pw = h.content("/etc/nagios/passwd");
    h.file_m("/etc/httpd/conf/nagios.passwd", &pw, 0o640, 0, 48)
        .remove("/etc/nagios/passwd");
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["auth"]["passwd"]["path"], "/etc/httpd/conf/nagios.passwd");
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "affected");
}

#[test]
fn multiple_auth_user_files_are_unverified() {
    let mut h = FixtureHost::rocky9();
    let c = h.content("/etc/httpd/conf.d/nagios.conf");
    let c = c.replacen(
        "AuthUserFile /etc/nagios/passwd",
        "AuthUserFile /etc/nagios/passwd.other",
        1,
    );
    h.file("/etc/httpd/conf.d/nagios.conf", &c);
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(judgment(&v, "NW-AUTH-DEFAULT-PASSWORD"), "unverified");
}

#[test]
fn escape_in_loadmodule_and_bidi_sanitized() {
    // G3
    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/httpd/conf.modules.d/00-base.conf",
        "LoadModule auth_kerb_\x1b[31m modules/x.so\n",
    );
    h.file(
        "/etc/os-release",
        "ID=rocky\nVERSION_ID=\"9.6\"\nPRETTY_NAME=\"Rocky\u{202E}x\"\n",
    );
    let o = run(&h, &["scan"]);
    assert!(!o.stdout.contains('\x1b'));
    assert!(!o.stdout.contains('\u{202E}'));
}

#[test]
fn els_requires_els_token() {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/os-release", "ID=\"rhel\"\nVERSION_ID=\"7.9\"\n");
    h.file(
        "/etc/yum.repos.d/redhat.repo",
        "[rhel-7-server-optional-channels]\nenabled=1\n",
    );
    assert_eq!(json(&h, NTA, &["scan"]).1["os"]["rhel7_els"], "no");
}

#[test]
fn export_runs_only_os_and_package_collection() {
    // G4: --export must not read passwd or run unrelated commands.
    let h = FixtureHost::rocky9();
    // A private directory of its own (umask-independent, P1B-T01).
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("nagiwrap-scan");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(
        &d,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )
    .unwrap();
    let p = d.join(format!("{}-exp-min.json", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(run(&h, &["scan", "--export", p.to_str().unwrap()]).code, 0);
    assert!(!h
        .read
        .borrow()
        .iter()
        .any(|f| f.contains("passwd") || f.contains("nagios")));
    assert!(h.ran.borrow().iter().all(|c| matches!(
        c,
        Cmd::RpmQuery | Cmd::RpmQueryModule | Cmd::UnameM | Cmd::SystemctlVersion
    )));
    std::fs::remove_file(&p).unwrap();
}

// ------------------------------------------------------------- Phase 1b-R1 review B1

/// An error other than "not found" (permission denied; as root also
/// "untrusted_path") is never read as "absent".
#[test]
fn unreadable_paths_are_never_absent() {
    // RPM install, non-RPM part unreadable.
    let mut h = FixtureHost::rocky9();
    h.set("/usr/local/nagios/bin/nagios", Node::Denied);
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["nagios"]["install_type"], "rpm_non_rpm_unknown");
    assert!(unverified_items(&v).contains(&"nagios.source_install".to_string()));

    // No RPM, non-RPM part unreadable: installed is unknown, not "no".
    let mut h = FixtureHost::rocky9();
    h.no_nagios()
        .set("/usr/local/nagios/etc/nagios.cfg", Node::Denied);
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["nagios"]["installed"], "unknown", "{}", v["nagios"]);

    // semodule unreadable: unknown, not "no".
    let mut h = FixtureHost::rocky9();
    h.set("/usr/sbin/semodule", Node::Denied);
    let (_, v) = json(&h, NTA, &["scan"]);
    assert_eq!(v["isolation"]["selinux"]["semodule_present"], "unknown");

    // httpd: no RPM and /etc/httpd unreadable is not "httpd not installed".
    let mut h = FixtureHost::rocky9();
    let keys: Vec<String> = h
        .nodes
        .keys()
        .filter(|k| k.starts_with("/etc/httpd"))
        .cloned()
        .collect();
    for k in keys {
        h.remove(&k);
    }
    let rpm: String = h
        .cmds
        .iter()
        .find(|(c, _)| *c == Cmd::RpmQuery)
        .and_then(|(_, r)| r.as_ref().ok())
        .map(|(_, s)| s.clone())
        .unwrap_or_default()
        .lines()
        .map(|l| match l.split('\t').next() {
            Some("httpd") if l.contains('\t') => "package httpd is not installed\n".to_string(),
            _ => format!("{}\n", l),
        })
        .collect();
    h.cmd(Cmd::RpmQuery, Ok((Some(1), rpm.clone())));
    h.set("/etc/httpd", Node::Denied);
    let (_, v) = json(&h, NTA, &["scan"]);
    let reasons = v["apache"]["dedicated_host_reasons"].to_string();
    assert!(!reasons.contains("httpd_not_installed"), "{}", reasons);
    // Positive control: with /etc/httpd really absent the reason appears.
    h.remove("/etc/httpd");
    let (_, v) = json(&h, NTA, &["scan"]);
    let reasons = v["apache"]["dedicated_host_reasons"].to_string();
    assert!(reasons.contains("httpd_not_installed"), "{}", reasons);
}

/// Phase 1b-R1 NB02: the namespace links are reported as present, absent
/// or unknown with the reason; a refused or failed check is never "no".
#[test]
fn namespace_presence_distinguishes_absent_from_unknown() {
    let ns = |h: &FixtureHost| json(h, NTA, &["scan"]).1["isolation"]["namespaces"].clone();
    // present
    let h = FixtureHost::rocky9();
    let v = ns(&h);
    assert_eq!(v["mnt"], serde_json::json!({"status": "ok", "value": true}));
    assert_eq!(v["net"], serde_json::json!({"status": "ok", "value": true}));
    // absent (not found): "no"
    let mut h = FixtureHost::rocky9();
    h.remove("/proc/self/ns/net");
    let (_, all) = json(&h, NTA, &["scan"]);
    let v = &all["isolation"]["namespaces"];
    assert_eq!(
        v["net"],
        serde_json::json!({"status": "ok", "value": false})
    );
    assert_eq!(v["mnt"]["value"], true);
    assert!(!unverified_items(&all).contains(&"isolation.network_namespace".to_string()));
    // permission denied: unknown with the reason, listed as unverified
    let mut h = FixtureHost::rocky9();
    h.set("/proc/self/ns/mnt", Node::Denied);
    let (_, all) = json(&h, NTA, &["scan"]);
    let v = &all["isolation"]["namespaces"]["mnt"];
    assert_ne!(v["status"], "ok", "{}", v);
    assert!(v.get("value").is_none(), "{}", v);
    assert_eq!(v["reason"], Unavail::PermissionDenied.code(), "{}", v);
    assert!(unverified_items(&all).contains(&"isolation.mount_namespace".to_string()));
    // text output: not "no"
    let text = run(&h, &["scan", "--lang", "en"]).stdout;
    let line = text
        .lines()
        .find(|l| l.contains("mount namespace"))
        .expect("mount namespace line");
    assert!(!line.trim_end().ends_with(": no"), "{}", line);
}

/// NB02, the classification itself for the errors a fixture cannot make.
#[test]
fn namespace_presence_other_errors_are_unknown() {
    use nagiwrap::facts::ns_present;
    assert_eq!(ns_present(Ok(())), Ok(true));
    assert_eq!(ns_present::<()>(Err(Unavail::NotFound)), Ok(false));
    for e in [
        Unavail::PermissionDenied,
        Unavail::Untrusted,
        Unavail::Symlink,
        Unavail::NotRegular,
        Unavail::Io("other".into()),
        Unavail::Parse("x".into()),
    ] {
        assert_eq!(ns_present::<()>(Err(e.clone())), Err(e));
    }
}
