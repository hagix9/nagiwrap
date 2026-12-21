//! Phase 1 coexistence: Apache configuration inspection, readiness checks
//! and the two-axis vulnerability treatment. Fixture tests only; the real
//! OS acceptance is separate (evidence/phase5... new evidence directory).

mod common;
use common::*;
use nagiwrap::deploy;
use nagiwrap::host::Cmd;
use nagiwrap::snapshot::{self, evaluate_mitigation, MitigationState, ProtectionState};

const APP_CONF: &str = "<VirtualHost *:80>\n  ServerName app.example.test\n  DocumentRoot \"/var/www/app\"\n  <Directory \"/var/www/app\">\n    AllowOverride None\n    Require all granted\n  </Directory>\n</VirtualHost>\n";

const COEXIST_HTTPD_CONF: &str = "ServerRoot \"/etc/httpd\"\nListen 80\nInclude conf.modules.d/*.conf\nUser apache\nGroup apache\nDocumentRoot \"/var/www/html\"\n<Directory \"/var/www/html\">\n  AllowOverride None\n</Directory>\nScriptAlias /cgi-bin/ \"/var/www/cgi-bin/\"\nIncludeOptional conf.d/*.conf\n";

fn sha(s: &str) -> String {
    use sha2::Digest as _;
    nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(s.as_bytes()))
}

fn pkg_el9(nagios_conf: &str) -> String {
    format!(
        "C\t1\nV\t0\tHeader V4 RSA/SHA256 Signature, key ID 350d275d: OK\nS\tRSA/SHA256, Mon Jan  1 00:00:00 2024, Key ID 8a3872bf350d275d\nN\tnagios\t(none)\t4.5.9\t1.el9\tx86_64\t8\nF\t{}\t100644\troot\troot\t17\t/etc/httpd/conf.d/nagios.conf\nE\nZ\n",
        sha(nagios_conf)
    )
}

fn ready_host() -> FixtureHost {
    let mut h = FixtureHost::rocky9();
    h.file("/etc/httpd/conf/httpd.conf", COEXIST_HTTPD_CONF)
        .file("/etc/httpd/conf.d/app.conf", APP_CONF)
        .dir("/var/www/app", 0o755, 0, 0)
        .file("/var/www/app/index.html", "synthetic\n")
        .cmd(Cmd::RpmEl9Package, Ok((Some(0), pkg_el9(EL9_NAGIOS_CONF))))
        .cmd(
            Cmd::HttpdCoexistState,
            Ok((
                Some(0),
                "Id=httpd.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1234\nCanReload=yes\n".into(),
            )),
        )
        .cmd(Cmd::ApacheInstancesList, Ok((Some(0), String::new())))
        .set(
            "/var/spool/nagios/cmd/nagios.cmd",
            Node::Fifo(meta(nagiwrap::host::Kind::Fifo, 0o600, 0, 0)),
        );
    h
}

fn plan_json(h: &FixtureHost, args: &[&str]) -> (i32, serde_json::Value) {
    let mut full = vec!["plan"];
    full.extend_from_slice(args);
    let o = run(h, &full);
    let v = serde_json::from_str(&o.stdout).unwrap_or(serde_json::Value::Null);
    (o.code, v)
}

fn check<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing check {id}: {v}"))
}

#[test]
fn coexist_plan_is_ready_with_other_app_and_php_fpm() {
    let h = ready_host();
    let (code, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8443", "--json"]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["decision"], "ready");
    assert_eq!(check(&v, "coexist-apache")["status"], "pass");
    assert_eq!(check(&v, "coexist-ports")["status"], "pass");
    assert_eq!(check(&v, "coexist-reload")["status"], "pass");
    assert!(v["planned_changes"].to_string().contains("8443"));
}

#[test]
fn coexist_plan_optional_http_redirect_port() {
    let h = ready_host();
    let (code, v) = plan_json(
        &h,
        &[
            "--mode",
            "coexist",
            "--https-port",
            "8443",
            "--http-redirect-port",
            "8080",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["decision"], "ready");
    assert!(v["planned_changes"].to_string().contains("8080"));
}

#[test]
fn coexist_refuses_port_conflict_and_80_443() {
    let h = ready_host();
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "80", "--json"]);
    assert_eq!(check(&v, "coexist-ports")["status"], "fail");
    assert_ne!(v["decision"], "ready");
    let mut h2 = ready_host();
    h2.cmd(
        Cmd::SsListen,
        Ok((
            Some(0),
            "State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1234,fd=4))\nLISTEN 0 511 *:8443 *:* users:((\"other\",pid=9,fd=5))\n".into(),
        )),
    );
    let (_, v2) = plan_json(
        &h2,
        &["--mode", "coexist", "--https-port", "8443", "--json"],
    );
    assert_eq!(check(&v2, "coexist-ports")["status"], "fail");
}

#[test]
fn coexist_refuses_nagios_route_outside_stock() {
    let mut h = ready_host();
    h.file(
        "/etc/httpd/conf.d/other-nagios.conf",
        "Alias /nagios /usr/share/nagios/html\n",
    );
    let (code, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8443", "--json"]);
    assert_eq!(code, 2, "{v:#}");
    let c = check(&v, "coexist-apache");
    assert_eq!(c["status"], "fail");
    assert!(c["detail"]
        .to_string()
        .contains("nagios_route_outside_stock"));
}

#[test]
fn coexist_refuses_untrusted_or_unknown_custom_config() {
    let mut h = ready_host();
    h.file("/etc/httpd/conf.d/app2.conf", "Frobnicate all\n");
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8431", "--json"]);
    assert_eq!(check(&v, "coexist-apache")["status"], "fail");
    assert!(check(&v, "coexist-apache")["detail"]
        .to_string()
        .contains("apache_directive_unsupported"));

    let mut h2 = ready_host();
    h2.untrusted_path("/etc/httpd/conf.d/app.conf");
    let (_, v2) = plan_json(
        &h2,
        &["--mode", "coexist", "--https-port", "8432", "--json"],
    );
    assert_eq!(check(&v2, "coexist-apache")["status"], "unknown");
}

#[test]
fn coexist_refuses_htaccess_override_and_unknown_listen() {
    let mut h = ready_host();
    h.file(
        "/etc/httpd/conf.d/app.conf",
        "<VirtualHost *:80>\n  DocumentRoot \"/var/www/app\"\n  <Directory \"/var/www/app\">\n    AllowOverride All\n  </Directory>\n</VirtualHost>\n",
    );
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8440", "--json"]);
    assert!(check(&v, "coexist-apache")["detail"]
        .to_string()
        .contains("htaccess_override_unsupported"));

    let mut h2 = ready_host();
    h2.file(
        "/etc/httpd/conf/httpd.conf",
        &format!("{COEXIST_HTTPD_CONF}Listen 8080\n"),
    );
    let (_, v2) = plan_json(
        &h2,
        &["--mode", "coexist", "--https-port", "8441", "--json"],
    );
    assert!(check(&v2, "coexist-apache")["detail"]
        .to_string()
        .contains("apache_listen_port_unsupported"));
}

#[test]
fn coexist_refuses_unverified_rpm_or_missing_reload() {
    let mut h = ready_host();
    h.cmd(
        Cmd::RpmEl9Package,
        Err(nagiwrap::host::Unavail::CommandNotFound),
    );
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8442", "--json"]);
    assert_eq!(check(&v, "coexist-apache")["status"], "unknown");
    assert!(check(&v, "coexist-apache")["detail"]
        .to_string()
        .contains("nagios_package_authentication_failed"));

    let mut h2 = ready_host();
    h2.cmd(
        Cmd::HttpdCoexistState,
        Ok((
            Some(0),
            "Id=httpd.service\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=1234\nCanReload=no\n".into(),
        )),
    );
    let (_, v2) = plan_json(
        &h2,
        &["--mode", "coexist", "--https-port", "8443", "--json"],
    );
    assert_eq!(check(&v2, "coexist-reload")["status"], "fail");
}

#[test]
fn coexist_refuses_placeholder_or_altered_nagios_conf() {
    let mut h = ready_host();
    h.file(
        "/etc/httpd/conf.d/nagios.conf",
        deploy::NAGIOS_APACHE_PLACEHOLDER,
    );
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8434", "--json"]);
    assert!(check(&v, "coexist-apache")["detail"]
        .to_string()
        .contains("nagios_conf_placeholder_present"));
    let mut h2 = ready_host();
    h2.file(
        "/etc/httpd/conf.d/nagios.conf",
        &format!("{EL9_NAGIOS_CONF}\n# custom\n"),
    );
    let (_, v2) = plan_json(
        &h2,
        &["--mode", "coexist", "--https-port", "8435", "--json"],
    );
    assert!(check(&v2, "coexist-apache")["detail"]
        .to_string()
        .contains("nagios_conf_content_not_stock"));
}

#[test]
fn coexist_scan_reports_other_apps_without_changing_dedicated_result() {
    let h = ready_host();
    let o = run(&h, &["scan", "--db-dir", DB_DIR, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(v["apache"]["dedicated_host"], "no");
    assert_eq!(v["apache"]["coexistence"]["status"], "ready");
    let o2 = run(
        &h,
        &["scan", "--db-dir", DB_DIR, "--json", "--mode", "coexist"],
    );
    assert_eq!(o2.code, 64);
}

#[test]
fn coexist_generated_units_and_web_conf_keep_dedicated_bytes_compatible() {
    let spec = deploy::CoexistSpec {
        https_port: 8443,
        http_port: None,
    };
    let co = deploy::web_socket_text(deploy::Mode::Coexist, Some(spec)).unwrap();
    assert!(co.contains("ListenStream=8443"));
    assert!(!co.contains("ListenStream=443"));
    assert!(!co.contains("ListenStream=80"));
    let coh = deploy::web_socket_text(
        deploy::Mode::Coexist,
        Some(deploy::CoexistSpec {
            https_port: 8443,
            http_port: Some(8080),
        }),
    )
    .unwrap();
    assert!(coh.contains("ListenStream=8443") && coh.contains("ListenStream=8080"));
    let ded = deploy::web_socket_text(deploy::Mode::Dedicated, None).unwrap();
    assert!(ded.contains("ListenStream=443") && ded.contains("ListenStream=80"));

    let names = vec!["nagios.example.test".to_string()];
    let wd = deploy::web_conf(
        &names,
        100,
        101,
        102,
        "/etc/nagios/passwd",
        deploy::Variant::El9Plus,
    );
    let wc = deploy::web_conf_for(
        deploy::Mode::Coexist,
        Some(spec),
        &names,
        100,
        101,
        102,
        "/etc/nagios/passwd",
        deploy::Variant::El9Plus,
    );
    assert!(wd.contains("https_port = 443\nhttp_port = 80\nhttp_redirect = true"));
    assert!(wc.contains("https_port = 8443\nhttp_port = 80\nhttp_redirect = false"));
    assert!(!wc.contains("ListenStream"));
    assert_eq!(wd.matches("tls_source = self-signed").count(), 1);
    assert_eq!(wc.matches("tls_source = self-signed").count(), 1);
}

#[test]
fn coexist_vulnerability_axes_keep_nagios_and_whole_server_apache_php_apart() {
    let db = snapshot::embedded(nagiwrap::parse::parse_utc("2026-12-21T00:00:00Z").unwrap());
    let snap = db.snapshot.as_ref().expect("embedded snapshot");
    let facets: &[(&'static str, &'static str)] = &[
        ("mode", "coexist"),
        ("apache", "coexist"),
        ("legacy_nagios", "disabled"),
        ("server_apache", "running"),
        ("publication", "listening"),
        ("sign_in", "available"),
        ("cgi", "available"),
        ("commands", "available"),
    ];
    let p = ProtectionState::from_current("protected", facets);
    let nagios = evaluate_mitigation(Some(snap), "CVE-2018-18245", "affected", &p);
    assert_eq!(nagios.state, MitigationState::Mitigated, "{nagios:?}");
    let apache = evaluate_mitigation(Some(snap), "CVE-2024-38475", "affected", &p);
    assert_eq!(apache.state, MitigationState::NotMitigated, "{apache:?}");
    assert_eq!(apache.reason, "mapped_paths_unmitigated");
    assert!(apache
        .rules
        .iter()
        .any(|r| r.reason == "apache_remains_public_for_other_apps"));
    let php = evaluate_mitigation(Some(snap), "CVE-2026-109618", "affected", &p);
    assert_eq!(php.state, MitigationState::NotMitigated);
    assert!(php
        .rules
        .iter()
        .any(|r| r.reason == "php_remains_public_for_other_apps"));

    let exposed_facets: &[(&'static str, &'static str)] = &[
        ("mode", "coexist"),
        ("apache", "coexist"),
        ("legacy_nagios", "exposed"),
        ("server_apache", "running"),
        ("publication", "listening"),
        ("sign_in", "available"),
        ("cgi", "available"),
        ("commands", "available"),
    ];
    let pe = ProtectionState::from_current("apache_legacy_route_exposed", exposed_facets);
    let nagios_exposed = evaluate_mitigation(Some(snap), "CVE-2018-18245", "affected", &pe);
    assert_eq!(nagios_exposed.state, MitigationState::NotMitigated);
}

#[test]
fn coexist_refuses_htaccess_file_conditionals_and_nagios_targets() {
    // .htaccess anywhere under a DocumentRoot
    let mut h = ready_host();
    h.file("/var/www/app/.htaccess", "Options +Indexes\n");
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8446", "--json"]);
    let c = check(&v, "coexist-apache");
    assert_eq!(c["status"], "fail");
    assert!(
        c["detail"].to_string().contains("htaccess_present"),
        "{}",
        c
    );

    // conditional section in a non-stock configuration is not interpreted
    let mut h = ready_host();
    h.file(
        "/etc/httpd/conf.d/app-cond.conf",
        "<IfModule mod_rewrite.c>\n  RewriteEngine On\n</IfModule>\n",
    );
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8447", "--json"]);
    let c = check(&v, "coexist-apache");
    assert_eq!(c["status"], "fail");
    assert!(
        c["detail"]
            .to_string()
            .contains("apache_conditional_unsupported"),
        "{}",
        c
    );

    // macro definition in a non-stock configuration
    let mut h = ready_host();
    h.file("/etc/httpd/conf.d/app-macro.conf", "Define FOO bar\n");
    let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8448", "--json"]);
    assert!(check(&v, "coexist-apache")["detail"]
        .to_string()
        .contains("apache_macro_unsupported"));

    // another publication path to the Nagios HTML or CGI tree
    for (name, text) in [
        (
            "proxy",
            "ProxyPass /nagios-proxy http://127.0.0.1/nagios/\n",
        ),
        (
            "rewrite",
            "RewriteEngine On\nRewriteRule ^nagiosx /usr/share/nagios/html [L]\n",
        ),
        (
            "documentroot",
            "<VirtualHost *:80>\n  DocumentRoot \"/usr/share/nagios/html\"\n</VirtualHost>\n",
        ),
    ] {
        let mut h = ready_host();
        h.file(&format!("/etc/httpd/conf.d/app-{name}.conf"), text);
        let (_, v) = plan_json(&h, &["--mode", "coexist", "--https-port", "8449", "--json"]);
        let c = check(&v, "coexist-apache");
        assert_eq!(c["status"], "fail", "{name}");
        assert!(
            c["detail"]
                .to_string()
                .contains("nagios_route_outside_stock"),
            "{name}: {}",
            c
        );
    }
}

#[test]
fn coexist_cli_option_validation() {
    let h = ready_host();
    for args in [
        vec!["plan", "--https-port", "8443"],
        vec!["plan", "--mode", "bogus", "--https-port", "8443"],
        vec!["plan", "--mode", "dedicated", "--https-port", "8443"],
        vec!["plan", "--mode", "coexist", "--http-redirect-port", "8080"],
        vec!["scan", "--mode", "coexist"],
        vec!["status", "--mode", "coexist"],
        vec!["plan", "--mode", "coexist", "--https-port", "0"],
        vec!["plan", "--mode", "coexist", "--https-port", "08443"],
    ] {
        let o = run(&h, &args);
        assert_eq!(o.code, 64, "{args:?}: {}", o.stderr);
    }
    // 80/443 are not accepted coexistence HTTPS/HTTP ports
    for args in [
        vec!["plan", "--mode", "coexist", "--https-port", "443", "--json"],
        vec!["plan", "--mode", "coexist", "--https-port", "80", "--json"],
        vec![
            "plan",
            "--mode",
            "coexist",
            "--https-port",
            "8443",
            "--http-redirect-port",
            "80",
            "--json",
        ],
        vec![
            "plan",
            "--mode",
            "coexist",
            "--https-port",
            "8443",
            "--http-redirect-port",
            "8443",
            "--json",
        ],
    ] {
        let o = run(&h, &args);
        assert_eq!(o.code, 2, "{args:?}: {}", o.stdout);
        let v: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(check(&v, "coexist-ports")["status"], "fail", "{args:?}");
    }
}

#[test]
fn coexist_unknown_surface_stays_unverified() {
    let db = snapshot::embedded(nagiwrap::parse::parse_utc("2026-12-21T00:00:00Z").unwrap());
    let mut snap = db.snapshot.clone().expect("embedded snapshot");
    snap.vulnerabilities.insert(
        "CVE-T-UNKNOWN-SURFACE".into(),
        snapshot::SnapshotVuln {
            cve: "CVE-T-UNKNOWN-SURFACE".into(),
            kev: false,
            urgency: "test".into(),
            summary: "synthetic".into(),
            impact: "synthetic".into(),
            affected_condition: "test".into(),
            fixed_condition: "test".into(),
            countermeasures: vec![snapshot::CountermeasureRule {
                surface: "future_unknown_surface".into(),
                condition: snapshot::Condition::NagiwrapProtected,
                base: MitigationState::Mitigated,
                description: "synthetic".into(),
                residual: String::new(),
                verified_scope: String::new(),
            }],
            references: Vec::new(),
            sources: Vec::new(),
            coverage_note: String::new(),
        },
    );
    let facets: &[(&'static str, &'static str)] = &[
        ("mode", "coexist"),
        ("apache", "coexist"),
        ("legacy_nagios", "disabled"),
        ("server_apache", "running"),
        ("publication", "listening"),
        ("sign_in", "available"),
        ("cgi", "available"),
        ("commands", "available"),
    ];
    let p = ProtectionState::from_current("protected", facets);
    let a = evaluate_mitigation(Some(&snap), "CVE-T-UNKNOWN-SURFACE", "affected", &p);
    assert_eq!(a.state, MitigationState::Unverified);
    assert!(a
        .rules
        .iter()
        .any(|r| r.reason == "unknown_surface_in_coexist"));
}
