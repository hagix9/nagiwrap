//! Phase 4-1-R1: plan/status/guide consistency, port 80/443 ownership,
//! rcgen TLS generation and FIFO trust on synthetic fixture hosts.
//! Fixture hosts and synthetic data only; nothing touches a real host.

mod common;
use common::*;
use nagiwrap::dbsig::TrustAnchors;
use nagiwrap::host::Cmd;

fn plan_json(h: &FixtureHost) -> serde_json::Value {
    let o = run_with(h, &TrustAnchors::embedded(), &["plan", "--json"]);
    serde_json::from_str(&o.stdout).unwrap_or_else(|e| panic!("plan JSON: {e}\n{}", o.stdout))
}

fn check<'a>(v: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("check {id} missing"))
}

fn ss(h: &mut FixtureHost, body: &str) {
    h.cmd(
        Cmd::SsListen,
        Ok((
            Some(0),
            format!("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n{body}"),
        )),
    );
}

#[test]
fn ports_80_and_443_are_judged_separately() {
    // only Apache on 80, nothing on 443: both pass, TLS is rcgen-based,
    // and the group-writable FIFO is unknown rather than a pass.
    let mut h = FixtureHost::rocky9();
    let v = plan_json(&h);
    assert_eq!(check(&v, "port-80-conflict")["status"], "pass");
    assert_eq!(check(&v, "port-443-conflict")["status"], "pass");
    assert_eq!(check(&v, "tls")["status"], "pass");
    assert!(check(&v, "tls")["detail"]
        .as_str()
        .unwrap()
        .contains("rcgen"));
    assert_eq!(check(&v, "fifo-trust")["status"], "unknown");
    // Phase 4-2: not installed, the publication path is not claimed as
    // verified (plan is read-only and network-free): apply checks it over
    // loopback before recording completion; the FIFO keeps the decision
    // from "ready"
    assert_eq!(check(&v, "publication-reconcile")["status"], "info");
    assert!(check(&v, "publication-reconcile")["detail"]
        .as_str()
        .unwrap()
        .contains("loopback"));
    assert_ne!(v["decision"], "ready");
    let _ = &mut h;
}

#[test]
fn port_owner_mixed_and_invisible_are_not_passes() {
    // IPv4 Apache + IPv6 nginx on 443: mixed ownership is a conflict.
    let mut h = FixtureHost::rocky9();
    ss(
        &mut h,
        "LISTEN 0 511 0.0.0.0:443 0.0.0.0:* users:((\"httpd\",pid=1,fd=4))\nLISTEN 0 511 [::]:443 [::]:* users:((\"nginx\",pid=2,fd=5))\nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1,fd=6))\n",
    );
    let v = plan_json(&h);
    assert_eq!(check(&v, "port-443-conflict")["status"], "fail");
    assert_eq!(check(&v, "port-80-conflict")["status"], "pass");

    // listener whose owner cannot be confirmed (no process column):
    // unknown, never a pass.
    let mut h = FixtureHost::rocky9();
    ss(
        &mut h,
        "LISTEN 0 511 *:443 *:* \nLISTEN 0 511 *:80 *:* users:((\"httpd\",pid=1,fd=6))\n",
    );
    let v = plan_json(&h);
    assert_eq!(check(&v, "port-443-conflict")["status"], "unknown");
    assert_eq!(check(&v, "current-exposure")["status"], "unknown");
}

#[test]
fn orphaned_assets_are_not_not_installed() {
    // formal unit file remains but no ledger exists: plan, status and
    // guide must agree it is not simply "not installed".
    let mut h = FixtureHost::rocky9();
    h.file("/etc/systemd/system/nagiwrap-web.service", "[Unit]\n");
    let v = plan_json(&h);
    assert_eq!(v["install_state"], "orphaned_assets");
    assert_eq!(check(&v, "existing-installation")["status"], "fail");

    let o = run_with(&h, &TrustAnchors::embedded(), &["status", "--json"]);
    assert_eq!(o.code, 2, "{}", o.stdout);
    let s: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(s["install_state"], "orphaned_assets");
    assert_eq!(s["lock_state"], "none");

    let g = run_with(&h, &TrustAnchors::embedded(), &["guide"]);
    assert_eq!(g.code, 0);
    assert!(g.stdout.contains("台帳がないのに"), "{}", g.stdout);
    // no recovery command is suggested anywhere
    assert!(!g.stdout.contains("rollback"));
}

#[test]
fn clean_fixture_status_is_not_installed() {
    let h = FixtureHost::rocky9();
    let o = run_with(&h, &TrustAnchors::embedded(), &["status", "--json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let s: serde_json::Value = serde_json::from_str(&o.stdout).unwrap();
    assert_eq!(s["install_state"], "not_installed");
    assert_eq!(s["reconcile"], "unknown");
    assert_eq!(s["drift"], false);
}

/// Phase 4-3-R1: the `cgi-files` check, required by apply on every OS, is
/// always present: EL8 to EL10 judge the RPM CGI directory and CGIs (run in
/// place by the view), EL7 passes (it runs verified copies). A missing check
/// would refuse every apply ("could not be checked": CentOS 7 run 8).
#[test]
fn the_rpm_cgi_check_is_present_on_every_os() {
    let h = FixtureHost::rocky9();
    let v = plan_json(&h);
    assert_eq!(check(&v, "cgi-files")["status"], "pass", "{v}");

    let mut h = FixtureHost::rocky9();
    h.dir("/usr/lib64/nagios/cgi-bin", 0o775, 0, 0);
    let v = plan_json(&h);
    assert_eq!(check(&v, "cgi-files")["status"], "fail", "{v}");
    assert_ne!(v["decision"], "ready", "{v}");

    let mut h = FixtureHost::rocky9();
    h.file(
        "/etc/os-release",
        "NAME=\"CentOS Linux\"\nVERSION_ID=\"7\"\nID=\"centos\"\nPRETTY_NAME=\"CentOS Linux 7 (Core)\"\n",
    );
    h.dir("/usr/lib64/nagios/cgi-bin", 0o775, 0, 0);
    let v = plan_json(&h);
    assert_eq!(check(&v, "cgi-files")["status"], "pass", "{v}");
}
