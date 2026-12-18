//! Phase 4-3 (P43-B01): an apply over an existing EL7 store refuses, before
//! anything is changed, when the store holds the verified copies of another
//! package than the one installed now (an RPM update of Nagios since the
//! introduction). Found on CentOS 7: rollback, `yum update nagios`, apply
//! stopped part-way at the copy step (evidence/phase4-3, c7 U17).
mod common;

use common::FixtureHost;
use nagiwrap::deploy::EL7_STORE;
use nagiwrap::el7::{self, CGI_SRC_DIR};
use nagiwrap::host::{Cmd, Unavail};
use sha2::Digest as _;

const SIG: &str = "RSA/SHA256, Sun Mar 10 12:00:00 2024, Key ID 6a2faea2352c64e5";
const OKV: &str = "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK";

/// The verifier's output for nagios `version` (13 CGIs with digest `d`).
fn pkg(version: &str, d: char) -> String {
    let mut files = String::new();
    for c in nagiwrap::cgi::ALLOWED {
        files.push_str(&format!(
            "F\t{}\t100775\troot\troot\t0\t{CGI_SRC_DIR}/{}\n",
            d.to_string().repeat(64),
            c.name
        ));
    }
    format!("C\t1\n{OKV}\nS\t{SIG}\nN\tnagios\t(none)\t{version}\t1.el7\tx86_64\t8\n{files}E\nZ\n")
}

fn hex(b: &[u8]) -> String {
    sha2::Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// A store record as write_store begins it, for the plan of `pkg_out`.
fn record_for(pkg_out: &str) -> String {
    let p = el7::parse_package(&nagiwrap::host::CmdOut {
        code: Some(1),
        stdout: pkg_out.into(),
    })
    .unwrap();
    let plan = el7::plan_copies(&p).unwrap();
    format!(
        "nagiwrap-el7-record 2\nself 64768:1234\nkind store\npackage {}\nplan {}\n",
        p.nevra,
        hex(plan.record.as_bytes())
    )
}

fn host(installed: &str) -> FixtureHost {
    let mut h = FixtureHost::empty();
    h.cmd(Cmd::RpmEl7Package, Ok((Some(1), installed.to_string())));
    h
}

#[test]
fn no_store_is_a_fresh_introduction_and_runs_no_verifier() {
    let h = host(&pkg("4.4.14", 'a'));
    assert_eq!(el7::check_store_current(&h), Ok(()));
    assert!(!h.ran.borrow().contains(&Cmd::RpmEl7Package));
}

#[test]
fn the_copies_of_the_installed_package_are_current() {
    let now = pkg("4.4.14", 'a');
    let mut h = host(&now);
    h.file(
        &format!("{EL7_STORE}/record"),
        &format!("{}done\n", record_for(&now)),
    );
    assert_eq!(el7::check_store_current(&h), Ok(()));
    assert_eq!(el7::store_currency(&h), Ok(el7::Currency::Current));
}

/// Phase 4-3-R1 (P43-A01): copies of the installed package that an
/// interrupted run left without their completion mark are not current: a
/// refresh makes them again (never reported as current).
#[test]
fn incomplete_copies_of_the_installed_package_are_not_current() {
    let now = pkg("4.4.14", 'a');
    let mut h = host(&now);
    h.file(&format!("{EL7_STORE}/record"), &record_for(&now));
    assert!(matches!(
        el7::store_currency(&h),
        Ok(el7::Currency::Stale { .. })
    ));
    assert!(el7::check_store_current(&h).is_err());
    // no record at all: empty
    let h = host(&now);
    assert_eq!(el7::store_currency(&h), Ok(el7::Currency::Empty));
}

#[test]
fn copies_of_an_older_package_refuse_with_the_way_to_reintroduce() {
    let mut h = host(&pkg("4.4.14", 'a'));
    h.file(
        &format!("{EL7_STORE}/record"),
        &record_for(&pkg("4.4.3", 'b')),
    );
    let e = el7::check_store_current(&h).unwrap_err();
    assert!(e.contains("nagios-0:4.4.3-1.el7.x86_64"), "{e}");
    assert!(e.contains("nagios-0:4.4.14-1.el7.x86_64"), "{e}");
    assert!(e.contains("nagiwrap uninstall"), "{e}");
    assert!(e.contains("Apache publishes Nagios again"), "{e}");
}

#[test]
fn same_version_with_other_digests_is_not_current() {
    // the plan, not the name, decides (a rebuilt package of the same NEVRA)
    let mut h = host(&pkg("4.4.14", 'a'));
    h.file(
        &format!("{EL7_STORE}/record"),
        &record_for(&pkg("4.4.14", 'c')),
    );
    assert!(el7::check_store_current(&h).is_err());
}

#[test]
fn an_unreadable_or_foreign_record_or_an_unverifiable_package_refuses() {
    let now = pkg("4.4.14", 'a');
    let rec = format!("{EL7_STORE}/record");
    // damaged record
    let mut h = host(&now);
    h.file(&rec, "not a record\n");
    assert!(el7::check_store_current(&h).is_err());
    // the view root's record where the store's should be
    let mut h = host(&now);
    h.file(&rec, "nagiwrap-el7-record 2\nself 1:2\nkind root\n");
    assert!(el7::check_store_current(&h).is_err());
    // the record cannot be read
    let mut h = host(&now);
    h.set(&rec, common::Node::Denied);
    assert!(el7::check_store_current(&h).is_err());
    // the installed package cannot be verified (rpm-python missing)
    let mut h = FixtureHost::empty();
    h.cmd(Cmd::RpmEl7Package, Err(Unavail::CommandNotFound));
    h.file(&rec, &record_for(&now));
    assert!(el7::check_store_current(&h).is_err());
}
