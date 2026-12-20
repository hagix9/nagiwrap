//! NAGIWRAP-SSI-PERMISSION-WARNING regression tests: the isolated view must
//! not make Nagios's SSI stat call fail with EACCES (Nagios prints a
//! permissions error(13) warning on EACCES and prints nothing on ENOENT),
//! while the host's SSI files stay invisible and executable from the CGI.
//!
//! EL8 to EL10: the view unit stops treating SSI as an inaccessible path;
//! `__view-ns-init` mounts an empty read-only tmpfs at the SSI directory in
//! its own mount namespace (the mount and its checks are exercised on the
//! real OS; the pure checks are unit-tested in `viewns`).
//!
//! EL7: the view runs verified copies of the package's HTML files; SSI is
//! excluded when the copies are planned and the root mounts the copy tree,
//! never the host `/usr/share/nagios/html` (see `el7::plan_copies`'s unit
//! test for the exclusion itself).

use nagiwrap::deploy::{self, Variant};

#[test]
fn el8_and_el9_view_units_do_not_hide_ssi_as_inaccessible() {
    for (name, v) in [("EL8", Variant::El8), ("EL9/EL10", Variant::El9Plus)] {
        let u = deploy::unit_text("nagiwrap-view@.service", v).unwrap();
        let lines: Vec<&str> = u.lines().filter(|l| !l.starts_with('#')).collect();
        assert!(
            lines.contains(&"ReadOnlyPaths=/usr/share/nagios/html"),
            "{name}: HTML tree must stay visible"
        );
        for l in lines
            .iter()
            .filter_map(|l| l.strip_prefix("InaccessiblePaths="))
        {
            assert!(
                !l.contains("/usr/share/nagios/html/ssi"),
                "{name}: SSI must not be an inaccessible path (Nagios prints EACCES): {l}"
            );
            for still_hidden in [
                "-/usr/bin",
                "-/usr/sbin",
                "-/etc/nagios/private",
                "-/etc/nagios/passwd",
                "-/var/spool/nagios/cmd",
                "-/var/lib/nagiwrap/view-cgi/cmd.cgi",
                "-/home",
                "-/root",
            ] {
                assert!(
                    l.split_whitespace().any(|p| p == still_hidden),
                    "{name}: {still_hidden} must remain hidden: {l}"
                );
            }
        }
        // The SSI replacement is made by the product's start (with its
        // fail-closed checks), not by a systemd tmpfs mount that would
        // create a missing mount point through the read-only HTML bind.
        assert!(
            !lines.iter().any(|l| {
                l.starts_with("TemporaryFileSystem=") && l.contains("/usr/share/nagios/html")
            }),
            "{name}: the product must own the SSI mount"
        );
        assert!(
            lines.contains(&"ExecStart=/usr/local/libexec/nagiwrap/nagiwrap __view-ns --config /etc/nagiwrap/web.conf"),
            "{name}: the view must start through __view-ns (the SSI mount is in its namespace)"
        );
        assert!(lines.contains(&"SystemCallFilter=mount"), "{name}");
    }
}

#[test]
fn el7_view_uses_verified_html_copies_and_never_the_host_ssi() {
    let m = deploy::unit_text(
        "var-lib-nagiwrap-rootfs-usr-share-nagios-html.mount",
        Variant::El7,
    )
    .expect("EL7 HTML mount unit");
    assert!(m.contains("What=/var/lib/nagiwrap/el7/html"), "{m}");
    assert!(
        m.contains("Where=/var/lib/nagiwrap/rootfs/usr/share/nagios/html"),
        "{m}"
    );
    assert!(!m.contains("What=/usr/share/nagios/html"), "{m}");
    let view = deploy::unit_text("nagiwrap-view@.service", Variant::El7).unwrap();
    assert!(
        view.contains("RootDirectory=/var/lib/nagiwrap/rootfs"),
        "{view}"
    );
    assert!(view.contains("__view --config"), "{view}");
    assert!(!view.contains("__view-ns"), "{view}");
    // The root skeleton has no SSI directory; the verified copies never
    // include one (the copy plan's own unit test asserts the exclusion).
    assert!(!deploy::EL7_ROOT_DIRS.iter().any(|d| d.contains("ssi")));
    let html = deploy::EL7_ROOT_DIRS
        .iter()
        .find(|d| **d == "usr/share/nagios/html")
        .unwrap();
    assert_eq!(*html, "usr/share/nagios/html");
}
