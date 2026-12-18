//! P1a-B03 (safe creation of the export file) and P1a-NB08 (reads that do
//! not follow untrusted symlinks in any path component), on the real
//! filesystem of the build machine. These run on macOS in Phase 1a-R1; the
//! Linux-specific behaviour (EL7 kernel, /proc) is recorded as unverified
//! in docs/phase1a/02-remediation-r1.md.

use nagiwrap::host::{Host, Kind, RealHost, Unavail};
use nagiwrap::safefs::{
    create_new, create_new_with, create_new_with_cleanup, read_trusted_config,
    read_trusted_config_opts, Cleanup, CreateError, Stage,
};
use std::io::Write;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

fn dir(tag: &str) -> String {
    let d = format!(
        "{}/nagiwrap-safefs/{}-{}",
        env!("CARGO_TARGET_TMPDIR"),
        tag,
        std::process::id()
    );
    if Path::new(&d).exists() {
        let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
        std::fs::remove_dir_all(&d).unwrap();
    }
    std::fs::create_dir_all(&d).unwrap();
    // Both levels with an explicit mode, whatever the umask (P1B-T01).
    let parent = Path::new(&d).parent().unwrap();
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

/// Create a directory with mode 0700 whatever the umask (P1B-T01).
fn mkdir(p: impl AsRef<Path>) {
    std::fs::create_dir(p.as_ref()).unwrap();
    std::fs::set_permissions(p.as_ref(), std::fs::Permissions::from_mode(0o700)).unwrap();
}

fn mkfifo(p: &str) {
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(p)
        .status()
        .unwrap()
        .success());
}

// ------------------------------------------------------------ creation

#[test]
fn creates_a_new_private_regular_file() {
    let d = dir("new");
    let p = format!("{}/out.json", d);
    create_new(&p, b"{}\n").unwrap();
    let m = std::fs::symlink_metadata(&p).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o077, 0, "no group/other permission bits");
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "{}\n");
}

#[test]
fn existing_file_is_refused_and_left_intact() {
    let d = dir("exists");
    let p = format!("{}/out.json", d);
    std::fs::write(&p, "ORIGINAL").unwrap();
    assert_eq!(create_new(&p, b"{}"), Err(CreateError::Exists));
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "ORIGINAL");
}

#[test]
fn final_symlink_and_dangling_symlink_are_refused() {
    let d = dir("final");
    let victim = format!("{}/victim", d);
    std::fs::write(&victim, "VICTIM").unwrap();
    let l = format!("{}/link.json", d);
    symlink(&victim, &l).unwrap();
    assert_eq!(create_new(&l, b"{}"), Err(CreateError::Exists));
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), "VICTIM");
    let dangling = format!("{}/dangling.json", d);
    symlink(format!("{}/nowhere", d), &dangling).unwrap();
    assert_eq!(create_new(&dangling, b"{}"), Err(CreateError::Exists));
    assert!(!Path::new(&format!("{}/nowhere", d)).exists());
}

#[test]
fn parent_and_multi_level_symlinks_are_refused() {
    let d = dir("parent");
    let real = format!("{}/real", d);
    mkdir(&real);
    symlink(&real, format!("{}/l1", d)).unwrap();
    symlink(format!("{}/l1", d), format!("{}/l2", d)).unwrap();
    for p in [
        format!("{}/l1/out.json", d),
        format!("{}/l2/out.json", d),
        format!("{}/l2/../real/out.json", d),
    ] {
        match create_new(&p, b"{}") {
            Err(CreateError::Path(r)) => assert!(r.contains("symlink"), "{}: {}", p, r),
            other => panic!("{}: {:?}", p, other),
        }
    }
    assert!(
        std::fs::read_dir(&real).unwrap().next().is_none(),
        "nothing written"
    );
    // a symlink deeper in the path (not the first component) as well
    mkdir(format!("{}/a", d));
    symlink(&real, format!("{}/a/b", d)).unwrap();
    assert!(matches!(
        create_new(&format!("{}/a/b/out.json", d), b"{}"),
        Err(CreateError::Path(_))
    ));
}

#[test]
fn special_files_are_never_written() {
    let d = dir("special");
    let fifo = format!("{}/fifo", d);
    mkfifo(&fifo);
    assert_eq!(create_new(&fifo, b"{}"), Err(CreateError::Exists));
    let sock = format!("{}/sock", d);
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    assert_eq!(create_new(&sock, b"{}"), Err(CreateError::Exists));
    // a device (only refused, never opened)
    assert_eq!(create_new("/dev/null", b"{}"), Err(CreateError::Exists));
    // a directory
    assert_eq!(create_new(&d, b"{}"), Err(CreateError::Exists));
}

#[test]
fn permission_denied_and_missing_directory() {
    let d = dir("perm");
    let ro = format!("{}/ro", d);
    mkdir(&ro);
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = create_new(&format!("{}/out.json", ro), b"{}");
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).unwrap();
    if nagiwrap_is_root() {
        return; // root bypasses mode bits; nothing to assert
    }
    assert!(matches!(r, Err(CreateError::Create(_))), "{:?}", r);
    assert!(matches!(
        create_new(&format!("{}/missing/out.json", d), b"{}"),
        Err(CreateError::Path(_))
    ));
}

fn nagiwrap_is_root() -> bool {
    let o = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).trim() == "0"
}

#[test]
fn world_writable_directory_without_sticky_bit_is_refused() {
    let d = dir("ww");
    let ww = format!("{}/ww", d);
    mkdir(&ww);
    std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        create_new(&format!("{}/out.json", ww), b"{}"),
        Err(CreateError::Path(_))
    ));
    // with the sticky bit (like /tmp) it is allowed: O_EXCL protects the name
    std::fs::set_permissions(&ww, std::fs::Permissions::from_mode(0o1777)).unwrap();
    create_new(&format!("{}/out.json", ww), b"{}").unwrap();
}

#[test]
fn write_failure_removes_only_our_own_file() {
    let d = dir("wfail");
    let p = format!("{}/out.json", d);
    let r = create_new_with(&p, b"{}", |f, _| {
        f.write_all(b"{\"partial\":")?;
        Err(std::io::Error::other("injected"))
    });
    assert!(
        matches!(
            r,
            Err(CreateError::Write {
                left_behind: false,
                ..
            })
        ),
        "{:?}",
        r
    );
    assert!(
        std::fs::symlink_metadata(&p).is_err(),
        "partial file removed"
    );
}

#[test]
fn write_failure_never_deletes_a_swapped_in_file() {
    // During the write the name is taken over: our file is renamed away and
    // another file is put at the name. That file must survive; ours is
    // emptied through our own descriptor.
    let d = dir("swap");
    let p = format!("{}/out.json", d);
    let moved = format!("{}/moved.json", d);
    let r = create_new_with(&p, b"{}", |f, _| {
        f.write_all(b"{\"partial\":")?;
        std::fs::rename(&p, &moved).unwrap();
        std::fs::write(&p, "VICTIM").unwrap();
        Err(std::io::Error::other("injected"))
    });
    assert!(
        matches!(
            r,
            Err(CreateError::Write {
                left_behind: true,
                ..
            })
        ),
        "{:?}",
        r
    );
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "VICTIM");
    assert_eq!(std::fs::read_to_string(&moved).unwrap(), "", "ours emptied");
}

#[test]
fn parent_swapped_for_symlink_during_write_does_not_redirect() {
    // The walk holds the real directory's descriptor: replacing that
    // directory with a symlink afterwards cannot redirect the data or the
    // cleanup into the symlink's target.
    let d = dir("pswap");
    mkdir(format!("{}/sub", d));
    mkdir(format!("{}/decoy", d));
    std::fs::write(format!("{}/decoy/out.json", d), "DECOY").unwrap();
    let p = format!("{}/sub/out.json", d);
    let r = create_new_with(&p, b"{}", |f, b| {
        std::fs::rename(format!("{}/sub", d), format!("{}/real", d)).unwrap();
        symlink(format!("{}/decoy", d), format!("{}/sub", d)).unwrap();
        f.write_all(b)?;
        Err(std::io::Error::other("injected"))
    });
    assert!(
        matches!(
            r,
            Err(CreateError::Write {
                left_behind: false,
                ..
            })
        ),
        "{:?}",
        r
    );
    assert_eq!(
        std::fs::read_to_string(format!("{}/decoy/out.json", d)).unwrap(),
        "DECOY"
    );
    assert!(std::fs::read_dir(format!("{}/real", d))
        .unwrap()
        .next()
        .is_none());
}

#[test]
fn shared_directory_leaves_an_empty_file_that_assess_rejects() {
    let d = dir("shared");
    let s = format!("{}/shared", d);
    mkdir(&s);
    std::fs::set_permissions(&s, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let p = format!("{}/out.json", s);
    let r = create_new_with(&p, b"{}", |f, _| {
        f.write_all(b"{\"schema\":")?;
        Err(std::io::Error::other("injected"))
    });
    assert!(
        matches!(
            r,
            Err(CreateError::Write {
                left_behind: true,
                ..
            })
        ),
        "{:?}",
        r
    );
    let t = std::fs::read_to_string(&p).unwrap();
    assert_eq!(t, "");
    assert!(nagiwrap::export::parse(&t).is_err());
    let msg = r.unwrap_err().to_string();
    assert!(msg.contains("remove it manually"), "{}", msg);
}

// ------------------------------------------------------------ reading (NB08)

#[test]
fn reads_refuse_untrusted_symlinks_in_any_component() {
    let d = dir("read");
    mkdir(format!("{}/real", d));
    std::fs::write(format!("{}/real/f", d), "x").unwrap();
    symlink(format!("{}/real", d), format!("{}/l", d)).unwrap();
    let via = format!("{}/l/f", d);
    assert_eq!(RealHost.read_text(&via, 10), Err(Unavail::Symlink));
    assert_eq!(RealHost.lstat(&via), Err(Unavail::Symlink));
    assert_eq!(
        RealHost.list_dir(&format!("{}/l", d)),
        Err(Unavail::Symlink)
    );
    // the real path works; lstat of the link itself reports a symlink
    assert_eq!(
        RealHost.read_text(&format!("{}/real/f", d), 10).unwrap(),
        "x"
    );
    assert_eq!(
        RealHost.lstat(&format!("{}/l", d)).unwrap().kind,
        Kind::Symlink
    );
    assert_eq!(
        RealHost.list_dir(&format!("{}/real", d)).unwrap(),
        vec!["f"]
    );
}

#[test]
fn reads_follow_root_owned_system_symlinks() {
    // An OS-standard symlink created by root in a root-owned directory
    // (macOS: /etc -> private/etc, /tmp -> private/tmp; EL: /etc/os-release,
    // /var/run) must not make diagnostics impossible.
    let m = std::fs::symlink_metadata("/etc").unwrap();
    if !(m.file_type().is_symlink() && m.uid() == 0) {
        eprintln!("/etc is not a root-owned symlink here; nothing to check");
        return;
    }
    let direct = std::fs::read_to_string("/etc/hosts").unwrap();
    assert_eq!(RealHost.read_text("/etc/hosts", 1 << 20).unwrap(), direct);
    assert!(!RealHost.list_dir("/etc").unwrap().is_empty());
}

#[test]
fn reading_a_fifo_never_blocks_even_behind_a_path() {
    let d = dir("fifo");
    mkdir(format!("{}/sub", d));
    let f = format!("{}/sub/fifo", d);
    mkfifo(&f);
    assert_eq!(RealHost.read_text(&f, 100), Err(Unavail::NotRegular));
    assert_eq!(RealHost.lstat(&f).unwrap().kind, Kind::Fifo);
}

#[test]
fn v03_group_writable_output_directory_is_refused() {
    let d = dir("v03");
    let g = Path::new(&d).join("shared");
    mkdir(&g);
    std::fs::set_permissions(&g, std::fs::Permissions::from_mode(0o770)).unwrap();
    let p = g.join("out.json");
    let e = create_new(p.to_str().unwrap(), b"{}").unwrap_err();
    assert!(e.to_string().contains("group- or world-writable"), "{}", e);
    assert!(!p.exists());
    // the same directory with the sticky bit is accepted
    std::fs::set_permissions(&g, std::fs::Permissions::from_mode(0o1770)).unwrap();
    create_new(p.to_str().unwrap(), b"{}").unwrap();
    std::fs::set_permissions(&g, std::fs::Permissions::from_mode(0o700)).unwrap();
}

// ------------------------------------------- cleanup failures (R1-B01)

/// Fault injection for the cleanup after a failed write. A failing step
/// returns an error without touching the filesystem; a passing step uses
/// the real implementation.
struct Faults {
    truncate: bool,
    sync: bool,
    unlink: bool,
    calls: Vec<&'static str>,
}

impl Faults {
    fn new(truncate: bool, sync: bool, unlink: bool) -> Self {
        Faults {
            truncate,
            sync,
            unlink,
            calls: Vec::new(),
        }
    }
}

impl Cleanup for Faults {
    fn truncate(&mut self, f: &std::fs::File) -> std::io::Result<()> {
        self.calls.push("truncate");
        if self.truncate {
            f.set_len(0)
        } else {
            Err(std::io::Error::other("injected truncate failure"))
        }
    }
    fn sync(&mut self, f: &std::fs::File) -> std::io::Result<()> {
        self.calls.push("sync");
        if self.sync {
            f.sync_all()
        } else {
            Err(std::io::Error::other("injected sync failure"))
        }
    }
    fn unlink(&mut self, dir: &std::os::fd::OwnedFd, name: &str) -> std::io::Result<()> {
        self.calls.push("unlink");
        if self.unlink {
            nagiwrap::safefs::RealCleanup.unlink(dir, name)
        } else {
            Err(std::io::Error::other("injected unlink failure"))
        }
    }
}

const PARTIAL: &[u8] = b"{\"schema\":\"nagiwrap-diagnostics\",\"packages\":[";

fn failing_write(f: &mut std::fs::File, _: &[u8]) -> std::io::Result<()> {
    f.write_all(PARTIAL)?;
    Err(std::io::Error::other("injected write failure"))
}

/// (truncate ok, sync ok, unlink ok)
type Steps = (bool, bool, bool);
/// (file left behind, confirmed empty, part of the cleanup report)
type Expect = (bool, bool, &'static str);

#[test]
fn r1b01_cleanup_failures_are_reported_and_never_success() {
    // (truncate ok, sync ok, unlink ok) -> expected (left_behind, emptied, cleanup part)
    let cases: [(Steps, Expect); 6] = [
        ((true, true, true), (false, true, "")),
        ((false, true, true), (false, false, "truncate failed")),
        ((true, false, true), (false, false, "sync failed")),
        ((true, true, false), (true, true, "remove failed")),
        ((false, true, false), (true, false, "truncate failed")),
        ((true, false, false), (true, false, "sync failed")),
    ];
    for (i, ((t, s, u), (left, emptied, part))) in cases.into_iter().enumerate() {
        let d = dir(&format!("r1b01-{}", i));
        let p = format!("{}/out.json", d);
        let mut faults = Faults::new(t, s, u);
        let r = create_new_with_cleanup(&p, b"{}", failing_write, &mut faults);
        let Err(CreateError::Write {
            left_behind,
            emptied: e,
            ref cleanup,
            ..
        }) = r
        else {
            panic!("case {}: a failed write must be a write error: {:?}", i, r);
        };
        assert_eq!(left_behind, left, "case {}: {:?}", i, r);
        assert_eq!(e, emptied, "case {}: {:?}", i, r);
        assert!(cleanup.contains(part), "case {}: {:?}", i, r);
        assert_eq!(faults.calls, ["truncate", "sync", "unlink"], "case {}", i);
        let exists = std::fs::symlink_metadata(&p).is_ok();
        assert_eq!(exists, left, "case {}", i);
        let msg = r.unwrap_err().to_string();
        if left {
            assert!(msg.contains("do not use"), "case {}: {}", i, msg);
            assert!(msg.contains("remove it manually"), "case {}: {}", i, msg);
            let content = std::fs::read(&p).unwrap();
            if emptied {
                assert!(content.is_empty(), "case {}", i);
                assert!(
                    msg.contains("an empty file was left"),
                    "case {}: {}",
                    i,
                    msg
                );
            } else {
                // Never claimed empty when that is not confirmed.
                assert!(!msg.contains("empty file was left"), "case {}: {}", i, msg);
                assert!(
                    msg.contains("could not be confirmed empty"),
                    "case {}: {}",
                    i,
                    msg
                );
                assert!(msg.contains("partial data"), "case {}: {}", i, msg);
                if !t {
                    // truncate failed: the partial data really is still there
                    assert_eq!(content, PARTIAL, "case {}", i);
                }
            }
        } else {
            assert!(msg.contains("removed"), "case {}: {}", i, msg);
        }
    }
}

#[test]
fn r1b01_cleanup_never_touches_another_file() {
    // The name is taken over during the write and every cleanup step fails
    // or is refused: the other file stays intact and nothing is unlinked.
    let d = dir("r1b01-swap");
    let p = format!("{}/out.json", d);
    let moved = format!("{}/moved.json", d);
    let mut faults = Faults::new(false, false, true);
    let r = create_new_with_cleanup(
        &p,
        b"{}",
        |f, _| {
            f.write_all(PARTIAL)?;
            std::fs::rename(&p, &moved).unwrap();
            std::fs::write(&p, "VICTIM").unwrap();
            Err(std::io::Error::other("injected"))
        },
        &mut faults,
    );
    assert!(
        matches!(
            r,
            Err(CreateError::Write {
                left_behind: true,
                emptied: false,
                ..
            })
        ),
        "{:?}",
        r
    );
    assert!(!faults.calls.contains(&"unlink"), "{:?}", faults.calls);
    let msg = r.as_ref().unwrap_err().to_string();
    assert!(
        msg.contains("check that the file at the path is the one nagiwrap created"),
        "{}",
        msg
    );
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "VICTIM");
    assert_eq!(
        std::fs::read(&moved).unwrap(),
        PARTIAL,
        "truncate failed: not claimed empty"
    );
}

#[test]
fn r1b01_successful_write_runs_no_cleanup() {
    let d = dir("r1b01-ok");
    let p = format!("{}/out.json", d);
    let mut faults = Faults::new(false, false, false);
    create_new_with_cleanup(&p, b"{}", |f, b| f.write_all(b), &mut faults).unwrap();
    assert!(faults.calls.is_empty());
    assert_eq!(std::fs::read_to_string(&p).unwrap(), "{}");
}

/// Phase 4-6-R1 (P46-B01): the runtime trust rule for an authorization
/// configuration file: regular, no symlink, one link, no group/other write,
/// no ACL, bounded and unchanged across the read; test mode accepts the
/// test user's ownership, production mode requires root.
#[test]
fn p46r1_read_trusted_config_checks_the_runtime_rule() {
    let d = dir("p46r1-cfg");
    let p = format!("{d}/cgi.cfg");
    let mode =
        |p: &str, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    std::fs::write(&p, b"use_authentication=1\n").unwrap();
    mode(&p, 0o644);
    let f = read_trusted_config(&p, 1024, true).unwrap();
    assert_eq!(f.bytes, b"use_authentication=1\n");
    // group read without write is allowed; group/other write is refused
    mode(&p, 0o640);
    assert!(read_trusted_config(&p, 1024, true).is_ok());
    for m in [0o664, 0o646, 0o666, 0o606] {
        mode(&p, m);
        assert_eq!(
            read_trusted_config(&p, 1024, true),
            Err(Unavail::Untrusted),
            "{m:04o}"
        );
    }
    mode(&p, 0o644);
    assert_eq!(read_trusted_config(&p, 4, true), Err(Unavail::TooLarge));
    // final symlink, FIFO and a second hard link are refused
    let link = format!("{d}/link.cfg");
    symlink(&p, &link).unwrap();
    assert_eq!(
        read_trusted_config(&link, 1024, true),
        Err(Unavail::Symlink)
    );
    let fifo = format!("{d}/fifo.cfg");
    mkfifo(&fifo);
    assert!(matches!(
        read_trusted_config(&fifo, 1024, true),
        Err(Unavail::NotRegular)
    ));
    let hard = format!("{d}/hard.cfg");
    std::fs::hard_link(&p, &hard).unwrap();
    assert_eq!(read_trusted_config(&p, 1024, true), Err(Unavail::Untrusted));
    std::fs::remove_file(&hard).unwrap();
    // production mode (strict) refuses a file of an ordinary user
    if !nagiwrap_is_root() {
        assert_eq!(
            read_trusted_config(&p, 1024, false),
            Err(Unavail::Untrusted)
        );
    }
    // a rewrite between the fstat and the read is detected (the file
    // grows). A same-size rewrite inside one coarse clock tick can share
    // mtime and ctime on Linux; the production rule already refuses a
    // file an unprivileged user can write, so the test changes the size.
    let race = format!("{d}/race.cfg");
    std::fs::write(&race, b"01234567").unwrap();
    mode(&race, 0o644);
    let r = read_trusted_config_opts(&race, 1024, true, &mut |st| {
        if st == Stage::Opened {
            std::fs::write(&race, b"abcdefghij").unwrap();
        }
    });
    assert_eq!(r, Err(Unavail::Changed));
}

/// Phase 4-2-R3 (P42-R2-NB02): the SSSD configuration check on real
/// files. `conf.d` is opened without following a link, must be the
/// directory observed and not writable by group or others; anything that
/// cannot be confirmed is an error, never "not configured".
#[test]
fn r3_sssd_configuration_is_read_only_from_trusted_directories() {
    use nagiwrap::safefs::sssd_configured_at;
    let mode =
        |p: &str, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let d = dir("r3-sssd");
    let s = format!("{d}/sssd");
    // absent: not configured
    assert_eq!(sssd_configured_at(&s, false), Ok(false));
    std::fs::create_dir(&s).unwrap();
    mode(&s, 0o700);
    assert_eq!(sssd_configured_at(&s, false), Ok(false));
    // the standard layouts: conf.d 0711 (EL8 to EL10), empty or not
    let c = format!("{s}/conf.d");
    std::fs::create_dir(&c).unwrap();
    mode(&c, 0o711);
    assert_eq!(sssd_configured_at(&s, false), Ok(false));
    std::fs::write(format!("{c}/10-site.conf"), b"x").unwrap();
    assert_eq!(sssd_configured_at(&s, false), Ok(true));
    std::fs::remove_file(format!("{c}/10-site.conf")).unwrap();
    std::fs::write(format!("{s}/sssd.conf"), b"x").unwrap();
    assert_eq!(sssd_configured_at(&s, false), Ok(true));
    std::fs::remove_file(format!("{s}/sssd.conf")).unwrap();
    // conf.d writable by group or others: cannot be confirmed
    for m in [0o731, 0o713, 0o777] {
        mode(&c, m);
        assert_eq!(
            sssd_configured_at(&s, false),
            Err(Unavail::Untrusted),
            "{m:o}"
        );
    }
    mode(&c, 0o711);
    // conf.d a link to an empty directory: never followed (configured,
    // the safe side: whatever it is cannot be read as "nothing")
    std::fs::remove_dir(&c).unwrap();
    let elsewhere = format!("{d}/empty");
    std::fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, &c).unwrap();
    assert_eq!(sssd_configured_at(&s, false), Ok(true));
    std::fs::remove_file(&c).unwrap();
    // the SSSD directory itself writable by others, or a link: refused
    mode(&s, 0o722);
    assert_eq!(sssd_configured_at(&s, false), Err(Unavail::Untrusted));
    mode(&s, 0o700);
    let l = format!("{d}/sssd-link");
    symlink(&s, &l).unwrap();
    assert!(sssd_configured_at(&l, false).is_err());
}
