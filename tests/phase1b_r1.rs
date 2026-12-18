//! Phase 1b-R1: regression tests for the root safety gate fixes.
//!
//! - V07: a read never opens anything but the regular file it checked
//!   (races reproduced deterministically with the `Stage` hooks).
//! - NB08 / N3: the strict rule of a privileged process (tested here as an
//!   ordinary user by asking for the strict rule explicitly).
//! - NB05: password checks in a child process killed at the deadline.
//! - P1B-G01: the unprivileged helper and its self-checks.
//!
//! Tests that need Linux semantics (`O_PATH`, procfs, the helper's checks)
//! are compiled only on Linux. Tests that run the real executable use
//! `NAGIWRAP_TEST_BIN` when set (test bundles copied to another host),
//! otherwise the binary cargo built.

use nagiwrap::auth::{self, Tri};
use nagiwrap::host::Unavail;
use nagiwrap::safefs::{self, CreateError, RealCleanup, Stage};
#[cfg(target_os = "linux")]
use std::os::unix::fs::symlink;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn dir(tag: &str) -> String {
    let base = format!("{}/nagiwrap-r1b", env!("CARGO_TARGET_TMPDIR"));
    let d = format!("{}/{}-{}", base, tag, std::process::id());
    if Path::new(&d).exists() {
        std::fs::remove_dir_all(&d).unwrap();
    }
    std::fs::create_dir_all(&d).unwrap();
    for p in [&base, &d] {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    d
}

fn mkfifo(p: &str) {
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(p)
        .status()
        .unwrap()
        .success());
}

/// Tests that start child processes, or that count them, or that leave a
/// descriptor open across a spawn, run one at a time (a descriptor opened
/// without O_CLOEXEC would be inherited by every child started meanwhile).
static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn spawn_lock() -> std::sync::MutexGuard<'static, ()> {
    SPAWN.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(target_os = "linux")]
fn bin() -> String {
    std::env::var("NAGIWRAP_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_nagiwrap").into())
}

/// Detects whether anyone opened `fifo` for reading: a writer blocked in
/// `open(O_WRONLY)` is released at the moment a reader opens it.
struct FifoProbe {
    rx: std::sync::mpsc::Receiver<()>,
    path: String,
}

impl FifoProbe {
    fn new(path: &str) -> FifoProbe {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.to_string();
        std::thread::spawn(move || {
            let _f = std::fs::OpenOptions::new().write(true).open(&p);
            let _ = tx.send(());
        });
        // Let the writer reach the blocking open.
        std::thread::sleep(std::time::Duration::from_millis(200));
        FifoProbe {
            rx,
            path: path.to_string(),
        }
    }
    fn opened(&self) -> bool {
        self.rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .is_ok()
    }
    /// Release the writer (test cleanup).
    fn release(self) {
        use std::os::unix::fs::OpenOptionsExt;
        let _r = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_nonblock())
            .open(&self.path);
        let _ = self.rx.recv_timeout(std::time::Duration::from_secs(2));
    }
}

fn libc_nonblock() -> i32 {
    rustix::fs::OFlags::NONBLOCK.bits() as i32
}

// ------------------------------------------------------------------- V07

#[test]
fn fifo_probe_detects_an_open() {
    // Positive control: the probe does see a reader's open.
    let d = dir("probe");
    let f = format!("{}/fifo", d);
    mkfifo(&f);
    let probe = FifoProbe::new(&f);
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _r = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_nonblock())
            .open(&f)
            .unwrap();
        assert!(probe.opened(), "the probe must detect a reader");
    }
}

#[test]
fn special_files_are_refused_without_opening() {
    let d = dir("special");
    let fifo = format!("{}/fifo", d);
    mkfifo(&fifo);
    let probe = FifoProbe::new(&fifo);
    assert_eq!(safefs::read_text(&fifo, 1024), Err(Unavail::NotRegular));
    assert!(!probe.opened(), "the FIFO was opened");
    probe.release();
    let sock = format!("{}/sock", d);
    let _l = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    assert_eq!(safefs::read_text(&sock, 1024), Err(Unavail::NotRegular));
    assert_eq!(
        safefs::read_text("/dev/null", 1024),
        Err(Unavail::NotRegular)
    );
    assert_eq!(safefs::read_text(&d, 1024), Err(Unavail::NotRegular));
    let big = format!("{}/big", d);
    std::fs::write(&big, vec![b'x'; 2048]).unwrap();
    assert_eq!(safefs::read_text(&big, 1024), Err(Unavail::TooLarge));
}

#[test]
fn swap_to_fifo_after_type_check_does_not_open_it() {
    // The name is replaced by a FIFO right after the lstat check: the FIFO
    // is pinned (O_PATH, no open) and refused; on non-Linux development
    // hosts the fallback open would see it, so this is a Linux property.
    let d = dir("swapfifo");
    let p = format!("{}/f", d);
    std::fs::write(&p, "ORIGINAL").unwrap();
    let fifo = format!("{}/fifo", d);
    mkfifo(&fifo);
    let probe = FifoProbe::new(&fifo);
    let r = safefs::read_text_opts(&p, 1024, false, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&fifo, &p).unwrap();
        }
    });
    assert_eq!(r, Err(Unavail::NotRegular));
    #[cfg(target_os = "linux")]
    assert!(!probe.opened(), "the swapped-in FIFO was opened");
    probe.release();
}

#[cfg(target_os = "linux")]
#[test]
fn swap_after_pinning_reads_the_pinned_file() {
    // After the O_PATH pin the name no longer matters: whatever replaces it
    // (FIFO, symlink, another file, a rename away), the read returns the
    // checked file and never opens the replacement.
    for repl in ["fifo", "symlink", "file", "rename"] {
        let d = dir(&format!("pin-{}", repl));
        let p = format!("{}/f", d);
        std::fs::write(&p, "ORIGINAL").unwrap();
        let fifo = format!("{}/fifo", d);
        mkfifo(&fifo);
        let probe = FifoProbe::new(&fifo);
        let r = safefs::read_text_opts(&p, 1024, false, &mut |s| {
            if s != Stage::Pinned {
                return;
            }
            match repl {
                "fifo" => std::fs::rename(&fifo, &p).unwrap(),
                "symlink" => {
                    std::fs::remove_file(&p).unwrap();
                    symlink(&fifo, &p).unwrap();
                }
                "file" => {
                    std::fs::remove_file(&p).unwrap();
                    std::fs::write(&p, "REPLACEMENT").unwrap();
                }
                _ => std::fs::rename(&p, format!("{}/moved", d)).unwrap(),
            }
        });
        assert_eq!(r.as_deref(), Ok("ORIGINAL"), "{}", repl);
        assert!(!probe.opened(), "{}: the FIFO was opened", repl);
        probe.release();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn swap_to_directory_socket_or_big_file_before_pinning_is_refused() {
    let d = dir("swapkinds");
    let p = format!("{}/f", d);
    for (kind, want) in [
        ("dir", Unavail::NotRegular),
        ("sock", Unavail::NotRegular),
        ("big", Unavail::TooLarge),
        ("symlink", Unavail::Symlink),
    ] {
        std::fs::write(&p, "ORIGINAL").unwrap();
        let mut keep = None;
        let r = safefs::read_text_opts(&p, 1024, false, &mut |s| {
            if s != Stage::Resolved {
                return;
            }
            std::fs::remove_file(&p).unwrap();
            match kind {
                "dir" => std::fs::create_dir(&p).unwrap(),
                "sock" => keep = Some(std::os::unix::net::UnixListener::bind(&p).unwrap()),
                "big" => std::fs::write(&p, vec![b'x'; 4096]).unwrap(),
                _ => symlink("/etc/hostname", &p).unwrap(),
            }
        });
        assert_eq!(r, Err(want), "{}", kind);
        drop(keep);
        if kind == "dir" {
            std::fs::remove_dir(&p).unwrap();
        } else {
            std::fs::remove_file(&p).unwrap();
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn file_growing_after_check_is_refused() {
    let d = dir("grow");
    let p = format!("{}/f", d);
    std::fs::write(&p, "small").unwrap();
    let r = safefs::read_text_opts(&p, 1024, false, &mut |s| {
        if s == Stage::Pinned {
            std::fs::write(&p, vec![b'x'; 4096]).unwrap();
        }
    });
    assert_eq!(r, Err(Unavail::TooLarge));
}

#[cfg(target_os = "linux")]
#[test]
fn directory_swapped_for_fifo_is_not_opened() {
    // list_dir opens with O_DIRECTORY: the kernel refuses a non-directory
    // before opening it.
    let d = dir("lsswap");
    let p = format!("{}/sub", d);
    std::fs::create_dir(&p).unwrap();
    let fifo = format!("{}/fifo", d);
    mkfifo(&fifo);
    let probe = FifoProbe::new(&fifo);
    let r = safefs::list_dir_opts(&p, 100, false, &mut |s| {
        if s == Stage::Resolved {
            std::fs::remove_dir(&p).unwrap();
            std::fs::rename(&fifo, &p).unwrap();
        }
    });
    assert!(r.is_err(), "{:?}", r);
    assert!(!probe.opened(), "the FIFO was opened");
    probe.release();
}

// ------------------------------------------------------------ NB08 / N3

#[test]
fn strict_read_refuses_user_owned_directories() {
    // As root every directory must be root-owned and not group/world
    // writable: a directory owned by an ordinary user is refused.
    let d = dir("strict-read");
    let p = format!("{}/f", d);
    std::fs::write(&p, "x").unwrap();
    assert_eq!(
        safefs::read_text_opts(&p, 1024, false, &mut |_| {}).as_deref(),
        Ok("x")
    );
    if !nagiwrap::safefs::privileged() {
        assert_eq!(
            safefs::read_text_opts(&p, 1024, true, &mut |_| {}),
            Err(Unavail::Untrusted)
        );
        assert_eq!(
            safefs::list_dir_opts(&d, 100, true, &mut |_| {}),
            Err(Unavail::Untrusted)
        );
        // relative path: the working directory (the package, owned by the
        // user running the tests) is checked up to /
        assert_eq!(
            safefs::read_text_opts("Cargo.toml", 1 << 20, true, &mut |_| {}),
            Err(Unavail::Untrusted)
        );
    }
}

#[test]
fn strict_read_accepts_root_owned_system_paths() {
    // Standard root-owned paths, including the os-release symlink
    // (NB08: legitimate OS symlinks are still followed).
    for p in ["/etc/hosts", "/etc/os-release"] {
        if Path::new(p).exists() {
            assert!(
                safefs::read_text_opts(p, 1 << 20, true, &mut |_| {}).is_ok(),
                "{}",
                p
            );
        }
    }
    assert!(safefs::list_dir_opts("/etc", 100_000, true, &mut |_| {}).is_ok());
    #[cfg(target_os = "linux")]
    {
        // procfs: /proc/<pid> belongs to the process owner, but only the
        // kernel makes its entries.
        assert!(safefs::read_text_opts("/proc/self/status", 1 << 16, true, &mut |_| {}).is_ok());
        assert!(safefs::list_dir_opts("/proc", 1_000_000, true, &mut |_| {}).is_ok());
        // Only world-readable procfs files: /proc/kmsg (0400) consumes kernel
        // messages when read and is refused before any open.
        if Path::new("/proc/kmsg").exists() {
            assert_eq!(
                safefs::read_text_opts("/proc/kmsg", 1 << 16, true, &mut |_| {}),
                Err(Unavail::Untrusted)
            );
        }
    }
}

/// R1-B02: the strict-mode filesystem table is an allowlist. Every type
/// not listed (network, user-space, unknown) is `Other` and never trusted;
/// procfs and the kernel filesystems are for reading world-readable files
/// only; export only onto local disk filesystems and tmpfs.
#[test]
fn filesystem_allowlist_table() {
    use safefs::{fs_allowed, fs_class_of_magic, fs_read_ok, FsClass, FsUse};
    let listed = [
        (0x5846_5342u64, FsClass::Disk),
        (0xEF53, FsClass::Disk),
        (0x0102_1994, FsClass::Tmpfs),
        (0x9FA0, FsClass::Proc),
        (0x6265_6572, FsClass::KernelRo),
        (0xF97C_FF8C, FsClass::KernelRo),
        // sign-extended f_type (signed word) of XFS and selinuxfs
        (0xFFFF_FFFF_5846_5342, FsClass::Disk),
        (0xFFFF_FFFF_F97C_FF8C, FsClass::KernelRo),
    ];
    for (m, c) in listed {
        assert_eq!(fs_class_of_magic(m), c, "{:#x}", m);
    }
    // formerly denied by name, now simply not listed; plus examples of
    // other local filesystems that need a deliberate addition first
    for m in [
        0x6573_5546u64, // FUSE
        0x6969,         // NFS
        0xFF53_4D42,    // CIFS
        0xFE53_4D42,    // SMB2
        0x517B,         // SMB
        0x0102_1997,    // 9p
        0x00C3_6400,    // Ceph
        0x5346_414F,    // AFS
        0x6B41_4653,    // kAFS
        0x7375_7245,    // Coda
        0x0BD0_0BD0,    // Lustre
        0x2003_0528,    // OrangeFS
        0x9123_683E,    // Btrfs (not listed yet)
        0x794C_7630,    // overlayfs
        0x7363_6673,    // securityfs
        0x6367_7270,    // cgroup2
        0x6462_6720,    // debugfs
        0x8584_58F6,    // ramfs
        0,
        0xFFFF_FFFF,
    ] {
        assert_eq!(fs_class_of_magic(m), FsClass::Other, "{:#x}", m);
    }
    for c in [FsClass::Disk, FsClass::Tmpfs] {
        assert!(fs_allowed(c, FsUse::Read) && fs_allowed(c, FsUse::Export));
        assert!(fs_read_ok(c, 0o600));
    }
    for c in [FsClass::Proc, FsClass::KernelRo] {
        assert!(fs_allowed(c, FsUse::Read));
        assert!(!fs_allowed(c, FsUse::Export), "{:?}", c);
        assert!(fs_read_ok(c, 0o444) && fs_read_ok(c, 0o644));
        assert!(!fs_read_ok(c, 0o400) && !fs_read_ok(c, 0o600) && !fs_read_ok(c, 0o640));
    }
    assert!(!fs_allowed(FsClass::Other, FsUse::Read));
    assert!(!fs_allowed(FsClass::Other, FsUse::Export));
    assert!(!fs_read_ok(FsClass::Other, 0o644));
}

/// R1-B02 on Linux (the kernel filesystems as they are; nothing changed):
/// strict reads of world-readable kernel files work, non-world-readable
/// ones are refused, and no export goes into procfs or sysfs, for any user.
#[cfg(target_os = "linux")]
#[test]
fn filesystem_allowlist_on_linux() {
    assert!(safefs::read_text_opts("/proc/self/stat", 1 << 16, true, &mut |_| {}).is_ok());
    assert!(
        safefs::read_text_opts("/proc/sys/kernel/osrelease", 1 << 16, true, &mut |_| {}).is_ok()
    );
    // via the root-owned /proc/self link and the /proc/net link
    assert!(safefs::read_text_opts("/proc/net/tcp", 1 << 22, true, &mut |_| {}).is_ok());
    // /proc/self/environ etc. are 0400: refused before open
    assert_eq!(
        safefs::read_text_opts("/proc/self/environ", 1 << 16, true, &mut |_| {}),
        Err(Unavail::Untrusted)
    );
    if Path::new("/sys/fs/selinux/enforce").exists() {
        assert!(safefs::read_text_opts("/sys/fs/selinux/enforce", 64, true, &mut |_| {}).is_ok());
    }
    if Path::new("/sys/kernel/mm").exists() {
        assert!(safefs::list_dir_opts("/sys/kernel/mm", 10_000, true, &mut |_| {}).is_ok());
    }
    for p in [
        format!("/proc/self/nagiwrap-{}.json", std::process::id()),
        format!("/sys/nagiwrap-{}.json", std::process::id()),
    ] {
        for strict in [false, true] {
            let r = safefs::create_new_opts(
                &p,
                b"{}",
                std::io::Write::write_all,
                &mut safefs::RealCleanup,
                strict,
            );
            assert!(
                matches!(r, Err(safefs::CreateError::Path(_))),
                "{} strict={} {:?}",
                p,
                strict,
                r
            );
            assert!(!Path::new(&p).exists());
        }
    }
}

#[test]
fn strict_read_refuses_sticky_world_writable_directories() {
    let shared = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let d = format!("{}/nagiwrap-r1b-{}", shared, std::process::id());
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let f = format!("{}/f", d);
    std::fs::write(&f, "x").unwrap();
    // /tmp (root, 1777): the sticky bit does not make it trusted
    assert_eq!(
        safefs::read_text_opts(&f, 1024, true, &mut |_| {}),
        Err(Unavail::Untrusted)
    );
    std::fs::remove_dir_all(&d).unwrap();
}

fn strict_create(p: &str) -> Result<(), CreateError> {
    safefs::create_new_opts(
        p,
        b"{}",
        |f, b| {
            use std::io::Write;
            f.write_all(b)
        },
        &mut RealCleanup,
        true,
    )
}

#[test]
fn strict_export_refuses_tmp_home_and_user_directories() {
    let shared = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let tmp_out = format!("{}/nagiwrap-r1b-out-{}.json", shared, std::process::id());
    let _ = std::fs::remove_file(&tmp_out);
    match strict_create(&tmp_out) {
        Err(CreateError::Path(r)) => assert!(r.contains("not owned by root"), "{}", r),
        other => panic!("{:?}", other),
    }
    assert!(!Path::new(&tmp_out).exists(), "nothing may be created");
    let d = dir("strict-export");
    let out = format!("{}/out.json", d);
    assert!(matches!(strict_create(&out), Err(CreateError::Path(_))));
    assert!(!Path::new(&out).exists());
    // relative path from a user-owned working directory
    assert!(matches!(
        strict_create("nagiwrap-r1b-relative.json"),
        Err(CreateError::Path(_))
    ));
    assert!(!Path::new("nagiwrap-r1b-relative.json").exists());
    // the ordinary-user rule still allows a private directory of one's own
    if !nagiwrap::safefs::privileged() {
        assert_eq!(
            safefs::create_new_opts(
                &out,
                b"{}",
                |f, b| {
                    use std::io::Write;
                    f.write_all(b)
                },
                &mut RealCleanup,
                false
            ),
            Ok(())
        );
    }
}

#[test]
fn export_mode_never_wider_than_0600_whatever_the_umask() {
    // P1B-T01: the file mode does not depend on a permissive umask.
    let d = dir("umaskmode");
    let out = format!("{}/out.json", d);
    if nagiwrap::safefs::privileged() {
        return;
    }
    safefs::create_new(&out, b"{}").unwrap();
    let m = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(m & 0o077, 0, "mode {:o}", m);
}

// ------------------------------------------------------------------ NB05

fn sha512(pw: &str) -> String {
    use sha_crypt::password_hash::PasswordHasher;
    sha_crypt::ShaCrypt::default()
        .hash_password_with_salt(pw.as_bytes(), b"r1bsalt")
        .unwrap()
        .to_string()
}

#[test]
fn refused_or_failing_child_gives_unknown_never_no() {
    let _g = spawn_lock();
    // A child that does not answer (here: /usr/bin/false) leaves every
    // entry unknown.
    let text = format!("a:{}\nb:{}\n", sha512("nagiosadmin"), sha512("x"));
    let c = auth::check_in_child("/usr/bin/false", &text, std::time::Duration::from_secs(5));
    let e = auth::analyse_with(&text, &|_| c.clone()).unwrap();
    assert!(e
        .iter()
        .all(|e| e.default_password == Tri::Unknown && e.username_password == Tri::Unknown));
}

#[test]
fn password_child_gets_no_secret_on_its_command_line_or_environment() {
    let c = nagiwrap::privsep::child_command("/x", nagiwrap::privsep::PWCHECK_ARG, &[]).unwrap();
    let args: Vec<_> = c
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // Only the fixed name and the expected parent pid (R1-B01, NB04).
    assert_eq!(
        args,
        vec![
            nagiwrap::privsep::PWCHECK_ARG.to_string(),
            std::process::id().to_string()
        ]
    );
    let env: Vec<_> = c
        .get_envs()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert_eq!(env.len(), 4);
    assert!(env
        .iter()
        .all(|k| ["HOME", "PATH", "LANG", "LC_ALL"].contains(&k.as_str())));
    let home = c
        .get_envs()
        .find(|(k, _)| *k == "HOME")
        .and_then(|(_, v)| v);
    assert_eq!(home, Some(std::ffi::OsStr::new("/")));
    assert_eq!(c.get_current_dir(), Some(Path::new("/")));
}

#[cfg(target_os = "linux")]
#[test]
fn password_child_checks_hashes() {
    let _g = spawn_lock();
    let text = format!(
        "nagiosadmin:{}\nu2:{}\nu3:{}\n",
        sha512("nagiosadmin"),
        sha512("u2"),
        sha512("Strong-Passphrase-1")
    );
    let c = auth::check_in_child(&bin(), &text, auth::CHECK_DEADLINE);
    assert_eq!(
        c,
        vec![
            Some((Tri::Yes, Tri::Yes)),
            Some((Tri::No, Tri::Yes)),
            Some((Tri::No, Tri::No))
        ]
    );
}

#[cfg(target_os = "linux")]
fn pwcheck_children() -> usize {
    let mut n = 0;
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let p = e.path().join("cmdline");
        if let Ok(c) = std::fs::read(&p) {
            if c.split(|b| *b == 0)
                .any(|a| a == nagiwrap::privsep::PWCHECK_ARG.as_bytes())
            {
                n += 1;
            }
        }
    }
    n
}

#[cfg(target_os = "linux")]
#[test]
fn password_child_is_killed_at_the_deadline() {
    let _g = spawn_lock();
    // 200 entries with an expensive (allowed) bcrypt cost would take
    // minutes; the deadline kills the child: no check continues in the
    // background, later entries are unknown.
    let h = bcrypt::hash("not-the-default", 12).unwrap();
    let text: String = (0..200).map(|i| format!("user{}:{}\n", i, h)).collect();
    let before = pwcheck_children();
    let t = std::time::Instant::now();
    let c = auth::check_in_child(&bin(), &text, std::time::Duration::from_secs(1));
    let took = t.elapsed();
    assert!(took < std::time::Duration::from_secs(4), "took {:?}", took);
    assert_eq!(c.len(), 200);
    assert!(c.iter().filter(|x| x.is_none()).count() > 150);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        pwcheck_children(),
        before,
        "a password-check child survived"
    );
    let e = auth::analyse_with(&text, &|_| c.clone()).unwrap();
    assert!(e
        .iter()
        .skip(50)
        .all(|e| e.default_password == Tri::Unknown));
}

#[test]
fn over_limit_work_factors_are_not_checked() {
    let text =
        "a:$2y$15$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234\nb:$6$rounds=1000001$s$h\n";
    let e = auth::analyse(text).unwrap();
    assert!(e
        .iter()
        .all(|e| e.default_password == Tri::Unknown && e.username_password == Tri::Unknown));
}

// --------------------------------------------------------------- P1B-G01

#[test]
fn rpm_helper_command_is_fixed() {
    use nagiwrap::host::Cmd;
    let c = nagiwrap::privsep::rpm_command("/x", Cmd::RpmVerify).unwrap();
    assert_eq!(c.get_program(), "/x");
    let args: Vec<_> = c
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let pid = std::process::id().to_string();
    assert_eq!(
        args,
        vec![nagiwrap::privsep::HELPER_ARG, pid.as_str(), "rpm-V"]
    );
    assert_eq!(c.get_current_dir(), Some(Path::new("/")));
    assert_eq!(c.get_envs().count(), 4);
    // only the rpm commands go through the helper
    assert!(nagiwrap::privsep::rpm_command("/x", Cmd::SsListen).is_err());
}

#[cfg(target_os = "linux")]
fn helper(extra: impl FnOnce(&mut std::process::Command)) -> (Option<i32>, String) {
    let mut c =
        nagiwrap::privsep::child_command(&bin(), nagiwrap::privsep::HELPER_ARG, &["self-check"])
            .unwrap();
    extra(&mut c);
    let o = c.stderr(std::process::Stdio::null()).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[cfg(target_os = "linux")]
#[test]
fn helper_self_check_as_ordinary_user() {
    let _g = spawn_lock();
    if nagiwrap::safefs::privileged() {
        return; // the root variant is in the Phase 1b-R1 root verification
    }
    let (code, out) = helper(|_| {});
    assert_eq!(code, Some(0), "{}", out);
    assert!(out.contains("capinh=0000000000000000"), "{}", out);
    assert!(out.contains("capprm=0000000000000000"), "{}", out);
    assert!(out.contains("capeff=0000000000000000"), "{}", out);
    assert!(out.contains(" nnp=1 "), "{}", out);
    assert!(out.contains(" extra_fds=0 "), "{}", out);
    // Own session, no controlling terminal (no TIOCSTI into the caller's).
    assert!(out.contains(" sid=1 noctty=1"), "{}", out);
}

#[cfg(target_os = "linux")]
#[test]
fn helper_refuses_inherited_fds_environment_cwd_and_unknown_names() {
    let _g = spawn_lock();
    let refused = Some(nagiwrap::privsep::EXIT_REFUSED);
    // an inherited descriptor (opened without O_CLOEXEC)
    let leak = rustix::fs::open(
        "/etc/hostname",
        rustix::fs::OFlags::RDONLY,
        rustix::fs::Mode::empty(),
    )
    .or_else(|_| {
        rustix::fs::open(
            "/etc/hosts",
            rustix::fs::OFlags::RDONLY,
            rustix::fs::Mode::empty(),
        )
    })
    .unwrap();
    assert_eq!(helper(|_| {}).0, refused, "inherited fd accepted");
    drop(leak);
    assert_eq!(
        helper(|c| {
            c.env("LD_PRELOAD", "/nonexistent");
        })
        .0,
        refused
    );
    assert_eq!(
        helper(|c| {
            c.current_dir("/tmp");
        })
        .0,
        refused
    );
    for args in [
        // without the expected parent pid
        vec!["/usr/bin/id".to_string()],
        // an unknown name with the right parent pid
        vec![std::process::id().to_string(), "/usr/bin/id".to_string()],
    ] {
        let o = std::process::Command::new(bin())
            .arg(nagiwrap::privsep::HELPER_ARG)
            .args(&args)
            .env_clear()
            .env("HOME", "/")
            .current_dir("/")
            .output()
            .unwrap();
        assert_eq!(o.status.code(), refused);
        assert!(o.stdout.is_empty());
    }
}

/// A helper started with an expected parent that is not its parent (NB04:
/// the parent check compares pids, it does not assume init or a
/// subreaper) refuses, and so do malformed parent arguments.
#[cfg(target_os = "linux")]
#[test]
fn helper_refuses_a_wrong_expected_parent() {
    let _g = spawn_lock();
    let refused = Some(nagiwrap::privsep::EXIT_REFUSED);
    for parent in ["1", "0", "", "12a", "99999999999", "-5", "+7"] {
        let o = std::process::Command::new(bin())
            .args([nagiwrap::privsep::HELPER_ARG, parent, "self-check"])
            .env_clear()
            .env("HOME", "/")
            .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .current_dir("/")
            .output()
            .unwrap();
        assert_eq!(o.status.code(), refused, "parent {:?}", parent);
        assert!(o.stdout.is_empty());
    }
    // a living process that is not the parent (here: this test's parent)
    let other = rustix::process::getppid().map_or(0, |p| p.as_raw_nonzero().get());
    if other > 1 {
        let o = std::process::Command::new(bin())
            .args([
                nagiwrap::privsep::HELPER_ARG,
                &other.to_string(),
                "self-check",
            ])
            .env_clear()
            .env("HOME", "/")
            .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .current_dir("/")
            .output()
            .unwrap();
        assert_eq!(o.status.code(), refused);
    }
}

/// The rpmdb guard of the helper (R1-B01 property 1), on fixture and
/// system directories only: never on a changed real rpmdb. Each of these
/// is writable by the helper's uid or not owned by root, so it is refused
/// and rpm would not be run.
#[cfg(target_os = "linux")]
#[test]
fn helper_refuses_an_rpmdb_it_could_write() {
    let _g = spawn_lock();
    if nagiwrap::safefs::privileged() {
        return; // the root variant is in the root verification (root_r1)
    }
    let own = tempfile_dir("dbguard");
    std::fs::write(own.join("Packages"), b"x").unwrap();
    let ro = tempfile_dir("dbguard-ro");
    std::fs::write(ro.join("Packages"), b"x").unwrap();
    std::fs::set_permissions(&ro, std::os::unix::fs::PermissionsExt::from_mode(0o555)).unwrap();
    for (dir, why) in [
        (own.to_str().unwrap(), "own directory (not root-owned)"),
        (
            ro.to_str().unwrap(),
            "own read-only directory (owner can chmod)",
        ),
        ("/tmp", "world-writable"),
        ("/dev/shm", "world-writable tmpfs"),
        ("relative/path", "relative"),
        ("/nonexistent-nagiwrap-db", "missing"),
    ] {
        let (code, out) = db_check(Some(dir));
        assert_eq!(
            code,
            Some(nagiwrap::privsep::EXIT_REFUSED),
            "{}: {}",
            why,
            out
        );
        assert!(out.starts_with("db-check refused: "), "{}: {}", why, out);
    }
    std::fs::set_permissions(&ro, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let _ = std::fs::remove_dir_all(&own);
    let _ = std::fs::remove_dir_all(&ro);
}

#[cfg(target_os = "linux")]
fn db_check(dir: Option<&str>) -> (Option<i32>, String) {
    let rest: Vec<&str> = std::iter::once("db-check").chain(dir).collect();
    let mut c =
        nagiwrap::privsep::child_command(&bin(), nagiwrap::privsep::HELPER_ARG, &rest).unwrap();
    let o = c.stderr(std::process::Stdio::null()).output().unwrap();
    (
        o.status.code(),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

#[cfg(target_os = "linux")]
fn tempfile_dir(tag: &str) -> std::path::PathBuf {
    let base = std::env::var_os("NAGIWRAP_TEST_TMP")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("nagiwrap-{}-{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn helper_failure_is_never_replaced_by_a_privileged_run() {
    let _g = spawn_lock();
    // The helper executable does not exist: the rpm information is
    // unavailable ("privilege_drop_failed"), rpm is not run directly.
    use nagiwrap::host::{run_command, Cmd};
    if !Path::new("/usr/bin/rpm").exists() {
        return; // CommandNotFound is checked first on hosts without rpm
    }
    assert_eq!(
        run_command("/nonexistent/nagiwrap", Cmd::RpmQuery).err(),
        Some(Unavail::PrivilegeDrop)
    );
    assert_eq!(
        run_command("/usr/bin/false", Cmd::RpmQuery)
            .ok()
            .and_then(|o| o.code),
        Some(1),
        "a helper that exits by itself is reported as such, not retried"
    );
}
