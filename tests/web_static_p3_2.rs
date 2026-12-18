//! Phase 3-2: static file serving (P3-1-B02). Only listed files, never
//! configuration or secrets; symlinks, hard links, FIFOs, sockets and
//! devices refused without opening them for reading; parent and inode
//! swaps between the check and the open; size limits. Built on safefs
//! (`read_tree_file`), which the web uses unchanged.

mod webcommon;
use nagiwrap::host::Unavail;
use nagiwrap::safefs::{self, Stage, TreeRule};
use nagiwrap::web::statics::{StaticError, StaticTree};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::time::{Duration, Instant};
use webcommon::*;

fn me() -> Option<u32> {
    Some(rustix::process::geteuid().as_raw())
}

fn rule() -> TreeRule {
    TreeRule {
        extra_owner: me(),
        file_forbidden: 0o022,
        single_link: true,
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

fn segs(p: &str) -> Vec<String> {
    p.split('/').map(str::to_string).collect()
}

/// A tree: root/a.css, root/images/logo.png
fn tree(tag: &str) -> String {
    let d = dir(tag);
    let r = format!("{}/root", d);
    mkdir(&r, 0o755);
    mkdir(&format!("{}/images", r), 0o755);
    write(&format!("{}/a.css", r), b"body{}", 0o644);
    write(&format!("{}/images/logo.png", r), b"PNGDATA", 0o644);
    r
}

fn list(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn get(t: &StaticTree, p: &str) -> Result<Vec<u8>, StaticError> {
    rt().block_on(t.get(&segs(p))).map(|x| x.0.to_vec())
}

#[test]
fn listed_files_only() {
    let r = tree("st-list");
    write(&format!("{}/other.css", r), b"x", 0o644);
    let t = StaticTree::open(&r, &list(&["a.css", "images/logo.png"]), me(), false).unwrap();
    assert_eq!(get(&t, "a.css").unwrap(), b"body{}");
    assert_eq!(get(&t, "images/logo.png").unwrap(), b"PNGDATA");
    for p in [
        "other.css",
        "images",
        "A.css",
        "images/../a.css",
        "images//logo.png",
        "missing.css",
    ] {
        assert!(
            matches!(get(&t, p), Err(StaticError::NotServed(_))),
            "{}",
            p
        );
    }
    // the list itself refuses configuration, secrets and unknown types
    for bad in [
        "nagios.cfg",
        "resource.cfg",
        "htpasswd.users",
        "passwd",
        ".htpasswd",
        "config.inc.php",
        "index.php",
        "a.css.map",
        "a.css~",
        "a.css.rpmsave",
        "key.pem",
        "server.key",
        "cgi-bin/x.js",
        "includes/x.js",
        "../a.css",
        "/a.css",
        "a/./b.css",
        "a%2fb.css",
        "nagios.log",
        "status.dat",
        "retention.dat",
        "nagios.cmd",
        "bootstrap-3.css",
        "jsonquery.html",
    ] {
        assert!(
            StaticTree::open(&r, &list(&[bad]), me(), false).is_err(),
            "{}",
            bad
        );
    }
}

#[test]
fn links_and_special_files_are_refused() {
    let r = tree("st-special");
    let out = format!("{}/../outside.css", r);
    write(&out, b"SECRET", 0o644);
    symlink(&out, format!("{}/link.css", r)).unwrap();
    symlink(format!("{}/images", r), format!("{}/imglink", r)).unwrap();
    std::fs::hard_link(format!("{}/a.css", r), format!("{}/hard.css", r)).unwrap();
    assert!(std::process::Command::new("/usr/bin/mkfifo")
        .arg(format!("{}/fifo.css", r))
        .status()
        .unwrap()
        .success());
    mkdir(&format!("{}/dir.css", r), 0o755);
    write(&format!("{}/open.css", r), b"x", 0o666);
    write(&format!("{}/gw.css", r), b"x", 0o664);
    let t = StaticTree::open(
        &r,
        &list(&[
            "link.css",
            "imglink/logo.png",
            "hard.css",
            "fifo.css",
            "dir.css",
            "open.css",
            "gw.css",
        ]),
        me(),
        false,
    )
    .unwrap();
    let want = [
        ("link.css", "symlink"),
        ("hard.css", "owner_or_mode"),
        ("fifo.css", "not_regular"),
        ("dir.css", "not_regular"),
        ("open.css", "owner_or_mode"),
        ("gw.css", "owner_or_mode"),
    ];
    // a symlinked directory on the way: O_NOFOLLOW | O_DIRECTORY fails
    // with ELOOP (Linux) or ENOTDIR (macOS); refused either way
    assert!(matches!(
        get(&t, "imglink/logo.png"),
        Err(StaticError::NotServed("symlink" | "not_regular"))
    ));
    for (p, why) in want {
        let t0 = Instant::now();
        match get(&t, p) {
            Err(StaticError::NotServed(w)) => assert_eq!(w, why, "{}", p),
            other => panic!("{}: {:?}", p, other.map(String::from_utf8)),
        }
        // a FIFO is never opened for reading (that would block)
        assert!(t0.elapsed() < Duration::from_secs(2), "{}", p);
    }
    // a socket (bound through a short symlinked path: sun_path is short)
    let short = format!("/tmp/nw-st-{}", std::process::id());
    let _ = std::fs::remove_file(&short);
    symlink(&r, &short).unwrap();
    let l = std::os::unix::net::UnixListener::bind(format!("{}/sock.css", short));
    std::fs::remove_file(&short).unwrap();
    let _l = l.unwrap();
    let t = StaticTree::open(&r, &list(&["sock.css"]), me(), false).unwrap();
    assert!(matches!(
        get(&t, "sock.css"),
        Err(StaticError::NotServed("not_regular"))
    ));
    // devices: a character device is refused at the same check
    let dev = safefs::open_tree_root(
        "/dev",
        &TreeRule {
            extra_owner: None,
            ..rule()
        },
        false,
    )
    .unwrap();
    assert!(matches!(
        safefs::read_tree_file(&dev, &["null"], 1024, &rule(), &mut |_| {}),
        Err(Unavail::NotRegular)
    ));
    // a directory on the way writable by others
    std::fs::set_permissions(
        format!("{}/images", r),
        std::fs::Permissions::from_mode(0o777),
    )
    .unwrap();
    let t = StaticTree::open(&r, &list(&["images/logo.png"]), me(), false).unwrap();
    assert!(matches!(
        get(&t, "images/logo.png"),
        Err(StaticError::NotServed("owner_or_mode"))
    ));
    std::fs::set_permissions(
        format!("{}/images", r),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    // a root writable by others is refused when opened
    std::fs::set_permissions(&r, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(StaticTree::open(&r, &list(&["a.css"]), me(), false).is_err());
    std::fs::set_permissions(&r, std::fs::Permissions::from_mode(0o755)).unwrap();
    // a file of another owner (not root, not the accepted owner)
    let t = StaticTree::open(&r, &list(&["a.css"]), Some(u32::MAX - 7), false);
    if let Ok(t) = t {
        assert!(matches!(
            get(&t, "a.css"),
            Err(StaticError::NotServed("owner_or_mode"))
        ));
    }
}

#[test]
fn swaps_between_check_and_open() {
    let r = tree("st-swap");
    let root = safefs::open_tree_root(&r, &rule(), false).unwrap();
    let a = format!("{}/a.css", r);
    // inode swap: another file renamed over the checked name
    let res = safefs::read_tree_file(&root, &["a.css"], 4096, &rule(), &mut |s| {
        if s == Stage::Resolved {
            write(&format!("{}/new.css", r), b"EVIL", 0o644);
            std::fs::rename(format!("{}/new.css", r), &a).unwrap();
        }
    });
    assert!(
        matches!(res, Err(Unavail::Changed)),
        "{:?}",
        res.map(|f| f.bytes)
    );
    // symlink swapped in after the check: never followed
    let out = format!("{}/../secret.css", r);
    write(&out, b"SECRET", 0o644);
    let res = safefs::read_tree_file(&root, &["a.css"], 4096, &rule(), &mut |s| {
        if s == Stage::Resolved {
            std::fs::remove_file(&a).unwrap();
            symlink(&out, &a).unwrap();
        }
    });
    assert!(res.is_err() && !matches!(&res, Ok(f) if f.bytes == b"SECRET"));
    std::fs::remove_file(&a).unwrap();
    write(&a, b"body{}", 0o644);
    // FIFO swapped in after the check: refused without blocking
    let t0 = Instant::now();
    let res = safefs::read_tree_file(&root, &["a.css"], 4096, &rule(), &mut |s| {
        if s == Stage::Resolved {
            std::fs::remove_file(&a).unwrap();
            assert!(std::process::Command::new("/usr/bin/mkfifo")
                .arg(&a)
                .status()
                .unwrap()
                .success());
        }
    });
    assert!(res.is_err());
    assert!(t0.elapsed() < Duration::from_secs(2));
    std::fs::remove_file(&a).unwrap();
    write(&a, b"body{}", 0o644);
    // parent directory swap: the pinned (checked) directory is read, the
    // replacement is never seen
    let img = format!("{}/images", r);
    let res = safefs::read_tree_file(&root, &["images", "logo.png"], 4096, &rule(), &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&img, format!("{}/old-images", r)).unwrap();
            mkdir(&img, 0o755);
            write(&format!("{}/logo.png", img), b"EVIL", 0o644);
        }
    });
    match res {
        Ok(f) => assert_eq!(f.bytes, b"PNGDATA"),
        Err(e) => assert!(matches!(e, Unavail::Changed | Unavail::NotFound), "{:?}", e),
    }
    // parent replaced by a symlink to another tree: not followed on a fresh walk
    std::fs::remove_dir_all(&img).unwrap();
    symlink(format!("{}/old-images", r), &img).unwrap();
    assert!(matches!(
        safefs::read_tree_file(&root, &["images", "logo.png"], 4096, &rule(), &mut |_| {}),
        Err(Unavail::Symlink | Unavail::NotRegular)
    ));
    // content changed after open: refused (stable check)
    let res = safefs::read_tree_file(&root, &["a.css"], 4096, &rule(), &mut |s| {
        if s == Stage::Opened {
            std::fs::OpenOptions::new().append(true).open(&a).unwrap();
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&a)
                .unwrap()
                .write_all(b"more")
                .unwrap();
        }
    });
    assert!(res.is_err(), "{:?}", res.map(|f| f.bytes));
}

#[test]
fn size_limits() {
    let r = tree("st-size");
    write(&format!("{}/big.css", r), &vec![b'a'; 4096], 0o644);
    let t = StaticTree::open(&r, &list(&["big.css", "a.css"]), me(), false)
        .unwrap()
        .with_max_file(1024);
    assert!(matches!(
        get(&t, "big.css"),
        Err(StaticError::NotServed("too_large"))
    ));
    assert_eq!(get(&t, "a.css").unwrap(), b"body{}");
    // a file that grows past the checked size while being read is refused
    let root = safefs::open_tree_root(&r, &rule(), false).unwrap();
    let a = format!("{}/a.css", r);
    let res = safefs::read_tree_file(&root, &["a.css"], 16, &rule(), &mut |s| {
        if s == Stage::Opened {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .append(true)
                .open(&a)
                .unwrap()
                .write_all(&[b'x'; 64])
                .unwrap();
        }
    });
    assert!(res.is_err());
    // traversal and odd components are refused by the tree walk itself
    for c in [
        &["..", "a.css"][..],
        &[".", "a.css"],
        &["", "a.css"],
        &["a/b"],
        &["a\0b"],
    ] {
        assert!(matches!(
            safefs::read_tree_file(&root, c, 4096, &rule(), &mut |_| {}),
            Err(Unavail::Parse(_))
        ));
    }
}
