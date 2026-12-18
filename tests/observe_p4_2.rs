//! Phase 4-2, P42-G03: the identity of an observed object is taken from
//! the object itself (one descriptor for a regular file: type, device and
//! inode, owner, group, mode, size and the hash of the exact bytes), a
//! symlink is never followed (its target is recorded), and an object that
//! may be shared or replaced is refused. Real filesystem, unprivileged
//! (the strict ownership rules are exercised by the VM acceptance).

use nagiwrap::host::{Kind, Unavail};
use nagiwrap::ledger::Snapshot;
use nagiwrap::safefs::observe_entry;
use std::os::unix::fs::PermissionsExt;

fn tmpdir(tag: &str) -> String {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "nagiwrap-observe-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d.to_string_lossy().into_owned()
}

fn hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    nagiwrap::authproto::hex_encode(&sha2::Sha256::digest(b))
}

#[test]
fn objects_are_observed_without_following_or_sharing() {
    let d = tmpdir("kinds");
    let f = format!("{d}/f");
    std::fs::write(&f, b"exact bytes\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    let e = observe_entry(&f, 1024, false).unwrap().unwrap();
    assert_eq!(e.meta.kind, Kind::File);
    assert_eq!(e.meta.mode, 0o640);
    assert_eq!(e.nlink, 1);
    assert_eq!(e.sha256.as_deref(), Some(hex(b"exact bytes\n").as_str()));
    assert_eq!(e.link_target, None);
    let md = std::fs::symlink_metadata(&f).unwrap();
    assert_eq!(
        (e.dev, e.ino),
        (
            std::os::unix::fs::MetadataExt::dev(&md),
            std::os::unix::fs::MetadataExt::ino(&md)
        )
    );

    // size limit
    assert_eq!(observe_entry(&f, 3, false), Err(Unavail::TooLarge));

    // a hard link (nlink 2) may be changed through another name: refused
    let h = format!("{d}/h");
    std::fs::hard_link(&f, &h).unwrap();
    assert!(observe_entry(&f, 1024, false).is_err());
    assert!(observe_entry(&h, 1024, false).is_err());
    std::fs::remove_file(&h).unwrap();
    assert!(observe_entry(&f, 1024, false).unwrap().is_some());

    // a symlink is the link itself, with its target, never followed
    let l = format!("{d}/l");
    std::os::unix::fs::symlink("/dev/null", &l).unwrap();
    let e = observe_entry(&l, 1024, false).unwrap().unwrap();
    assert_eq!(e.meta.kind, Kind::Symlink);
    assert_eq!(e.link_target.as_deref(), Some("/dev/null"));
    assert_eq!(e.sha256, None);

    // a directory
    let sd = format!("{d}/sub");
    std::fs::create_dir(&sd).unwrap();
    let e = observe_entry(&sd, 1024, false).unwrap().unwrap();
    assert_eq!(e.meta.kind, Kind::Dir);
    assert_eq!(e.sha256, None);

    // absent: None (not an error); a symlink on the way: refused
    assert_eq!(observe_entry(&format!("{d}/none"), 1024, false), Ok(None));
    let ld = format!("{d}/ld");
    std::os::unix::fs::symlink(&sd, &ld).unwrap();
    std::fs::write(format!("{sd}/x"), b"x").unwrap();
    assert!(observe_entry(&format!("{ld}/x"), 1024, false).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_recorded_snapshot_matches_only_the_same_object_state() {
    let d = tmpdir("match");
    let f = format!("{d}/f");
    std::fs::write(&f, b"a").unwrap();
    let e = observe_entry(&f, 1024, false).unwrap().unwrap();
    let want = Snapshot {
        path: f.clone(),
        exists: true,
        kind: Some("file".into()),
        uid: Some(e.meta.uid),
        gid: Some(e.meta.gid),
        mode: Some(e.meta.mode),
        sha256: e.sha256.clone(),
        link_target: None,
    };
    assert!(nagiwrap::sysops::entry_matches(&want, &e));
    type Change = Box<dyn Fn(&mut Snapshot)>;
    let variants: Vec<Change> = vec![
        Box::new(|s| s.exists = false),
        Box::new(|s| s.kind = Some("directory".into())),
        Box::new(|s| s.uid = s.uid.map(|u| u + 1)),
        Box::new(|s| s.gid = s.gid.map(|g| g + 1)),
        Box::new(|s| s.mode = Some(0o777)),
        Box::new(|s| s.sha256 = Some("0".repeat(64))),
        Box::new(|s| s.link_target = Some("/x".into())),
    ];
    for v in variants {
        let mut w = want.clone();
        v(&mut w);
        assert!(!nagiwrap::sysops::entry_matches(&w, &e), "{w:?}");
    }
    // replaced by a different file with the same content: the content
    // matches, the identity (inode) is what `remove` re-checks
    std::fs::remove_file(&f).unwrap();
    std::fs::write(&f, b"a").unwrap();
    let e2 = observe_entry(&f, 1024, false).unwrap().unwrap();
    assert_eq!(e2.sha256, e.sha256);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn ss_listeners_are_read_with_their_holders_or_not_at_all() {
    // Phase 4-2-R1 (P42-NB01): every address family, every holder (pid)
    let t = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n\
LISTEN 0 4096 *:443 *:* users:((\"systemd\",pid=1,fd=40),(\"nagiwrap\",pid=4242,fd=3))\n\
LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"httpd\",pid=1234,fd=4),(\"httpd\",pid=1240,fd=4))\n\
LISTEN 0 511 [::]:80 [::]:* users:((\"httpd\",pid=1234,fd=5))\n\
LISTEN 0 128 127.0.0.1:631 0.0.0.0:*\n";
    let v = nagiwrap::parse::ss_listen_detail(t).unwrap();
    assert_eq!(v.len(), 4);
    assert_eq!(v[0].addr, "*");
    assert_eq!(v[0].port, 443);
    assert_eq!(
        v[0].procs,
        vec![("systemd".to_string(), 1), ("nagiwrap".to_string(), 4242)]
    );
    assert_eq!(v[2].addr, "[::]");
    assert_eq!(v[1].procs.len(), 2);
    // a listener without visible holders (no privilege) is kept as such
    assert!(v[3].procs.is_empty());
    // an unreadable line makes the whole listing unknown (never partial)
    for bad in [
        "h\nLISTEN 0 1 *:x *:*\n",
        "h\nLISTEN 0 1 *:443 *:* users:((\"systemd\",fd=40))\n",
        "h\nLISTEN 0\n",
    ] {
        assert!(nagiwrap::parse::ss_listen_detail(bad).is_none(), "{bad}");
    }
}
