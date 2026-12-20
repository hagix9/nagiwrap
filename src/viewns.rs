//! Phase 4-4-B-R1 (P44B-B01): the EL8 to EL10 view start in its own PID
//! namespace.
//!
//! On Rocky Linux 8 (kernel 4.18, systemd 239) a view could read other
//! processes' `/proc/<pid>/cmdline`, `status` and `mountinfo`: systemd 239
//! has no `ProtectProc=` / `ProcSubset=` / `PrivatePIDs=`, the kernel takes
//! no per-mount procfs options (`hidepid=invisible`, `subset=pid`), a
//! `hidepid=2` mount in the same PID namespace is ignored, and a remount
//! from a private mount namespace changes the host's `/proc` (one shared
//! superblock; measured on the real OS, design 36 §2). Only a new PID
//! namespace gives a procfs of its own that the host never sees.
//!
//! On EL9 / EL10, `ProtectProc=invisible` hides the processes of other uids
//! only: a view could read the other views and CGI supervisors, which run as
//! nagiwrap-view too and carry the waiting requests' `REMOTE_USER` and
//! `QUERY_STRING` in their environment (measured on the real OS, design 36).
//! Their view unit starts here as well (Owner approval for EL8 to EL10);
//! `ProtectProc=` and the unit's other protections stay.
//!
//! The EL8 to EL10 view units start here (EL7 keeps its own method) (`nagiwrap __view-ns`), as root with
//! the bounding set `CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SETPCAP`:
//!
//! - the parent (the unit's first main process) reads the account database
//!   (root-owned `/etc/passwd`, `/etc/group`), unshares the PID namespace and
//!   starts the child, which is PID 1 of the new namespace. It tells systemd
//!   that the child is the main process (`MAINPID=`, so the child's watchdog
//!   notifications are accepted with `NotifyAccess=main`), drops every
//!   privilege as below and only waits for the child (it stays only so that
//!   systemd cannot see the main process end before it read `MAINPID=`);
//! - the child (`__view-ns-init`, PID 1) makes a mount namespace of its own
//!   with private propagation, replaces the Nagios SSI directory with an
//!   empty read-only tmpfs (or, when it is absent, shadows the HTML parent
//!   with a read-only tmpfs of bind mounts that excludes `ssi`, so a host
//!   `ssi` directory created later cannot appear in this view either; the
//!   host SSI files must never be visible or executable to the CGI, and a
//!   symlink/non-directory there or an unconfirmed mount stops the start),
//!   mounts a new procfs on `/proc` (it shows the processes of this
//!   namespace only: the view, its executor and CGI), makes the kernel areas
//!   of it read-only again (what `ProtectKernelTunables=` did for the host's
//!   `/proc`), drops the bounding set, the inheritable set, the
//!   supplementary groups and the ids, verifies all of them in
//!   `/proc/self/status`, and only then runs the unchanged view
//!   (`viewd::view_main`), which installs its own filters.
//!
//! Nothing here reads the HTTP connection, a CGI input or a file a user
//! other than root can change. Any failure ends the start (fail closed):
//! there is no fallback to the view without the namespace.

/// The EL8 to EL10 view unit's start (root): `nagiwrap __view-ns --config FILE`.
pub const VIEW_NS_ARG: &str = "__view-ns";
/// The PID 1 of the new namespace: `nagiwrap __view-ns-init --config FILE`.
pub const VIEW_NS_INIT_ARG: &str = "__view-ns-init";
/// The view account, its primary group and the Nagios group (the view
/// units' former `User=`, `Group=`, `SupplementaryGroups=`).
pub const VIEW_USER: &str = "nagiwrap-view";
pub const VIEW_GROUP: &str = "nagiwrap-view";
pub const NAGIOS_GROUP: &str = "nagios";
/// The Nagios HTML directory and the SSI directory below it. The CGIs stat
/// `ssi/<file>.ssi` and print a permissions error (13) when the directory is
/// hidden with EACCES; the host SSI files can execute commands, so they must
/// never be visible or executable from the view. The view start replaces the
/// directory with an empty read-only tmpfs in its own mount namespace when it
/// exists. When it is absent, the start shadows the HTML parent with a
/// read-only tmpfs of bind mounts of the existing entries except `ssi`, so a
/// host `ssi` created after the view starts stays absent in this namespace
/// too (ENOENT prints no warning); anything else at that path or a failed
/// mount/check stops the start (fail closed).
pub const SSI_PARENT: &str = "/usr/share/nagios/html";
pub const SSI_DIR: &str = "/usr/share/nagios/html/ssi";

/// The SSI directory's parent: a real root-owned directory that group and
/// others cannot write. (The host HTML files are root's, like all RPM files.)
pub fn ssi_parent_ok(is_dir: bool, uid: u32, mode: u32) -> bool {
    is_dir && uid == 0 && mode & 0o022 == 0
}

/// The empty SSI tmpfs root: root-owned, not writable by anyone, searchable
/// by the CGI account, and exactly mode 0555.
pub fn ssi_dir_ok(is_dir: bool, uid: u32, gid: u32, mode: u32) -> bool {
    is_dir && uid == 0 && gid == 0 && mode & 0o7777 == 0o555
}

/// The topmost mount at `path` in `mountinfo` is a read-only, nosuid, nodev,
/// noexec tmpfs (the empty SSI directory the start mounted).
pub fn ssi_mounted(mountinfo: &str, path: &str) -> bool {
    let Some(row) = mountinfo
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .rfind(|f| f.len() > 5 && f[4] == path)
    else {
        return false;
    };
    let Some(sep) = row.iter().position(|x| *x == "-") else {
        return false;
    };
    if row.len() < sep + 4 || row[sep + 1] != "tmpfs" {
        return false;
    }
    ["ro", "nosuid", "nodev", "noexec"]
        .iter()
        .all(|o| row[5].split(',').any(|x| x == *o))
}

/// The kernel areas of `/proc` mounted read-only again in the new procfs
/// at least (systemd 239's `ProtectKernelTunables=` list for `/proc`);
/// absent ones are skipped. Whatever else the unit placed under the old
/// `/proc` is carried over as well (`proc_layout`).
pub const PROC_READ_ONLY: [&str; 9] = [
    "/proc/sys",
    "/proc/sysrq-trigger",
    "/proc/latency_stats",
    "/proc/acpi",
    "/proc/timer_stats",
    "/proc/asound",
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
];

#[cfg(target_os = "linux")]
const EXIT_START: i32 = 70;
const EXIT_REFUSED: i32 = 78;

fn log_line(l: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{}", l);
}

/// The ids the view runs with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ids {
    pub uid: u32,
    pub gid: u32,
    /// The supplementary groups: the primary group and the Nagios group.
    pub groups: Vec<u32>,
}

/// The ids from the account database: the view account's uid, its group's
/// gid (`VIEW_GROUP`) and the Nagios group. Root never runs the view: a uid
/// or gid 0 is refused.
pub fn ids_from(passwd: &str, group: &str) -> Result<Ids, &'static str> {
    let field = |text: &str, name: &str, idx: usize| -> Result<u32, &'static str> {
        let mut found = None;
        for line in text.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() > idx && f[0] == name {
                if found.is_some() {
                    return Err("account_duplicate");
                }
                found = Some(f[idx].parse::<u32>().map_err(|_| "account_parse")?);
            }
        }
        found.ok_or("account_missing")
    };
    let uid = field(passwd, VIEW_USER, 2)?;
    let gid = field(group, VIEW_GROUP, 2)?;
    let nagios = field(group, NAGIOS_GROUP, 2)?;
    if [uid, gid, nagios].iter().any(|x| *x == 0 || *x == u32::MAX) {
        return Err("account_root");
    }
    let mut groups = vec![gid];
    if nagios != gid {
        groups.push(nagios);
    }
    Ok(Ids { uid, gid, groups })
}

/// The check after the drop, from `/proc/self/status`: the real, effective,
/// saved and file-system uid and gid are the view's, the supplementary
/// groups are exactly `groups`, every capability set (inheritable,
/// permitted, effective, bounding, ambient) is empty and `no_new_privs` is
/// set. A missing line is a failure.
pub fn verify_dropped(status: &str, ids: &Ids) -> Result<(), &'static str> {
    let line = |k: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(k))
            .map(str::trim)
    };
    let four = |k: &str, want: u32| -> bool {
        line(k).is_some_and(|v| {
            let x: Vec<&str> = v.split_whitespace().collect();
            x.len() == 4 && x.iter().all(|n| n.parse::<u32>().ok() == Some(want))
        })
    };
    if !four("Uid:", ids.uid) {
        return Err("drop_uid");
    }
    if !four("Gid:", ids.gid) {
        return Err("drop_gid");
    }
    let mut have: Vec<u32> = match line("Groups:") {
        Some(v) => v
            .split_whitespace()
            .map(|n| n.parse::<u32>().map_err(|_| "drop_groups"))
            .collect::<Result<_, _>>()?,
        None => return Err("drop_groups"),
    };
    have.sort_unstable();
    have.dedup();
    let mut want = ids.groups.clone();
    want.sort_unstable();
    want.dedup();
    if have != want {
        return Err("drop_groups");
    }
    for k in ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"] {
        match line(k) {
            Some(v) if u64::from_str_radix(v, 16) == Ok(0) => {}
            _ => return Err("drop_capabilities"),
        }
    }
    if line("NoNewPrivs:") != Some("1") {
        return Err("drop_no_new_privs");
    }
    Ok(())
}

/// One mount the unit placed under the old `/proc` (systemd's
/// `ProtectKernelTunables=` and similar): its path, whether it is
/// read-only, and whether it is an area of procfs itself (made read-only
/// again in the new procfs) or another object bound over a procfs name
/// (systemd's inaccessible file over `/proc/kallsyms`, `/proc/kcore`;
/// bound again over the same name in the new procfs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcSub {
    pub path: String,
    pub read_only: bool,
    pub procfs: bool,
}

/// The mounts below `/proc` in `mountinfo` (the mount namespace before the
/// new procfs), each path once (the last, topmost mount at a path counts).
/// An automount (`autofs`, systemd's binfmt_misc point) is not carried
/// over: in the new procfs that directory stays empty. A mount point with
/// an escaped character or a line that cannot be read refuses the start.
pub fn proc_layout(mountinfo: &str) -> Result<Vec<ProcSub>, &'static str> {
    let mut out: Vec<ProcSub> = Vec::new();
    for line in mountinfo.lines().filter(|l| !l.trim().is_empty()) {
        let f: Vec<&str> = line.split(' ').collect();
        let sep = f.iter().position(|x| *x == "-").ok_or("proc_layout")?;
        if f.len() < 6 || sep < 6 || f.len() < sep + 3 {
            return Err("proc_layout");
        }
        let point = f[4];
        if !point.starts_with("/proc/") {
            continue;
        }
        if point.contains('\\') {
            return Err("proc_layout");
        }
        let fstype = f[sep + 1];
        if fstype == "autofs" {
            continue;
        }
        let read_only = f[5].split(',').any(|o| o == "ro");
        let sub = ProcSub {
            path: point.to_string(),
            read_only,
            procfs: fstype == "proc",
        };
        out.retain(|o| o.path != sub.path);
        out.push(sub);
    }
    Ok(out)
}

/// After the new procfs and the carried-over mounts: the topmost mount at
/// `/proc` is a procfs other than `old_dev` (the previous one), every
/// `want` path is mounted on top of it and read-only, the procfs areas
/// come from the new procfs, and the other objects are not a procfs.
pub fn layered_ok(mountinfo: &str, old_dev: &str, want: &[ProcSub]) -> bool {
    let rows: Vec<Vec<&str>> = mountinfo
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.split(' ').collect())
        .collect();
    let top = |p: &str| rows.iter().rev().find(|r| r.len() > 5 && r[4] == p);
    fn fstype<'a>(r: &[&'a str]) -> &'a str {
        r.iter()
            .position(|x| *x == "-")
            .and_then(|i| r.get(i + 1).copied())
            .unwrap_or("")
    }
    let Some(proc_row) = top("/proc") else {
        return false;
    };
    let new_dev = proc_row[2];
    if fstype(proc_row) != "proc" || new_dev == old_dev {
        return false;
    }
    let proc_index = rows
        .iter()
        .rposition(|r| r.len() > 5 && r[4] == "/proc")
        .unwrap_or(0);
    want.iter().all(|w| {
        let Some(i) = rows.iter().rposition(|r| r.len() > 5 && r[4] == w.path) else {
            return false;
        };
        let r = &rows[i];
        i > proc_index
            && r[5].split(',').any(|o| o == "ro")
            && if w.procfs {
                r[2] == new_dev && fstype(r) == "proc"
            } else {
                fstype(r) != "proc"
            }
    })
}

/// The child's check of the new procfs: exactly one process is visible
/// (this one, PID 1) and `/proc/self` is it.
pub fn only_self_visible(pids: &[String], self_link: &str) -> bool {
    pids.len() == 1 && pids[0] == "1" && self_link == "1"
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use rustix::mount::{MountFlags, MountPropagationFlags};
    use rustix::thread::{CapabilitySet, CapabilitySets};

    fn status() -> String {
        crate::safefs::read_text("/proc/self/status", 64 * 1024).unwrap_or_default()
    }

    fn read_ids() -> Result<Ids, &'static str> {
        let p = crate::safefs::read_text("/etc/passwd", 4 * 1024 * 1024)
            .map_err(|_| "passwd_unreadable")?;
        let g = crate::safefs::read_text("/etc/group", 4 * 1024 * 1024)
            .map_err(|_| "group_unreadable")?;
        ids_from(&p, &g)
    }

    fn start_checks() -> Result<(), &'static str> {
        if !rustix::process::geteuid().is_root() {
            return Err("not_root");
        }
        match crate::sandbox::parse_threads(&status()) {
            Some(1) => Ok(()),
            _ => Err("threads"),
        }
    }

    /// Every privilege of this (single-threaded) process: the bounding set
    /// (`CAP_SETPCAP` last), the inheritable set, then the groups and ids
    /// (the setresuid to a non-zero uid clears the permitted, effective and
    /// ambient sets), `no_new_privs`, and the check of all of them.
    pub(super) fn drop_privileges(ids: &Ids) -> Result<(), &'static str> {
        use rustix::thread as t;
        for cap in CapabilitySet::all().iter() {
            if cap == CapabilitySet::SETPCAP {
                continue;
            }
            match t::remove_capability_from_bounding_set(cap) {
                Ok(()) | Err(rustix::io::Errno::INVAL) => {}
                Err(_) => return Err("drop_bounding"),
            }
        }
        t::remove_capability_from_bounding_set(CapabilitySet::SETPCAP)
            .map_err(|_| "drop_bounding")?;
        let now = t::capabilities(None).map_err(|_| "drop_inheritable")?;
        t::set_capabilities(
            None,
            CapabilitySets {
                effective: now.effective,
                permitted: now.permitted,
                inheritable: CapabilitySet::empty(),
            },
        )
        .map_err(|_| "drop_inheritable")?;
        let groups: Vec<rustix::process::Gid> = ids
            .groups
            .iter()
            .map(|g| rustix::process::Gid::from_raw(*g))
            .collect();
        t::set_thread_groups(&groups).map_err(|_| "drop_groups")?;
        let g = rustix::process::Gid::from_raw(ids.gid);
        t::set_thread_res_gid(g, g, g).map_err(|_| "drop_gid")?;
        let u = rustix::process::Uid::from_raw(ids.uid);
        t::set_thread_res_uid(u, u, u).map_err(|_| "drop_uid")?;
        t::set_no_new_privs(true).map_err(|_| "drop_no_new_privs")?;
        verify_dropped(&status(), ids)?;
        // a regain must fail now
        let root = rustix::process::Uid::ROOT;
        if t::set_thread_res_uid(root, root, root).is_ok() {
            return Err("drop_regain");
        }
        Ok(())
    }

    pub(super) fn parent(args: &[String]) -> Result<i32, &'static str> {
        start_checks()?;
        let ids = read_ids()?;
        // the PID namespace only: this process stays in its own (the host's
        // procfs keeps working here); its first child is PID 1 of the new one
        #[allow(deprecated)]
        // rustix 1.1 deprecates the safe `unshare` because of
        // `UnshareFlags::FILES` (a descriptor table shared with other
        // threads); `NEWPID` changes no descriptor table, and this process
        // has one thread (checked above)
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWPID).map_err(|_| "unshare_pid")?;
        let mut cmd = std::process::Command::new("/proc/self/exe");
        cmd.arg(VIEW_NS_INIT_ARG).args(args);
        // the child's own watchdog check compares WATCHDOG_PID with its pid
        // as it sees it (1); systemd accepts its notifications once it is
        // the main process (MAINPID= below)
        if std::env::var_os("WATCHDOG_PID").is_some() {
            cmd.env("WATCHDOG_PID", "1");
        }
        let mut child = cmd.spawn().map_err(|_| "spawn")?;
        if !crate::watchdog::notify(&format!("MAINPID={}", child.id())) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("notify_mainpid");
        }
        // the connection is the child's: this process keeps no copy of it
        let null = std::fs::File::open("/dev/null").map_err(|_| "dev_null")?;
        rustix::stdio::dup2_stdin(&null).map_err(|_| "stdin")?;
        drop(null);
        if let Err(why) = drop_privileges(&ids) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(why);
        }
        if crate::sandbox::apply(crate::sandbox::Role::View).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return Err("parent_filter");
        }
        let st = child.wait().map_err(|_| "wait")?;
        Ok(st.code().unwrap_or(EXIT_START))
    }

    /// Hide the host's SSI files from the CGIs with an empty read-only tmpfs
    /// at [`SSI_DIR`], in this mount namespace only. When the host SSI
    /// directory is absent, shadow [`SSI_PARENT`] with a read-only tmpfs
    /// containing read-only bind mounts of the existing entries except `ssi`:
    /// the host HTML tree is a shared mount, so simply skipping the mount
    /// would let an `ssi` directory created on the host after the view start
    /// appear through it. A symlink/non-directory at `ssi`, an unsupported
    /// top-level entry, or a mount that cannot be confirmed stops the start
    /// (fail closed).
    fn isolate_ssi() -> Result<(), &'static str> {
        use rustix::mount::{mount, MountFlags};
        let parent = rustix::fs::lstat(SSI_PARENT).map_err(|_| "ssi_parent")?;
        let is_dir = rustix::fs::FileType::from_raw_mode(parent.st_mode as _)
            == rustix::fs::FileType::Directory;
        if !ssi_parent_ok(is_dir, parent.st_uid, parent.st_mode as u32) {
            return Err("ssi_parent");
        }
        match rustix::fs::lstat(SSI_DIR) {
            Err(rustix::io::Errno::NOENT) => return shadow_html_without_ssi(),
            Ok(st)
                if rustix::fs::FileType::from_raw_mode(st.st_mode as _)
                    == rustix::fs::FileType::Directory => {}
            _ => return Err("ssi_layout"),
        }
        mount(
            "tmpfs",
            SSI_DIR,
            "tmpfs",
            MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            c"mode=0555",
        )
        .map_err(|_| "ssi_isolation")?;
        let st = rustix::fs::lstat(SSI_DIR).map_err(|_| "ssi_isolation")?;
        let is_dir =
            rustix::fs::FileType::from_raw_mode(st.st_mode as _) == rustix::fs::FileType::Directory;
        if !ssi_dir_ok(is_dir, st.st_uid, st.st_gid, st.st_mode as u32) {
            return Err("ssi_isolation");
        }
        let mi = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| "ssi_isolation")?;
        if !ssi_mounted(&mi, SSI_DIR) {
            return Err("ssi_isolation");
        }
        let mut entries = std::fs::read_dir(SSI_DIR).map_err(|_| "ssi_isolation")?;
        if entries.next().is_some() {
            return Err("ssi_isolation");
        }
        Ok(())
    }

    /// When the host SSI directory is absent at start, cover the HTML parent
    /// with a read-only tmpfs holding read-only bind mounts of every existing
    /// top-level entry except `ssi`. The host directory stays untouched; the
    /// bind mounts refer to the injected entries and the parent tmpfs has no
    /// `ssi` name, so a host `ssi` created later is hidden from this view.
    fn shadow_html_without_ssi() -> Result<(), &'static str> {
        use rustix::fd::AsRawFd;
        use rustix::fs::{fstat, mkdir, open, openat, Mode, OFlags};
        use rustix::mount::{mount, mount_bind, mount_remount, MountFlags};

        let parent_fd = open(
            SSI_PARENT,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| "ssi_isolation")?;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(SSI_PARENT).map_err(|_| "ssi_isolation")? {
            let entry = entry.map_err(|_| "ssi_isolation")?;
            let name = entry.file_name().into_string().map_err(|_| "ssi_layout")?;
            if name.is_empty()
                || name == "."
                || name == ".."
                || name == "ssi"
                || name.contains('/')
                || name.contains('\0')
                || names.len() >= 1024
            {
                return Err("ssi_layout");
            }
            names.push(name);
        }
        names.sort();
        let mut entries = Vec::new();
        for name in names {
            let fd = openat(
                &parent_fd,
                name.as_str(),
                OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| "ssi_layout")?;
            let st = fstat(&fd).map_err(|_| "ssi_layout")?;
            let is_dir = match rustix::fs::FileType::from_raw_mode(st.st_mode as _) {
                rustix::fs::FileType::Directory => true,
                rustix::fs::FileType::RegularFile => false,
                _ => return Err("ssi_layout"),
            };
            entries.push((name, fd, is_dir));
        }
        mount(
            "tmpfs",
            SSI_PARENT,
            "tmpfs",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            c"mode=0755",
        )
        .map_err(|_| "ssi_isolation")?;
        let ro = MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        for (name, fd, is_dir) in &entries {
            let target = format!("{SSI_PARENT}/{name}");
            if *is_dir {
                mkdir(target.as_str(), Mode::from_raw_mode(0o755)).map_err(|_| "ssi_isolation")?;
            } else {
                let f = open(
                    target.as_str(),
                    OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o644),
                )
                .map_err(|_| "ssi_isolation")?;
                drop(f);
            }
            let source = format!("/proc/self/fd/{}", fd.as_raw_fd());
            mount_bind(source.as_str(), target.as_str()).map_err(|_| "ssi_isolation")?;
            mount_remount(target.as_str(), ro | MountFlags::BIND, c"")
                .map_err(|_| "ssi_isolation")?;
        }
        mount_remount(SSI_PARENT, ro, c"").map_err(|_| "ssi_isolation")?;
        match rustix::fs::lstat(SSI_DIR) {
            Err(rustix::io::Errno::NOENT) => {}
            _ => return Err("ssi_isolation"),
        }
        let mi = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| "ssi_isolation")?;
        if !ssi_mounted(&mi, SSI_PARENT) {
            return Err("ssi_isolation");
        }
        Ok(())
    }

    pub(super) fn init(args: &[String], then: fn(&[String]) -> i32) -> Result<i32, &'static str> {
        start_checks()?;
        if rustix::process::getpid().as_raw_nonzero().get() != 1 {
            return Err("not_pid1");
        }
        let ids = read_ids()?;
        // a mount namespace of this process, nothing propagates to or from
        // the host's
        #[allow(deprecated)]
        // see `parent`: no descriptor table is unshared
        rustix::thread::unshare(rustix::thread::UnshareFlags::NEWNS).map_err(|_| "unshare_mnt")?;
        rustix::mount::mount_change(
            "/",
            MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
        )
        .map_err(|_| "propagation")?;
        isolate_ssi()?;
        // what the unit placed under the old /proc, and the old procfs's
        // device: carried over below, then checked
        let before = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| "proc_layout")?;
        let layout = proc_layout(&before)?;
        let old_dev = before
            .lines()
            .map(|l| l.split(' ').collect::<Vec<_>>())
            .rfind(|f| f.len() > 5 && f[4] == "/proc")
            .map(|f| f[2].to_string())
            .ok_or("proc_layout")?;
        // the objects bound over procfs names (systemd's inaccessible file):
        // held open (O_PATH) now, bound again over the same names in the
        // new procfs through /proc/self/fd
        let mut held = Vec::new();
        for sub in layout.iter().filter(|s| !s.procfs) {
            let fd = rustix::fs::open(
                sub.path.as_str(),
                rustix::fs::OFlags::PATH
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| "proc_layout")?;
            held.push((sub.path.clone(), fd));
        }
        rustix::mount::mount(
            "proc",
            "/proc",
            "proc",
            MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
            c"hidepid=2",
        )
        .map_err(|_| "mount_proc")?;
        let fs = rustix::fs::statfs("/proc").map_err(|_| "proc_check")?;
        if fs.f_type != rustix::fs::PROC_SUPER_MAGIC {
            return Err("proc_check");
        }
        let mut pids: Vec<String> = std::fs::read_dir("/proc")
            .map_err(|_| "proc_check")?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .collect();
        pids.sort();
        let me = std::fs::read_link("/proc/self")
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        if !only_self_visible(&pids, &me) {
            return Err("proc_not_private");
        }
        // the procfs areas: the fixed list and every procfs area the unit
        // had made read-only, each once
        let mut want: Vec<ProcSub> = Vec::new();
        for p in PROC_READ_ONLY {
            match rustix::fs::lstat(p) {
                Ok(_) => want.push(ProcSub {
                    path: p.to_string(),
                    read_only: true,
                    procfs: true,
                }),
                Err(rustix::io::Errno::NOENT) => {}
                Err(_) => return Err("proc_read_only"),
            }
        }
        for sub in layout.iter().filter(|s| s.procfs && s.read_only) {
            if !want.iter().any(|w| w.path == sub.path) {
                want.push(sub.clone());
            }
        }
        let ro = MountFlags::BIND
            | MountFlags::RDONLY
            | MountFlags::NOSUID
            | MountFlags::NODEV
            | MountFlags::NOEXEC;
        for w in &want {
            rustix::mount::mount_bind(w.path.as_str(), w.path.as_str())
                .map_err(|_| "proc_read_only")?;
            rustix::mount::mount_remount(w.path.as_str(), ro, "").map_err(|_| "proc_read_only")?;
        }
        for (path, fd) in &held {
            use std::os::fd::AsRawFd;
            let src = format!("/proc/self/fd/{}", fd.as_raw_fd());
            rustix::mount::mount_bind(src.as_str(), path.as_str()).map_err(|_| "proc_hidden")?;
            rustix::mount::mount_remount(path.as_str(), ro, "").map_err(|_| "proc_hidden")?;
            want.push(ProcSub {
                path: path.clone(),
                read_only: true,
                procfs: false,
            });
        }
        drop(held);
        let after = std::fs::read_to_string("/proc/self/mountinfo").map_err(|_| "proc_layout")?;
        if !layered_ok(&after, &old_dev, &want) {
            return Err("proc_layout_check");
        }
        drop_privileges(&ids)?;
        // as PID 1 of its namespace this process gets no SIGTERM (it has no
        // handler); when the start parent ends (systemd's stop sends SIGTERM
        // to the unit's processes), the kernel ends this one with SIGKILL.
        // Set after the drop: a change of credentials clears it.
        rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))
            .map_err(|_| "parent_death_signal")?;
        if rustix::process::parent_process_death_signal()
            .ok()
            .flatten()
            != Some(rustix::process::Signal::KILL)
        {
            return Err("parent_death_signal");
        }
        Ok(then(args))
    }
}

/// `nagiwrap __view-ns --config FILE` (the EL8 to EL10 view units, root).
pub fn ns_main(args: &[String]) -> i32 {
    #[cfg(target_os = "linux")]
    {
        match imp::parent(args) {
            Ok(code) => code,
            Err(why) => {
                log_line(&format!(
                    "nagiwrap-view: event=start_failed reason=ns_{why}"
                ));
                if why == "not_root" {
                    EXIT_REFUSED
                } else {
                    EXIT_START
                }
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        log_line("nagiwrap-view: event=start_failed reason=ns_unsupported");
        EXIT_REFUSED
    }
}

/// `nagiwrap __view-ns-init --config FILE` (PID 1 of the new namespace).
pub fn ns_init_main(args: &[String]) -> i32 {
    init_then(args, crate::viewd::view_main)
}

/// The PID 1 start, then `then` unprivileged. The product binary calls it
/// only with the view (`ns_init_main`); the Phase 4-4-B-R1 D3 probe, a
/// separate test program built from this crate and never installed by
/// Nagiwrap, calls it with its own attempts so that it runs after the very
/// same start as the view (P44B-N02).
pub fn init_then(args: &[String], then: fn(&[String]) -> i32) -> i32 {
    #[cfg(target_os = "linux")]
    {
        match imp::init(args, then) {
            Ok(code) => code,
            Err(why) => {
                log_line(&format!(
                    "nagiwrap-view: event=start_failed reason=ns_{why}"
                ));
                EXIT_REFUSED
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (args, then);
        log_line("nagiwrap-view: event=start_failed reason=ns_unsupported");
        EXIT_REFUSED
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\nnagios:x:988:988::/var/spool/nagios:/sbin/nologin\nnagiwrap-view:x:987:984::/:/sbin/nologin\n";
    const GROUP: &str = "root:x:0:\nnagios:x:988:nagiwrap-view\nnagiwrap-view:x:984:\n";

    fn ids() -> Ids {
        Ids {
            uid: 987,
            gid: 984,
            groups: vec![984, 988],
        }
    }

    fn status(uid: &str, gid: &str, groups: &str, caps: [&str; 5], nnp: &str) -> String {
        format!(
            "Name:\tnagiwrap\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t{groups}\nNoNewPrivs:\t{nnp}\nCapInh:\t{}\nCapPrm:\t{}\nCapEff:\t{}\nCapBnd:\t{}\nCapAmb:\t{}\n",
            caps[0], caps[1], caps[2], caps[3], caps[4]
        )
    }
    const Z: &str = "0000000000000000";

    #[test]
    fn ids_come_from_the_account_database() {
        assert_eq!(ids_from(PASSWD, GROUP), Ok(ids()));
    }

    #[test]
    fn missing_duplicate_or_root_accounts_are_refused() {
        assert_eq!(
            ids_from("root:x:0:0::/:/bin/sh\n", GROUP),
            Err("account_missing")
        );
        let dup = format!("{PASSWD}nagiwrap-view:x:990:984::/:/sbin/nologin\n");
        assert_eq!(ids_from(&dup, GROUP), Err("account_duplicate"));
        let root = PASSWD.replace("nagiwrap-view:x:987", "nagiwrap-view:x:0");
        assert_eq!(ids_from(&root, GROUP), Err("account_root"));
        assert_eq!(
            ids_from(PASSWD, "nagiwrap-view:x:984:\n"),
            Err("account_missing")
        );
        assert_eq!(
            ids_from(PASSWD, "nagios:x:x:\nnagiwrap-view:x:984:\n"),
            Err("account_parse")
        );
    }

    #[test]
    fn the_dropped_state_is_accepted_only_when_complete() {
        let ok = status(
            "987\t987\t987\t987",
            "984\t984\t984\t984",
            "984 988 988",
            [Z; 5],
            "1",
        );
        assert_eq!(verify_dropped(&ok, &ids()), Ok(()));
        // a saved or file-system id left at root
        let s = status(
            "987\t987\t0\t987",
            "984\t984\t984\t984",
            "984 988",
            [Z; 5],
            "1",
        );
        assert_eq!(verify_dropped(&s, &ids()), Err("drop_uid"));
        let s = status(
            "987\t987\t987\t987",
            "984\t984\t984\t0",
            "984 988",
            [Z; 5],
            "1",
        );
        assert_eq!(verify_dropped(&s, &ids()), Err("drop_gid"));
        // another supplementary group, or one missing
        let s = status(
            "987\t987\t987\t987",
            "984\t984\t984\t984",
            "0 984 988",
            [Z; 5],
            "1",
        );
        assert_eq!(verify_dropped(&s, &ids()), Err("drop_groups"));
        let s = status(
            "987\t987\t987\t987",
            "984\t984\t984\t984",
            "984",
            [Z; 5],
            "1",
        );
        assert_eq!(verify_dropped(&s, &ids()), Err("drop_groups"));
        // any capability set not empty
        for i in 0..5 {
            let mut c = [Z; 5];
            c[i] = "0000000000200000";
            let s = status(
                "987\t987\t987\t987",
                "984\t984\t984\t984",
                "984 988",
                c,
                "1",
            );
            assert_eq!(
                verify_dropped(&s, &ids()),
                Err("drop_capabilities"),
                "set {i}"
            );
        }
        let s = status(
            "987\t987\t987\t987",
            "984\t984\t984\t984",
            "984 988",
            [Z; 5],
            "0",
        );
        assert_eq!(verify_dropped(&s, &ids()), Err("drop_no_new_privs"));
        // a missing line is a failure
        assert_eq!(
            verify_dropped("Uid:\t987\t987\t987\t987\n", &ids()),
            Err("drop_gid")
        );
        let no_amb = ok.replace("CapAmb:\t0000000000000000\n", "");
        assert_eq!(verify_dropped(&no_amb, &ids()), Err("drop_capabilities"));
    }

    #[test]
    fn the_ssi_mount_checks_accept_only_an_empty_read_only_tmpfs() {
        let mi = "\
24 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
90 24 0:53 / /usr/share/nagios/html/ssi ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,seclabel,mode=555
";
        assert!(ssi_mounted(mi, SSI_DIR));
        // a later mount at the same path is the topmost one and must count
        let top_rw = format!("{mi}91 90 0:54 / /usr/share/nagios/html/ssi rw,nosuid,nodev,noexec - tmpfs tmpfs rw,mode=755\n");
        assert!(!ssi_mounted(&top_rw, SSI_DIR));
        let top_xfs = format!("{mi}91 90 8:1 / /usr/share/nagios/html/ssi ro,nosuid,nodev,noexec - xfs /dev/sda1 rw\n");
        assert!(!ssi_mounted(&top_xfs, SSI_DIR));
        // no mount, another path, a writable mount, missing flags, a symlink
        // target path text (escaped) or a malformed line
        assert!(!ssi_mounted("", SSI_DIR));
        assert!(!ssi_mounted(mi, "/usr/share/nagios/html"));
        // absent SSI: the HTML parent itself is a read-only tmpfs shadow
        let shadow = "90 24 0:53 / /usr/share/nagios/html ro,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,seclabel,mode=755\n";
        assert!(ssi_mounted(shadow, SSI_PARENT));
        assert!(!ssi_mounted(shadow, SSI_DIR));
        for opt in [
            "rw",
            "rw,nodev,noexec",
            "ro,nodev,noexec",
            "ro,nosuid,noexec",
            "ro,nosuid,nodev",
        ] {
            let line = format!(
                "90 24 0:53 / /usr/share/nagios/html/ssi {opt} - tmpfs tmpfs rw,mode=555\n"
            );
            assert!(!ssi_mounted(&line, SSI_DIR), "{opt}");
        }
        assert!(!ssi_mounted(
            "90 24 0:53 / /usr/share/nagios/html/ssi ro,nosuid,nodev,noexec - tmpfs tmpfs\n",
            SSI_DIR
        ));
        // parent: a real root-owned directory not group/other writable
        assert!(ssi_parent_ok(true, 0, 0o755));
        assert!(ssi_parent_ok(true, 0, 0o555));
        assert!(!ssi_parent_ok(false, 0, 0o755));
        assert!(!ssi_parent_ok(true, 1000, 0o755));
        assert!(!ssi_parent_ok(true, 0, 0o775));
        assert!(!ssi_parent_ok(true, 0, 0o757));
        // directory root: exactly 0555 root:root and a directory
        assert!(ssi_dir_ok(true, 0, 0, 0o40555));
        for bad in [
            (false, 0, 0, 0o40555),
            (true, 1, 0, 0o40555),
            (true, 0, 1, 0o40555),
            (true, 0, 0, 0o40755),
            (true, 0, 0, 0o40550),
        ] {
            assert!(!ssi_dir_ok(bad.0, bad.1, bad.2, bad.3), "{bad:?}");
        }
    }

    #[test]
    fn the_new_procfs_must_show_only_this_process() {
        assert!(only_self_visible(&["1".into()], "1"));
        assert!(!only_self_visible(&["1".into(), "2".into()], "1"));
        assert!(!only_self_visible(&["4242".into()], "4242"));
        assert!(!only_self_visible(&["1".into()], ""));
        assert!(!only_self_visible(&[], "1"));
    }
    // the view unit's mounts under /proc on r8 (Rocky Linux 8.10, systemd 239), as mountinfo lists them
    const BEFORE: &str = "\
24 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw
60 24 0:43 / /proc/sys/fs/binfmt_misc rw,relatime shared:13 - autofs systemd-1 rw,fd=32
70 24 0:5 /acpi /proc/acpi ro,nosuid,nodev,noexec,relatime - proc proc rw
71 24 0:5 /bus /proc/bus ro,nosuid,nodev,noexec,relatime - proc proc rw
72 24 0:5 /fs /proc/fs ro,nosuid,nodev,noexec,relatime - proc proc rw
73 24 0:5 /irq /proc/irq ro,nosuid,nodev,noexec,relatime - proc proc rw
74 24 0:24 /systemd/inaccessible/reg /proc/kallsyms ro,nosuid,nodev - tmpfs tmpfs rw,seclabel,mode=755
75 24 0:24 /systemd/inaccessible/reg /proc/kcore ro,nosuid,nodev - tmpfs tmpfs rw,seclabel,mode=755
76 24 0:5 /mtrr /proc/mtrr ro,nosuid,nodev,noexec,relatime - proc proc rw
77 24 0:5 /scsi /proc/scsi ro,nosuid,nodev,noexec,relatime - proc proc rw
78 24 0:5 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw
79 78 0:43 / /proc/sys/fs/binfmt_misc rw,relatime - autofs systemd-1 rw,fd=32
80 24 0:5 /sysrq-trigger /proc/sysrq-trigger ro,nosuid,nodev,noexec,relatime - proc proc rw
81 1 0:30 / /var/lib/nagiwrap/view ro,nosuid - xfs /dev/sda1 rw
";

    fn new_layer(skip: &str, rw: &str) -> String {
        let mut s =
            format!("{BEFORE}90 24 0:53 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n");
        for (p, src) in [
            ("/proc/sys", "0:53 /sys"),
            ("/proc/sysrq-trigger", "0:53 /sysrq-trigger"),
            ("/proc/acpi", "0:53 /acpi"),
            ("/proc/bus", "0:53 /bus"),
            ("/proc/fs", "0:53 /fs"),
            ("/proc/irq", "0:53 /irq"),
            ("/proc/mtrr", "0:53 /mtrr"),
            ("/proc/scsi", "0:53 /scsi"),
        ] {
            if p == skip {
                continue;
            }
            let o = if p == rw { "rw" } else { "ro" };
            s.push_str(&format!(
                "91 90 {src} {p} {o},nosuid,nodev,noexec,relatime - proc proc rw\n"
            ));
        }
        for p in ["/proc/kallsyms", "/proc/kcore"] {
            if p == skip {
                continue;
            }
            s.push_str(&format!("92 90 0:24 /systemd/inaccessible/reg {p} ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n"));
        }
        s
    }

    fn want() -> Vec<ProcSub> {
        let mut w: Vec<ProcSub> = proc_layout(BEFORE).unwrap();
        w.retain(|s| s.read_only);
        w
    }

    #[test]
    fn the_units_proc_mounts_are_read_with_their_kind() {
        let l = proc_layout(BEFORE).unwrap();
        let paths: Vec<&str> = l.iter().map(|s| s.path.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/proc/acpi",
                "/proc/bus",
                "/proc/fs",
                "/proc/irq",
                "/proc/kallsyms",
                "/proc/kcore",
                "/proc/mtrr",
                "/proc/scsi",
                "/proc/sys",
                "/proc/sysrq-trigger"
            ]
        );
        assert!(l.iter().all(|s| s.read_only));
        let hidden: Vec<&str> = l
            .iter()
            .filter(|s| !s.procfs)
            .map(|s| s.path.as_str())
            .collect();
        assert_eq!(hidden, ["/proc/kallsyms", "/proc/kcore"]);
        // the automount and the mounts outside /proc are not carried over
        assert!(!paths
            .iter()
            .any(|p| p.contains("binfmt_misc") || !p.starts_with("/proc/")));
        // a line that cannot be read, or an escaped name, refuses the start
        assert!(proc_layout("24 1 0:21 / /proc rw\n").is_err());
        assert!(proc_layout("70 24 0:5 /a /proc/a\\040b ro - proc proc rw\n").is_err());
        assert_eq!(proc_layout("").unwrap(), Vec::new());
    }

    #[test]
    fn the_new_procfs_carries_every_restriction_of_the_unit() {
        let w = want();
        assert!(layered_ok(&new_layer("", ""), "0:21", &w));
        // the old procfs again, or no new one
        assert!(!layered_ok(&new_layer("", ""), "0:53", &w));
        assert!(!layered_ok(BEFORE, "0:21", &w));
        // one area left out, or left writable, or the hidden file not hidden again
        for p in [
            "/proc/sys",
            "/proc/mtrr",
            "/proc/kcore",
            "/proc/kallsyms",
            "/proc/sysrq-trigger",
        ] {
            assert!(!layered_ok(&new_layer(p, ""), "0:21", &w), "{p} missing");
        }
        assert!(!layered_ok(&new_layer("", "/proc/sys"), "0:21", &w));
        assert!(!layered_ok(&new_layer("", "/proc/scsi"), "0:21", &w));
        // a procfs area taken from the old procfs (below the new one) does not count
        let old_only = new_layer("/proc/bus", "");
        assert!(!layered_ok(&old_only, "0:21", &w));
    }
    #[test]
    fn the_el8_to_el10_view_units_start_in_a_namespace() {
        for (os, unit) in [
            (
                "el8",
                include_str!("../assets/units/nagiwrap-view@.el8.service"),
            ),
            (
                "el9/10",
                include_str!("../assets/units/nagiwrap-view@.service"),
            ),
        ] {
            let lines: Vec<&str> = unit.lines().filter(|l| !l.starts_with('#')).collect();
            let has = |l: &str| lines.contains(&l);
            assert!(
                has("ExecStart=/usr/local/libexec/nagiwrap/nagiwrap __view-ns --config /etc/nagiwrap/web.conf"),
                "{os}"
            );
            assert!(
                has("CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SETPCAP"),
                "{os}"
            );
            for l in [
                "RestrictNamespaces=pid mnt",
                "SystemCallFilter=mount",
                "NoNewPrivileges=yes",
                "NotifyAccess=main",
                "SuccessExitStatus=SIGKILL",
                "PrivateNetwork=yes",
                "RestrictAddressFamilies=AF_UNIX",
                "KillMode=control-group",
            ] {
                assert!(has(l), "{os}: {l}");
            }
            // SSI is replaced by the product's empty tmpfs in __view-ns-init,
            // never by InaccessiblePaths (which made Nagios print EACCES
            // permission warnings); the HTML tree itself stays readable.
            assert!(has("ReadOnlyPaths=/usr/share/nagios/html"), "{os}");
            let inaccessible = lines
                .iter()
                .filter_map(|l| l.strip_prefix("InaccessiblePaths="))
                .flat_map(|l| l.split_whitespace())
                .collect::<Vec<_>>();
            assert!(
                !inaccessible
                    .iter()
                    .any(|p| p.contains("/usr/share/nagios/html/ssi")),
                "{os}: SSI still an inaccessible path"
            );
            for p in [
                "-/usr/bin",
                "-/etc/nagios/passwd",
                "-/var/spool/nagios/cmd",
                "-/var/lib/nagiwrap/view-cgi/cmd.cgi",
                "-/home",
                "-/root",
            ] {
                assert!(inaccessible.contains(&p), "{os}: {p} no longer hidden");
            }
            assert!(
                !lines.iter().any(|l| l.starts_with("TemporaryFileSystem=")
                    && l.contains("/usr/share/nagios/html/ssi")),
                "{os}: SSI must be mounted by __view-ns-init, not systemd"
            );
            assert!(
                !lines.iter().any(|l| l.starts_with("User=")
                    || l.starts_with("Group=")
                    || l.starts_with("SupplementaryGroups=")
                    || l.starts_with("AmbientCapabilities=CAP")),
                "{os}"
            );
            // the rest of @privileged and @mount stays refused
            let deny: String = lines
                .iter()
                .filter(|l| l.starts_with("SystemCallFilter=~"))
                .map(|l| &l["SystemCallFilter=~".len()..])
                .collect::<Vec<_>>()
                .join(" ");
            for c in [
                "@chown",
                "@clock",
                "@module",
                "@raw-io",
                "@reboot",
                "@swap",
                "_sysctl",
                "acct",
                "bpf",
                "chroot",
                "nfsservctl",
                "pivot_root",
                "quotactl",
                "setdomainname",
                "sethostname",
                "vhangup",
                "umount",
                "umount2",
                "setfsuid",
                "setreuid",
                "setuid",
            ] {
                assert!(deny.split(' ').any(|x| x == c), "{os}: {c} not refused");
            }
        }
        // EL9 / EL10 keep their further protections; the new mount API is refused
        let el9 = include_str!("../assets/units/nagiwrap-view@.service");
        for l in [
            "ProtectProc=invisible",
            "ProtectHostname=yes",
            "ProtectClock=yes",
            "ProtectKernelLogs=yes",
            "IPAddressDeny=any",
            "SystemCallFilter=~fsconfig fsmount fsopen fspick mount_setattr move_mount open_tree",
        ] {
            assert!(el9.lines().any(|x| x == l), "{l}");
        }
        // EL7 keeps the unprivileged start
        let el7 = include_str!("../assets/units/nagiwrap-view@.el7.service");
        assert!(!el7.contains("__view-ns"));
        assert!(el7.lines().any(|l| l == "CapabilityBoundingSet="));
        assert!(el7.lines().any(|l| l == "User=nagiwrap-view"));
    }
}
