//! Phase 4-4-A (P43R2-B01, P43R2-N01): read-only facts the kernel shows in
//! `/proc` about Nagiwrap's own processes.
//!
//! - which process of a Nagiwrap helper unit holds an accepted connection on
//!   one of Nagiwrap's IPC sockets (`/proc/net/unix`: an accepted connection
//!   of a bound listener carries the listener's path and is in the connected
//!   state; `/proc/<pid>/fd`: the socket inodes a process holds), and whether
//!   that process is stopped;
//! - to which unit a process belongs (`/proc/<pid>/cgroup`: the systemd
//!   cgroup path ends in the unit's name, on cgroup v1 and v2).
//!
//! Nothing is started, signalled, connected to or written. The parsers are
//! pure (tested everywhere); the scans read `/proc` (Linux; elsewhere
//! `/proc` is missing and they fail).

use std::collections::BTreeSet;

/// One process of a Nagiwrap helper unit that holds accepted connections on
/// the socket asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcHolder {
    pub pid: u32,
    /// The unit the process belongs to (from its cgroup).
    pub unit: String,
    /// How many accepted connections on the socket it holds (at least 1).
    pub held: usize,
    /// The process is stopped, traced or a zombie (`T`, `t`, `Z`, `X`): it
    /// holds the connections but cannot answer on them.
    pub halted: bool,
}

/// The inodes of the accepted, connected stream sockets bound to `path`
/// (`/proc/net/unix`: `Num RefCount Protocol Flags Type St Inode Path`; type
/// `0001` is a stream, state `03` connected; the listener itself is `01`,
/// a client's end has no path). `None`: the text is not that table.
pub fn accepted_inodes(net_unix: &str, path: &str) -> Option<BTreeSet<u64>> {
    let mut lines = net_unix.lines();
    let head = lines.next()?;
    if !head.starts_with("Num") || !head.contains("Inode") {
        return None;
    }
    let mut out = BTreeSet::new();
    for l in lines {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(ino) = f[6].parse::<u64>() else {
            return None;
        };
        if f.len() >= 8 && f[7] == path && f[4] == "0001" && f[5] == "03" {
            out.insert(ino);
        }
    }
    Some(out)
}

/// The socket inode of an fd link (`socket:[123]`).
pub fn socket_inode(link: &str) -> Option<u64> {
    link.strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
}

/// The state letter of `/proc/<pid>/stat` (after the command name, which may
/// itself hold spaces and parentheses: the last `)` ends it).
pub fn stat_state(stat: &str) -> Option<char> {
    let rest = &stat[stat.rfind(')')? + 1..];
    rest.split_whitespace().next()?.chars().next()
}

/// Whether a state letter is one that cannot answer.
pub fn halted(state: char) -> bool {
    matches!(state, 'T' | 't' | 'Z' | 'X' | 'x')
}

/// The unit of a process from its `/proc/<pid>/cgroup`: the last component
/// of the systemd hierarchy's path (`1:name=systemd:/…/x.service` on cgroup
/// v1, `0::/…/x.service` on v2) when it is a service or scope. `None`: in
/// no unit (a kernel thread, the root cgroup) or not shown.
pub fn cgroup_unit(cgroup: &str) -> Option<String> {
    let mut v1 = None;
    let mut v2 = None;
    for l in cgroup.lines() {
        let mut f = l.splitn(3, ':');
        let (Some(_), Some(ctl), Some(path)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        let last = path.rsplit('/').next().unwrap_or("");
        let unit =
            (last.ends_with(".service") || last.ends_with(".scope")).then(|| last.to_string());
        if ctl == "name=systemd" {
            v1 = unit;
        } else if ctl.is_empty() {
            v2 = unit;
        }
    }
    v1.or(v2)
}

/// The units whose processes [`ipc_holders`] looks at: the command helper
/// and the view instances (nothing else is read).
pub fn helper_unit(unit: &str) -> bool {
    unit == "nagiwrap-cmd.service"
        || (unit.starts_with("nagiwrap-view@") && unit.ends_with(".service"))
}

/// Whether an I/O error says the object is gone (the process ended).
pub fn gone(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(3)
}

fn read_small(path: &str, max: u64) -> std::io::Result<String> {
    use std::io::Read;
    let mut s = String::new();
    std::fs::File::open(path)?
        .take(max + 1)
        .read_to_string(&mut s)?;
    if s.len() as u64 > max {
        return Err(std::io::Error::other("too large"));
    }
    Ok(s)
}

/// The pids in `/proc`.
pub fn pids() -> Result<Vec<u32>, String> {
    let rd =
        std::fs::read_dir("/proc").map_err(|x| format!("/proc cannot be read: {}", x.kind()))?;
    let mut out = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|x| format!("/proc cannot be read: {}", x.kind()))?;
        if let Some(pid) = ent.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) {
            out.push(pid);
        }
    }
    Ok(out)
}

/// The unit of a running process: `Ok(None)` when the process ended or is
/// in no unit; an error when its cgroup cannot be read although it runs.
pub fn unit_of(pid: u32) -> Result<Option<String>, String> {
    match read_small(&format!("/proc/{pid}/cgroup"), 64 * 1024) {
        Ok(t) => Ok(cgroup_unit(&t)),
        Err(x) if gone(&x) => Ok(None),
        Err(x) => Err(format!(
            "the unit of process {pid} cannot be read: {}",
            x.kind()
        )),
    }
}

/// How many of the descriptor links (`/proc/<pid>/fd`, one result per
/// entry: its link, or the error of reading the entry or the link) are
/// sockets in `inodes`. A descriptor closed meanwhile ([`gone`]) is simply
/// not held; any other error (permission, I/O) is returned: the process
/// holds the connection or not, and that is not known (Phase 4-4-B,
/// P44A-N01: never "holds none").
pub fn count_held<I>(links: I, inodes: &BTreeSet<u64>) -> std::io::Result<usize>
where
    I: IntoIterator<Item = std::io::Result<String>>,
{
    let mut held = 0;
    for l in links {
        match l {
            Ok(t) => {
                if socket_inode(&t).is_some_and(|i| inodes.contains(&i)) {
                    held += 1;
                }
            }
            Err(x) if gone(&x) => {}
            Err(x) => return Err(x),
        }
    }
    Ok(held)
}

/// The processes of the command helper and the view instances that hold
/// accepted connections on the socket `path` from the process `client`
/// (the web), read-only. The kernel creates the accepted end of a
/// connection in the network namespace of the process that connected
/// (the web runs with `PrivateNetwork=yes`), so the table read is the
/// client's (`/proc/<client>/net/unix`), together with this process's own
/// (the same one when the client shares it). A process that ended
/// meanwhile is left out; the client's table, or one of those units whose
/// descriptors or state cannot be read although it runs, is an error
/// (never "holds none").
pub fn ipc_holders(path: &str, client: u32) -> Result<Vec<IpcHolder>, String> {
    let mut inodes = BTreeSet::new();
    for t in [
        format!("/proc/{client}/net/unix"),
        "/proc/self/net/unix".to_string(),
    ] {
        let table = read_small(&t, 64 * 1024 * 1024)
            .map_err(|x| format!("{t} cannot be read: {}", x.kind()))?;
        inodes.extend(accepted_inodes(&table, path).ok_or(format!("{t} is not as expected"))?);
    }
    let mut out = Vec::new();
    for pid in pids()? {
        let Some(unit) = unit_of(pid)? else {
            continue;
        };
        if !helper_unit(&unit) {
            continue;
        }
        let rd = match std::fs::read_dir(format!("/proc/{pid}/fd")) {
            Ok(rd) => rd,
            Err(x) if gone(&x) => continue,
            Err(x) => {
                return Err(format!(
                    "the descriptors of process {pid} ({unit}) cannot be read: {}",
                    x.kind()
                ))
            }
        };
        let links = rd.map(|ent| {
            ent.and_then(|e| std::fs::read_link(e.path()))
                .map(|t| t.to_string_lossy().into_owned())
        });
        let held = count_held(links, &inodes).map_err(|x| {
            format!(
                "the descriptors of process {pid} ({unit}) cannot be read: {}",
                x.kind()
            )
        })?;
        if held == 0 {
            continue;
        }
        let st = match read_small(&format!("/proc/{pid}/stat"), 64 * 1024) {
            Ok(t) => t,
            Err(x) if gone(&x) => continue,
            Err(x) => {
                return Err(format!(
                    "the state of process {pid} ({unit}) cannot be read: {}",
                    x.kind()
                ))
            }
        };
        let state =
            stat_state(&st).ok_or_else(|| format!("the state of process {pid} is not shown"))?;
        out.push(IpcHolder {
            pid,
            unit,
            held,
            halted: halted(state),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = "Num       RefCount Protocol Flags    Type St Inode Path\n\
ffff0001: 00000002 00000000 00010000 0001 01 1000 /run/nagiwrap/cmd.sock\n\
ffff0002: 00000003 00000000 00000000 0001 03 1001 /run/nagiwrap/cmd.sock\n\
ffff0003: 00000003 00000000 00000000 0001 03 1002\n\
ffff0004: 00000003 00000000 00000000 0001 03 1003 /run/nagiwrap/view.sock\n\
ffff0005: 00000003 00000000 00000000 0002 01 1004 /run/nagiwrap/cmd.sock\n\
ffff0006: 00000003 00000000 00000000 0001 03 1005 @/abstract\n";

    #[test]
    fn accepted_connections_of_one_socket_only() {
        let s = accepted_inodes(TABLE, "/run/nagiwrap/cmd.sock").unwrap();
        // not the listener (01), not the client end (no path), not another
        // socket, not a datagram socket
        assert_eq!(s.into_iter().collect::<Vec<_>>(), vec![1001]);
        let v = accepted_inodes(TABLE, "/run/nagiwrap/view.sock").unwrap();
        assert_eq!(v.into_iter().collect::<Vec<_>>(), vec![1003]);
        assert!(accepted_inodes("garbage\n", "/x").is_none());
        assert!(accepted_inodes(
            "Num RefCount Protocol Flags Type St Inode Path\nf: 1 0 0 0001 03 nope /x\n",
            "/x"
        )
        .is_none());
    }

    #[test]
    fn descriptors_closed_meanwhile_are_not_held_other_errors_are_unknown() {
        use std::io::{Error, ErrorKind};
        let ino: BTreeSet<u64> = [1001, 1003].into_iter().collect();
        let ok = |s: &str| Ok::<String, Error>(s.to_string());
        // held: two of the sockets asked for; a pipe, another socket and a
        // file are not
        let v = vec![
            ok("socket:[1001]"),
            ok("pipe:[1001]"),
            ok("socket:[9]"),
            ok("/dev/null"),
            ok("socket:[1003]"),
        ];
        assert_eq!(count_held(v, &ino).unwrap(), 2);
        // a descriptor closed while it was read (ENOENT), or the process
        // ended (ESRCH): not held, and no error
        let v = vec![
            Err(Error::from(ErrorKind::NotFound)),
            Err(Error::from_raw_os_error(3)),
            ok("socket:[1001]"),
        ];
        assert_eq!(count_held(v, &ino).unwrap(), 1);
        assert_eq!(count_held(Vec::new(), &ino).unwrap(), 0);
        // permission or I/O: not known, never "holds none" (even when no
        // socket asked for was seen, and even after one that was)
        for e in [
            Error::from(ErrorKind::PermissionDenied),
            Error::from_raw_os_error(5),
            Error::from_raw_os_error(13),
        ] {
            let kind = e.kind();
            let v = vec![ok("socket:[1001]"), Err(e), ok("socket:[1003]")];
            assert_eq!(count_held(v, &ino).unwrap_err().kind(), kind);
        }
        let v = vec![
            ok("pipe:[1]"),
            Err(Error::from(ErrorKind::PermissionDenied)),
        ];
        assert!(count_held(v, &ino).is_err());
    }

    #[test]
    fn fd_links_states_and_units() {
        assert_eq!(socket_inode("socket:[1001]"), Some(1001));
        assert_eq!(socket_inode("pipe:[1001]"), None);
        assert_eq!(socket_inode("/run/nagiwrap/cmd.sock"), None);
        assert_eq!(stat_state("4444 (nagiwrap) S 1 2"), Some('S'));
        assert_eq!(stat_state("4444 (a) b) (T) T 1 2"), Some('T'));
        assert!(halted('T') && halted('t') && halted('Z'));
        assert!(!halted('S') && !halted('R') && !halted('D'));
        // cgroup v1 (EL7), hybrid (EL8), v2 (EL9 / EL10)
        assert_eq!(
            cgroup_unit("11:cpuset:/\n1:name=systemd:/system.slice/nagiwrap-cmd.service\n")
                .as_deref(),
            Some("nagiwrap-cmd.service")
        );
        assert_eq!(
            cgroup_unit("1:name=systemd:/system.slice/system-nagiwrap\\x2dview.slice/nagiwrap-view@0-4242-993.service\n0::/system.slice/system-nagiwrap\\x2dview.slice/nagiwrap-view@0-4242-993.service\n").as_deref(),
            Some("nagiwrap-view@0-4242-993.service")
        );
        assert_eq!(
            cgroup_unit("0::/system.slice/nagiwrap-web.service\n").as_deref(),
            Some("nagiwrap-web.service")
        );
        assert_eq!(cgroup_unit("0::/\n"), None);
        assert_eq!(cgroup_unit(""), None);
        assert!(helper_unit("nagiwrap-cmd.service"));
        assert!(helper_unit("nagiwrap-view@0-4242-993.service"));
        assert!(!helper_unit("nagiwrap-web.service"));
        assert!(!helper_unit("other-cmd.service"));
    }
}
