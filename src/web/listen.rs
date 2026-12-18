//! Listening sockets from systemd socket activation (P3-1-B01, design
//! `01` §3.2). The web role never binds a public address itself: systemd
//! binds 443 (and 80) in the host's network namespace and passes the
//! descriptors to a service running with `PrivateNetwork=yes`, which has
//! no route to anything (only its own loopback).
//!
//! The environment is checked strictly before any descriptor is taken
//! (stricter than the `listenfd` crate alone, which also accepts a missing
//! `LISTEN_PID` and `LISTEN_FDS_FIRST_FD`):
//!
//! - `LISTEN_PID` must be present and equal this process's pid;
//! - `LISTEN_FDS` must be 1 to 3: HTTPS, optionally HTTP, and (Phase 3-3)
//!   optionally the UNIX socket the auth role connects to;
//! - `LISTEN_FDS_FIRST_FD` must be absent (systemd always starts at 3);
//! - `LISTEN_FDNAMES` (systemd 227 and later; EL7's 219 does not set it)
//!   is optional; when present it must name every descriptor
//!   `nagiwrap-web.socket` (the default name: the one socket unit, no
//!   `FileDescriptorName=`), exactly `LISTEN_FDS` times.
//!
//! Each descriptor must be a listening (`SO_ACCEPTCONN`) stream socket:
//! TCP of family IPv4 or IPv6, or (at most one) UNIX bound to exactly
//! `auth_ipc`. Which TCP one is HTTPS is decided by the local port
//! (`https_port`; the other must be `http_port`), not by order or name. The variables are removed from the environment. On Linux, any other open descriptor above 2 makes the
//! start fail (nothing may be inherited by accident).

use std::net::TcpListener;

/// The one socket unit that passes the listeners (`docs/phase3/units/`).
pub const SOCKET_UNIT: &str = "nagiwrap-web.socket";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activation {
    pub count: usize,
}

/// Check the activation variables (pure; `pid` is this process's pid).
pub fn check_env(get: &dyn Fn(&str) -> Option<String>, pid: u32) -> Result<Activation, String> {
    let lp = get("LISTEN_PID").ok_or("LISTEN_PID is not set (not started by socket activation)")?;
    if lp.is_empty()
        || !lp.bytes().all(|b| b.is_ascii_digit())
        || lp.parse::<u32>().ok() != Some(pid)
    {
        return Err("LISTEN_PID is not this process".into());
    }
    if get("LISTEN_FDS_FIRST_FD").is_some() {
        return Err("LISTEN_FDS_FIRST_FD is not accepted".into());
    }
    let count = match get("LISTEN_FDS").as_deref() {
        Some("1") => 1,
        Some("2") => 2,
        Some("3") => 3,
        _ => return Err("LISTEN_FDS must be 1, 2 or 3".into()),
    };
    if let Some(names) = get("LISTEN_FDNAMES") {
        let parts: Vec<&str> = names.split(':').collect();
        if parts.len() != count || parts.iter().any(|n| *n != SOCKET_UNIT) {
            return Err("LISTEN_FDNAMES must name each descriptor nagiwrap-web.socket".into());
        }
    }
    Ok(Activation { count })
}

/// A listener must be a listening TCP socket (IPv4 or IPv6).
pub fn check_listener(l: &TcpListener) -> Result<std::net::SocketAddr, String> {
    let addr = l
        .local_addr()
        .map_err(|_| "a passed descriptor has no local address".to_string())?;
    // SO_ACCEPTCONN exists on Linux (the target); other development hosts
    // check the type only.
    #[cfg(target_os = "linux")]
    match rustix::net::sockopt::socket_acceptconn(l) {
        Ok(true) => {}
        _ => return Err("a passed descriptor is not a listening socket".into()),
    }
    match rustix::net::sockopt::socket_type(l) {
        Ok(rustix::net::SocketType::STREAM) => {}
        _ => return Err("a passed descriptor is not a stream socket".into()),
    }
    Ok(addr)
}

/// Descriptors of this process other than 0, 1, 2 and the `allowed` ones
/// (Linux, from `/proc/self/fd`; the descriptor used to list it is not
/// counted). The directory is read through that one descriptor
/// (`Dir::new` takes it over): `Dir::read_from` would open a second one,
/// which then showed up as an inherited descriptor and made every start
/// fail (found on the Linux VMs in Phase 3-2-R1).
#[cfg(target_os = "linux")]
pub fn unexpected_fds(allowed: &[i32]) -> Result<Vec<i32>, String> {
    use std::os::fd::AsRawFd;
    let d = rustix::fs::openat(
        rustix::fs::CWD,
        "/proc/self/fd",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|_| "cannot list open descriptors".to_string())?;
    let own = d.as_raw_fd();
    let mut out = Vec::new();
    for e in rustix::fs::Dir::new(d).map_err(|_| "cannot list open descriptors".to_string())? {
        let e = e.map_err(|_| "cannot list open descriptors".to_string())?;
        if let Ok(n) = e.file_name().to_string_lossy().parse::<i32>() {
            if n > 2 && n != own && !allowed.contains(&n) {
                out.push(n);
            }
        }
    }
    Ok(out)
}

/// Which passed listener is HTTPS and which is HTTP, by local port: one
/// must be `https_port`; a second is accepted only when the HTTP redirect
/// is on and it is `http_port`. Anything else is refused.
pub fn assign<L>(
    got: Vec<(u16, L)>,
    https_port: u16,
    http_port: Option<u16>,
) -> Result<(L, Option<L>), String> {
    let mut https = None;
    let mut http = None;
    for (port, l) in got {
        if port == https_port && https.is_none() {
            https = Some(l);
        } else if Some(port) == http_port && http.is_none() && Some(https_port) != http_port {
            http = Some(l);
        } else {
            return Err("a passed socket's port is not https_port / http_port".into());
        }
    }
    let https = https.ok_or("no socket on https_port was passed")?;
    if http_port.is_some() && http.is_none() {
        return Err("http_redirect = true but no socket on http_port was passed".into());
    }
    Ok((https, http))
}

/// The activated listeners: HTTPS, HTTP (redirect), and the auth socket.
pub type Listeners = (
    TcpListener,
    Option<TcpListener>,
    Option<std::os::unix::net::UnixListener>,
);

/// A passed UNIX listener must be listening, of stream type, and bound to
/// exactly the configured `auth_ipc` path.
#[cfg(target_os = "linux")]
fn check_unix_listener(l: &std::os::unix::net::UnixListener, path: &str) -> Result<(), String> {
    match rustix::net::sockopt::socket_acceptconn(l) {
        Ok(true) => {}
        _ => return Err("a passed UNIX descriptor is not a listening socket".into()),
    }
    match rustix::net::sockopt::socket_type(l) {
        Ok(rustix::net::SocketType::STREAM) => {}
        _ => return Err("a passed UNIX descriptor is not a stream socket".into()),
    }
    let a = l
        .local_addr()
        .map_err(|_| "a passed UNIX descriptor has no address".to_string())?;
    match a.as_pathname() {
        Some(p) if p == std::path::Path::new(path) => Ok(()),
        _ => Err("a passed UNIX socket is not auth_ipc".into()),
    }
}

/// Take the activated listeners (production; Linux only). Must run before
/// any thread is started (the variables are removed from the environment).
#[cfg(target_os = "linux")]
pub fn take(cfg: &super::config::Config, extra: &[i32]) -> Result<Listeners, String> {
    use std::os::fd::AsRawFd;
    let env = |k: &str| std::env::var(k).ok();
    let a = check_env(&env, std::process::id())?;
    let mut fds = listenfd::ListenFd::from_env();
    let mut got = Vec::new();
    let mut unix = None;
    for i in 0..a.count {
        // a TCP socket, else (at most one) the auth UNIX socket; listenfd
        // leaves the descriptor in place when the type does not match
        if let Ok(Some(l)) = fds.take_tcp_listener(i) {
            let port = check_listener(&l)?.port();
            // systemd passes them without FD_CLOEXEC: no program the role
            // runs (the sandbox probe) may inherit a listener
            rustix::io::fcntl_setfd(&l, rustix::io::FdFlags::CLOEXEC)
                .map_err(|_| "cannot mark a listening socket close-on-exec".to_string())?;
            got.push((port, l));
            continue;
        }
        let u = fds
            .take_unix_listener(i)
            .map_err(|_| {
                "a passed descriptor is neither a TCP nor a UNIX stream socket".to_string()
            })?
            .ok_or("a listening socket is missing")?;
        if unix.is_some() {
            return Err("more than one UNIX socket was passed".into());
        }
        check_unix_listener(&u, &cfg.auth_ipc)?;
        rustix::io::fcntl_setfd(&u, rustix::io::FdFlags::CLOEXEC)
            .map_err(|_| "cannot mark a listening socket close-on-exec".to_string())?;
        unix = Some(u);
    }
    std::env::remove_var("LISTEN_FDNAMES");
    let (https, http) = assign(
        got,
        cfg.https_port,
        cfg.http_redirect.then_some(cfg.http_port),
    )?;
    let mut allowed = vec![https.as_raw_fd()];
    if let Some(h) = &http {
        allowed.push(h.as_raw_fd());
    }
    if let Some(u) = &unix {
        allowed.push(u.as_raw_fd());
    }
    allowed.extend_from_slice(extra);
    let extra = unexpected_fds(&allowed)?;
    if !extra.is_empty() {
        return Err(format!(
            "{} unexpected inherited descriptor(s)",
            extra.len()
        ));
    }
    Ok((https, http, unix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn run(vars: &[(&str, &str)], pid: u32) -> Result<Activation, String> {
        let m: BTreeMap<String, String> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        check_env(&move |k: &str| m.get(k).cloned(), pid)
    }

    #[test]
    fn activation_environment() {
        assert_eq!(
            run(&[("LISTEN_PID", "42"), ("LISTEN_FDS", "1")], 42)
                .unwrap()
                .count,
            1
        );
        assert_eq!(
            run(
                &[
                    ("LISTEN_PID", "42"),
                    ("LISTEN_FDS", "2"),
                    ("LISTEN_FDNAMES", "nagiwrap-web.socket:nagiwrap-web.socket")
                ],
                42
            )
            .unwrap()
            .count,
            2
        );
        assert!(run(
            &[
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "1"),
                ("LISTEN_FDNAMES", "nagiwrap-web.socket")
            ],
            42
        )
        .is_ok());
        for bad in [
            vec![("LISTEN_FDS", "1")],
            vec![("LISTEN_PID", ""), ("LISTEN_FDS", "1")],
            vec![("LISTEN_PID", "43"), ("LISTEN_FDS", "1")],
            vec![("LISTEN_PID", "+42"), ("LISTEN_FDS", "1")],
            vec![("LISTEN_PID", "42")],
            vec![("LISTEN_PID", "42"), ("LISTEN_FDS", "0")],
            vec![("LISTEN_PID", "42"), ("LISTEN_FDS", "4")],
            vec![("LISTEN_PID", "42"), ("LISTEN_FDS", "01")],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "1"),
                ("LISTEN_FDS_FIRST_FD", "3"),
            ],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "1"),
                ("LISTEN_FDNAMES", "http"),
            ],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "1"),
                ("LISTEN_FDNAMES", ""),
            ],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "2"),
                ("LISTEN_FDNAMES", "nagiwrap-web.socket"),
            ],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "1"),
                ("LISTEN_FDNAMES", "nagiwrap-web.socket:x"),
            ],
            vec![
                ("LISTEN_PID", "42"),
                ("LISTEN_FDS", "2"),
                ("LISTEN_FDNAMES", "other.socket:other.socket"),
            ],
        ] {
            assert!(run(&bad, 42).is_err(), "{:?}", bad);
        }
    }

    #[test]
    fn listeners_are_assigned_by_port() {
        assert_eq!(assign(vec![(443, "a")], 443, None), Ok(("a", None)));
        assert_eq!(
            assign(vec![(80, "b"), (443, "a")], 443, Some(80)),
            Ok(("a", Some("b")))
        );
        assert_eq!(
            assign(vec![(443, "a"), (80, "b")], 443, Some(80)),
            Ok(("a", Some("b")))
        );
        for (got, h) in [
            (vec![(8443, "a")], None),
            (vec![(443, "a"), (80, "b")], None),
            (vec![(443, "a")], Some(80)),
            (vec![(80, "b")], Some(80)),
            (vec![(443, "a"), (443, "b")], Some(443)),
            (vec![(443, "a"), (443, "b")], None),
            (vec![(443, "a"), (8080, "b")], Some(80)),
        ] {
            assert!(assign(got.clone(), 443, h).is_err(), "{:?} {:?}", got, h);
        }
    }

    #[test]
    fn listener_checks() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(check_listener(&l).is_ok());
    }

    /// Every reported descriptor is really open after the call: the
    /// listing must not count a descriptor of its own (Linux only). Other
    /// tests of this binary open and close files in parallel, so one clean
    /// attempt out of five is enough; the defect fails every attempt.
    #[cfg(target_os = "linux")]
    #[test]
    fn unexpected_fds_reports_only_open_descriptors() {
        use std::os::fd::AsRawFd;
        let is_open = |n: i32| std::fs::symlink_metadata(format!("/proc/self/fd/{}", n)).is_ok();
        let f = std::fs::File::open("/proc/self/status").unwrap();
        let mut clean = false;
        for _ in 0..5 {
            let got = unexpected_fds(&[]).unwrap();
            assert!(got.contains(&f.as_raw_fd()), "an open file is reported");
            if got.iter().all(|n| is_open(*n)) {
                clean = true;
                break;
            }
        }
        assert!(clean, "a descriptor that is not open was reported");
        let again = unexpected_fds(&[f.as_raw_fd()]).unwrap();
        assert!(
            !again.contains(&f.as_raw_fd()),
            "an allowed descriptor is not reported"
        );
    }
}
