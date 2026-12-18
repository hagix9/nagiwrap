//! The systemd watchdog notification (Phase 3-3-R2, P3-3-R1-B01).
//!
//! A stopped process cannot end itself, and its own in-process monitor is
//! stopped with it. When the unit sets `WatchdogSec=`, systemd kills the
//! process (SIGABRT, then SIGKILL after `TimeoutStopSec`) unless it keeps
//! receiving `WATCHDOG=1` notifications, also while it is stopped, and
//! `Restart=always` starts it again.
//!
//! The notify socket is connected **once, before the auth filters**: after
//! them the auth role can make no socket and connect nowhere, and this
//! module only writes `WATCHDOG=1` on the descriptor it already holds. No
//! other operation is allowed for it (no SCM_RIGHTS, no message to any
//! other socket).
//!
//! The notification means that the monitor is healthy, not merely that a
//! thread runs: the auth's main loop sends it, and that loop leaves at once
//! when a verification is past its deadline.

use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The shortest interval between two notifications (the auth's monitor runs
/// at this period).
const MIN_EVERY: Duration = Duration::from_millis(200);

type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// The systemd watchdog (P3-3-R1-B01). The notify socket is connected once,
/// before the filters; afterwards only `WATCHDOG=1` is written on this
/// descriptor (no socket is made and nothing is connected).
pub struct Watchdog {
    pub(crate) sock: UnixDatagram,
    every: Duration,
    next: Instant,
    failed: bool,
}

impl Watchdog {
    /// Connect to `$NOTIFY_SOCKET` when systemd set a watchdog for this
    /// process (`$WATCHDOG_USEC`, and `$WATCHDOG_PID` if present must be
    /// this pid). `Err` when a watchdog is meant for us but its socket
    /// cannot be reached: the start then fails instead of running without
    /// the outer limit.
    pub fn from_env() -> Result<Option<Watchdog>, &'static str> {
        let Some(name) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(None);
        };
        let Some(usec) = std::env::var("WATCHDOG_USEC")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| *v > 0)
        else {
            return Ok(None);
        };
        if let Ok(pid) = std::env::var("WATCHDOG_PID") {
            if pid.parse::<u32>().ok() != Some(std::process::id()) {
                return Ok(None);
            }
        }
        let sock = UnixDatagram::unbound().map_err(|_| "watchdog_notify")?;
        if !connect_notify(&sock, &name) {
            return Err("watchdog_notify");
        }
        let every = Duration::from_micros(usec / 2).max(MIN_EVERY);
        Ok(Some(Watchdog {
            sock,
            every,
            next: Instant::now(),
            failed: false,
        }))
    }

    /// Write `WATCHDOG=1` when it is due. It is called only while the
    /// monitor is healthy: the main loop leaves at once when a verification
    /// is past its deadline, and a stopped process does not run at all.
    pub fn ping(&mut self, log: &Log) {
        let now = Instant::now();
        if now < self.next {
            return;
        }
        if rustix::io::write(&self.sock, b"WATCHDOG=1").is_err() && !self.failed {
            self.failed = true;
            log("nagiwrap-auth: event=watchdog_notify_failed");
        }
        self.next = now + self.every;
    }
}

/// Connect `sock` to the notify address: a path, or the abstract name that
/// starts with `@` (Linux).
/// Phase 4-4-B-R1 (P44B-B01): one message to the service manager's
/// notification socket (`NOTIFY_SOCKET`); false when there is none or the
/// message was not sent whole.
pub fn notify(msg: &str) -> bool {
    let Some(name) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    connect_notify(&sock, &name) && sock.send(msg.as_bytes()).is_ok_and(|n| n == msg.len())
}

fn connect_notify(sock: &UnixDatagram, name: &std::ffi::OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    match name.as_bytes().strip_prefix(b"@") {
        Some(rest) => {
            #[cfg(target_os = "linux")]
            {
                match rustix::net::SocketAddrUnix::new_abstract_name(rest) {
                    Ok(addr) => rustix::net::connect(sock, &addr).is_ok(),
                    Err(_) => false,
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = rest;
                false
            }
        }
        None => sock.connect(name).is_ok(),
    }
}
