//! Phase 3-2-R2 (P3-2-R1-F03, P3-2-R1-A01): the web role's seccomp
//! filters, installed on a test thread (a filter applies to the thread that
//! installs it and to what that thread creates, not to the test harness).
//! Linux x86_64 only. The production process is checked on the Linux VMs
//! (its own start-time self-check and the probes of the acceptance run).
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use nagiwrap::sandbox::{apply, parse_seccomp, Role, PROBE_ARG};
use rustix::io::Errno;
use rustix::net::{socket, socketpair, AddressFamily as Af, SocketFlags, SocketType as St};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_nagiwrap");

fn probe() -> Option<i32> {
    Command::new(BIN)
        .arg(PROBE_ARG)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .code()
}

fn assert_refused(tag: &str) {
    for (af, ty, name) in [
        (Af::INET, St::STREAM, "inet tcp"),
        (Af::INET, St::DGRAM, "inet udp"),
        (Af::INET6, St::STREAM, "inet6 tcp"),
        (Af::INET6, St::DGRAM, "inet6 udp"),
        (Af::NETLINK, St::DGRAM, "netlink"),
        (Af::NETLINK, St::RAW, "netlink raw"),
        (Af::PACKET, St::DGRAM, "packet"),
        (Af::PACKET, St::RAW, "packet raw"),
        (Af::UNIX, St::STREAM, "unix stream"),
        (Af::UNIX, St::DGRAM, "unix dgram"),
        (Af::UNIX, St::SEQPACKET, "unix seqpacket"),
        (Af::BLUETOOTH, St::STREAM, "bluetooth"),
        (Af::VSOCK, St::STREAM, "vsock"),
        (Af::from_raw(38), St::SEQPACKET, "alg (38)"),
    ] {
        assert_eq!(
            socket(af, ty, None).err(),
            Some(Errno::AFNOSUPPORT),
            "{}: {}",
            tag,
            name
        );
    }
    assert_eq!(
        socketpair(Af::UNIX, St::DGRAM, SocketFlags::CLOEXEC, None).err(),
        Some(Errno::AFNOSUPPORT),
        "{}: socketpair dgram (could be pointed at /dev/log with connect)",
        tag
    );
    assert_eq!(
        socketpair(Af::UNIX, St::SEQPACKET, SocketFlags::CLOEXEC, None).err(),
        Some(Errno::AFNOSUPPORT),
        "{}: socketpair seqpacket",
        tag
    );
    let pair = socketpair(
        Af::UNIX,
        St::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    );
    assert!(pair.is_ok(), "{}: socketpair stream (tokio needs it)", tag);
    // connect is refused by the filter (EPERM), not by the socket state (a
    // connected pair would give EISCONN); also for a path that exists
    let (a, _b) = pair.unwrap();
    for path in [
        "/run/systemd/private",
        "/run/dbus/system_bus_socket",
        "/dev/log",
    ] {
        let addr = rustix::net::SocketAddrUnix::new(path).unwrap();
        assert_eq!(
            rustix::net::connect(&a, &addr).err(),
            Some(Errno::PERM),
            "{}: connect {}",
            tag,
            path
        );
    }
}

/// The filters make every socket family fail, in the installing thread,
/// in a thread made later and in a child; the probe exits 0 only then.
#[test]
fn web_filters_refuse_sockets_in_thread_and_child() {
    // without the filter the probe fails (the test is meaningful)
    assert_eq!(probe(), Some(1));
    std::thread::spawn(|| {
        assert!(socket(Af::UNIX, St::STREAM, None).is_ok());
        assert!(socket(Af::INET, St::STREAM, None).is_ok());
        apply(Role::Web).expect("the filters install without privileges");
        // /proc/thread-self is 3.17+; CentOS 7 has 3.10
        let me = format!(
            "/proc/self/task/{}/status",
            rustix::thread::gettid().as_raw_nonzero()
        );
        let st = std::fs::read_to_string(me).unwrap();
        assert_eq!(parse_seccomp(&st), Some(2));
        assert_refused("thread");
        std::thread::spawn(|| assert_refused("later thread"))
            .join()
            .unwrap();
        // a child made after the filter inherits it (and no_new_privs)
        assert_eq!(probe(), Some(0), "the child is restricted");
    })
    .join()
    .unwrap();
    // the harness thread is not restricted
    assert!(socket(Af::UNIX, St::STREAM, None).is_ok());
}

/// Once installed, the filters cannot be changed (P3-2-R2-F01): the units
/// of systemd 239+ allow `seccomp` only so that the web can install them,
/// and the last program refuses `seccomp` and `prctl(PR_SET_SECCOMP)`.
#[test]
fn filters_cannot_change_after_install() {
    std::thread::spawn(|| {
        apply(Role::Web).unwrap();
        assert_eq!(
            apply(Role::Web),
            Err("sandbox_failed"),
            "a second installation is refused"
        );
        assert!(nagiwrap::sandbox::filters_locked());
        assert_eq!(
            rustix::thread::set_secure_computing_mode(rustix::thread::SecureComputingMode::Strict),
            Err(rustix::io::Errno::PERM),
            "prctl(PR_SET_SECCOMP) is refused"
        );
        assert_refused("after the refused change");
    })
    .join()
    .unwrap();
}
