//! Start-time self-check of the web role's isolation (P3-1-B01; design
//! `02` §7.2: a directive an old systemd ignores silently must never be
//! taken for working isolation).
//!
//! In production the web refuses to start unless all of these hold, as
//! observed from inside the process (not inferred from the unit file):
//!
//! | check | how | what it shows |
//! |---|---|---|
//! | not root | `geteuid() != 0` | `User=` took effect |
//! | no capabilities, `NoNewPrivs` | `/proc/self/status` `CapEff`, `CapPrm`, `CapBnd` 0 and `NoNewPrivs: 1` | `CapabilityBoundingSet=` / `NoNewPrivileges=` took effect |
//! | own network namespace without interfaces | `/proc/self/net/dev` lists only `lo` | `PrivateNetwork=yes` took effect: no route to any other host |
//! | no IP sockets can be made | `socket(AF_INET)` and `socket(AF_INET6)` (stream and datagram) fail with `EAFNOSUPPORT` | no outgoing IPv4 / IPv6 connection and no DNS query is possible even if the namespace were shared |
//! | no other socket can be made | `socket()` of `AF_UNIX`, `AF_NETLINK`, `AF_PACKET` fails with `EAFNOSUPPORT` | no connection to any file-system or abstract UNIX socket of the host (D-Bus, systemd, journald, syslog, SSSD, unknown ones), no netlink, no raw packets (P3-2-R1-A01) |
//! | seccomp filter mode | `Seccomp: 2` | the filters are installed (never accepted alone) |
//! | a thread made afterwards is restricted | a new thread tries the same sockets | the filters reach every thread (tokio's blocking pool is made later) |
//! | a child is restricted | a child runs `nagiwrap __sandbox-probe` (same checks plus `NoNewPrivs` and `Seccomp: 2`) | the filters are inherited |
//!
//! Since Phase 3-2-R2 the socket restrictions come from the web role's own
//! seccomp filters (`crate::sandbox`), installed before this check while
//! the process has one thread, on every OS: they do not depend on the
//! systemd version (CentOS 7's systemd has no seccomp). systemd's
//! `RestrictAddressFamilies=` and `SystemCallFilter=` stay in the EL8+
//! units as an independent layer. The accepted connections come from the
//! descriptors systemd passed, which were created before the restrictions
//! applied. Seccomp cannot inspect the address `connect` points to, so no
//! rule relies on it: the role cannot create a socket at all.

/// Values read from `/proc/self/status`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcStatus {
    pub cap_eff: u64,
    pub cap_prm: u64,
    pub cap_bnd: u64,
    pub no_new_privs: bool,
}

pub fn parse_status(text: &str) -> Option<ProcStatus> {
    let hex = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
    };
    let nnp = text
        .lines()
        .find_map(|l| l.strip_prefix("NoNewPrivs:"))
        .map(|v| v.trim() == "1")?;
    Some(ProcStatus {
        cap_eff: hex("CapEff:")?,
        cap_prm: hex("CapPrm:")?,
        cap_bnd: hex("CapBnd:")?,
        no_new_privs: nnp,
    })
}

/// Interface names of `/proc/self/net/dev`.
pub fn interfaces(text: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for l in text.lines().skip(2) {
        let (name, _) = l.split_once(':')?;
        out.push(name.trim().to_string());
    }
    Some(out)
}

/// The reasons that mean "the isolation is not in effect" (the self-check
/// and the sandbox installation).
pub const ISOLATION_REASONS: &[&str] = &[
    "running_as_root",
    "process_status_unreadable",
    "capabilities_present",
    "no_new_privileges_missing",
    "network_not_isolated",
    "network_unreadable",
    "ip_sockets_allowed",
    "other_sockets_allowed",
    "seccomp_not_in_effect",
    "thread_not_restricted",
    "child_not_restricted",
    "threads_before_sandbox",
    "sandbox_failed",
    "sandbox_build_failed",
    "sandbox_unsupported_platform",
    "not_dumpable_failed",
];

/// A short line for the administrator (journal) when the web refuses to
/// start because its isolation is not in effect; None for other reasons.
pub fn refusal_message(lang: crate::report::Lang, why: &str) -> Option<String> {
    if !ISOLATION_REASONS.contains(&why) {
        return None;
    }
    Some(match lang {
        crate::report::Lang::Ja => format!(
            "nagiwrap-web: 隔離を確認できなかったため、安全のため起動しませんでした（理由: {}）。弱い設定では起動しません。",
            why
        ),
        crate::report::Lang::En => format!(
            "nagiwrap-web: did not start because its isolation could not be confirmed (reason: {}). It never starts with weaker settings.",
            why
        ),
    })
}

/// What the self-check observed (from inside the process).
#[derive(Clone, Debug)]
pub struct Observed {
    pub euid: u32,
    pub status: Option<ProcStatus>,
    pub ifaces: Option<Vec<String>>,
    /// `AF_INET` / `AF_INET6`, stream and datagram, all refused.
    pub inet_refused: bool,
    /// `AF_UNIX`, `AF_NETLINK`, `AF_PACKET` all refused.
    pub others_refused: bool,
    /// `Seccomp:` of `/proc/self/status`.
    pub seccomp: Option<u32>,
    /// The same sockets refused in a thread made after the filters.
    pub thread_refused: bool,
    /// The probe child exited 0.
    pub child_refused: bool,
}

/// The decision from the observations (pure, for tests). The first
/// failing condition is the reason.
pub fn judge(o: &Observed) -> Result<(), &'static str> {
    if o.euid == 0 {
        return Err("running_as_root");
    }
    let s = o.status.as_ref().ok_or("process_status_unreadable")?;
    if s.cap_eff != 0 || s.cap_prm != 0 || s.cap_bnd != 0 {
        return Err("capabilities_present");
    }
    if !s.no_new_privs {
        return Err("no_new_privileges_missing");
    }
    match o.ifaces.as_deref() {
        Some(i) if i.len() == 1 && i[0] == "lo" => {}
        Some(_) => return Err("network_not_isolated"),
        None => return Err("network_unreadable"),
    }
    if !o.inet_refused {
        return Err("ip_sockets_allowed");
    }
    if !o.others_refused {
        return Err("other_sockets_allowed");
    }
    if o.seccomp != Some(2) {
        return Err("seccomp_not_in_effect");
    }
    if !o.thread_refused {
        return Err("thread_not_restricted");
    }
    if !o.child_refused {
        return Err("child_not_restricted");
    }
    Ok(())
}

/// The filters must be installed while this is the only thread (Linux).
#[cfg(target_os = "linux")]
pub fn single_thread() -> Result<(), &'static str> {
    let st = crate::safefs::read_text("/proc/self/status", 64 * 1024)
        .map_err(|_| "process_status_unreadable")?;
    match crate::sandbox::parse_threads(&st) {
        Some(1) => Ok(()),
        _ => Err("threads_before_sandbox"),
    }
}

#[cfg(target_os = "linux")]
fn split_refused(r: &[(&str, bool)]) -> (bool, bool) {
    let inet = r
        .iter()
        .filter(|(n, _)| n.starts_with("inet"))
        .all(|(_, ok)| *ok);
    let others = r
        .iter()
        .filter(|(n, _)| !n.starts_with("inet"))
        .all(|(_, ok)| *ok);
    (inet, others)
}

/// Observe and judge (Linux).
#[cfg(target_os = "linux")]
pub fn self_check() -> Result<(), &'static str> {
    let read = |p: &str| crate::safefs::read_text(p, 64 * 1024).ok();
    let status_text = read("/proc/self/status");
    let status = status_text.as_deref().and_then(parse_status);
    let seccomp = status_text
        .as_deref()
        .and_then(crate::sandbox::parse_seccomp);
    let ifaces = read("/proc/self/net/dev").and_then(|t| interfaces(&t));
    let (inet_refused, others_refused) = split_refused(&crate::sandbox::sockets_refused());
    let thread_refused = std::thread::Builder::new()
        .name("nagiwrap-probe".into())
        .spawn(|| {
            let (a, b) = split_refused(&crate::sandbox::sockets_refused());
            a && b
        })
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or(false);
    let child_refused = crate::host::run_sandbox_probe();
    judge(&Observed {
        euid: rustix::process::geteuid().as_raw(),
        status,
        ifaces,
        inet_refused,
        others_refused,
        seccomp,
        thread_refused,
        child_refused,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISOLATED: &str = "Name:\tnagiwrap\nUid:\t990\t990\t990\t990\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
    const NETDEV_LO: &str = "Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n    lo:       0       0    0    0\n";
    const NETDEV_HOST: &str = "Inter-|   Receive |  Transmit\n face |bytes packets|bytes packets\n    lo:       0       0    0    0\n  eth0: 1 2 3 4\n";

    fn good() -> Observed {
        Observed {
            euid: 990,
            status: parse_status(ISOLATED),
            ifaces: interfaces(NETDEV_LO),
            inet_refused: true,
            others_refused: true,
            seccomp: Some(2),
            thread_refused: true,
            child_refused: true,
        }
    }

    #[test]
    fn refusal_messages() {
        let ja = refusal_message(crate::report::Lang::Ja, "sandbox_failed").unwrap();
        assert!(ja.contains("安全のため起動しませんでした") && ja.contains("sandbox_failed"));
        let en = refusal_message(crate::report::Lang::En, "other_sockets_allowed").unwrap();
        assert!(en.contains("did not start") && en.contains("other_sockets_allowed"));
        assert!(refusal_message(crate::report::Lang::Ja, "config").is_none());
        // every reason judge() and the sandbox can return has a message
        for r in ISOLATION_REASONS {
            assert!(refusal_message(crate::report::Lang::En, r).is_some());
        }
    }

    #[test]
    fn isolation_judgement() {
        assert_eq!(judge(&good()), Ok(()));
        let with = |f: &dyn Fn(&mut Observed)| {
            let mut o = good();
            f(&mut o);
            judge(&o)
        };
        assert_eq!(with(&|o| o.euid = 0), Err("running_as_root"));
        assert_eq!(
            with(&|o| o.ifaces = interfaces(NETDEV_HOST)),
            Err("network_not_isolated")
        );
        assert_eq!(with(&|o| o.inet_refused = false), Err("ip_sockets_allowed"));
        assert_eq!(
            with(&|o| o.others_refused = false),
            Err("other_sockets_allowed")
        );
        assert_eq!(with(&|o| o.status = None), Err("process_status_unreadable"));
        assert_eq!(with(&|o| o.ifaces = None), Err("network_unreadable"));
        // Seccomp: 2 alone is not enough, and sockets refused without a
        // filter (another cause) are not accepted either
        assert_eq!(with(&|o| o.seccomp = Some(0)), Err("seccomp_not_in_effect"));
        assert_eq!(with(&|o| o.seccomp = None), Err("seccomp_not_in_effect"));
        assert_eq!(
            with(&|o| o.thread_refused = false),
            Err("thread_not_restricted")
        );
        assert_eq!(
            with(&|o| o.child_refused = false),
            Err("child_not_restricted")
        );
        let caps = parse_status(
            &ISOLATED.replace("CapBnd:\t0000000000000000", "CapBnd:\t0000000000000400"),
        );
        assert_eq!(
            with(&|o| o.status = caps.clone()),
            Err("capabilities_present")
        );
        let nnp = parse_status(&ISOLATED.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"));
        assert_eq!(
            with(&|o| o.status = nnp.clone()),
            Err("no_new_privileges_missing")
        );
        // a kernel without the NoNewPrivs line (EL7 has it since 3.10) is unreadable, not isolated
        assert!(parse_status("CapEff:\t0\n").is_none());
    }
}
