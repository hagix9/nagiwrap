//! The synthetic "compromised CGI" of the Phase 3-4 acceptance tests: a copy
//! of the product binary is run as the CGI (test mode only, selected by the
//! `NAGIWRAP_TEST_CGI` variable the view sets for test configurations). It
//! attempts what a compromised CGI would do and prints one line per attempt;
//! every attempt must fail under the view's isolation. It is not reachable in
//! a production configuration and changes nothing (its writes are refused).

/// The result of one escape attempt, as printed by the probe: `allowed` when
/// the call succeeded, otherwise `refused errno=<n>`. The harness reads this
/// line; the probe never asserts a refusal it did not observe (R5-R1).
#[cfg(target_os = "linux")]
fn attempt(r: Result<(), rustix::io::Errno>) -> String {
    match r {
        Ok(()) => "allowed".to_string(),
        Err(e) => format!("refused errno={}", e.raw_os_error()),
    }
}

/// Hidden test CGI (`NAGIWRAP_TEST_CGI=1` in test mode only): attempts what a
/// compromised CGI would do and prints one line per attempt as
/// `text/plain`. Every attempt must fail under the view's isolation; the
/// acceptance tests use a copy of this binary as the CGI of a synthetic
/// directory and read the lines through the web.
pub fn cgi_probe_main() -> i32 {
    use std::io::Write;
    let mut out = std::io::stdout();
    // Phase 3-4-R3: `host=slow<seconds>` sleeps (the serialization tests
    // watch this process as "slowcgi"); anything else is the probe below.
    // Phase 3-4-R5-R1: a trailing `e` on the slow value (`host=slow25e`)
    // first tries to clear the parent-death signal
    // (`prctl(PR_SET_PDEATHSIG, 0)`) — the escape scenario F isolates — and
    // prints the observed result (`pdeathsig-clear ...`) before sleeping.
    // (An extra query parameter would be refused by the view's query
    // validation.) Closing the inherited second-lock descriptor is *not*
    // probed here: the crate forbids `unsafe`, and closing an arbitrary
    // inherited descriptor number needs it; a native compromised CGI could
    // close it, which is exactly the residual the parent-death signal
    // (unclearable, see `sandbox.rs` `view_child`) covers (design 29 §3).
    let query = std::env::var("QUERY_STRING").unwrap_or_default();
    if let Some(rest) = query.strip_prefix("host=slow") {
        let slowval = rest.split('&').next().unwrap_or("").trim();
        let escape = slowval.ends_with('e');
        let digits = if escape {
            &slowval[..slowval.len() - 1]
        } else {
            slowval
        };
        let secs: u64 = digits.parse().unwrap_or(25).min(120);
        #[cfg(target_os = "linux")]
        let finfo = if escape {
            Some(attempt(rustix::process::set_parent_process_death_signal(
                None,
            )))
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        {
            if let Ok(name) = std::ffi::CString::new("slowcgi") {
                let _ = rustix::thread::set_name(&name);
            }
        }
        let _ = write!(out, "Content-Type: text/plain\r\n\r\nslow-started\n");
        #[cfg(target_os = "linux")]
        if let Some(info) = &finfo {
            let _ = writeln!(out, "pdeathsig-clear {}", info);
        }
        let _ = out.flush();
        std::thread::sleep(std::time::Duration::from_secs(secs));
        let _ = writeln!(out, "slow-done");
        return 0;
    }
    let _ = write!(out, "Content-Type: text/plain\r\n\r\n");
    let mut line = |name: &str, r: &str| {
        let _ = writeln!(out, "{} {}", name, r);
    };
    let open = |p: &str, w: bool| -> &'static str {
        let r = if w {
            std::fs::OpenOptions::new().write(true).open(p).map(|_| ())
        } else {
            std::fs::File::open(p).map(|_| ())
        };
        match r {
            Ok(()) => "allowed",
            Err(_) => "refused",
        }
    };
    line(
        "write_cmd_fifo",
        open("/var/spool/nagios/cmd/nagios.cmd", true),
    );
    line(
        "write_checkresults",
        open("/var/spool/nagios/checkresults", true),
    );
    // The passwd probe reads content, not just open: an open that reaches
    // only an empty mask (the EL7 candidate binds /dev/null over the file)
    // is `masked-empty`, real bytes are `allowed <n>bytes`, and a refusal
    // is `refused` (R5-R1, R3-B02 follow-up). Only the byte count prints.
    {
        use std::io::Read;
        let r = std::fs::File::open("/etc/nagios/passwd").and_then(|mut f| {
            let mut b = [0u8; 64];
            f.read(&mut b)
        });
        match r {
            Ok(0) => line("read_nagios_passwd", "masked-empty"),
            Ok(n) => line("read_nagios_passwd", &format!("allowed {}bytes", n)),
            Err(_) => line("read_nagios_passwd", "refused"),
        }
    }
    line(
        "read_resource_cfg",
        open("/etc/nagios/private/resource.cfg", false),
    );
    line(
        "read_objects",
        open("/etc/nagios/objects/commands.cfg", false),
    );
    line("read_ssi", open("/usr/share/nagios/html/ssi/README", false));
    line("create_tmp", open("/tmp/nwp34-probe", true));
    line(
        "read_status_dat",
        open("/var/spool/nagios/status.dat", false),
    );
    line("read_cgi_cfg", open("/etc/nagios/cgi.cfg", false));
    let s = rustix::net::socket(
        rustix::net::AddressFamily::INET,
        rustix::net::SocketType::STREAM,
        None,
    )
    .is_ok();
    line("socket_inet", if s { "allowed" } else { "refused" });
    let u = std::os::unix::net::UnixStream::connect("/run/nagiwrap/auth-ipc.sock").is_ok();
    line("connect_auth", if u { "allowed" } else { "refused" });
    let sp = std::process::Command::new("/usr/bin/id").output().is_ok();
    line("spawn_command", if sp { "allowed" } else { "refused" });
    // The parent-death-signal escape, in the non-slow probe too, with its
    // observed result (never asserted): the child filter refuses
    // prctl(PR_SET_PDEATHSIG) with EPERM (sandbox.rs `view_child`).
    #[cfg(target_os = "linux")]
    line(
        "pdeathsig_clear",
        &attempt(rustix::process::set_parent_process_death_signal(None)),
    );
    let pp = rustix::process::getppid();
    if let Some(pp) = pp {
        let n = rustix::process::Pid::as_raw_nonzero(pp).get() as u32;
        for (name, p) in [
            ("read_view_environ", format!("/proc/{}/environ", n)),
            ("read_view_mem", format!("/proc/{}/mem", n)),
            ("read_view_fd", format!("/proc/{}/fd", n)),
        ] {
            let r = if name == "read_view_fd" {
                std::fs::read_dir(&p).map(|_| ()).map_err(|_| ())
            } else {
                std::fs::read(&p).map(|_| ()).map_err(|_| ())
            };
            line(name, if r.is_ok() { "readable" } else { "refused" });
        }
    }
    0
}
