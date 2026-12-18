//! Phase 1b-R1 root verification program (not the Nagiwrap CLI).
//!
//! Every test here is `#[ignore]` and refuses to run unless the process is
//! root: it is run explicitly, as root, only inside the dedicated test VMs
//! (`cargo test --test root_r1 -- --ignored --test-threads=1`, or the test
//! executable from the bundle with `--ignored --test-threads=1`). It calls
//! the components that a privileged Nagiwrap would use (the rpm helper, the
//! password-check child, the strict path rules, the export writer) and
//! never `nagiwrap::run` or any scan/export/assess of the host.
//!
//! Inputs from the environment (set by the guest script):
//! - `NAGIWRAP_TEST_BIN`: the nagiwrap executable under test (required)
//! - `NWR1_AREA`: an empty directory below `/root` for the test files
//! - `NWR1_USER`: uid of the ordinary test user (owner for the negative
//!   cases)
//!
//! Output lines starting with `NWR1 ` are the evidence (numbers and codes
//! only; no file contents, no secrets).

#![cfg(target_os = "linux")]

use nagiwrap::auth::{self, Tri};
use nagiwrap::host::{run_command, Cmd, Unavail};
use nagiwrap::privsep::{self, EXIT_REFUSED, HELPER_ARG, RPM_EGID, UNPRIV_ID};
use nagiwrap::safefs::{self, CreateError, Stage};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

fn need_root() {
    assert!(
        rustix::process::geteuid().is_root(),
        "the Phase 1b-R1 root verification must run as root"
    );
    assert!(safefs::privileged());
}

fn bin() -> String {
    std::env::var("NAGIWRAP_TEST_BIN").expect("NAGIWRAP_TEST_BIN")
}

fn area(tag: &str) -> String {
    let base = std::env::var("NWR1_AREA").expect("NWR1_AREA");
    assert!(base.starts_with("/root/"), "NWR1_AREA must be below /root");
    let d = format!("{}/{}", base, tag);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn user() -> u32 {
    std::env::var("NWR1_USER")
        .expect("NWR1_USER")
        .parse()
        .unwrap()
}

fn chown(p: &str, uid: u32) {
    rustix::fs::chownat(
        rustix::fs::CWD,
        p,
        Some(rustix::process::Uid::from_raw(uid)),
        None,
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
    )
    .unwrap();
}

fn status_line(pid: u32, key: &str) -> String {
    std::fs::read_to_string(format!("/proc/{}/status", pid))
        .unwrap_or_default()
        .lines()
        .find(|l| l.starts_with(key))
        .map(|l| l.split_once(':').unwrap().1.trim().to_string())
        .unwrap_or_else(|| "absent".into())
}

// -------------------------------------------------------------- P1B-G01

#[test]
#[ignore]
fn root_rpm_runs_only_through_the_dropped_helper() {
    need_root();
    for cmd in [Cmd::RpmQuery, Cmd::RpmQueryList, Cmd::RpmVerify] {
        let o = run_command(&bin(), cmd).expect("rpm via helper");
        println!(
            "NWR1 rpm {:?} exit={:?} stdout_lines={}",
            cmd,
            o.code,
            o.stdout.lines().count()
        );
        assert_ne!(o.code, Some(EXIT_REFUSED));
        assert!(!o.stdout.is_empty());
        // kept for the guest script to compare with the ordinary user's rpm
        let base = std::env::var("NWR1_AREA").expect("NWR1_AREA");
        std::fs::write(format!("{}/rpm-{:?}.out", base, cmd), &o.stdout).unwrap();
    }
    // the parsers accept the output as for an ordinary user
    let q = run_command(&bin(), Cmd::RpmQuery).unwrap();
    assert!(q
        .stdout
        .lines()
        .any(|l| l.starts_with("rpm\t") || l.contains('\t')));
}

#[test]
#[ignore]
fn root_helper_verifies_the_drop() {
    need_root();
    let o = privsep::child_command(&bin(), HELPER_ARG, &["self-check"])
        .unwrap()
        .output()
        .unwrap();
    let line = String::from_utf8_lossy(&o.stdout).trim().to_string();
    println!("NWR1 helper-self-check exit={:?} {}", o.status.code(), line);
    assert_eq!(o.status.code(), Some(0));
    let id = UNPRIV_ID.to_string();
    let four = format!("{0},{0},{0},{0}", id);
    assert!(line.contains(&format!("uid={} ", four)), "{}", line);
    // FINAL-B01: real gid UNPRIV_ID, effective/saved/fs RPM_EGID
    let split = format!("{0},{1},{1},{1}", id, RPM_EGID);
    assert!(line.contains(&format!("gid={} ", split)), "{}", line);
    assert!(line.contains(" split_gid=1"), "{}", line);
    assert!(line.contains("groups= "), "{}", line);
    for c in ["capinh", "capprm", "capeff"] {
        assert!(
            line.contains(&format!("{}=0000000000000000", c)),
            "{}",
            line
        );
    }
    assert!(
        line.contains("capamb=0000000000000000") || line.contains("capamb=absent"),
        "{}",
        line
    );
    // no_new_privs must be absent for the split rpm helper (it would set
    // the effective gid to the real one at exec)
    assert!(
        line.contains(" nnp=0 ")
            && line.contains(" extra_fds=0 ")
            && line.contains(" sid=1 noctty=1")
            && line.contains(" nodump=1 "),
        "{}",
        line
    );
}

/// FINAL-B01 / FINAL-NB01: a process with the helper's uid that starts
/// *after* the helper's checks, while rpm runs, can neither trace rpm nor
/// read its environment, descriptors, mappings or memory: rpm keeps split
/// gids across exec, so the kernel keeps it non-dumpable and refuses ptrace
/// to any process without CAP_SYS_PTRACE. The rpm run itself completes
/// normally. Phase 1b-AT: rpm is held (SIGSTOP from the same uid, which is
/// allowed) during the attempts, and is seen alive and stopped before and
/// after them, so no failure can come from an rpm that had already ended.
#[test]
#[ignore]
fn root_rpm_is_protected_from_a_same_uid_process_started_later() {
    need_root();
    let b = bin();
    let run = std::thread::spawn(move || run_command(&b, Cmd::RpmVerify));
    let pid = find_helper_rpm("-V").expect("the helper's rpm -V was not observed while running");
    let held = hold_rpm(pid);
    let owner = std::fs::metadata(format!("/proc/{}/status", pid)).map(|m| m.uid());
    let gid = status_line(pid, "Gid");
    let nnp = status_line(pid, "NoNewPrivs");
    let caps = status_line(pid, "CapEff");
    let domain = std::fs::read_to_string(format!("/proc/{}/attr/current", pid))
        .map(|s| s.trim_end_matches(['\0', '\n']).to_string())
        .unwrap_or_else(|_| "unavailable".into());
    let mut attempts = Vec::new();
    for g in [UNPRIV_ID, RPM_EGID] {
        attempts.push((
            g,
            "environ",
            as_unpriv(g, "/bin/cat", &[format!("/proc/{}/environ", pid)]),
        ));
        attempts.push((
            g,
            "fd",
            as_unpriv(g, "/bin/ls", &[format!("/proc/{}/fd/", pid)]),
        ));
        // maps needs the same ptrace access check as mem, and reading it
        // succeeds when access is allowed
        attempts.push((
            g,
            "maps",
            as_unpriv(g, "/bin/cat", &[format!("/proc/{}/maps", pid)]),
        ));
        // opening mem is where its access check is made (a read at offset 0
        // would fail even when allowed)
        attempts.push((
            g,
            "mem-open",
            as_unpriv(
                g,
                "/bin/bash",
                &["-c".into(), format!("exec 3< /proc/{}/mem", pid)],
            ),
        ));
        if Path::new("/usr/bin/strace").exists() {
            attempts.push((
                g,
                "ptrace",
                as_unpriv(
                    g,
                    "/usr/bin/strace",
                    &[
                        "-o".into(),
                        "/dev/null".into(),
                        "-p".into(),
                        pid.to_string(),
                        "-e".into(),
                        "trace=none".into(),
                    ],
                ),
            ));
        }
    }
    let still_held = proc_state(pid) == Some('T');
    let resumed = as_unpriv(UNPRIV_ID, "/bin/kill", &["-CONT".into(), pid.to_string()]);
    let res = run.join().unwrap();
    let complete = res
        .as_ref()
        .map(|o| verify_accepted(o) && o.code.is_some())
        .unwrap_or(false);
    println!(
        "NWR1 rpm-protect held={} still_held={} resumed={} pid_status_owner={:?} gid=[{}] nnp={} capeff={} domain={} attempts={:?} rpm_result={:?} complete={}",
        held,
        still_held,
        resumed,
        owner.as_ref().ok(),
        gid,
        nnp,
        caps,
        domain,
        attempts,
        res.as_ref().map(|o| o.code).map_err(|e| e.code()),
        complete
    );
    assert!(
        held && still_held,
        "NOT VERIFIED: rpm -V was not held alive during the attempts"
    );
    assert_eq!(owner.ok(), Some(0), "rpm is dumpable");
    assert_eq!(
        gid,
        format!("{0}\t{1}\t{1}\t{1}", UNPRIV_ID, RPM_EGID),
        "rpm does not keep split gids"
    );
    assert_eq!(nnp, "0", "no_new_privs set on rpm (would undo the split)");
    assert_eq!(caps, "0000000000000000", "rpm has capabilities");
    for (g, what, ok) in &attempts {
        assert!(
            !ok,
            "same-uid process (gid {}) could access rpm {}",
            g, what
        );
    }
    assert!(resumed);
    assert!(complete, "rpm run failed: {:?}", res.err());
}

/// The running rpm of the helper (comm "rpm", real uid UNPRIV_ID) whose
/// arguments include `marker` (so `rpm --eval` before it is not taken for
/// it), looked for during at most 20 s.
fn find_helper_rpm(marker: &str) -> Option<u32> {
    let t0 = std::time::Instant::now();
    while t0.elapsed() < std::time::Duration::from_secs(20) {
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid)).unwrap_or_default();
            if comm.trim() != "rpm"
                || status_line(pid, "Uid").split_whitespace().next()
                    != Some(UNPRIV_ID.to_string().as_str())
            {
                continue;
            }
            let cmdline = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
            if cmdline.split(|b| *b == 0).any(|a| a == marker.as_bytes()) {
                return Some(pid);
            }
        }
        std::thread::sleep(std::time::Duration::from_micros(200));
    }
    None
}

/// Runs `prog args` with uid UNPRIV_ID and the given gid (no supplementary
/// groups, empty environment); true when it exits 0.
fn as_unpriv(gid: u32, prog: &str, args: &[String]) -> bool {
    use std::os::unix::process::CommandExt;
    Command::new(prog)
        .args(args)
        .env_clear()
        .current_dir("/")
        .uid(UNPRIV_ID)
        .gid(gid)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The state letter of `/proc/<pid>/stat` (R, S, D, T, Z, ...).
fn proc_state(pid: u32) -> Option<char> {
    let s = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    s.rsplit_once(')')?.1.trim_start().chars().next()
}

/// Stops rpm with SIGSTOP sent from the helper's uid (allowed: same uid)
/// and waits until the kernel shows it stopped. False when rpm ended first.
fn hold_rpm(pid: u32) -> bool {
    if !as_unpriv(UNPRIV_ID, "/bin/kill", &["-STOP".into(), pid.to_string()]) {
        return false;
    }
    for _ in 0..200 {
        match proc_state(pid) {
            Some('T') | Some('t') => return true,
            Some('Z') | None => return false,
            _ => std::thread::sleep(std::time::Duration::from_millis(5)),
        }
    }
    false
}

fn end_line() -> String {
    format!(
        "package {} is not installed",
        nagiwrap::host::RPM_END_SENTINEL
    )
}

/// What the scan accepts from rpm -V (exit status checked by the caller).
fn verify_accepted(o: &nagiwrap::host::CmdOut) -> bool {
    !(o.code != Some(0) && o.stdout.trim().is_empty())
        && nagiwrap::parse::rpm_v_strict(
            &o.stdout,
            nagiwrap::host::VERIFY_PACKAGES,
            nagiwrap::host::RPM_END_SENTINEL,
        )
        .is_ok()
}

/// What the scan accepts from rpm -q.
fn query_accepted(o: &nagiwrap::host::CmdOut) -> bool {
    nagiwrap::parse::strip_end_marker(&o.stdout, nagiwrap::host::RPM_END_SENTINEL, "rpm -q")
        .and_then(|b| {
            nagiwrap::parse::rpm_q_strict(
                b,
                nagiwrap::host::PACKAGES,
                nagiwrap::host::MAX_PACKAGE_INSTANCES,
            )
        })
        .is_ok()
}

/// Phase 1b-AT (AT-NB02 / AT-NB03): cut a real rpm run of the helper with a
/// signal from a process of the helper's uid, and check that an incomplete
/// output is never accepted. rpm is held with SIGSTOP first (seen stopped,
/// so it has not ended), then sent the signal and SIGCONT. Each attempt is
/// classified: `not_observed` (rpm ended before it was seen), `ended_first`
/// (seen, but ended before it could be held), `cut` (exit status, output
/// differs from the complete one), `killed` (no exit status), `finished`
/// (complete output despite the signal). Returns the number of real cuts
/// (held, signalled, ended with an exit status and an output that is not
/// the complete one) and of incomplete outputs that `accepted` took.
fn cut_attempts(
    cmd: Cmd,
    marker: &str,
    accepted: fn(&nagiwrap::host::CmdOut) -> bool,
) -> (u32, u32, u32) {
    let b = bin();
    let t0 = std::time::Instant::now();
    let full = run_command(&b, cmd).expect("complete run");
    let t_full = t0.elapsed();
    assert!(
        accepted(&full) && full.code.is_some(),
        "the complete output itself is not accepted"
    );
    println!(
        "NWR1 rpm-cut cmd={} complete code={:?} lines={} bytes={} end_marker_last={} ms={}",
        marker,
        full.code,
        full.stdout.lines().count(),
        full.stdout.len(),
        full.stdout.lines().last() == Some(end_line().as_str()),
        t_full.as_millis()
    );
    let (mut cuts, mut killed_partial, mut wrong) = (0, 0, 0);
    let plan = [
        ("TERM", 0.0),
        ("TERM", 0.25),
        ("TERM", 0.5),
        ("TERM", 0.75),
        ("INT", 0.3),
        ("KILL", 0.0),
        ("KILL", 0.5),
    ];
    for (i, (sig, frac)) in plan.iter().enumerate() {
        let b = bin();
        let run = std::thread::spawn(move || run_command(&b, cmd));
        let class;
        let mut held = false;
        match find_helper_rpm(marker) {
            None => class = "not_observed",
            Some(pid) => {
                std::thread::sleep(t_full.mul_f64(*frac));
                held = hold_rpm(pid);
                if held {
                    as_unpriv(
                        UNPRIV_ID,
                        "/bin/kill",
                        &[format!("-{}", sig), pid.to_string()],
                    );
                    as_unpriv(UNPRIV_ID, "/bin/kill", &["-CONT".into(), pid.to_string()]);
                    class = "signalled";
                } else {
                    class = "ended_first";
                }
            }
        }
        let res = run.join().unwrap();
        let (code, lines, same, acc) = match &res {
            Ok(o) => (
                format!("{:?}", o.code),
                o.stdout.lines().count(),
                o.stdout == full.stdout,
                accepted(o) && o.code.is_some(),
            ),
            Err(e) => (format!("err:{}", e.code()), 0, false, false),
        };
        let class = match (class, &res) {
            ("signalled", Ok(o)) if o.code.is_none() => "killed",
            ("signalled", Ok(_)) if same => "finished",
            ("signalled", Ok(_)) => "cut",
            ("signalled", Err(_)) => "refused",
            (c, _) => c,
        };
        let last_is_end = res
            .as_ref()
            .map(|o| o.stdout.lines().last() == Some(end_line().as_str()))
            .unwrap_or(false);
        // a real cut: rpm held alive, signalled, and it ended with an exit
        // status and an output that is not the complete one (the case the
        // end marker is for; "killed" has no exit status and is refused
        // before any parsing, so it is reported but not counted)
        if held && class == "cut" {
            cuts += 1;
        }
        // rpm that does not catch the signal (rpm 4.19 on EL10) dies of it
        // after printing part of its output: also a real cut, refused by
        // the missing exit status before the end marker is even looked at
        if held && class == "killed" && lines > 0 && lines < full.stdout.lines().count() {
            killed_partial += 1;
        }
        if acc && !same {
            wrong += 1;
        }
        println!(
            "NWR1 rpm-cut cmd={} attempt={} signal={} delay_ms={} held={} class={} code={} lines={}/{} end_marker_last={} accepted={} incomplete_accepted={}",
            marker,
            i,
            sig,
            t_full.mul_f64(*frac).as_millis(),
            held,
            class,
            code,
            lines,
            full.stdout.lines().count(),
            last_is_end,
            acc,
            acc && !same
        );
    }
    (cuts, killed_partial, wrong)
}

/// AT-NB02: rpm -V really cut part way through by a same-uid signal is
/// refused. At least one real cut must be observed on the host: rpm held
/// alive, signalled, and ended with part of its output, either with an exit
/// status (rpm that catches the signal, EL7-EL9) or killed by the signal
/// (EL10). Otherwise the item is NOT VERIFIED (the test fails rather than
/// passing on rpm runs that ended before the signal).
#[test]
#[ignore]
fn root_rpm_verify_cut_by_a_same_uid_signal_is_refused() {
    need_root();
    let (cuts, killed_partial, wrong) = cut_attempts(Cmd::RpmVerify, "-V", verify_accepted);
    println!(
        "NWR1 rpm-cut cmd=-V real_cuts={} killed_partial={} incomplete_accepted={}",
        cuts, killed_partial, wrong
    );
    assert_eq!(wrong, 0, "an incomplete rpm -V output was accepted");
    assert!(
        cuts + killed_partial > 0,
        "NOT VERIFIED: no real cut of rpm -V was observed"
    );
}

/// AT-NB03: rpm -q cut by a same-uid signal is never accepted as complete.
/// rpm -q is short: a real cut is recorded when seen, not required.
#[test]
#[ignore]
fn root_rpm_query_cut_by_a_same_uid_signal_is_refused() {
    need_root();
    let (cuts, killed_partial, wrong) = cut_attempts(Cmd::RpmQuery, "-q", query_accepted);
    println!(
        "NWR1 rpm-cut cmd=-q real_cuts={} killed_partial={} incomplete_accepted={}",
        cuts, killed_partial, wrong
    );
    assert_eq!(wrong, 0, "an incomplete rpm -q output was accepted");
}

/// AT-NB03: rpm -ql cut by a same-uid signal. Its list is only used to
/// require ownership, so a shorter list can only make items unknown: an
/// accepted cut list must be a subset of the complete one.
#[test]
#[ignore]
fn root_rpm_file_list_cut_by_a_same_uid_signal_is_only_shorter() {
    need_root();
    fn ql_accepted(o: &nagiwrap::host::CmdOut) -> bool {
        let Ok(full) = run_command(&bin(), Cmd::RpmQueryList) else {
            return false;
        };
        let (Ok(a), Ok(f)) = (
            nagiwrap::parse::rpm_ql_strict(&o.stdout, nagiwrap::host::VERIFY_PACKAGES),
            nagiwrap::parse::rpm_ql_strict(&full.stdout, nagiwrap::host::VERIFY_PACKAGES),
        ) else {
            return false;
        };
        // what the scan accepts (an output without exit status is refused
        // before parsing, so a line cut by SIGKILL is never read); an
        // accepted list that adds a name would be a wrong result
        let acc = o.code.is_some() && !(o.code != Some(0) && o.stdout.trim().is_empty());
        if acc {
            assert!(a.is_subset(&f), "a cut rpm -ql list added names");
        }
        acc
    }
    let (cuts, killed_partial, wrong) = cut_attempts(Cmd::RpmQueryList, "-ql", ql_accepted);
    println!(
        "NWR1 rpm-cut cmd=-ql real_cuts={} killed_partial={} shorter_lists_accepted={} (only adds unknowns)",
        cuts, killed_partial, wrong
    );
}

#[test]
#[ignore]
fn root_helper_refuses_an_incomplete_drop() {
    // R1-B01: the helper drops root itself. Started as root it ends with
    // the fixed ids (root_helper_verifies_the_drop); started with uid
    // changed but gid 0 kept, it refuses; started with a wrong expected
    // parent it refuses before anything else (NB04).
    need_root();
    use std::os::unix::process::CommandExt;
    let base = |parent: String, name: &str| {
        let mut c = Command::new(bin());
        c.arg(HELPER_ARG)
            .arg(parent)
            .arg(name)
            .env_clear()
            .env("HOME", "/")
            .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin")
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .current_dir("/");
        c
    };
    let me = || std::process::id().to_string();
    let mut cases: Vec<(&str, Command)> = Vec::new();
    let mut c = base(me(), "self-check");
    c.uid(UNPRIV_ID);
    cases.push(("uid only (gid 0 kept)", c));
    cases.push(("wrong expected parent", base("1".into(), "self-check")));
    cases.push(("no expected parent", {
        let mut c = Command::new(bin());
        c.arg(HELPER_ARG)
            .arg("self-check")
            .env_clear()
            .current_dir("/");
        c
    }));
    for (name, mut c) in cases {
        let o = c.output().unwrap();
        println!(
            "NWR1 helper-refuses case={:?} exit={:?}",
            name,
            o.status.code()
        );
        assert_eq!(o.status.code(), Some(EXIT_REFUSED), "{}", name);
        assert!(o.stdout.is_empty(), "{}", name);
    }
    // an rpm name with gid 0 kept: refused, rpm not run
    let mut c = base(me(), "rpm-q");
    c.uid(UNPRIV_ID);
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(EXIT_REFUSED));
    assert!(o.stdout.is_empty());
}

/// R1-B01 (3.): another process that runs with the helper's id (here a
/// bare numeric uid with no account, as an LDAP/SSSD account or a
/// numeric `setpriv` would have) makes the helper and the password-check
/// child refuse: the rpm items become unverified, the password checks
/// unknown, and nothing runs as root instead.
#[test]
#[ignore]
fn root_helper_refuses_while_its_id_is_in_use() {
    need_root();
    use std::os::unix::process::CommandExt;
    let mut squatter = Command::new("/bin/sleep");
    squatter
        .arg("30")
        .env_clear()
        .current_dir("/")
        .uid(UNPRIV_ID)
        .gid(UNPRIV_ID);
    let mut sq = squatter.spawn().expect("same-id process");
    std::thread::sleep(std::time::Duration::from_millis(100));
    let self_check = privsep::child_command(&bin(), HELPER_ARG, &["self-check"])
        .unwrap()
        .output()
        .unwrap();
    let rpm = run_command(&bin(), Cmd::RpmQuery);
    let text = "nagiosadmin:$6$r1$abcdefghijklmnopqrstuv\n";
    let pw = auth::check_in_child(&bin(), text, std::time::Duration::from_secs(5));
    let _ = sq.kill();
    let _ = sq.wait();
    println!(
        "NWR1 id-in-use self_check_exit={:?} rpm={:?} pwcheck_results={}",
        self_check.status.code(),
        rpm.as_ref().err(),
        pw.iter().filter(|x| x.is_some()).count()
    );
    assert_eq!(self_check.status.code(), Some(EXIT_REFUSED));
    assert!(self_check.stdout.is_empty());
    assert_eq!(rpm.err(), Some(Unavail::PrivilegeDrop));
    assert!(pw.iter().all(|x| x.is_none()));
    // and once that process is gone, the helper works again
    let o = privsep::child_command(&bin(), HELPER_ARG, &["self-check"])
        .unwrap()
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0));
}

/// R1-B01 (1.): the rpmdb guard of the helper, on a fixture directory
/// only (`NWR1_DBAREA`: an empty root-owned directory, mode 0755, every
/// parent root-owned and not writable by others, created and removed by
/// the guest script). The real rpmdb is only checked, never changed.
#[test]
#[ignore]
fn root_helper_rpmdb_guard_on_fixtures() {
    need_root();
    let real = privsep::child_command(&bin(), HELPER_ARG, &["db-check"])
        .unwrap()
        .output()
        .unwrap();
    println!(
        "NWR1 db-guard case=\"real rpmdb (rpm --eval)\" exit={:?} out={:?}",
        real.status.code(),
        String::from_utf8_lossy(&real.stdout).trim()
    );
    assert_eq!(real.status.code(), Some(0));
    let base = std::env::var("NWR1_DBAREA").expect("NWR1_DBAREA");
    assert!(
        base.starts_with("/opt/nwr1"),
        "NWR1_DBAREA must be below /opt/nwr1"
    );
    let db = format!("{}/db", base);
    let fresh = || {
        let _ = std::fs::remove_dir_all(&db);
        std::fs::create_dir(&db).unwrap();
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o755)).unwrap();
        let f = format!("{}/Packages", db);
        std::fs::write(&f, b"fixture").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    let check = || {
        let o = privsep::child_command(&bin(), HELPER_ARG, &["db-check", &db])
            .unwrap()
            .output()
            .unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).trim().to_string(),
        )
    };
    fresh();
    let (code, out) = check();
    println!(
        "NWR1 db-guard case=\"root 0755/0644\" exit={:?} out={:?}",
        code, out
    );
    assert_eq!(code, Some(0), "{}", out);
    let id = UNPRIV_ID;
    let setfacl = |spec: String, p: &str| {
        Command::new("/usr/bin/setfacl")
            .arg("-m")
            .arg(spec)
            .arg(p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let f = format!("{}/Packages", db);
    type Change<'a> = Box<dyn Fn() -> bool + 'a>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "file owned by the helper id",
            Box::new(|| {
                chown(&f, id);
                true
            }),
        ),
        (
            "file mode 0666",
            Box::new(|| {
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
                true
            }),
        ),
        (
            "file group = helper gid, 0664",
            Box::new(|| {
                rustix::fs::chownat(
                    rustix::fs::CWD,
                    f.as_str(),
                    None,
                    Some(rustix::process::Gid::from_raw(id)),
                    rustix::fs::AtFlags::empty(),
                )
                .unwrap();
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o664)).unwrap();
                true
            }),
        ),
        (
            "directory mode 0777",
            Box::new(|| {
                std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o777)).unwrap();
                true
            }),
        ),
        (
            "directory owned by the helper id",
            Box::new(|| {
                chown(&db, id);
                true
            }),
        ),
        (
            "file ACL u:helper:rw",
            Box::new(|| setfacl(format!("u:{}:rw", id), &f)),
        ),
        (
            "file ACL g:helper:rw",
            Box::new(|| setfacl(format!("g:{}:rw", id), &f)),
        ),
        (
            "directory ACL u:helper:rwx",
            Box::new(|| setfacl(format!("u:{}:rwx", id), &db)),
        ),
        (
            "symlink entry",
            Box::new(|| {
                symlink("Packages", format!("{}/link", db)).unwrap();
                true
            }),
        ),
        (
            "fifo entry",
            Box::new(|| {
                rustix::fs::mknodat(
                    rustix::fs::CWD,
                    format!("{}/fifo", db).as_str(),
                    rustix::fs::FileType::Fifo,
                    rustix::fs::Mode::from_raw_mode(0o600),
                    0,
                )
                .is_ok()
            }),
        ),
    ];
    for (name, change) in cases {
        fresh();
        if !change() {
            println!("NWR1 db-guard case={:?} NOT VERIFIED (setup failed)", name);
            continue;
        }
        let (code, out) = check();
        println!(
            "NWR1 db-guard case={:?} exit={:?} out={:?}",
            name, code, out
        );
        assert_eq!(code, Some(EXIT_REFUSED), "{}: {}", name, out);
    }
    let _ = std::fs::remove_dir_all(&db);
}

/// Several helpers at once (R1-B01, concurrency): each run either works or
/// is refused (unverified); never a root fallback, and at least one works.
#[test]
#[ignore]
fn root_concurrent_helpers() {
    need_root();
    let runs: Vec<_> = (0..4)
        .map(|_| {
            let b = bin();
            std::thread::spawn(move || run_command(&b, Cmd::RpmQuery))
        })
        .collect();
    let res: Vec<_> = runs.into_iter().map(|h| h.join().unwrap()).collect();
    let ok = res.iter().filter(|r| r.is_ok()).count();
    let refused = res
        .iter()
        .filter(|r| r.as_ref().err() == Some(&Unavail::PrivilegeDrop))
        .count();
    println!("NWR1 concurrent-helpers ok={} refused={}", ok, refused);
    assert_eq!(ok + refused, res.len());
    assert!(ok >= 1);
    for r in res.iter().flatten() {
        assert_ne!(r.code, Some(EXIT_REFUSED));
    }
}

#[test]
#[ignore]
fn root_self_exe_reachable_after_drop() {
    // A privileged Nagiwrap starts its helper as `/proc/self/exe` after the
    // drop. The kernel's link reaches the running executable even when the
    // directories leading to it are not searchable by the dropped uid; the
    // executable itself must be executable by others (mode 0755).
    need_root();
    use std::os::unix::process::CommandExt;
    let me = std::env::current_exe().unwrap();
    let dropped = |prog: &Path| {
        let mut c = Command::new(prog);
        c.arg("--list")
            .env_clear()
            .current_dir("/")
            .uid(UNPRIV_ID)
            .gid(UNPRIV_ID);
        c.output()
    };
    let via_link = dropped(Path::new(privsep::SELF_EXE)).unwrap();
    let direct = dropped(&me);
    println!(
        "NWR1 self-exe rootonly={} via_proc_self_exe_exit={:?} direct_path={}",
        std::env::var("NWR1_ROOTONLY").is_ok(),
        via_link.status.code(),
        match &direct {
            Ok(o) => format!("exit {:?}", o.status.code()),
            Err(e) => format!("spawn error {:?}", e.kind()),
        }
    );
    assert!(via_link.status.success());
    assert!(
        String::from_utf8_lossy(&via_link.stdout).contains("root_self_exe_reachable_after_drop")
    );
    if std::env::var("NWR1_ROOTONLY").is_ok() {
        // the same file by its path is not reachable for the dropped uid
        assert!(direct.is_err() || !direct.unwrap().status.success());
    }
}

// ----------------------------------------------------------------- NB05

#[test]
#[ignore]
fn root_password_child_is_dropped_limited_and_killed() {
    need_root();
    // correctness as root
    use sha_crypt::password_hash::PasswordHasher;
    let h = |pw: &str| {
        sha_crypt::ShaCrypt::default()
            .hash_password_with_salt(pw.as_bytes(), b"r1rootsalt")
            .unwrap()
            .to_string()
    };
    let text = format!(
        "nagiosadmin:{}\nu2:{}\n",
        h("nagiosadmin"),
        h("Strong-Pass-2")
    );
    assert_eq!(
        auth::check_in_child(&bin(), &text, auth::CHECK_DEADLINE),
        vec![Some((Tri::Yes, Tri::Yes)), Some((Tri::No, Tri::No))]
    );
    // a long run: observe the child's credentials and limits, then the kill
    let b = bcrypt::hash("not-the-default", 12).unwrap();
    let long: String = (0..200).map(|i| format!("user{}:{}\n", i, b)).collect();
    let (tx, rx) = std::sync::mpsc::channel();
    let watcher = std::thread::spawn(move || {
        // The child starts as root and drops before it reads its stdin: a
        // sample taken in that short window still shows uid 0 (seen under
        // strace in Phase 1b-AT). Keep sampling until the dropped child is
        // seen; the count of earlier samples is reported.
        let mut pre_drop = 0;
        for _ in 0..1000 {
            std::thread::sleep(std::time::Duration::from_millis(5));
            for e in std::fs::read_dir("/proc").unwrap().flatten() {
                let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                    continue;
                };
                let c = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
                if c.split(|x| *x == 0)
                    .any(|a| a == privsep::PWCHECK_ARG.as_bytes())
                {
                    if status_line(pid, "Uid").starts_with("0\t") {
                        pre_drop += 1;
                        continue;
                    }
                    let limits = std::fs::read_to_string(format!("/proc/{}/limits", pid))
                        .unwrap_or_default();
                    let lim = |k: &str| {
                        limits
                            .lines()
                            .find(|l| l.starts_with(k))
                            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
                            .unwrap_or_default()
                    };
                    // The kernel keeps the owner of /proc/<pid> itself; the files in
                    // it belong to root when the task is not dumpable.
                    let md = std::fs::metadata(format!("/proc/{}/status", pid)).map(|m| m.uid());
                    let _ = tx.send(format!(
                        "pre_drop_samples={} uid=[{}] gid=[{}] groups=[{}] capeff=[{}] capprm=[{}] nnp=[{}] limit_cpu=[{}] limit_core=[{}] limit_as=[{}] limit_fsize=[{}] proc_status_owner={:?}",
                        pre_drop,
                        status_line(pid, "Uid"),
                        status_line(pid, "Gid"),
                        status_line(pid, "Groups"),
                        status_line(pid, "CapEff"),
                        status_line(pid, "CapPrm"),
                        status_line(pid, "NoNewPrivs"),
                        lim("Max cpu time"),
                        lim("Max core file size"),
                        lim("Max address space"),
                        lim("Max file size"),
                        md.ok()
                    ));
                    return;
                }
            }
        }
    });
    let t = std::time::Instant::now();
    let c = auth::check_in_child(&bin(), &long, std::time::Duration::from_secs(3));
    let took = t.elapsed();
    let _ = watcher.join();
    let seen = rx.try_recv().unwrap_or_else(|_| "not observed".into());
    println!("NWR1 pwcheck-child {}", seen);
    println!(
        "NWR1 pwcheck-deadline took_ms={} checked={} unknown={}",
        took.as_millis(),
        c.iter().filter(|x| x.is_some()).count(),
        c.iter().filter(|x| x.is_none()).count()
    );
    assert!(took < std::time::Duration::from_secs(6));
    let id = UNPRIV_ID.to_string();
    assert!(
        seen.contains(&format!("uid=[{0}\t{0}\t{0}\t{0}]", id)),
        "{}",
        seen
    );
    assert!(seen.contains("groups=[]"), "{}", seen);
    assert!(seen.contains("capeff=[0000000000000000]"), "{}", seen);
    // the files of the child's /proc directory belong to root: not dumpable
    assert!(seen.contains("proc_status_owner=Some(0)"), "{}", seen);
    std::thread::sleep(std::time::Duration::from_millis(300));
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let c = std::fs::read(e.path().join("cmdline")).unwrap_or_default();
        assert!(
            !c.split(|x| *x == 0)
                .any(|a| a == privsep::PWCHECK_ARG.as_bytes()),
            "a password-check child survived the deadline"
        );
    }
}

// ------------------------------------------------- NB08 / N3 / V07 as root

#[test]
#[ignore]
fn root_strict_read_rules() {
    need_root();
    let d = area("read");
    let ok = format!("{}/ok", d);
    std::fs::create_dir(&ok).unwrap();
    std::fs::set_permissions(&ok, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(format!("{}/f", ok), "x").unwrap();
    let res = |p: &str| safefs::read_text(&format!("{}/f", p), 1024);
    assert_eq!(res(&ok).as_deref(), Ok("x"));
    // As root too: procfs files that are not world-readable are refused
    // before any open (/proc/kmsg would consume kernel messages).
    assert_eq!(
        safefs::read_text("/proc/kmsg", 1 << 16),
        Err(nagiwrap::host::Unavail::Untrusted)
    );
    println!("NWR1 strict_read proc_kmsg=refused");
    type Change = Box<dyn Fn(&str)>;
    let cases: Vec<(&str, Change)> = vec![
        ("owner user", Box::new(|p: &str| chown(p, user()))),
        (
            "group writable",
            Box::new(|p: &str| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o775)).unwrap()
            }),
        ),
        (
            "world writable sticky",
            Box::new(|p: &str| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o1777)).unwrap()
            }),
        ),
    ];
    for (name, f) in cases {
        let p = format!("{}/{}", d, name.replace(' ', "-"));
        std::fs::create_dir(&p).unwrap();
        std::fs::write(format!("{}/f", p), "x").unwrap();
        f(&p);
        let r = res(&p);
        let l = safefs::list_dir(&p, 100);
        let s = safefs::lstat(&format!("{}/f", p));
        println!(
            "NWR1 strict-read case={:?} read={:?} list={:?} lstat={:?}",
            name,
            r.as_ref().err(),
            l.as_ref().err(),
            s.as_ref().err()
        );
        assert_eq!(r, Err(Unavail::Untrusted), "{}", name);
        assert_eq!(l, Err(Unavail::Untrusted), "{}", name);
        assert_eq!(s.err(), Some(Unavail::Untrusted), "{}", name);
    }
    // ACL: a named-user write entry shows in the group bits (the mask)
    let acl = format!("{}/acl", d);
    std::fs::create_dir(&acl).unwrap();
    std::fs::set_permissions(&acl, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(format!("{}/f", acl), "x").unwrap();
    let set = Command::new("/usr/bin/setfacl")
        .arg("-m")
        .arg(format!("u:{}:rwx", user()))
        .arg(&acl)
        .status();
    match set {
        Ok(s) if s.success() => {
            let mode = std::fs::metadata(&acl).unwrap().permissions().mode() & 0o7777;
            let r = res(&acl);
            println!(
                "NWR1 strict-read case=\"acl named user rwx\" mode={:o} read={:?}",
                mode,
                r.as_ref().err()
            );
            assert_eq!(r, Err(Unavail::Untrusted));
        }
        other => println!(
            "NWR1 strict-read case=\"acl\" NOT VERIFIED (setfacl: {:?})",
            other.map(|s| s.code())
        ),
    }
    // symlinks: a root-owned link in a trusted directory is followed, a
    // link owned by the user is not
    std::fs::write(format!("{}/target", ok), "T").unwrap();
    symlink("target", format!("{}/rootlink", ok)).unwrap();
    assert_eq!(
        safefs::read_text(&format!("{}/rootlink", ok), 64).as_deref(),
        Ok("T")
    );
    symlink("target", format!("{}/userlink", ok)).unwrap();
    chown(&format!("{}/userlink", ok), user());
    // (the directory is trusted, the link is owned by the user: the last
    // component is followed only when the link is root's)
    let r = safefs::read_text(&format!("{}/userlink", ok), 64);
    println!(
        "NWR1 strict-read case=\"user-owned symlink\" read={:?}",
        r.as_ref().err()
    );
    assert_eq!(r, Err(Unavail::Symlink));
    // hard link made by root inside a trusted directory: allowed
    std::fs::hard_link(format!("{}/target", ok), format!("{}/hard", ok)).unwrap();
    assert_eq!(
        safefs::read_text(&format!("{}/hard", ok), 64).as_deref(),
        Ok("T")
    );
    // relative paths: the working directory chain is checked
    std::env::set_current_dir(&ok).unwrap();
    assert_eq!(safefs::read_text("f", 64).as_deref(), Ok("x"));
    std::env::set_current_dir("/tmp").unwrap();
    assert_eq!(
        safefs::read_text("nonexistent-nwr1", 64),
        Err(Unavail::Untrusted)
    );
    std::env::set_current_dir("/").unwrap();
    // procfs entries of processes owned by other users
    assert!(safefs::read_text("/proc/1/status", 1 << 16).is_ok());
    assert!(safefs::list_dir("/proc", 1 << 20).is_ok());
    assert!(safefs::read_text("/etc/os-release", 1 << 16).is_ok());
}

/// R1-B02 on the real host, as root: the classes of the filesystems the
/// scan uses, strict reads on each, and exports refused outside disk and
/// tmpfs. Nothing on the host is changed (exports go to kernel
/// filesystems and are refused before any file is created).
#[test]
#[ignore]
fn root_filesystem_allowlist() {
    need_root();
    for p in [
        "/",
        "/etc",
        "/usr",
        "/var",
        "/var/lib/rpm",
        "/run",
        "/proc",
        "/sys",
        "/sys/fs/selinux",
    ] {
        let class = rustix::fs::statfs(p)
            .map(|s| format!("{:?}", safefs::fs_class_of_magic(s.f_type as u64)))
            .unwrap_or_else(|e| format!("statfs error {:?}", e.kind()));
        println!("NWR1 fs path={} class={}", p, class);
    }
    let read = |p: &str| safefs::read_text(p, 1 << 22).map(|_| ()).err();
    let cases: [(&str, Option<Unavail>); 6] = [
        ("/etc/os-release", None),
        ("/proc/self/status", None),
        ("/proc/net/tcp", None),
        ("/proc/sys/kernel/osrelease", None),
        ("/proc/kmsg", Some(Unavail::Untrusted)),
        ("/proc/self/environ", Some(Unavail::Untrusted)),
    ];
    for (p, want) in cases {
        let got = read(p);
        println!("NWR1 fs-read path={} result={:?}", p, got);
        assert_eq!(got, want, "{}", p);
    }
    if Path::new("/sys/fs/selinux/enforce").exists() {
        let got = read("/sys/fs/selinux/enforce");
        println!("NWR1 fs-read path=/sys/fs/selinux/enforce result={:?}", got);
        assert_eq!(got, None);
    } else {
        println!("NWR1 fs-read path=/sys/fs/selinux/enforce absent (SELinux disabled)");
    }
    assert!(safefs::list_dir("/run", 1 << 20).is_ok());
    let pid = std::process::id();
    for p in [
        format!("/proc/self/nwr1-{}.json", pid),
        format!("/proc/sys/nwr1-{}.json", pid),
        format!("/sys/nwr1-{}.json", pid),
    ] {
        let r = safefs::create_new(&p, b"{}");
        println!("NWR1 fs-export path={} result={:?}", p, r);
        assert!(matches!(r, Err(CreateError::Path(_))), "{} {:?}", p, r);
        assert!(!Path::new(&p).exists());
    }
}

#[test]
#[ignore]
fn root_special_files_and_races() {
    need_root();
    let d = area("special");
    let dev = format!("{}/dev", d);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dev.as_str(),
        rustix::fs::FileType::CharacterDevice,
        rustix::fs::Mode::from_raw_mode(0o600),
        rustix::fs::makedev(1, 3),
    )
    .unwrap();
    assert_eq!(safefs::read_text(&dev, 64), Err(Unavail::NotRegular));
    // swap a checked regular file for the device before it is pinned
    let p = format!("{}/f", d);
    std::fs::write(&p, "ORIGINAL").unwrap();
    let r = safefs::read_text_opts(&p, 64, true, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&dev, &p).unwrap();
        }
    });
    println!(
        "NWR1 race case=\"file->chardev after check\" read={:?}",
        r.as_ref().err()
    );
    assert_eq!(r, Err(Unavail::NotRegular));
    // after pinning, any replacement is irrelevant
    std::fs::remove_file(&p).unwrap();
    std::fs::write(&p, "ORIGINAL").unwrap();
    let dev2 = format!("{}/dev2", d);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dev2.as_str(),
        rustix::fs::FileType::CharacterDevice,
        rustix::fs::Mode::from_raw_mode(0o600),
        rustix::fs::makedev(1, 3),
    )
    .unwrap();
    let r = safefs::read_text_opts(&p, 64, true, &mut |s| {
        if s == Stage::Pinned {
            std::fs::rename(&dev2, &p).unwrap();
        }
    });
    println!(
        "NWR1 race case=\"file->chardev after pin\" read_ok={}",
        r.as_deref() == Ok("ORIGINAL")
    );
    assert_eq!(r.as_deref(), Ok("ORIGINAL"));
}

#[test]
#[ignore]
fn root_export_rules() {
    need_root();
    let d = area("export");
    let pid = std::process::id();
    let refused = |p: &str| {
        let r = safefs::create_new(p, b"{}");
        println!(
            "NWR1 export case={:?} result={:?}",
            p.replace(&d, "<AREA>"),
            r
        );
        assert!(matches!(r, Err(CreateError::Path(_))), "{} {:?}", p, r);
        assert!(!Path::new(p).exists(), "{} created", p);
    };
    refused(&format!("/tmp/nwr1-{}.json", pid));
    refused(&format!("/var/tmp/nwr1-{}.json", pid));
    // a directory owned by the ordinary user (for example a home directory)
    let ud = format!("{}/userdir", d);
    std::fs::create_dir(&ud).unwrap();
    chown(&ud, user());
    refused(&format!("{}/out.json", ud));
    // a root-owned directory below a user-owned one
    let deep = format!("{}/rootdir", ud);
    std::fs::create_dir(&deep).unwrap();
    refused(&format!("{}/out.json", deep));
    // group-writable directory
    let gw = format!("{}/gw", d);
    std::fs::create_dir(&gw).unwrap();
    std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o775)).unwrap();
    refused(&format!("{}/out.json", gw));
    // relative path from /tmp
    std::env::set_current_dir("/tmp").unwrap();
    refused(&format!("nwr1-rel-{}.json", pid));
    std::env::set_current_dir("/").unwrap();
    // a root-owned private directory works: new file, mode 0600, root
    let good = format!("{}/out.json", d);
    assert_eq!(safefs::create_new(&good, b"{}"), Ok(()));
    let m = std::fs::metadata(&good).unwrap();
    println!(
        "NWR1 export case=\"<AREA>/out.json\" result=Ok mode={:o} uid={}",
        m.permissions().mode() & 0o7777,
        m.uid()
    );
    assert_eq!(m.permissions().mode() & 0o777, 0o600);
    assert_eq!(m.uid(), 0);
    assert_eq!(safefs::create_new(&good, b"{}"), Err(CreateError::Exists));
    symlink("/etc/passwd", format!("{}/link.json", d)).unwrap();
    assert_eq!(
        safefs::create_new(&format!("{}/link.json", d), b"{}"),
        Err(CreateError::Exists)
    );
    // a failed write as root in a root-only directory: our own file is
    // emptied and removed (nobody else can change the directory)
    let failing = format!("{}/fail.json", d);
    let r = safefs::create_new_with(&failing, b"{}", |_, _| {
        Err(std::io::Error::other("injected"))
    });
    println!(
        "NWR1 export case=\"injected write failure\" result={:?} exists_after={}",
        r,
        Path::new(&failing).exists()
    );
    assert!(matches!(
        r,
        Err(CreateError::Write {
            left_behind: false,
            ..
        })
    ));
}

// --------------------------------------------- Phase 1b-AT-R1 (AT-B01)

/// Make a directory with an exact mode (whatever the umask).
fn mkdir_m(p: &str, mode: u32) {
    std::fs::create_dir(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// AT-B01: the diagnostic reader as root. The directory holding the file
/// may be root-owned and group-writable (EPEL7's /etc/nagios); then the
/// path is unverified and only a root-owned regular file with one link is
/// read. Every other directory keeps the strict rule; read_text (all other
/// reads) and the export keep their rules unchanged.
#[test]
#[ignore]
fn root_diag_read_relaxed_parent() {
    use nagiwrap::host::PathTrust;
    need_root();
    let d = area("diag");
    let ok = format!("{}/ok", d);
    mkdir_m(&ok, 0o755);
    std::fs::write(format!("{}/f", ok), "x").unwrap();
    std::fs::write(format!("{}/secret", ok), "S").unwrap();
    std::fs::set_permissions(
        format!("{}/secret", ok),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let gw = format!("{}/gw", d);
    mkdir_m(&gw, 0o775);
    let f = format!("{}/nagios.cfg", gw);
    std::fs::write(&f, "x").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o664)).unwrap();
    let diag = |p: &str| safefs::read_text_diag(p, 1024);
    let report = |case: &str, r: &Result<(String, PathTrust), Unavail>| {
        println!(
            "NWR1 diag-read case={:?} result={}",
            case,
            match r {
                Ok((_, t)) => format!("read trust={:?}", t),
                Err(e) => format!("refused {:?}", e),
            }
        );
    };
    // verified path: as before
    let r = diag(&format!("{}/f", ok));
    report("strict directory", &r);
    assert_eq!(r, Ok(("x".into(), PathTrust::Verified)));
    // Phase 4-6 (AT-R1-NB01): a verified path does not make the content
    // trusted when the file itself can be changed by others than root
    for (case, mode, owner) in [
        ("strict directory, root file 0664", 0o664, 0u32),
        ("strict directory, root file 0646", 0o646, 0),
        ("strict directory, file of another user 0644", 0o644, 1),
    ] {
        let g = format!("{}/fileonly-{}", ok, mode);
        std::fs::write(&g, "x").unwrap();
        if owner != 0 {
            std::os::unix::fs::chown(&g, Some(user()), None).unwrap();
        }
        std::fs::set_permissions(&g, std::fs::Permissions::from_mode(mode)).unwrap();
        let r = diag(&g);
        report(case, &r);
        assert_eq!(r, Ok(("x".into(), PathTrust::Unverified)), "{}", case);
    }
    // a second link of a root file 0644: unverified
    let one = format!("{}/linked", ok);
    std::fs::write(&one, "x").unwrap();
    std::fs::hard_link(&one, format!("{}/linked2", ok)).unwrap();
    let r = diag(&one);
    report("strict directory, root file 0644 with two links", &r);
    assert_eq!(r, Ok(("x".into(), PathTrust::Unverified)));
    // EPEL7 layout: read, unverified; read_text unchanged (refused)
    let r = diag(&f);
    report("root-owned group-writable directory, root file 0664", &r);
    assert_eq!(r, Ok(("x".into(), PathTrust::Unverified)));
    assert_eq!(safefs::read_text(&f, 1024), Err(Unavail::Untrusted));
    assert_eq!(
        safefs::lstat_diag(&f).map(|(_, t)| t),
        Ok(PathTrust::Unverified)
    );
    assert_eq!(safefs::lstat(&f).err(), Some(Unavail::Untrusted));
    // a file of the ordinary user in that directory
    let uf = format!("{}/userfile", gw);
    std::fs::write(&uf, "u").unwrap();
    chown(&uf, user());
    let r = diag(&uf);
    report("user-owned file", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a hard link to a root secret elsewhere (link count 2)
    let hl = format!("{}/passwd", gw);
    std::fs::hard_link(format!("{}/secret", ok), &hl).unwrap();
    let r = diag(&hl);
    report("hard link to a root file elsewhere", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a root-owned symlink in that directory (not followed there)
    let sl = format!("{}/cgi.cfg", gw);
    symlink(format!("{}/secret", ok), &sl).unwrap();
    let r = diag(&sl);
    report("root symlink in group-writable directory", &r);
    assert_eq!(r, Err(Unavail::Symlink));
    // FIFO and device
    let fifo = format!("{}/fifo", gw);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        fifo.as_str(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    let r = diag(&fifo);
    report("fifo", &r);
    assert_eq!(r, Err(Unavail::NotRegular));
    let dev = format!("{}/dev", gw);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        dev.as_str(),
        rustix::fs::FileType::CharacterDevice,
        rustix::fs::Mode::from_raw_mode(0o644),
        rustix::fs::makedev(1, 3),
    )
    .unwrap();
    let r = diag(&dev);
    report("char device", &r);
    assert_eq!(r, Err(Unavail::NotRegular));
    // too large
    let big = format!("{}/big", gw);
    std::fs::write(&big, vec![b'a'; 4096]).unwrap();
    let r = safefs::read_text_diag(&big, 1024);
    report("too large", &r);
    assert_eq!(r, Err(Unavail::TooLarge));
    // directories that are not relaxable
    type Change = Box<dyn Fn(&str)>;
    let cases: Vec<(&str, Change)> = vec![
        (
            "world-writable directory",
            Box::new(|p: &str| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o777)).unwrap()
            }),
        ),
        (
            "world-writable sticky directory",
            Box::new(|p: &str| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o1777)).unwrap()
            }),
        ),
        (
            "group-writable directory owned by the user",
            Box::new(|p: &str| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o775)).unwrap();
                chown(p, user());
            }),
        ),
    ];
    for (name, change) in cases {
        let p = format!("{}/{}", d, name.replace(' ', "-"));
        mkdir_m(&p, 0o755);
        std::fs::write(format!("{}/f", p), "x").unwrap();
        change(&p);
        let r = diag(&format!("{}/f", p));
        report(name, &r);
        assert_eq!(r, Err(Unavail::Untrusted), "{}", name);
    }
    // only the last directory may be relaxed
    let sub = format!("{}/sub", gw);
    mkdir_m(&sub, 0o755);
    std::fs::write(format!("{}/f", sub), "x").unwrap();
    let r = diag(&format!("{}/f", sub));
    report("strict directory below a group-writable one", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    let gw2 = format!("{}/gw2", gw);
    mkdir_m(&gw2, 0o775);
    std::fs::write(format!("{}/f", gw2), "x").unwrap();
    let r = diag(&format!("{}/f", gw2));
    report("two group-writable levels", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    let r = diag(&format!("{}/../ok/f", gw));
    report("dot-dot out of a group-writable directory", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a root-owned group-writable directory below a user-owned one
    let ud = format!("{}/userdir", d);
    mkdir_m(&ud, 0o755);
    chown(&ud, user());
    let ugw = format!("{}/gw", ud);
    mkdir_m(&ugw, 0o775);
    std::fs::write(format!("{}/f", ugw), "x").unwrap();
    let r = diag(&format!("{}/f", ugw));
    report("group-writable directory below a user-owned one", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a named-user ACL on a 0755 directory shows as group write: relaxed
    // (unverified), never verified
    let acl = format!("{}/acl", d);
    mkdir_m(&acl, 0o755);
    std::fs::write(format!("{}/f", acl), "x").unwrap();
    match Command::new("/usr/bin/setfacl")
        .arg("-m")
        .arg(format!("u:{}:rwx", user()))
        .arg(&acl)
        .status()
    {
        Ok(s) if s.success() => {
            let r = diag(&format!("{}/f", acl));
            report("named-user rwx ACL on the directory", &r);
            assert_eq!(r, Ok(("x".into(), PathTrust::Unverified)));
        }
        other => println!(
            "NWR1 diag-read case=\"acl\" NOT VERIFIED (setfacl: {:?})",
            other.map(|s| s.code())
        ),
    }
    // a missing file: absent below a strict directory, unknown (untrusted
    // path) below a group-writable one (review B1)
    let r = diag(&format!("{}/missing", ok));
    report("missing file in a strict directory", &r);
    assert_eq!(r, Err(Unavail::NotFound));
    let r = diag(&format!("{}/missing", gw));
    report("missing file in a group-writable directory", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    assert_eq!(
        safefs::lstat_diag(&format!("{}/missing", gw)).err(),
        Some(Unavail::Untrusted)
    );
    // a missing intermediate directory: absent below strict directories,
    // unknown below a group-writable one (re-review B1-R)
    let r = diag(&format!("{}/nodir/passwd", ok));
    report("missing directory in a strict directory", &r);
    assert_eq!(r, Err(Unavail::NotFound));
    let r = diag(&format!("{}/nodir/passwd", gw));
    report("missing directory in a group-writable directory", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    assert_eq!(
        safefs::lstat_diag(&format!("{}/nodir/passwd", gw)).err(),
        Some(Unavail::Untrusted)
    );
    // symlinks around the relaxed directory: a non-root symlink in it used
    // as an intermediate component, and a trusted root symlink elsewhere
    // whose relative target goes through it and beyond
    std::fs::create_dir(format!("{}/inner", gw)).unwrap();
    std::fs::write(format!("{}/inner/f", gw), "x").unwrap();
    symlink("inner", format!("{}/userdirlink", gw)).unwrap();
    chown(&format!("{}/userdirlink", gw), user());
    let r = diag(&format!("{}/userdirlink/f", gw));
    report(
        "user symlink in a group-writable directory as an intermediate component",
        &r,
    );
    assert_eq!(r, Err(Unavail::Symlink));
    symlink("../gw/inner/f", format!("{}/via-gw", ok)).unwrap();
    let r = diag(&format!("{}/via-gw", ok));
    report(
        "trusted symlink whose relative target walks through a group-writable directory",
        &r,
    );
    assert_eq!(r, Err(Unavail::Untrusted));
    symlink("../gw/nagios.cfg", format!("{}/to-gw-file", ok)).unwrap();
    let r = diag(&format!("{}/to-gw-file", ok));
    report(
        "trusted symlink to a file in a group-writable directory",
        &r,
    );
    assert_eq!(r, Ok(("x".into(), PathTrust::Unverified)));
    // Phase 4-6 (AT-R1-B01): a root-owned single-link file renamed in from
    // another directory of the same filesystem that the renaming user can
    // write is read only when someone other than root could read it
    // anyway; a root-only file (a synthetic canary) is refused before it
    // is read, so nothing derived from its content can be shown
    let other = format!("{}/user-writable", d);
    mkdir_m(&other, 0o755);
    chown(&other, user());
    const CANARY: &str = "nwcanary:$apr1$CANARYxx$NW46CANARYNOTASECRETxx0";
    let set_owner = |p: &str, gid: u32| {
        rustix::fs::chownat(
            rustix::fs::CWD,
            p,
            Some(rustix::process::Uid::from_raw(0)),
            Some(rustix::process::Gid::from_raw(gid)),
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )
        .unwrap();
    };
    let move_in = |name: &str, mode: u32, gid: u32| -> String {
        let src = format!("{}/{}", other, name);
        std::fs::write(&src, CANARY).unwrap();
        set_owner(&src, gid);
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(mode)).unwrap();
        let dst = format!("{}/moved-{}", gw, name);
        std::fs::rename(&src, &dst).unwrap();
        dst
    };
    let mut leaked = false;
    for (case, mode, gid, readable) in [
        ("root-only 0600 root:root", 0o600, 0, false),
        ("root-only 0640 root:root", 0o640, 0, false),
        ("root-only 0660 root:root", 0o660, 0, false),
        ("group of another user 0640", 0o640, user(), true),
        ("world-readable 0644", 0o644, 0, true),
    ] {
        let f = move_in(&case.replace([' ', ':'], "-"), mode, gid);
        let r = diag(&f);
        report(&format!("root file renamed in: {}", case), &r);
        if readable {
            assert!(matches!(r, Ok((_, PathTrust::Unverified))), "{}", case);
        } else {
            assert_eq!(r, Err(Unavail::Untrusted), "{}", case);
            leaked |= r.as_ref().is_ok_and(|(t, _)| t.contains("CANARY"));
        }
    }
    assert!(!leaked);
    // an access ACL: the group bits are the mask, so only o+r counts
    let f = move_in("acl-0640", 0o640, user());
    match Command::new("/usr/bin/setfacl")
        .arg("-m")
        .arg(format!("u:{}:r", user()))
        .arg(&f)
        .status()
    {
        Ok(s) if s.success() => {
            let r = diag(&f);
            report("root file 0640 of another group with an access ACL", &r);
            assert_eq!(r, Err(Unavail::Untrusted));
        }
        other => println!(
            "NWR1 diag-read case=\"file acl\" NOT VERIFIED (setfacl: {:?})",
            other.map(|s| s.code())
        ),
    }
    // the export keeps its strict rule in the group-writable directory
    let out = format!("{}/out.json", gw);
    let r = safefs::create_new(&out, b"{}");
    println!("NWR1 diag-export group-writable directory result={:?}", r);
    assert!(matches!(r, Err(CreateError::Path(_))));
    assert!(!Path::new(&out).exists());
    // the content of the secret never reached this test's output
    println!("NWR1 diag-read done");
}

/// AT-B01: changes between the checks of a relaxed read.
#[test]
#[ignore]
fn root_diag_read_races() {
    use nagiwrap::host::PathTrust;
    need_root();
    let d = area("diagrace");
    let ok = format!("{}/ok", d);
    mkdir_m(&ok, 0o755);
    std::fs::write(format!("{}/secret", ok), "S").unwrap();
    let gw = format!("{}/gw", d);
    mkdir_m(&gw, 0o775);
    let f = format!("{}/nagios.cfg", gw);
    let fresh = |content: &str| {
        let _ = std::fs::remove_file(&f);
        std::fs::write(&f, content).unwrap();
    };
    let report = |case: &str, r: &Result<(String, PathTrust), Unavail>| {
        println!(
            "NWR1 diag-race case={:?} result={}",
            case,
            match r {
                Ok((c, t)) => format!("read original={} trust={:?}", c == "ORIGINAL", t),
                Err(e) => format!("refused {:?}", e),
            }
        );
    };
    // a user-owned file renamed over the name after the check
    fresh("ORIGINAL");
    let uf = format!("{}/userfile", gw);
    std::fs::write(&uf, "USER").unwrap();
    chown(&uf, user());
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&uf, &f).unwrap();
        }
    });
    report("user file renamed over the name after the check", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a hard link to a root secret renamed over the name after the check
    fresh("ORIGINAL");
    let hl = format!("{}/hl", gw);
    std::fs::hard_link(format!("{}/secret", ok), &hl).unwrap();
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&hl, &f).unwrap();
        }
    });
    report("hard link renamed over the name after the check", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // a FIFO renamed over the name after the check (never opened)
    fresh("ORIGINAL");
    let fifo = format!("{}/fifo", gw);
    rustix::fs::mknodat(
        rustix::fs::CWD,
        fifo.as_str(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Resolved {
            std::fs::rename(&fifo, &f).unwrap();
        }
    });
    report("fifo renamed over the name after the check", &r);
    assert_eq!(r, Err(Unavail::NotRegular));
    // after the pin, a replacement of the name is irrelevant
    fresh("ORIGINAL");
    let other = format!("{}/other", gw);
    std::fs::write(&other, "OTHER").unwrap();
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Pinned {
            std::fs::rename(&other, &f).unwrap();
        }
    });
    report("file renamed over the name after the pin", &r);
    // never the new content: the pinned inode is what is opened, and the
    // rename leaves it with no link, which the second link check refuses
    // (Phase 1b-AT-R1 c7/r9 pre-fix run: refused Untrusted)
    assert!(
        matches!(&r, Err(Unavail::Untrusted))
            || matches!(&r, Ok((c, PathTrust::Unverified)) if c == "ORIGINAL"),
        "{:?}",
        r
    );
    // a second link made to the pinned file after the pin: checked again
    // on the opened file
    fresh("ORIGINAL");
    let extra = format!("{}/extra-link", gw);
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Pinned {
            std::fs::hard_link(&f, &extra).unwrap();
        }
    });
    report("second link to the pinned file after the pin", &r);
    assert_eq!(r, Err(Unavail::Untrusted));
    // the directory made world-writable after the walk: the read is
    // pinned to what was walked (a later change cannot redirect it)
    fresh("ORIGINAL");
    let r = safefs::read_text_diag_opts(&f, 64, true, &mut |s| {
        if s == Stage::Resolved {
            std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o777)).unwrap();
        }
    });
    report("directory made world-writable after the walk", &r);
    assert!(matches!(&r, Ok((c, PathTrust::Unverified)) if c == "ORIGINAL"));
    std::fs::set_permissions(&gw, std::fs::Permissions::from_mode(0o775)).unwrap();
}

// --------------------------------------------- Phase 1b-AT-R1 (AT-NB07)

fn pwcheck_pids() -> Vec<u32> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let c = std::fs::read(format!("/proc/{}/cmdline", pid)).unwrap_or_default();
        if c.split(|x| *x == 0)
            .any(|a| a == privsep::PWCHECK_ARG.as_bytes())
        {
            v.push(pid);
        }
    }
    v
}

/// Processes running as the helper's unprivileged id (none may remain).
fn unpriv_pids() -> Vec<u32> {
    let id = format!("{0}\t{0}\t{0}\t{0}", UNPRIV_ID);
    let mut v = Vec::new();
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if status_line(pid, "Uid") == id {
            v.push(pid);
        }
    }
    v
}

/// Synthetic htpasswd text whose checks take far longer than 20 s (bcrypt
/// cost 12, 200 entries, two checks each). No real credential.
fn slow_htpasswd() -> String {
    let b = bcrypt::hash("not-the-default", 12).unwrap();
    (0..200).map(|i| format!("user{}:{}\n", i, b)).collect()
}

/// AT-NB07 (1): the product deadline itself (auth::CHECK_DEADLINE, 20 s;
/// RealHost::check_passwords is check_in_child(SELF_EXE, text,
/// CHECK_DEADLINE)). The child is killed at the deadline, unchecked entries
/// are unknown, the call returns within the deadline plus the output grace,
/// and no child remains.
#[test]
#[ignore]
fn root_password_child_product_deadline() {
    need_root();
    assert_eq!(auth::CHECK_DEADLINE, std::time::Duration::from_secs(20));
    let text = slow_htpasswd();
    let before_unpriv = unpriv_pids();
    let t = std::time::Instant::now();
    let c = auth::check_in_child(&bin(), &text, auth::CHECK_DEADLINE);
    let took = t.elapsed();
    let checked = c.iter().filter(|x| x.is_some()).count();
    let unknown = c.iter().filter(|x| x.is_none()).count();
    let wrong = c
        .iter()
        .flatten()
        .filter(|(d, u)| *d != Tri::No || *u != Tri::No)
        .count();
    std::thread::sleep(std::time::Duration::from_millis(300));
    let left = pwcheck_pids();
    let unpriv_after = unpriv_pids();
    println!(
        "NWR1 pwcheck-product-deadline deadline_s={} took_ms={} entries={} checked={} unknown={} wrong={} children_left={} unpriv_before={} unpriv_after={}",
        auth::CHECK_DEADLINE.as_secs(),
        took.as_millis(),
        c.len(),
        checked,
        unknown,
        wrong,
        left.len(),
        before_unpriv.len(),
        unpriv_after.len()
    );
    assert_eq!(c.len(), 200);
    assert!(unknown > 0, "the deadline did not cut the checks");
    assert_eq!(wrong, 0);
    assert!(took >= auth::CHECK_DEADLINE, "returned before the deadline");
    assert!(
        took < auth::CHECK_DEADLINE + auth::OUTPUT_GRACE + std::time::Duration::from_secs(2),
        "the call took longer than deadline + grace (+2 s for reaping)"
    );
    assert!(left.is_empty(), "a password-check child survived");
    assert!(
        unpriv_after.is_empty(),
        "a process of the helper id survived"
    );
}

/// Helper for root_password_child_parent_killed: runs only when that test
/// starts this test executable with NWR1_PARENT_ROLE=1, as the parent of a
/// password-check child that takes longer than 20 s.
#[test]
#[ignore]
fn root_pwcheck_parent_role() {
    if std::env::var("NWR1_PARENT_ROLE").as_deref() != Ok("1") {
        println!("NWR1 parent-role skipped (only started by root_password_child_parent_killed)");
        return;
    }
    need_root();
    let _ = auth::check_in_child(&bin(), &slow_htpasswd(), auth::CHECK_DEADLINE);
    println!("NWR1 parent-role finished (it should have been killed first)");
}

/// AT-NB07 (2): the parent ends while the child checks. The child gets the
/// parent-death signal and ends; nothing of it remains; no file is left
/// (RLIMIT_FSIZE=0 keeps a regular file from growing; it is not a general
/// file-operation sandbox); other processes (Nagios, Apache) are not
/// touched.
#[test]
#[ignore]
fn root_password_child_parent_killed() {
    need_root();
    let exe = std::env::current_exe().unwrap();
    let services = |name: &str| -> Vec<u32> {
        let mut v = Vec::new();
        for e in std::fs::read_dir("/proc").unwrap().flatten() {
            let Ok(pid) = e.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if std::fs::read_to_string(format!("/proc/{}/comm", pid))
                .is_ok_and(|c| c.trim() == name)
            {
                v.push(pid);
            }
        }
        v.sort();
        v
    };
    // Entries in the shared temporary directories that the child could
    // have made (owned by the helper id) or that name nagiwrap; other
    // system processes may create unrelated entries meanwhile.
    let tmp_entries = || -> Vec<String> {
        let mut v = Vec::new();
        for d in ["/tmp", "/var/tmp", "/dev/shm"] {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let by_helper = e
                        .path()
                        .symlink_metadata()
                        .is_ok_and(|m| m.uid() == UNPRIV_ID);
                    if by_helper || name.contains("nagiwrap") {
                        v.push(format!("{}/{}", d, name));
                    }
                }
            }
        }
        v.sort();
        v
    };
    for (signal, signame) in [
        (rustix::process::Signal::KILL, "SIGKILL"),
        (rustix::process::Signal::TERM, "SIGTERM"),
    ] {
        let nagios_before = services("nagios");
        let httpd_before = services("httpd");
        let tmp_before = tmp_entries();
        let mut parent = Command::new(&exe)
            .args([
                "--ignored",
                "--exact",
                "root_pwcheck_parent_role",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("NWR1_PARENT_ROLE", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // wait for the dropped child
        let mut child = None;
        for _ in 0..400 {
            std::thread::sleep(std::time::Duration::from_millis(25));
            if let Some(p) = pwcheck_pids().into_iter().find(|p| {
                !status_line(*p, "Uid").starts_with("0\t")
                    && std::fs::read_to_string(format!("/proc/{}/stat", p))
                        .ok()
                        .and_then(|s| {
                            s.rsplit_once(") ")
                                .and_then(|(_, r)| r.split_whitespace().nth(1)?.parse::<u32>().ok())
                        })
                        == Some(parent.id())
            }) {
                child = Some(p);
                break;
            }
        }
        let Some(child) = child else {
            let _ = parent.kill();
            let _ = parent.wait();
            panic!("the password-check child of the parent was not seen");
        };
        std::thread::sleep(std::time::Duration::from_secs(1));
        let t = std::time::Instant::now();
        rustix::process::kill_process(
            rustix::process::Pid::from_raw(parent.id() as i32).unwrap(),
            signal,
        )
        .unwrap();
        let st = parent.wait().unwrap();
        let mut gone_ms = None;
        for _ in 0..200 {
            if !Path::new(&format!("/proc/{}", child)).exists()
                || std::fs::read_to_string(format!("/proc/{}/stat", child))
                    .is_ok_and(|s| s.rsplit_once(") ").is_some_and(|(_, r)| r.starts_with('Z')))
            {
                gone_ms = Some(t.elapsed().as_millis());
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        let left = pwcheck_pids();
        let unpriv = unpriv_pids();
        let new_tmp: Vec<String> = tmp_entries()
            .into_iter()
            .filter(|e| !tmp_before.contains(e))
            .collect();
        let nagios_same = services("nagios") == nagios_before;
        let httpd_same = services("httpd") == httpd_before;
        println!(
            "NWR1 pwcheck-parent-killed signal={} parent_exit={:?} child_gone_ms={:?} children_left={} unpriv_left={} new_tmp_entries={} nagios_pids_unchanged={} httpd_pids_unchanged={}",
            signame,
            st,
            gone_ms,
            left.len(),
            unpriv.len(),
            new_tmp.len(),
            nagios_same,
            httpd_same
        );
        assert!(gone_ms.is_some(), "the child did not end after its parent");
        assert!(
            left.is_empty(),
            "a password-check child survived its parent"
        );
        assert!(unpriv.is_empty(), "a process of the helper id survived");
        assert!(new_tmp.is_empty(), "new temporary files: {:?}", new_tmp);
        assert!(
            nagios_same && httpd_same,
            "Nagios or Apache processes changed"
        );
    }
}
