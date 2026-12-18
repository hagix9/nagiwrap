//! Phase 3-4: the CGI path with the built binary.
//!
//! - The view role (`__view`) is run directly on a socketpair with a
//!   synthetic CGI (a shell script, clearly not a Nagios CGI): the request
//!   framing, the re-validation, the exec, the output parsing and the limits.
//! - The web (`__web`, test mode) is run with a synthetic view peer (a
//!   thread that speaks the view protocol): the routing, the session and
//!   the auth generation before the call, the answer mapping and the
//!   refusals.
//!
//! Loopback only; synthetic passwords and files. The tests run on Linux
//! only: the CGI path exists in production only there (the view's filters,
//! the /proc/self/fd exec); on macOS the view has no filters (test mode)
//! and the same checks are done in the Linux VMs' test bundle.

#![allow(dead_code)] // the helpers are used by the Linux-only tests

mod webcommon;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use webcommon::*;

const BIN: &str = env!("CARGO_BIN_EXE_nagiwrap");
const PW_ALICE: &str = "Synthetic-Test-Pass-1";

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn bcrypt_hash(pw: &str) -> String {
    bcrypt::hash_with_salt(pw, 4, *b"synthetic-salt16")
        .unwrap()
        .to_string()
}

struct Proc {
    child: Option<Child>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn mkdir_mode(p: &str, m: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

fn short_socket(tag: &str) -> String {
    use std::os::unix::fs::DirBuilderExt;
    let d = format!("/tmp/nwc-{}-{}", std::process::id(), tag);
    let _ = std::fs::remove_file(format!("{}/ipc.sock", d));
    let _ = std::fs::remove_file(format!("{}/view.sock", d));
    let _ = std::fs::remove_dir(&d);
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    format!("{}/ipc.sock", d)
}

fn logtext(p: &str) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

/// A synthetic Nagios tree and configuration.
fn setup(tag: &str) -> (String, String, String, u16, String) {
    setup_with_lock(tag, None)
}

fn setup_with_lock(tag: &str, lock_path: Option<&str>) -> (String, String, String, u16, String) {
    let d = dir(tag);
    let sock = short_socket(tag);
    let view_sock = format!("{}/view.sock", sock.rsplit_once('/').unwrap().0);
    let port = free_port();
    for p in ["status", "src", "etc", "cgi-bin", "html"] {
        mkdir_mode(&format!("{}/{}", d, p), 0o700);
    }
    let (c, k) = cert(&[NAME], None);
    write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
    write(
        &format!("{}/etc/passwd", d),
        format!("alice:{}\n", bcrypt_hash(PW_ALICE)).as_bytes(),
        0o640,
    );
    write(
        &format!("{}/etc/cgi.cfg", d),
        b"use_authentication=1\n",
        0o640,
    );
    write(
        &format!("{}/cgi-bin/status.cgi", d),
        b"#!/bin/sh\nprintf 'Content-Type: text/html\\r\\n\\r\\n<p>hello cgi</p>\\n'\n",
        0o755,
    );
    write(
        &format!("{}/cgi-bin/slow.cgi", d),
        b"#!/bin/sh\nsleep 5\nprintf 'Content-Type: text/plain\\r\\n\\r\\nlate\\n'\n",
        0o755,
    );
    let own_lock = format!("{}/view.lock", d);
    let lock = lock_path.unwrap_or(&own_lock);
    let text = format!(
        "server_names = {n}\nhttps_port = {p}\nhttp_redirect = false\ntls_dir = {d}/tls\nstatus_dir = {d}/status\ntls_source = files\ntls_cert = {d}/src/cert.pem\ntls_key = {d}/src/key.pem\nauth_ipc = {s}\nauth_passwd = {d}/etc/passwd\ntest_mode = true\ntest_listen_https = 127.0.0.1:{p}\ntest_port_file = {d}/ports\ntest_auth_listen = true\nview_ipc = {v}\nnagios_cgi_dir = {d}/cgi-bin\nnagios_cgi_cfg = {d}/etc/cgi.cfg\nnagios_html = {d}/html\nview_lock_path = {lock}\n",
        n = NAME,
        p = port,
        d = d,
        s = sock,
        v = view_sock,
        lock = lock
    );
    let cfg = format!("{}/web.conf", d);
    write(&cfg, text.as_bytes(), 0o600);
    let o = Command::new(BIN)
        .args(["__tls-stage", "--config", &cfg])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    (d, cfg, sock, port, view_sock)
}

/// Read one line (with `\n`) from a blocking stream.
fn read_line(s: &mut impl Read) -> Option<String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => return None,
            Ok(_) if b[0] == b'\n' => {
                out.push(b'\n');
                return Some(String::from_utf8_lossy(&out).into_owned());
            }
            Ok(_) => out.push(b[0]),
            Err(_) => return None,
        }
    }
}

fn read_exact_n(s: &mut impl Read, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match s.read(&mut v[got..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => got += k,
        }
    }
    v.truncate(got);
    v
}

/// The view role alone on a socketpair: the request, the CGI, the framed answer.
#[cfg(target_os = "linux")]
#[test]
fn the_view_runs_the_cgi_and_frames_the_answer() {
    let (d, cfg, _sock, _port, _vs) = setup("view");
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let err = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{}/view.log", d))
        .unwrap();
    let mut p = Proc {
        child: Some(
            Command::new(BIN)
                .args(["__view", "--config", &cfg])
                .env_clear()
                .stdin(Stdio::from(std::os::fd::OwnedFd::from(
                    theirs.try_clone().unwrap(),
                )))
                .stdout(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
                .stderr(err)
                .spawn()
                .unwrap(),
        ),
    };
    std::thread::sleep(Duration::from_millis(300));
    // a valid request: status.cgi (index 0) for alice
    ours.write_all(b"C 1 0 G 616c696365 host=all\n").unwrap();
    let first = read_line(&mut ours).expect("answer line");
    assert!(first.starts_with("R 1 200 1\n"), "{}", first);
    let ct = read_line(&mut ours).unwrap();
    assert_eq!(ct, "content-type: text/html\n");
    let b = read_line(&mut ours).unwrap();
    let n: usize = b.trim_end().strip_prefix("B ").unwrap().parse().unwrap();
    let body = read_exact_n(&mut ours, n);
    assert_eq!(body, b"<p>hello cgi</p>\n");
    assert_eq!(read_line(&mut ours).unwrap(), "E 1\n");
    // the query of the request is validated again: an unknown parameter
    ours.write_all(b"C 2 0 G 616c696365 evil=1\n").unwrap();
    assert_eq!(
        read_line(&mut ours).unwrap(),
        "X 2 query_unknown_parameter\n"
    );
    // a malformed line ends the view (protocol error, no resynchronisation)
    ours.write_all(b"C 3 0 G\n").unwrap();
    let _ = read_line(&mut ours);
    let code = loop {
        if let Some(c) = p.child.as_mut().unwrap().try_wait().unwrap() {
            break c.code();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(code, Some(2));
}

/// Phase 4-6-R1 (P46-B01): a cgi.cfg that loses the runtime trust rule
/// (group write) is refused before a CGI runs, and a change during the
/// CGI discards the answer; restoring the mode restores the CGI.
#[cfg(target_os = "linux")]
#[test]
fn p46r1_untrusted_cgi_cfg_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let mut l = view_of(
        "cfguntrusted",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nok\\n'\n",
    );
    let cfg = format!("{}/etc/cgi.cfg", l.d);
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).unwrap();
    ask(&mut l, 1, "");
    assert_eq!(first_line(&mut l), "X 1 cgi_config_untrusted\n");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
    ask(&mut l, 2, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 2);
    assert_eq!(b, b"ok\n");
    let _ = &l.d;
}

/// Phase 4-6-R1 (P46-B01): a change of cgi.cfg during a running CGI (here
/// its mode becoming group-writable) discards the answer and the next
/// request is refused; restoring the mode recovers. The delayed script
/// uses the bash read timeout (the CGI child filter refuses fork, so no
/// external sleep program is started).
#[cfg(target_os = "linux")]
#[test]
fn p46r1_cgi_cfg_change_during_cgi_discards_the_answer() {
    use std::os::unix::fs::PermissionsExt;
    let mut l = view_of(
        "cfgmidrun",
        "#!/bin/bash\nread -t 1 x < /dev/zero || true\nprintf 'Content-Type: text/html\\r\\n\\r\\nlate\\n'\n",
    );
    let cfg = format!("{}/etc/cgi.cfg", l.d);
    l.s.write_all(b"C 1 0 G 616c696365 host=all\n").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(first_line(&mut l), "X 1 cgi_config_untrusted\n");
    ask(&mut l, 2, "");
    assert_eq!(first_line(&mut l), "X 2 cgi_config_untrusted\n");
    std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
    ask(&mut l, 3, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 3);
    assert_eq!(b, b"late\n");
    let _ = &l.d;
}

/// A running view on a socketpair, with the synthetic CGI of the test.
#[cfg(target_os = "linux")]
struct Live {
    d: String,
    p: Proc,
    s: UnixStream,
    pid: u32,
}

#[cfg(target_os = "linux")]
fn spawn_view(cfg: &str, d: &str, s: UnixStream, hook: Option<&str>) -> Child {
    let err = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{}/view.log", d))
        .unwrap();
    let mut cmd = Command::new(BIN);
    cmd.args(["__view", "--config", cfg]).env_clear();
    if let Some(h) = hook {
        cmd.env("NAGIWRAP_VIEW_TEST_GROUP_STATE", h);
    }
    cmd.stdin(Stdio::from(std::os::fd::OwnedFd::from(
        s.try_clone().unwrap(),
    )))
    .stdout(Stdio::from(std::os::fd::OwnedFd::from(s)))
    .stderr(err)
    .spawn()
    .unwrap()
}

#[cfg(target_os = "linux")]
fn view_of_with_lock(tag: &str, script: &str, lock_path: Option<&str>, hook: Option<&str>) -> Live {
    let (d, cfg, _sock, _port, _vs) = setup_with_lock(tag, lock_path);
    write(
        &format!("{}/cgi-bin/status.cgi", d),
        script.as_bytes(),
        0o755,
    );
    let (ours, theirs) = UnixStream::pair().unwrap();
    let child = spawn_view(&cfg, &d, theirs, hook);
    let pid = child.id();
    std::thread::sleep(Duration::from_millis(300));
    Live {
        d,
        p: Proc { child: Some(child) },
        s: ours,
        pid,
    }
}

#[cfg(target_os = "linux")]
fn view_of(tag: &str, script: &str) -> Live {
    view_of_with_lock(tag, script, None, None)
}

/// Send one request for status.cgi (index 0) as alice; the query is the
/// URL-encoded text (the user is hex-encoded).
#[cfg(target_os = "linux")]
fn ask(l: &mut Live, id: u64, query: &str) {
    l.s.write_all(format!("C {} 0 G 616c696365 {}\n", id, query).as_bytes())
        .unwrap();
}

/// The first line of the answer.
#[cfg(target_os = "linux")]
fn first_line(l: &mut Live) -> String {
    read_line(&mut l.s).expect("answer line")
}

/// Read the rest of a framed 200 answer and return (headers, body).
#[cfg(target_os = "linux")]
fn read_answer(l: &mut Live, first: &str, id: u64) -> (Vec<String>, Vec<u8>) {
    let f: Vec<&str> = first.trim_end().split(' ').collect();
    assert_eq!(f[..3], ["R", &id.to_string(), "200"], "{}", first);
    let n: usize = f[3].parse().unwrap();
    let mut headers = Vec::new();
    for _ in 0..n {
        headers.push(read_line(&mut l.s).unwrap());
    }
    let b = read_line(&mut l.s).unwrap();
    let len: usize = b.trim_end().strip_prefix("B ").unwrap().parse().unwrap();
    let body = read_exact_n(&mut l.s, len);
    assert_eq!(read_line(&mut l.s).unwrap(), format!("E {}\n", id));
    (headers, body)
}

/// The direct child of the view (the CGI) from /proc.
#[cfg(target_os = "linux")]
fn child_of(ppid: u32) -> Option<u32> {
    for e in std::fs::read_dir("/proc").ok()? {
        let Ok(e) = e else { continue };
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|x| x.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(st) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) else {
            continue;
        };
        let Some(rest) = st.rsplit_once(')') else {
            continue;
        };
        let f: Vec<&str> = rest.1.split_whitespace().collect();
        if f.len() > 1 && f[1].parse::<u32>().ok() == Some(ppid) {
            return Some(pid);
        }
    }
    None
}

/// Wait until the direct child exists.
#[cfg(target_os = "linux")]
fn wait_child(ppid: u32) -> u32 {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(3) {
        if let Some(p) = child_of(ppid) {
            // the first child may be the helper before it execs: keep the
            // same pid (exec keeps it)
            return p;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("the CGI did not start");
}

/// Wait until a pid is gone.
#[cfg(target_os = "linux")]
fn wait_gone(pid: u32, limit: Duration) -> bool {
    let t = Instant::now();
    while t.elapsed() < limit {
        if !std::path::Path::new(&format!("/proc/{}", pid)).exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[cfg(target_os = "linux")]
#[test]
fn a_stdout_only_cgi_is_an_answer() {
    let mut l = view_of(
        "out",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nonly stdout\\n'\n",
    );
    ask(&mut l, 1, "");
    let first = first_line(&mut l);
    let (h, b) = read_answer(&mut l, &first, 1);
    assert_eq!(h, vec!["content-type: text/html\n".to_string()]);
    assert_eq!(b, b"only stdout\n");
    let _ = &l.d;
}

#[cfg(target_os = "linux")]
#[test]
fn stderr_is_dropped_and_does_not_break_the_answer() {
    let mut l = view_of(
        "err",
        "#!/bin/bash\nprintf 'noise on stderr\\n' >&2\nprintf 'Content-Type: text/html\\r\\n\\r\\nok\\n'\n",
    );
    ask(&mut l, 1, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 1);
    assert_eq!(b, b"ok\n");
    assert!(logtext(&format!("{}/view.log", l.d)).contains("cgi stderr dropped"));
}

#[cfg(target_os = "linux")]
#[test]
fn both_pipes_with_large_output_are_drained() {
    // 256 KiB on stdout and 256 KiB on stderr: neither pipe may stop the
    // supervision while the other is read
    let line = "x".repeat(1024);
    let script = format!(
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\n'\ni=0\nwhile [ $i -lt 256 ]; do printf '%s' '{line}'; i=$((i+1)); done\ni=0\nwhile [ $i -lt 256 ]; do printf '%s' '{line}' >&2; i=$((i+1)); done\n",
        line = line
    );
    let mut l = view_of("both", &script);
    ask(&mut l, 1, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 1);
    assert_eq!(b.len(), 256 * 1024);
    assert!(b.iter().all(|c| *c == b'x'));
}

#[cfg(target_os = "linux")]
#[test]
fn stdout_ending_first_is_not_the_end_of_the_cgi() {
    let mut l = view_of(
        "outend",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nfirst\\n'\nexec 1>&-\nn=0\nwhile [ $n -lt 2000000 ]; do n=$((n+1)); done\nexit 0\n",
    );
    ask(&mut l, 1, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 1);
    assert_eq!(b, b"first\n");
}

#[cfg(target_os = "linux")]
#[test]
fn stderr_ending_first_is_not_the_end_of_the_cgi() {
    let mut l = view_of(
        "errend",
        "#!/bin/bash\nexec 2>&-\nprintf 'Content-Type: text/html\\r\\n\\r\\nsecond\\n'\nn=0\nwhile [ $n -lt 2000000 ]; do n=$((n+1)); done\nexit 0\n",
    );
    ask(&mut l, 1, "");
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 1);
    assert_eq!(b, b"second\n");
}

#[cfg(target_os = "linux")]
#[test]
fn a_cgi_that_ends_abnormally_is_not_a_response() {
    let mut l = view_of(
        "exit3",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\npartial\\n'\nexit 3\n",
    );
    ask(&mut l, 1, "");
    assert_eq!(first_line(&mut l), "X 1 cgi_exit_status\n");
}

#[cfg(target_os = "linux")]
#[test]
fn a_cgi_killed_by_a_signal_is_not_a_response() {
    let mut l = view_of(
        "killed",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\npartial\\n'\nn=0\nwhile [ $n -lt 200000000 ]; do n=$((n+1)); done\n",
    );
    ask(&mut l, 1, "");
    let pid = wait_child(l.pid);
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &pid.to_string()])
        .status();
    assert_eq!(first_line(&mut l), "X 1 cgi_signal\n");
    assert!(wait_gone(pid, Duration::from_secs(2)));
}

#[cfg(target_os = "linux")]
#[test]
fn a_stopped_cgi_is_killed_at_the_deadline() {
    let mut l = view_of(
        "stopped",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\npartial\\n'\nn=0\nwhile [ $n -lt 200000000 ]; do n=$((n+1)); done\n",
    );
    ask(&mut l, 1, "");
    let pid = wait_child(l.pid);
    let _ = Command::new("/bin/kill")
        .args(["-STOP", &pid.to_string()])
        .status();
    // the deadline (CGI_WALL, 30 s) still kills and reaps the group
    assert_eq!(first_line(&mut l), "X 1 timeout\n");
    assert!(wait_gone(pid, Duration::from_secs(3)));
}

/// Phase 4-6-R1 (G25 R2-B01): a compromised CGI can close its inherited
/// descriptors (including Lock B) and the supervisor can end by a signal.
/// The view kills the supervisor's process group and waits until it is gone
/// before the answer is returned (and thereby before the web's single CGI
/// slot can admit the next CGI). Phase 4-6-R2: the admission lock
/// descriptor (9) stays open and unclosable by the child filter, so the
/// script skips it and closes the other inherited descriptors.
#[cfg(target_os = "linux")]
#[test]
fn supervisor_death_cleans_the_group_even_when_the_cgi_closed_its_fds() {
    let script = "#!/bin/bash\nfor f in /proc/self/fd/*; do n=${f##*/}; [ \"$n\" -eq 9 ] && continue; [ \"$n\" -gt 2 ] 2>/dev/null && eval \"exec ${n}>&-\" 2>/dev/null; done\nexec 1>&- 2>&-\nn=0; while [ $n -lt 200000000 ]; do n=$((n+1)); done\n";
    let mut l = view_of("fdclosed", script);
    l.s.write_all(b"C 1 0 G 616c696365 host=all\n").unwrap();
    let sup = wait_child(l.pid);
    let cgi = wait_child(sup);
    std::thread::sleep(Duration::from_millis(300));
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &sup.to_string()])
        .status();
    assert_eq!(first_line(&mut l), "X 1 cgi_signal\n");
    assert!(
        wait_gone(cgi, Duration::from_secs(2)),
        "the CGI survived its supervisor's process group cleanup"
    );
    let _ = &l.d;
}

#[cfg(target_os = "linux")]
#[test]
fn too_much_output_is_refused_without_a_partial_response() {
    let line = "y".repeat(1024);
    let script = format!(
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\n'\ni=0\nwhile [ $i -lt 40000 ]; do printf '%s' '{line}'; i=$((i+1)); done\n",
        line = line
    );
    let mut l = view_of("huge", &script);
    ask(&mut l, 1, "");
    assert_eq!(first_line(&mut l), "X 1 too_large\n");
}

#[cfg(target_os = "linux")]
#[test]
fn the_web_going_away_kills_the_cgi() {
    let mut l = view_of(
        "gone",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nlate\\n'\nn=0\nwhile [ $n -lt 2000000000 ]; do n=$((n+1)); done\n",
    );
    ask(&mut l, 1, "");
    let pid = wait_child(l.pid);
    // the web is gone: the view must end the CGI (no lingering child)
    drop(std::mem::replace(&mut l.s, UnixStream::pair().unwrap().0));
    assert!(
        wait_gone(pid, Duration::from_secs(3)),
        "the CGI is still running after the web went away"
    );
    let _ = &l.d;
}

#[cfg(target_os = "linux")]
#[test]
fn a_request_split_across_writes_is_read() {
    let mut l = view_of(
        "split",
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nsplit\\n'\n",
    );
    l.s.write_all(b"C 1 0 G 616c").unwrap();
    std::thread::sleep(Duration::from_millis(50));
    l.s.write_all(b"696365 -\n").unwrap();
    let first = first_line(&mut l);
    let (_, b) = read_answer(&mut l, &first, 1);
    assert_eq!(b, b"split\n");
}

#[cfg(target_os = "linux")]
#[test]
fn a_large_answer_is_written_to_a_slow_web_reader() {
    let line = "z".repeat(1024);
    let script = format!(
        "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\n'\ni=0\nwhile [ $i -lt 8192 ]; do printf '%s' '{line}'; i=$((i+1)); done\n",
        line = line
    );
    let mut l = view_of("slowread", &script);
    ask(&mut l, 1, "");
    // the view writes the frame; read it slowly so the write cannot
    // complete in one syscall
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match l.s.read(&mut b) {
            Ok(1) if b[0] == b'\n' => break,
            Ok(1) => head.push(b[0]),
            _ => panic!("no answer line"),
        }
    }
    let first = String::from_utf8_lossy(&head).into_owned() + "\n";
    let (_, _) = read_answer_slow(&mut l, &first, 1);
}

/// Read a framed answer in 4 KiB pieces with short pauses (a slow reader).
#[cfg(target_os = "linux")]
fn read_answer_slow(l: &mut Live, first: &str, id: u64) -> (usize, usize) {
    let f: Vec<&str> = first.trim_end().split(' ').collect();
    assert_eq!(f[..3], ["R", &id.to_string(), "200"], "{}", first);
    let n: usize = f[3].parse().unwrap();
    let mut got = 0usize;
    for _ in 0..n {
        got += read_line(&mut l.s).unwrap().len();
    }
    let b = read_line(&mut l.s).unwrap();
    let len: usize = b.trim_end().strip_prefix("B ").unwrap().parse().unwrap();
    let mut body = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let take = (len - off).min(4096);
        let k = l.s.read(&mut body[off..off + take]).unwrap_or(0);
        assert!(k > 0, "the view stopped writing");
        off += k;
        if off % (64 * 1024) < 4096 {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    let end = read_line(&mut l.s).unwrap();
    assert_eq!(end, format!("E {}\n", id));
    (got, len)
}

/// The web with a synthetic view peer: routing, validation, session, the
/// auth generation before the call, the answer mapping.
struct Env {
    d: String,
    cfg: String,
    port: u16,
    web: Proc,
    auth: Proc,
    view_reqs: Arc<AtomicUsize>,
    /// the synthetic view's connections that are still open
    view_live: Arc<AtomicUsize>,
}

impl Env {
    fn new(tag: &str) -> Env {
        Env::with_view(tag, false)
    }

    /// `slow`: the synthetic view waits `slowN` seconds when the query has
    /// `host=slowN` and answers with the request's query in the body.
    fn with_view(tag: &str, slow: bool) -> Env {
        let (d, cfg, _sock, port, view_sock) = setup(tag);
        let l = UnixListener::bind(&view_sock).unwrap();
        let err = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{}/web.log", d))
            .unwrap();
        let web = Proc {
            child: Some(
                Command::new(BIN)
                    .args(["__web", "--config", &cfg])
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(err)
                    .spawn()
                    .unwrap(),
            ),
        };
        let t = Instant::now();
        while !std::path::Path::new(&format!("{}/ports", d)).exists() {
            assert!(t.elapsed() < Duration::from_secs(20), "web did not start");
            std::thread::sleep(Duration::from_millis(30));
        }
        let reqs = Arc::new(AtomicUsize::new(0));
        let live = Arc::new(AtomicUsize::new(0));
        let n = reqs.clone();
        let lv = live.clone();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((s, _)) = l.accept() else { return };
                let n = Arc::clone(&n);
                let lv = Arc::clone(&lv);
                lv.fetch_add(1, Ordering::SeqCst);
                std::thread::spawn(move || {
                    fake_view(s, n, slow);
                    lv.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        let err = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(format!("{}/auth.log", d))
            .unwrap();
        let auth = Proc {
            child: Some(
                Command::new(BIN)
                    .args(["__auth", "--config", &cfg])
                    .env_clear()
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(err)
                    .spawn()
                    .unwrap(),
            ),
        };
        let t = Instant::now();
        while logtext(&format!("{}/web.log", d))
            .matches("event=auth_connected live=2")
            .count()
            < 2
        {
            assert!(
                t.elapsed() < Duration::from_secs(20),
                "auth did not connect"
            );
            std::thread::sleep(Duration::from_millis(30));
        }
        Env {
            d,
            cfg,
            port,
            web,
            auth,
            view_reqs: reqs,
            view_live: live,
        }
    }

    fn addr(&self) -> SocketAddr {
        format!("127.0.0.1:{}", self.port).parse().unwrap()
    }

    fn host(&self) -> String {
        format!("{}:{}", NAME, self.port)
    }

    fn get(&self, path: &str, cookie: Option<&str>) -> String {
        let c = cookie
            .map(|c| format!("Cookie: {}\r\n", c))
            .unwrap_or_default();
        let raw = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
            path,
            self.host(),
            c
        );
        https_raw(self.addr(), default_client(), raw.as_bytes())
            .unwrap()
            .0
    }

    fn post(&self, path: &str, extra: &str, body: &str) -> String {
        let raw = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n{}",
            path,
            self.host(),
            body.len(),
            extra,
            body
        );
        https_raw(self.addr(), default_client(), raw.as_bytes())
            .unwrap()
            .0
    }

    fn origin(&self) -> String {
        format!("Origin: https://{}\r\n", self.host())
    }

    fn form(&self) -> (String, String) {
        let r = self.get("/nagiwrap/login", None);
        let pre = set_cookie(&r, "__Host-nagiwrap_pre").expect("pre cookie");
        let b = body(&r);
        let i = b.find("name=\"csrf\" value=\"").unwrap() + 19;
        let tok = b[i..b[i..].find('"').unwrap() + i].to_string();
        (pre, tok)
    }

    fn session(&self) -> String {
        let (pre, tok) = self.form();
        let r = self.post(
            "/nagiwrap/login",
            &format!("{}Cookie: __Host-nagiwrap_pre={}\r\n", self.origin(), pre),
            &format!("csrf={}&user=alice&password={}", enc(&tok), enc(PW_ALICE)),
        );
        assert_eq!(status_of(&r), 303, "{}", r);
        set_cookie(&r, "__Host-nagiwrap_session").expect("session")
    }
}

/// CGIs in the synthetic views at this moment, and the most at once.
static FAKE_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FAKE_MAX: AtomicUsize = AtomicUsize::new(0);

/// The synthetic view peer: one request at a time, a fixed CGI answer (with
/// `slow`: the wait asked by `host=slowN` and the query in the body).
fn fake_view(mut s: UnixStream, n: Arc<AtomicUsize>, slow: bool) {
    let mut lb = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        let Some(i) = lb.iter().position(|x| *x == b'\n') else {
            match s.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(k) => {
                    lb.extend_from_slice(&b[..k]);
                    continue;
                }
            }
        };
        let line: Vec<u8> = lb.drain(..=i).collect();
        let text = String::from_utf8_lossy(&line);
        let id = text
            .split(' ')
            .nth(1)
            .and_then(|x| x.parse::<u64>().ok())
            .unwrap_or(0);
        n.fetch_add(1, Ordering::SeqCst);
        let query = text.split(' ').nth(5).unwrap_or("").trim_end().to_string();
        let owned;
        let body: &[u8] = if slow {
            let now = FAKE_ACTIVE.fetch_add(1, Ordering::SeqCst) + 1;
            FAKE_MAX.fetch_max(now, Ordering::SeqCst);
            if let Some(k) = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("host=slow"))
                .and_then(|x| x.parse::<u64>().ok())
            {
                std::thread::sleep(Duration::from_secs(k));
            }
            FAKE_ACTIVE.fetch_sub(1, Ordering::SeqCst);
            owned = format!("<html>answer for [{}]</html>", query);
            owned.as_bytes()
        } else {
            b"<html>synthetic view answer</html>"
        };
        let mut ans = Vec::new();
        ans.extend_from_slice(
            format!(
                "R {} 200 1\ncontent-type: text/html\nB {}\n",
                id,
                body.len()
            )
            .as_bytes(),
        );
        ans.extend_from_slice(body);
        ans.extend_from_slice(format!("E {}\n", id).as_bytes());
        if s.write_all(&ans).is_err() {
            return;
        }
    }
}

fn enc(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{:02X}", b));
        }
    }
    o
}

fn set_cookie(resp: &str, name: &str) -> Option<String> {
    let head = resp.split("\r\n\r\n").next()?;
    for l in head.lines() {
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("set-cookie") {
            let v = v.trim();
            if let Some(rest) = v.strip_prefix(&format!("{}=", name)) {
                return Some(rest.split(';').next()?.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
#[test]
fn the_web_routes_the_cgi_and_checks_the_session() {
    let e = Env::new("web");
    let sid = e.session();
    let c = format!("__Host-nagiwrap_session={}", sid);
    let r = e.get("/nagios/cgi-bin/status.cgi?host=all", Some(&c));
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(body(&r).contains("synthetic view answer"), "{}", r);
    assert!(r.contains("content-type: text/html"), "{}", r);
    assert!(e.view_reqs.load(Ordering::SeqCst) >= 1);
    let n = e.view_reqs.load(Ordering::SeqCst);
    // no session: the view is not called
    let r = e.get("/nagios/cgi-bin/status.cgi", None);
    assert_eq!(status_of(&r), 303, "{}", r);
    assert_eq!(e.view_reqs.load(Ordering::SeqCst), n);
    // an unknown parameter: 400, the view is not called
    let r = e.get("/nagios/cgi-bin/status.cgi?evil=1", Some(&c));
    assert_eq!(status_of(&r), 400, "{}", r);
    assert_eq!(e.view_reqs.load(Ordering::SeqCst), n);
    // cmd.cgi (Phase 3-5): without a cmd_typ it is a bad request (400),
    // never the view and never a state change
    let r = e.get("/nagios/cgi-bin/cmd.cgi", Some(&c));
    assert_eq!(status_of(&r), 400, "{}", r);
    assert_eq!(e.view_reqs.load(Ordering::SeqCst), n);
    // an unknown CGI: 404
    let r = e.get("/nagiwrap/cgi-bin/x.cgi", Some(&c));
    assert_eq!(status_of(&r), 404, "{}", r);
    let _ = (&e.d, &e.cfg, &e.web.child, &e.auth.child);
}

/// Phase 4-4-B-R1 (authenticated denial of service): a CGI longer than the
/// HTTP idle limit (15 s) is answered; a browser that goes away while its
/// CGI runs or waits does not cut the web's view connections (repeatedly,
/// one after another and at the same time); the next request gets its own
/// answer; the CGIs stay one at a time.
#[cfg(target_os = "linux")]
#[test]
fn a_browser_that_goes_away_does_not_cost_a_view_connection() {
    let e = Env::with_view("gone", true);
    let sid = e.session();
    let c = format!("__Host-nagiwrap_session={}", sid);
    // the request line of the view protocol is `C <id> <cgi> <G|H> <user> <query>`
    let r = e.get("/nagios/cgi-bin/status.cgi?host=probe", Some(&c));
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(
        body(&r).contains("host=probe"),
        "the fake view sees the query: {}",
        r
    );
    // 1. longer than the idle limit: answered, not cut
    let t = Instant::now();
    let r = e.get("/nagios/cgi-bin/status.cgi?host=slow18", Some(&c));
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(body(&r).contains("host=slow18"), "{}", r);
    assert!(t.elapsed() >= Duration::from_secs(18));
    // 2. browsers that go away: while the CGI runs, one after another
    let gone = |q: &str| {
        let raw = format!(
            "GET /nagios/cgi-bin/status.cgi?{} HTTP/1.1\r\nHost: {}\r\nCookie: {}\r\nConnection: close\r\n\r\n",
            q,
            e.host(),
            c
        );
        let s = std::net::TcpStream::connect(e.addr()).unwrap();
        let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
        let conn = rustls::ClientConnection::new(default_client(), name).unwrap();
        let mut tls = rustls::StreamOwned::new(conn, s);
        tls.write_all(raw.as_bytes()).unwrap();
        let _ = tls.flush();
        std::thread::sleep(Duration::from_millis(500));
        // the browser goes away before the answer
        let _ = tls.sock.shutdown(std::net::Shutdown::Both);
    };
    for _ in 0..3 {
        gone("host=slow2");
    }
    // ... and at the same time (one runs, the others wait for the slot)
    std::thread::scope(|sc| {
        for _ in 0..3 {
            sc.spawn(|| gone("host=slow2"));
        }
    });
    // the abandoned exchanges end within their limit; the connections stay
    std::thread::sleep(Duration::from_secs(10));
    assert_eq!(
        e.view_live.load(Ordering::SeqCst),
        2,
        "both view connections are kept"
    );
    // 3. the next request (another query) gets its own answer, not an
    //    abandoned one
    let r = e.get("/nagios/cgi-bin/status.cgi?host=after", Some(&c));
    assert_eq!(status_of(&r), 200, "{}", r);
    assert!(body(&r).contains("[host=after]"), "{}", r);
    assert!(!body(&r).contains("slow2"), "{}", r);
    assert_eq!(FAKE_MAX.load(Ordering::SeqCst), 1, "one CGI at a time");
    let _ = (&e.d, &e.cfg, &e.web.child, &e.auth.child);
}

/// Phase 4-6-R2 (P46R1-B01): supervisor abnormal exit, deterministic
/// timeout of the disappearance check, poison refusal of the next CGI in
/// the same view, and reuse after the safe state is confirmed.
#[cfg(target_os = "linux")]
const P46R2_SPIN: &str = "#!/bin/bash\nfor f in /proc/self/fd/*; do n=${f##*/}; [ \"$n\" -eq 9 ] && continue; [ \"$n\" -gt 2 ] 2>/dev/null && eval \"exec ${n}>&-\" 2>/dev/null; done\nexec 1>&- 2>&-\nn=0; while [ $n -lt 200000000 ]; do n=$((n+1)); done\n";
#[cfg(target_os = "linux")]
const P46R2_OK: &str = "#!/bin/bash\nprintf 'Content-Type: text/html\\r\\n\\r\\nrecovered\\n'\n";

#[cfg(target_os = "linux")]
#[test]
fn p46r2_orphan_check_timeout_blocks_new_cgi_and_recovers() {
    let ldir = dir("p46r2-timeout-lock");
    let lock = format!("{}/view.lock", ldir);
    let hook = format!("{}/group-state", ldir);
    std::fs::write(&hook, "exists").unwrap();
    // an unrelated process must not be stopped by the group cleanup
    let mut decoy = Command::new("/bin/sleep").arg("30").spawn().unwrap();
    let mut v = view_of_with_lock("r2-timeout", P46R2_SPIN, Some(&lock), Some(&hook));
    ask(&mut v, 1, "");
    let sup = wait_child(v.pid);
    let cgi = wait_child(sup);
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &sup.to_string()])
        .status();
    // the view waits GROUP_END_WAIT (2 s) because the check keeps saying
    // the group exists, then refuses and keeps the admission lock held
    assert_eq!(first_line(&mut v), "X 1 cgi_orphan_unconfirmed\n");
    assert!(wait_gone(cgi, Duration::from_secs(2)));
    ask(&mut v, 2, "");
    assert_eq!(first_line(&mut v), "X 2 cgi_orphan_unconfirmed\n");
    assert!(
        child_of(v.pid).is_none(),
        "no supervisor/CGI may start while the group is unconfirmed"
    );
    // a safe state is now reported: the next request clears the gate and
    // reuses the same held lock; the CGI runs normally
    write(
        &format!("{}/cgi-bin/status.cgi", v.d),
        P46R2_OK.as_bytes(),
        0o755,
    );
    std::fs::write(&hook, "gone").unwrap();
    ask(&mut v, 3, "");
    let first = first_line(&mut v);
    let (_, b) = read_answer(&mut v, &first, 3);
    assert_eq!(b, b"recovered\n");
    assert!(
        decoy.try_wait().unwrap().is_none(),
        "an unrelated process was stopped"
    );
    let _ = decoy.kill();
    let _ = decoy.wait();
    let _ = &v.d;
}

/// Phase 4-6-R2 (P46R1-B01): a failed disappearance check itself (not a
/// timeout) is fail closed as well, and another view process sharing the
/// persistent lock waits without starting a CGI until the safe state is
/// confirmed and the lock released.
#[cfg(target_os = "linux")]
#[test]
fn p46r2_orphan_check_failure_blocks_across_views_and_recovers() {
    let ldir = dir("p46r2-error-lock");
    let lock = format!("{}/view.lock", ldir);
    let hook = format!("{}/group-state", ldir);
    std::fs::write(&hook, "error").unwrap();
    let mut v1 = view_of_with_lock("r2-error1", P46R2_SPIN, Some(&lock), Some(&hook));
    let mut v2 = view_of_with_lock("r2-error2", P46R2_OK, Some(&lock), None);
    ask(&mut v1, 1, "");
    let sup = wait_child(v1.pid);
    let cgi = wait_child(sup);
    let _ = Command::new("/bin/kill")
        .args(["-KILL", &sup.to_string()])
        .status();
    assert_eq!(first_line(&mut v1), "X 1 cgi_orphan_unconfirmed\n");
    assert!(wait_gone(cgi, Duration::from_secs(2)));
    // the other view waits on the same persistent lock in ensure_lock and
    // starts no supervisor/CGI
    ask(&mut v2, 1, "");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child_of(v2.pid).is_none(),
        "another view ran a CGI while the group was unconfirmed"
    );
    // recover v1
    write(
        &format!("{}/cgi-bin/status.cgi", v1.d),
        P46R2_OK.as_bytes(),
        0o755,
    );
    std::fs::write(&hook, "gone").unwrap();
    ask(&mut v1, 2, "");
    let first = first_line(&mut v1);
    let (_, b) = read_answer(&mut v1, &first, 2);
    assert_eq!(b, b"recovered\n");
    // v1 released the lock; v2's waiting request now runs and answers
    let first2 = first_line(&mut v2);
    let (_, b2) = read_answer(&mut v2, &first2, 1);
    assert_eq!(b2, b"recovered\n");
    let _ = (&v1.d, &v2.d);
}

/// Phase 4-6-R2 (P46R1-B01): two views with the same persistent lock run
/// their CGIs one at a time; the second waits until the first finishes.
#[cfg(target_os = "linux")]
#[test]
fn p46r2_two_views_serialize_their_cgis() {
    let ldir = dir("p46r2-serial-lock");
    let lock = format!("{}/view.lock", ldir);
    let slow = "#!/bin/bash\nread -t 1 x < /dev/zero || true\nprintf 'Content-Type: text/html\\r\\n\\r\\nslow\\n'\n";
    let mut v1 = view_of_with_lock("r2-serial1", slow, Some(&lock), None);
    let mut v2 = view_of_with_lock("r2-serial2", P46R2_OK, Some(&lock), None);
    ask(&mut v1, 1, "");
    std::thread::sleep(Duration::from_millis(150));
    let t = Instant::now();
    ask(&mut v2, 1, "");
    let f1 = first_line(&mut v1);
    let (_, b1) = read_answer(&mut v1, &f1, 1);
    assert_eq!(b1, b"slow\n");
    let f2 = first_line(&mut v2);
    let (_, b2) = read_answer(&mut v2, &f2, 1);
    assert_eq!(b2, b"recovered\n");
    assert!(
        t.elapsed() >= Duration::from_millis(700),
        "the second view did not wait for the first: {:?}",
        t.elapsed()
    );
    let _ = (&v1.d, &v2.d);
}

/// Phase 4-6-R2 (P46R1-B01): the admission lock is inherited by the
/// supervisor (same open file description), so killing the view does not
/// free it while the CGI is still running; another view waits until it
/// ends. This is the lock-owner check across view process loss.
#[cfg(target_os = "linux")]
#[test]
fn p46r2_lock_survives_the_view_process_while_supervisor_runs() {
    let ldir = dir("p46r2-death-lock");
    let lock = format!("{}/view.lock", ldir);
    let slow = "#!/bin/bash\nread -t 1 x < /dev/zero || true\nprintf 'Content-Type: text/html\\r\\n\\r\\nslow\\n'\n";
    let mut v1 = view_of_with_lock("r2-death1", slow, Some(&lock), None);
    let mut v2 = view_of_with_lock("r2-death2", P46R2_OK, Some(&lock), None);
    ask(&mut v1, 1, "");
    let sup = wait_child(v1.pid);
    let cgi = wait_child(sup);
    // the CGI itself holds the admission lock descriptor (9), pointing at
    // the persistent lock inode; the child filter keeps it unclosable
    {
        use std::os::unix::fs::MetadataExt;
        let lock_ino = std::fs::metadata(&lock).unwrap().ino();
        let held = std::fs::metadata(format!("/proc/{}/fd/9", cgi)).unwrap();
        assert_eq!(
            held.ino(),
            lock_ino,
            "the CGI does not hold its admission lock"
        );
    }
    let mut p = v1.p.child.take().unwrap();
    p.kill().unwrap();
    let _ = p.wait();
    assert!(
        std::path::Path::new(&format!("/proc/{}", sup)).exists(),
        "supervisor disappeared with the view"
    );
    assert!(
        std::path::Path::new(&format!("/proc/{}/fd/9", cgi)).exists(),
        "the CGI lost the admission lock when the view died"
    );
    ask(&mut v2, 1, "");
    std::thread::sleep(Duration::from_millis(250));
    assert!(
        child_of(v2.pid).is_none(),
        "the inherited lock was freed by killing the view"
    );
    let f2 = first_line(&mut v2);
    let (_, b2) = read_answer(&mut v2, &f2, 1);
    assert_eq!(b2, b"recovered\n");
    let _ = (&v1.d, &v2.d);
}

/// Phase 4-6-R2 (P46R1-B01): the lock path must still name the inode the
/// view opened at start. Replacing it (a split lock across two inodes)
/// refuses every CGI instead of running without the shared lock.
#[cfg(target_os = "linux")]
#[test]
fn p46r2_replaced_lock_file_is_refused() {
    let ldir = dir("p46r2-replace-lock");
    let lock = format!("{}/view.lock", ldir);
    let mut v = view_of_with_lock("r2-replace", P46R2_OK, Some(&lock), None);
    std::fs::rename(&lock, format!("{}/old.lock", ldir)).unwrap();
    std::fs::write(&lock, b"").unwrap();
    ask(&mut v, 1, "");
    assert_eq!(first_line(&mut v), "X 1 lock_unavailable\n");
    assert!(
        child_of(v.pid).is_none(),
        "a CGI ran after the lock path was replaced"
    );
    let _ = &v.d;
}
