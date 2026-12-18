//! Phase 3-2 / 3-2-R1: the web as a process (the built binary): test-mode
//! start on loopback, `nagiwrap tls reload` through the service manager
//! and confirmed by the web itself (O-P3-04: a delivered signal is not a
//! successful reload), refusals, start failures that never fall back to
//! weaker settings, and a clean stop on SIGTERM with no process left
//! behind.
//!
//! P3-2-R1 (P3-2-B02 / B03): `tls reload` never signals a pid itself. In
//! test mode `test_systemctl` names a stand-in for `/usr/bin/systemctl`
//! (a script written here) that answers `show` from a state file and
//! performs `reload` in one of several ways (normal, slow, failing,
//! hanging, ignoring, stopping, restarting, forging, corrupting), so the
//! confirmation logic of the product runs unchanged.

mod webcommon;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use webcommon::*;

const BIN: &str = env!("CARGO_BIN_EXE_nagiwrap");

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Web {
    child: Option<Child>,
    stderr: String,
}

impl Drop for Web {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The stand-in for systemctl: `show` prints the unit state from `svc`
/// ("ACTIVE MAINPID START"), `reload` acts as `reload-mode` says. Every
/// call is appended to `calls`.
fn fake_systemctl(d: &str) -> String {
    let p = format!("{}/systemctl", d);
    let script = r#"#!/bin/bash
umask 022
D='@D@'
printf '%s\n' "$*" >> "$D/calls"
mode=$(cat "$D/reload-mode" 2>/dev/null || echo normal)
if [ "$*" = "show --no-pager -p Id -p LoadState -p ActiveState -p SubState -p MainPID -p ExecMainStartTimestampMonotonic nagiwrap-web.service" ]; then
  read -r active pid start < "$D/svc" || exit 1
  printf 'Id=nagiwrap-web.service\nLoadState=loaded\nActiveState=%s\nSubState=x\nMainPID=%s\nExecMainStartTimestampMonotonic=%s\n' "$active" "$pid" "$start"
  exit 0
fi
if [ "$*" = "--no-ask-password reload nagiwrap-web.service" ]; then
  read -r active pid start < "$D/svc" || exit 1
  [ "$active" = active ] || exit 1
  case "$mode" in
    normal) kill -HUP "$pid" ;;
    slow) sleep 2; kill -HUP "$pid" ;;
    fail) exit 1 ;;
    signal-then-fail) kill -HUP "$pid"; exit 1 ;;
    hang) sleep 60 ;;
    ignore) ;;
    stop) kill -TERM "$pid"; echo "inactive 0 0" > "$D/svc" ;;
    restart) kill -HUP "$pid"; echo "active $pid $((start+1))" > "$D/svc" ;;
    forge)
      gen=$(sed -n 's/^generation //p' "$D/tls/current")
      seq=$(sed -n 's/^seq //p' "$D/status/tls-status")
      printf 'nagiwrap-web-status 2\npid %s\nseq %s\ngeneration %s\nfingerprint %s\nstate loaded\nreason -\nattempt %s\n' \
        "$pid" "$((seq+1))" "$gen" ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff "$gen" > "$D/status/.f"
      mv "$D/status/.f" "$D/status/tls-status" ;;
    corrupt)
      gen=$(sed -n 's/^generation //p' "$D/tls/current")
      echo x >> "$D/tls/$gen/key.pem"
      kill -HUP "$pid" ;;
  esac
  exit 0
fi
exit 2
"#
    .replace("@D@", d);
    write(&p, script.as_bytes(), 0o700);
    p
}

fn svc(d: &str, line: &str) {
    write(
        &format!("{}/svc", d),
        format!("{}\n", line).as_bytes(),
        0o600,
    );
}

fn mode(d: &str, m: &str) {
    write(&format!("{}/reload-mode", d), m.as_bytes(), 0o600);
}

fn calls(d: &str) -> String {
    std::fs::read_to_string(format!("{}/calls", d)).unwrap_or_default()
}

fn setup(tag: &str) -> (String, String, u16) {
    let d = dir(tag);
    let ctl = fake_systemctl(&d);
    svc(&d, "inactive 0 0");
    let port = free_port();
    mkdir(&format!("{}/status", d), 0o700);
    mkdir(&format!("{}/src", d), 0o700);
    let (c, k) = cert(&[NAME], None);
    write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
    let text = format!(
        "server_names = {n}\nhttps_port = {p}\nhttp_redirect = false\ntls_dir = {d}/tls\nstatus_dir = {d}/status\ntls_source = files\ntls_cert = {d}/src/cert.pem\ntls_key = {d}/src/key.pem\ntest_mode = true\ntest_listen_https = 127.0.0.1:{p}\ntest_port_file = {d}/ports\ntest_systemctl = {c}\n",
        n = NAME,
        p = port,
        d = d,
        c = ctl
    );
    let cfg = format!("{}/web.conf", d);
    write(&cfg, text.as_bytes(), 0o600);
    (d, cfg, port)
}

fn reload(cfg: &str) -> Output {
    Command::new(BIN)
        .args(["tls", "reload", "--config", cfg, "--lang", "en"])
        .output()
        .unwrap()
}

fn start_web(d: &str, cfg: &str) -> Web {
    let err = std::fs::File::create(format!("{}/web.stderr", d)).unwrap();
    let child = Command::new(BIN)
        .args(["__web", "--config", cfg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(err)
        .spawn()
        .unwrap();
    let mut w = Web {
        child: Some(child),
        stderr: format!("{}/web.stderr", d),
    };
    let t = Instant::now();
    while !std::path::Path::new(&format!("{}/ports", d)).exists() {
        if let Some(st) = w.child.as_mut().unwrap().try_wait().unwrap() {
            panic!(
                "web exited {:?}: {}",
                st,
                std::fs::read_to_string(&w.stderr).unwrap()
            );
        }
        assert!(t.elapsed() < Duration::from_secs(20), "web did not start");
        std::thread::sleep(Duration::from_millis(50));
    }
    w
}

fn fingerprint(port: u16) -> (u16, String) {
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let (r, fp) = https_raw(addr, default_client(), &get_req("/", port)).unwrap();
    (status_of(&r), fp)
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn web_process_reload_and_stop() {
    let (d, cfg, port) = setup("proc-main");
    // before the web runs: the generation is staged, loading not confirmed
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("g000001") && text(&o).contains("not confirmed"));
    let mut w = start_web(&d, &cfg);
    svc(
        &d,
        &format!("active {} 1000", w.child.as_ref().unwrap().id()),
    );
    let ports = std::fs::read_to_string(format!("{}/ports", d)).unwrap();
    assert_eq!(ports, format!("https {}\nhttp -\n", port));
    let (st, fp1) = fingerprint(port);
    assert_eq!(st, 302);
    // unchanged: the web already uses it
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("The web uses this generation"));
    // a new certificate: staged, SIGHUP, confirmed by the web's status
    let (c, k) = cert(&[NAME], None);
    write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(text(&o).contains("g000002") && text(&o).contains("loaded the new generation"));
    let (st, fp2) = fingerprint(port);
    assert_eq!(st, 302);
    assert_ne!(fp1, fp2);
    // an invalid new certificate: refused before the store, the web keeps g2
    let (_, other_key) = cert(&[NAME], None);
    write(&format!("{}/src/key.pem", d), other_key.as_bytes(), 0o600);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!text(&o).contains("PRIVATE"));
    assert_eq!(fingerprint(port).1, fp2);
    // a key readable by others: refused
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o644);
    assert_eq!(reload(&cfg).status.code(), Some(2));
    assert_eq!(fingerprint(port).1, fp2);
    // usage errors
    let o = Command::new(BIN)
        .args(["tls", "reload", "--bogus"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(64));
    let o = Command::new(BIN).args(["tls"]).output().unwrap();
    assert_eq!(o.status.code(), Some(64));
    // SIGTERM: clean exit, listener closed, nothing left running
    let pid = w.child.as_ref().unwrap().id();
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid as i32).unwrap(),
        rustix::process::Signal::TERM,
    )
    .unwrap();
    let t = Instant::now();
    let status = loop {
        if let Some(s) = w.child.as_mut().unwrap().try_wait().unwrap() {
            break s;
        }
        assert!(t.elapsed() < Duration::from_secs(15), "web did not stop");
        std::thread::sleep(Duration::from_millis(50));
    };
    w.child = None;
    assert_eq!(status.code(), Some(0));
    assert!(t.elapsed() < Duration::from_secs(12));
    assert!(TcpStream::connect_timeout(
        &format!("127.0.0.1:{}", port).parse().unwrap(),
        Duration::from_secs(1)
    )
    .is_err());
    assert!(rustix::process::test_kill_process(
        rustix::process::Pid::from_raw(pid as i32).unwrap()
    )
    .is_err());
    let log = std::fs::read_to_string(&w.stderr).unwrap();
    assert!(
        log.contains("event=started") && log.contains("event=tls_reload"),
        "{}",
        log
    );
    assert!(!log.contains("PRIVATE") && !log.contains("BEGIN"));
    // the web removed its status file when it stopped
    assert!(!std::path::Path::new(&format!("{}/status/tls-status", d)).exists());
    // the web is gone (systemd says inactive): reload is not confirmed
    svc(&d, "inactive 0 0");
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("not running"), "{}", text(&o));
    // only the two fixed commands were ever run
    for line in calls(&d).lines() {
        assert!(
            line == "show --no-pager -p Id -p LoadState -p ActiveState -p SubState -p MainPID -p ExecMainStartTimestampMonotonic nagiwrap-web.service"
                || line == "--no-ask-password reload nagiwrap-web.service",
            "unexpected call: {}",
            line
        );
    }
}

#[test]
fn start_failures_never_weaken() {
    let (d, cfg, _) = setup("proc-fail");
    let run = |cfg: &str| -> (Option<i32>, String) {
        let o = Command::new(BIN)
            .args(["__web", "--config", cfg])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        )
    };
    // no TLS generation yet: no start (never plain HTTP)
    let (c, e) = run(&cfg);
    assert_eq!(c, Some(1));
    assert!(e.contains("reason=tls_no_generation"), "{}", e);
    // a bad configuration: the reason is a fixed code, the content is not echoed
    let bad = format!("{}/bad.conf", d);
    write(
        &bad,
        b"server_names = nagios.example.test\nsecret_value = hunter2-<script>\n",
        0o600,
    );
    let (c, e) = run(&bad);
    assert_eq!(c, Some(1));
    assert!(
        e.contains("reason=config") && !e.contains("hunter2") && !e.contains("script"),
        "{}",
        e
    );
    // a configuration file writable by others is refused
    let open = format!("{}/open.conf", d);
    write(&open, std::fs::read(&cfg).unwrap().as_slice(), 0o666);
    assert_eq!(run(&open).0, Some(1));
    // test listeners on a non-loopback address are refused by the parser
    let any = format!("{}/any.conf", d);
    let t = std::fs::read_to_string(&cfg).unwrap();
    let t = t
        .lines()
        .map(|l| {
            if l.starts_with("test_listen_https") {
                "test_listen_https = 0.0.0.0:18443"
            } else {
                l
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    write(&any, t.as_bytes(), 0o600);
    let (c, e) = run(&any);
    assert_eq!(c, Some(1));
    assert!(e.contains("reason=config"));
    // production mode without socket activation: refused (macOS: not
    // supported at all; Linux: no passed sockets)
    let prod = format!("{}/prod.conf", d);
    let t = std::fs::read_to_string(&cfg).unwrap();
    let t: String = t
        .lines()
        .filter(|l| !l.starts_with("test_"))
        .map(|l| format!("{}\n", l))
        .collect();
    write(&prod, t.as_bytes(), 0o600);
    let (c, e) = run(&prod);
    assert_eq!(c, Some(1));
    assert!(
        e.contains("reason=production_mode_needs_linux") || e.contains("reason=socket_activation"),
        "{}",
        e
    );
    // usage
    let o = Command::new(BIN).args(["__web"]).output().unwrap();
    assert_eq!(o.status.code(), Some(1));
}

fn new_cert(d: &str) {
    let (c, k) = cert(&[NAME], None);
    write(&format!("{}/src/cert.pem", d), c.as_bytes(), 0o644);
    write(&format!("{}/src/key.pem", d), k.as_bytes(), 0o600);
}

fn started(d: &str, cfg: &str) -> (Web, u32) {
    let o = reload(cfg); // stage g000001 (not confirmed: not running)
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    let w = start_web(d, cfg);
    let pid = w.child.as_ref().unwrap().id();
    svc(d, &format!("active {} 1000", pid));
    (w, pid)
}

fn alive(pid: u32) -> bool {
    rustix::process::test_kill_process(rustix::process::Pid::from_raw(pid as i32).unwrap()).is_ok()
}

fn reload_calls(d: &str) -> usize {
    calls(d).lines().filter(|l| l.contains(" reload ")).count()
}

fn stop(mut w: Web) -> Option<i32> {
    let mut c = w.child.take().unwrap();
    let _ = rustix::process::kill_process(
        rustix::process::Pid::from_raw(c.id() as i32).unwrap(),
        rustix::process::Signal::TERM,
    );
    c.wait().unwrap().code()
}

/// P3-2-B02: no pid from the status file (which the web can write) is ever
/// signalled; a status that does not belong to systemd's main process is
/// not used at all.
#[test]
fn reload_never_signals_a_pid_from_the_status_file() {
    let (d, cfg, port) = setup("proc-pid");
    let (w, pid) = started(&d, &cfg);
    let fp1 = fingerprint(port).1;
    let mut other = Command::new("/bin/sleep").arg("60").spawn().unwrap();
    let opid = other.id();
    let status = format!("{}/status/tls-status", d);
    let real = std::fs::read_to_string(&status).unwrap();
    // the status file names another process of the same user
    let forged = real.replace(&format!("pid {}\n", pid), &format!("pid {}\n", opid));
    assert_ne!(forged, real);
    write(&status, forged.as_bytes(), 0o644);
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("No reload was requested"), "{}", text(&o));
    assert_eq!(reload_calls(&d), 0);
    assert!(alive(opid) && alive(pid));
    assert_eq!(fingerprint(port).1, fp1);
    // systemd's main process is another one than the status names
    write(&status, real.as_bytes(), 0o644);
    svc(&d, &format!("active {} 1000", opid));
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert_eq!(reload_calls(&d), 0);
    assert!(alive(opid));
    // a stale pid (a process that has ended) with the service inactive
    let mut gone = Command::new("/usr/bin/true").spawn().unwrap();
    let gpid = gone.id();
    gone.wait().unwrap();
    write(
        &status,
        real.replace(&format!("pid {}\n", pid), &format!("pid {}\n", gpid))
            .as_bytes(),
        0o644,
    );
    svc(&d, "inactive 0 0");
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("not running"), "{}", text(&o));
    assert_eq!(reload_calls(&d), 0);
    // systemd cannot be asked: nothing is signalled either
    std::fs::remove_file(format!("{}/svc", d)).unwrap();
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("from systemd"), "{}", text(&o));
    assert_eq!(reload_calls(&d), 0);
    assert!(alive(opid) && alive(pid));
    let _ = other.kill();
    let _ = other.wait();
    assert_eq!(stop(w), Some(0));
}

/// P3-2-B03: failures of each step are never reported as success, the old
/// generation stays in use, and stored and in-use generations are shown.
#[test]
fn reload_failures_are_never_success() {
    let (d, cfg, port) = setup("proc-fail-steps");
    let (w, pid) = started(&d, &cfg);
    let fp1 = fingerprint(port).1;
    // systemd cannot deliver the reload
    mode(&d, "fail");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("The request to systemd to reload the web service failed"),
        "{}",
        text(&o)
    );
    // P3-2-R1-A02: stored, last reported and "unknown" are kept apart; no
    // claim that the certificate in use is unchanged
    assert!(
        text(&o).contains("stored generation: g000002")
            && text(&o).contains("generation the web last reported: g000001")
            && text(&o).contains("this reload: unknown (not confirmed)"),
        "{}",
        text(&o)
    );
    assert!(!text(&o).contains("unchanged"), "{}", text(&o));
    assert_eq!(fingerprint(port).1, fp1);
    // the request reached the web although systemctl failed: the web did
    // load it, so "unchanged" would have been false; still not a success
    mode(&d, "signal-then-fail");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("this reload: unknown"), "{}", text(&o));
    assert!(!text(&o).contains("unchanged"), "{}", text(&o));
    let t0 = Instant::now();
    while fingerprint(port).1 == fp1 {
        assert!(t0.elapsed() < Duration::from_secs(10), "the web loaded it");
        std::thread::sleep(Duration::from_millis(100));
    }
    // the Japanese text says the same, without the old assertion
    mode(&d, "fail");
    new_cert(&d);
    let o = Command::new(BIN)
        .args(["tls", "reload", "--config", &cfg, "--lang", "ja"])
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(
        text(&o).contains("証明書の反映を確認できませんでした"),
        "{}",
        text(&o)
    );
    assert!(text(&o).contains("今回の反映: 不明"), "{}", text(&o));
    assert!(!text(&o).contains("変わりません"), "{}", text(&o));
    let fp1 = fingerprint(port).1;
    // the new generation cannot be loaded by the web (damaged after stage)
    mode(&d, "corrupt");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("could not load the new generation"),
        "{}",
        text(&o)
    );
    assert!(!text(&o).contains("PRIVATE"));
    assert_eq!(fingerprint(port).1, fp1);
    // normal: loaded and presented to new connections
    mode(&d, "normal");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let fp2 = fingerprint(port).1;
    assert_ne!(fp2, fp1);
    assert!(text(&o).contains(&fp2), "{}", text(&o));
    // the service restarts during the reload: not confirmed
    mode(&d, "restart");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("restarted"), "{}", text(&o));
    // run again: unchanged, and the service's process uses it
    mode(&d, "normal");
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        text(&o).contains("The web uses this generation"),
        "{}",
        text(&o)
    );
    let fp3 = fingerprint(port).1;
    assert_ne!(fp3, fp2);
    // an answer with the right generation but another fingerprint
    mode(&d, "forge");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("does not match"), "{}", text(&o));
    assert_eq!(fingerprint(port).1, fp3);
    // the web stops during the reload
    mode(&d, "stop");
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("stopped"), "{}", text(&o));
    let mut w = w;
    let t = Instant::now();
    let st = loop {
        if let Some(s) = w.child.as_mut().unwrap().try_wait().unwrap() {
            break s;
        }
        assert!(t.elapsed() < Duration::from_secs(15));
        std::thread::sleep(Duration::from_millis(50));
    };
    w.child = None;
    assert_eq!(st.code(), Some(0));
    assert!(!alive(pid));
}

/// P3-2-B03: no answer from the web (the reload is accepted but never
/// handled) and a reload request that hangs both end with a failure in
/// bounded time.
#[test]
fn reload_timeouts_are_failures() {
    let (d, cfg, port) = setup("proc-timeouts");
    let (w, _) = started(&d, &cfg);
    let fp1 = fingerprint(port).1;
    mode(&d, "ignore");
    new_cert(&d);
    let t = Instant::now();
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains("timed out"), "{}", text(&o));
    assert!(text(&o).contains("this reload: unknown"), "{}", text(&o));
    assert!(t.elapsed() < Duration::from_secs(25));
    assert_eq!(fingerprint(port).1, fp1);
    mode(&d, "hang");
    new_cert(&d);
    let t = Instant::now();
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("The request to systemd to reload the web service failed")
            && text(&o).contains("this reload: unknown"),
        "{}",
        text(&o)
    );
    assert!(t.elapsed() < Duration::from_secs(30));
    assert_eq!(fingerprint(port).1, fp1);
    assert_eq!(stop(w), Some(0));
}

/// P3-2-B03: two reloads never interleave (the second is refused while the
/// first is between its stage and its confirmation); consecutive reloads of
/// different certificates each confirm their own; a connection opened
/// before a reload keeps working with the certificate it negotiated.
#[test]
fn concurrent_and_consecutive_reloads() {
    let (d, cfg, port) = setup("proc-concurrent");
    let (w, _) = started(&d, &cfg);
    let fp1 = fingerprint(port).1;
    // an open connection (keep-alive) before the reloads
    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let name = rustls::pki_types::ServerName::try_from(NAME).unwrap();
    let conn = rustls::ClientConnection::new(default_client(), name).unwrap();
    let mut keep = rustls::StreamOwned::new(conn, s);
    use std::io::{Read, Write};
    keep.write_all(format!("GET / HTTP/1.1\r\nHost: {}:{}\r\n\r\n", NAME, port).as_bytes())
        .unwrap();
    let mut buf = Vec::new();
    let mut b = [0u8; 4096];
    while !String::from_utf8_lossy(&buf).contains("\r\n\r\n") {
        let n = keep.read(&mut b).unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&b[..n]);
    }
    mode(&d, "slow");
    new_cert(&d);
    let first = Command::new(BIN)
        .args(["tls", "reload", "--config", &cfg, "--lang", "en"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(700));
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(
        text(&o).contains("Another tls reload is running"),
        "{}",
        text(&o)
    );
    let o1 = first.wait_with_output().unwrap();
    assert_eq!(o1.status.code(), Some(0), "{}", text(&o1));
    let fp2 = fingerprint(port).1;
    assert!(text(&o1).contains(&fp2) && fp2 != fp1, "{}", text(&o1));
    // the refused one changed nothing: the next reload stages the newer
    // source certificate and confirms exactly that one
    mode(&d, "normal");
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let fp3 = fingerprint(port).1;
    assert!(text(&o).contains(&fp3) && fp3 != fp2, "{}", text(&o));
    new_cert(&d);
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let fp4 = fingerprint(port).1;
    assert!(text(&o).contains(&fp4) && fp4 != fp3, "{}", text(&o));
    // the old connection still answers, with the certificate it negotiated
    keep.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
            NAME, port
        )
        .as_bytes(),
    )
    .unwrap();
    let mut rest = Vec::new();
    let _ = keep.read_to_end(&mut rest);
    assert!(String::from_utf8_lossy(&rest).starts_with("HTTP/1.1 302"));
    let old = keep.conn.peer_certificates().unwrap()[0].clone();
    let old_fp: String = {
        use sha2::Digest;
        sha2::Sha256::digest(old.as_ref())
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    };
    assert_eq!(old_fp, fp1);
    assert_eq!(stop(w), Some(0));
}

/// P3-2-B04: a start that fails half-way exits 1 and leaves no status or
/// port file; a stop during the start never leaves a process or a status.
#[test]
fn start_failures_leave_nothing_behind() {
    let (d, cfg, port) = setup("proc-start-steps");
    let o = reload(&cfg);
    assert_eq!(o.status.code(), Some(2));
    // the status directory is not writable: no start
    std::fs::set_permissions(
        format!("{}/status", d),
        std::os::unix::fs::PermissionsExt::from_mode(0o500),
    )
    .unwrap();
    let o = Command::new(BIN)
        .args(["__web", "--config", &cfg])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        e.contains("reason=status_write") && !e.contains("event=started"),
        "{}",
        e
    );
    assert!(!std::path::Path::new(&format!("{}/ports", d)).exists());
    std::fs::set_permissions(
        format!("{}/status", d),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    // the listening port is taken: no start
    let taken = TcpListener::bind(format!("127.0.0.1:{}", port)).unwrap();
    let o = Command::new(BIN)
        .args(["__web", "--config", &cfg])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("reason=test_listen_https"));
    drop(taken);
    // SIGTERM at once: the process ends, nothing is left
    for delay in [0u64, 5, 20, 60] {
        let mut c = Command::new(BIN)
            .args(["__web", "--config", &cfg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(delay));
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(c.id() as i32).unwrap(),
            rustix::process::Signal::TERM,
        );
        let t = Instant::now();
        let st = loop {
            if let Some(s) = c.try_wait().unwrap() {
                break s;
            }
            assert!(t.elapsed() < Duration::from_secs(15), "did not stop");
            std::thread::sleep(Duration::from_millis(20));
        };
        // a clean stop (0) or ended by the signal before its handler existed
        assert!(
            st.code() == Some(0) || std::os::unix::process::ExitStatusExt::signal(&st) == Some(15),
            "{:?}",
            st
        );
        assert!(!std::path::Path::new(&format!("{}/status/tls-status", d)).exists());
        let _ = std::fs::remove_file(format!("{}/ports", d));
    }
}
