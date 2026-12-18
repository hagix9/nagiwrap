//! Entry points of the web base: the hidden `__web` (the web role) and
//! `__tls-stage` (the root stage step before the web starts), and the
//! administrator command `nagiwrap tls reload` (O-P3-04).
//!
//! None of these is a way to publish Nagios in this phase: the web serves
//! no Nagios content (no login exists yet), and production start needs
//! socket activation by units that are not installed (Phase 4).

use super::config::{self, Config};
use super::{cmdipc, isolation, listen, server, statics, tls, viewipc};
use crate::report::Lang;
use std::io::Write;
use std::time::Duration;

pub const WEB_ARG: &str = "__web";
pub const STAGE_ARG: &str = "__tls-stage";

const EXIT_OK: i32 = 0;
/// The web could not start (nothing was published).
const EXIT_START: i32 = 1;
const EXIT_REFUSED: i32 = 2;
/// The web started, then ended without a stop request (P3-2-B04).
const EXIT_INTERNAL: i32 = 3;
const EXIT_USAGE: i32 = 64;
const EXIT_WRITE: i32 = 70;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn config_arg(args: &[String]) -> Result<String, String> {
    match args {
        [] => Ok(config::DEFAULT_PATH.to_string()),
        [k, v] if k == "--config" => Ok(v.clone()),
        _ => Err("usage: --config FILE".into()),
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The accepted owner of TLS and status files besides root: the test
/// user in test mode, nobody in production.
fn owner_for(cfg: &Config) -> Option<u32> {
    cfg.test.as_ref().map(|_| euid())
}

/// `nagiwrap __web --config FILE`: the web role. Exit 0 after a stop by
/// SIGTERM / SIGINT, 1 when it cannot start (it never starts with weaker
/// settings), 3 when it ended without a stop request (an internal failure).
/// Non-zero exits are failures for systemd (`Restart=on-failure`).
pub fn web_main(args: &[String]) -> i32 {
    let log: server::Log = std::sync::Arc::new(|l: &str| {
        let _ = writeln!(std::io::stderr().lock(), "{}", l);
    });
    let lang = crate::env_lang(&|k| std::env::var(k).ok());
    let fail = |why: &str| -> i32 {
        log(&format!("nagiwrap-web: event=start_failed reason={}", why));
        if let Some(m) = isolation::refusal_message(lang, why) {
            log(&m);
        }
        EXIT_START
    };
    let path = match config_arg(args) {
        Ok(p) => p,
        Err(_) => return fail("usage"),
    };
    let cfg = match config::load(&path) {
        Ok(c) => c,
        Err(_) => return fail("config"),
    };
    let owner = owner_for(&cfg);
    // Phase 3-4: the Nagios HTML tree (a positive list built from the installed
    // tree) and the CGI connection to the view are opened before the sandbox.
    let nagios_statics = match statics::list_tree(&cfg.nagios_html).and_then(|list| {
        if list.is_empty() {
            return Err("empty".to_string());
        }
        statics::StaticTree::open(&cfg.nagios_html, &list, owner, cfg.test.is_none())
    }) {
        Ok(t) => Some(t),
        Err(e) => {
            log(&format!(
                "nagiwrap-web: event=nagios_statics_unavailable reason={}",
                crate::parse::sanitize(&e)
            ));
            None
        }
    };
    // two connections: one is used at a time and the other is a spare, so a
    // single broken exchange does not make every CGI unavailable (the web
    // connects only here, before its filters)
    let mut view = Vec::new();
    for n in 0..2 {
        match viewipc::open(&cfg.view_ipc) {
            Ok(s) => view.push(s),
            Err(_) if n == 0 => {
                log("nagiwrap-web: event=view_not_connected (the CGI pages answer 503)");
                break;
            }
            Err(_) => {
                log("nagiwrap-web: event=view_spare_unavailable (one connection only)");
                break;
            }
        }
    }
    log(&format!(
        "nagiwrap-web: event=view_connected count={}",
        view.len()
    ));
    // Phase 3-5: the cmd helper connections (two attempts, like the view;
    // a failure only makes cmd.cgi unavailable, never the web itself)
    let mut cmd = Vec::new();
    for n in 0..2 {
        match cmdipc::open(&cfg.cmd_ipc) {
            Ok(s) => cmd.push(s),
            Err(_) if n == 0 => {
                log("nagiwrap-web: event=cmd_not_connected (cmd.cgi answers 503)");
                break;
            }
            Err(_) => {
                log("nagiwrap-web: event=cmd_spare_unavailable (one connection only)");
                break;
            }
        }
    }
    log(&format!(
        "nagiwrap-web: event=cmd_connected count={}",
        cmd.len()
    ));
    let extra_fds: Vec<i32> = nagios_statics
        .as_ref()
        .map(|t| t.root_fd())
        .into_iter()
        .chain(view.iter().map(std::os::fd::AsRawFd::as_raw_fd))
        .chain(cmd.iter().map(std::os::fd::AsRawFd::as_raw_fd))
        .collect();
    let (https, http, auth_listener) = match &cfg.test {
        Some(t) => {
            let h = match std::net::TcpListener::bind(t.listen_https) {
                Ok(l) => l,
                Err(_) => return fail("test_listen_https"),
            };
            let p = match t.listen_http.map(std::net::TcpListener::bind).transpose() {
                Ok(p) => p,
                Err(_) => return fail("test_listen_http"),
            };
            // test mode: the web binds the auth socket itself (production:
            // systemd binds it, root:nagiwrap-auth 0660)
            let a = if t.auth_listen {
                match std::os::unix::net::UnixListener::bind(&cfg.auth_ipc) {
                    Ok(l) => Some(l),
                    Err(_) => return fail("test_auth_listen"),
                }
            } else {
                None
            };
            (h, p, a)
        }
        None => match production_listeners(&cfg, &extra_fds) {
            Ok(x) => x,
            Err(e) => return fail(e),
        },
    };
    let loaded = match tls::load_current(&cfg.tls_dir, owner, now_unix()) {
        Ok(l) => l,
        Err(e) => return fail(&format!("tls_{}", e.code())),
    };
    let statics = match cfg
        .test
        .as_ref()
        .and_then(|t| t.static_root.clone().map(|r| (r, t.static_files.clone())))
    {
        Some((root, files)) => match statics::StaticTree::open(&root, &files, owner, false) {
            Ok(s) => Some(s),
            Err(_) => return fail("static_root"),
        },
        None => None,
    };
    let port_file = cfg.test.as_ref().and_then(|t| t.port_file.clone());
    let status_dir = Some(cfg.status_dir.clone());
    // the uid the auth connections must come from: configured in
    // production (no login without it); this user in test mode, where the
    // peer can be checked (Linux)
    let auth_uid = match (&cfg.test, cfg.auth_uid) {
        (None, Some(u)) => Some(u),
        (None, None) if auth_listener.is_some() => return fail("auth_uid_missing"),
        (None, None) => None,
        (Some(_), _) if cfg!(target_os = "linux") => Some(euid()),
        (Some(_), _) => None,
    };
    let setup = server::Setup {
        cfg,
        https,
        http,
        loaded,
        statics,
        limits: server::Limits::default(),
        log: log.clone(),
        tls_owner: owner,
        signals: true,
        status_dir,
        fault: None,
        auth_listener,
        auth_uid,
        view,
        cmd,
        nagios_statics,
    };
    // returns only when ready: listeners registered, signals handled,
    // status written (P3-2-B04)
    let h = match server::start(setup) {
        Ok(h) => h,
        Err(_) => return fail("start"),
    };
    if let Some(pf) = port_file {
        let text = format!(
            "https {}\nhttp {}\n",
            h.https_addr.port(),
            h.http_addr
                .map(|a| a.port().to_string())
                .unwrap_or_else(|| "-".into())
        );
        if crate::safefs::create_new(&pf, text.as_bytes()).is_err() {
            let _ = h.shutdown();
            return fail("port_file");
        }
    }
    log("nagiwrap-web: event=started");
    match h.wait() {
        server::Ended::Stopped => EXIT_OK,
        server::Ended::Failed(why) => {
            log(&format!("nagiwrap-web: event=exit_failure reason={}", why));
            EXIT_INTERNAL
        }
    }
}

#[cfg(target_os = "linux")]
fn production_listeners(cfg: &Config, extra: &[i32]) -> Result<listen::Listeners, &'static str> {
    // Take the descriptors first (before any thread), install the web
    // role's own seccomp filters while this is the only thread (Phase
    // 3-2-R2), then check from inside that the isolation is in effect.
    // Phase 3-3: then not dumpable (no other process of the web user can
    // read its memory or descriptors through /proc or ptrace,
    // P3-2-R2-A02).
    let l = listen::take(cfg, extra).map_err(|_| "socket_activation")?;
    isolation::single_thread()?;
    crate::sandbox::apply(crate::sandbox::Role::Web)?;
    isolation::self_check()?;
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| "not_dumpable_failed")?;
    Ok(l)
}

#[cfg(not(target_os = "linux"))]
fn production_listeners(_cfg: &Config, _extra: &[i32]) -> Result<listen::Listeners, &'static str> {
    let _ = (listen::check_env, isolation::judge, crate::sandbox::apply);
    Err("production_mode_needs_linux")
}

fn t(l: Lang, ja: &str, en: &str) -> String {
    match l {
        Lang::Ja => ja.to_string(),
        Lang::En => en.to_string(),
    }
}

/// Stage the configured certificate as the generation in use.
fn do_stage(cfg: &Config, l: Lang, err: &mut dyn Write) -> Result<tls::StageOutcome, i32> {
    if cfg.test.is_none() {
        if euid() != 0 {
            let _ = writeln!(
                err,
                "nagiwrap: {}",
                t(l, "管理者（root）で実行してください。", "Run as root.")
            );
            return Err(EXIT_REFUSED);
        }
        if cfg.tls_group.is_none() || cfg.web_uid.is_none() {
            let _ = writeln!(
                err,
                "nagiwrap: {}",
                t(l, "web.conf に tls_group と web_uid がありません（apply が設定します。Phase 4）。", "web.conf has no tls_group / web_uid (apply sets them; Phase 4).")
            );
            return Err(EXIT_REFUSED);
        }
    }
    match tls::stage(cfg, now_unix(), owner_for(cfg), &mut |_| Ok(())) {
        Ok(o) => Ok(o),
        Err(e) => {
            let (msg, code) = match &e {
                tls::StageError::Invalid(why) => (
                    format!(
                        "{} ({})",
                        t(l, "新しい証明書または鍵を使えません。使用中の証明書は変わりません", "The new certificate or key cannot be used. The certificate in use is unchanged"),
                        why.code()
                    ),
                    EXIT_REFUSED,
                ),
                tls::StageError::Locked => (
                    t(l, "別の tls reload が実行中です。何も変更していません。", "Another tls reload is running. Nothing was changed."),
                    EXIT_REFUSED,
                ),
                tls::StageError::Store(_) | tls::StageError::NotSwitched(_) => (
                    t(l, "保存に失敗しました。切り替えていません。使用中の証明書は変わりません。", "Saving failed. Nothing was switched; the certificate in use is unchanged."),
                    EXIT_WRITE,
                ),
                tls::StageError::NotDurable(_) => (
                    t(l, "切り替えましたが、ディスクへの永続化を確認できませんでした（電源断で前の世代に戻る可能性があります）。もう一度実行してください。", "Switched, but the change could not be made durable (a power loss may bring back the previous generation). Run it again."),
                    EXIT_WRITE,
                ),
            };
            let _ = writeln!(err, "nagiwrap: {} [{}]", msg, e.code());
            Err(code)
        }
    }
}

/// `nagiwrap __tls-stage --config FILE` (root, before the web starts).
pub fn stage_main(args: &[String]) -> i32 {
    let mut err = std::io::stderr().lock();
    let Ok(path) = config_arg(args) else {
        return EXIT_USAGE;
    };
    let cfg = match config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(err, "nagiwrap: {}", crate::parse::sanitize(&e));
            return EXIT_REFUSED;
        }
    };
    match do_stage(&cfg, Lang::En, &mut err) {
        Ok(_) => EXIT_OK,
        Err(c) => c,
    }
}

fn read_status(cfg: &Config) -> Option<server::WebStatus> {
    let owner = match &cfg.test {
        Some(_) => Some(euid()),
        None => cfg.web_uid,
    };
    let rule = crate::safefs::TreeRule {
        extra_owner: owner,
        file_forbidden: 0o022,
        single_link: true,
    };
    let dir = crate::safefs::open_tree_root(&cfg.status_dir, &rule, false).ok()?;
    let f = crate::safefs::read_tree_file(&dir, &[server::STATUS_FILE], 4096, &rule, &mut |_| {})
        .ok()?;
    server::parse_status(std::str::from_utf8(&f.bytes).ok()?)
}

/// The web service as systemd tracks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Service {
    /// `ActiveState` is `active` or `reloading`.
    alive: bool,
    main_pid: u32,
    /// `ExecMainStartTimestampMonotonic`: tells a restarted process from
    /// the one before even if its pid is reused.
    started: u64,
}

fn parse_service(text: &str) -> Option<Service> {
    let mut kv = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k, v);
        }
    }
    if kv.get("Id") != Some(&crate::host::WEB_SERVICE) || kv.get("LoadState") != Some(&"loaded") {
        return None;
    }
    let active = *kv.get("ActiveState")?;
    let main_pid: u32 = kv.get("MainPID")?.parse().ok()?;
    let started: u64 = kv.get("ExecMainStartTimestampMonotonic")?.parse().ok()?;
    let alive = matches!(active, "active" | "reloading") && main_pid > 1;
    Some(Service {
        alive,
        main_pid,
        started,
    })
}

fn service(ctl: Option<&str>) -> Option<Service> {
    let o = crate::host::run_web_control(crate::host::Cmd::WebServiceShow, ctl).ok()?;
    if o.code != Some(0) {
        return None;
    }
    parse_service(&o.stdout)
}

/// `nagiwrap tls reload [--config FILE] [--lang ja|en]`: validate and stage
/// the configured certificate, ask systemd to reload the web service, and
/// report success only when the web service's main process reports the new
/// generation and fingerprint (P3-2-R1, P3-2-B02 / B03).
///
/// - The whole operation holds `reload-lock` in the store: two reloads
///   never interleave their stage and confirmation.
/// - The process signalled is the one systemd tracks as the main process
///   of the fixed unit `nagiwrap-web.service` (`systemctl reload` runs the
///   unit's `ExecReload=`). No pid from a file the web can write is ever
///   signalled; there is no fallback to a direct signal.
/// - The web's status file counts only when its pid is systemd's main pid
///   and its attempt number is newer than before the request; the service
///   must keep the same main pid and start time throughout.
/// - The status is the web's own report: it confirms that the request was
///   handled, it is not proof that the web is not compromised.
pub fn reload_cmd(args: &[String], l: Lang, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let mut path = config::DEFAULT_PATH.to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                path = args[i + 1].clone();
                i += 2;
            }
            "--lang" if i + 1 < args.len() => i += 2,
            _ => {
                let _ = writeln!(
                    err,
                    "nagiwrap: {}",
                    t(
                        l,
                        "使い方: nagiwrap tls reload [--config FILE] [--lang ja|en]",
                        "usage: nagiwrap tls reload [--config FILE] [--lang ja|en]"
                    )
                );
                return EXIT_USAGE;
            }
        }
    }
    let cfg = match config::load(&path) {
        Ok(c) => c,
        Err(e) => {
            let _ = writeln!(
                err,
                "nagiwrap: {}: {}",
                t(
                    l,
                    "Web の設定を読めません",
                    "cannot read the web configuration"
                ),
                crate::parse::sanitize(&e)
            );
            return EXIT_REFUSED;
        }
    };
    let say = |w: &mut dyn Write, ja: &str, en: &str| {
        let _ = writeln!(w, "nagiwrap: {}", t(l, ja, en));
    };
    if cfg.test.is_none() && euid() != 0 {
        say(err, "管理者（root）で実行してください。", "Run as root.");
        return EXIT_REFUSED;
    }
    // one reload at a time, from the stage to the confirmation
    let _lock = match tls::reload_lock(&cfg) {
        Ok(k) => k,
        Err(tls::StageError::Locked) => {
            say(
                err,
                "別の tls reload が実行中です。何も変更していません。",
                "Another tls reload is running. Nothing was changed.",
            );
            return EXIT_REFUSED;
        }
        Err(e) => {
            let _ = writeln!(
                err,
                "nagiwrap: {} [{}]",
                t(
                    l,
                    "証明書の保存場所を使えません。何も変更していません。",
                    "The certificate store cannot be used. Nothing was changed."
                ),
                e.code()
            );
            return EXIT_WRITE;
        }
    };
    let outcome = match do_stage(&cfg, l, err) {
        Ok(o) => o,
        Err(c) => return c,
    };
    let (target, fp) = match &outcome {
        tls::StageOutcome::Switched {
            generation,
            fingerprint,
            ..
        } => (generation.clone(), fingerprint.clone()),
        tls::StageOutcome::Unchanged {
            generation,
            fingerprint,
        } => (generation.clone(), fingerprint.clone()),
    };
    let _ = writeln!(
        out,
        "{} {} (SHA-256 {})",
        match outcome {
            tls::StageOutcome::Switched { .. } => t(
                l,
                "証明書の新しい世代を保存しました:",
                "Saved a new certificate generation:"
            ),
            tls::StageOutcome::Unchanged { .. } => t(
                l,
                "証明書は変わっていません。保存済みの世代:",
                "The certificate is unchanged. Stored generation:"
            ),
        },
        target,
        fp
    );
    if let tls::StageOutcome::Switched { prune_failed, .. } = &outcome {
        if *prune_failed > 0 {
            say(err, "警告: 古い世代（秘密鍵を含む）の削除に失敗しました。保存場所に残っています。次の tls reload で再び削除を試みます。", "Warning: removing an older generation (with its key) failed; it is still in the store. The next tls reload tries again.");
        }
    }
    let ctl = cfg.test.as_ref().and_then(|t| t.systemctl.clone());
    if cfg.test.is_some() && ctl.is_none() {
        say(
            err,
            "試験モードでは test_systemctl が必要です。反映は確認していません。",
            "Test mode needs test_systemctl. Loading was not confirmed.",
        );
        return EXIT_REFUSED;
    }
    let ctl = ctl.as_deref();
    let Some(s0) = service(ctl) else {
        say(err, "systemd から Web サービス（nagiwrap-web.service）の状態を得られません。反映は確認していません。", "Could not get the state of the web service (nagiwrap-web.service) from systemd. Loading was not confirmed.");
        return EXIT_REFUSED;
    };
    if !s0.alive {
        say(err, "Web サービスが動いていないため、反映は確認していません（次の起動時に保存済みの世代を使います）。", "The web service is not running, so loading was not confirmed (it uses the stored generation at its next start).");
        return EXIT_REFUSED;
    }
    let same_service =
        |s: &Service| s.alive && s.main_pid == s0.main_pid && s.started == s0.started;
    let ours = |w: &server::WebStatus| w.pid == s0.main_pid;
    // The status must belong to systemd's main process; otherwise it is
    // old or the web is not ready yet (SIGHUP before its handler would end
    // it): nothing is requested then.
    let Some(st0) = read_status(&cfg).filter(ours) else {
        say(err, "Web サービスの準備が完了していないか、状態ファイルが稼働中のプロセスのものではありません。再読み込みは依頼していません。", "The web service is not ready, or the status file does not belong to the running process. No reload was requested.");
        return EXIT_REFUSED;
    };
    let matches = |w: &server::WebStatus| {
        w.state == "loaded" && w.generation == target && w.fingerprint == fp
    };
    // Three separate facts (P3-2-R1-A02): what is stored, what the web
    // last reported (which may predate this request), and whether this
    // reload was confirmed. Nothing here claims what the web uses now
    // unless the web itself reported it after the request.
    let in_use_msg = |w: &mut dyn Write, gen: &str, gfp: &str, loading: (&str, &str)| {
        let _ = writeln!(
            w,
            "nagiwrap: {} {} (SHA-256 {}) / {} {} (SHA-256 {}) / {} {}",
            t(l, "保存済みの世代:", "stored generation:"),
            target,
            fp,
            t(
                l,
                "Web が最後に報告した世代:",
                "generation the web last reported:"
            ),
            crate::parse::sanitize(gen),
            crate::parse::sanitize(gfp),
            t(l, "今回の反映:", "this reload:"),
            t(l, loading.0, loading.1)
        );
    };
    const UNKNOWN: (&str, &str) = ("不明（確認できませんでした）", "unknown (not confirmed)");
    if matches(&st0) {
        if service(ctl).is_some_and(|s| same_service(&s)) {
            say(
                out,
                "Web はこの世代を使用中です。",
                "The web uses this generation.",
            );
            return EXIT_OK;
        }
        say(
            err,
            "確認中に Web サービスが停止または再起動しました。反映は確認していません。",
            "The web service stopped or restarted while checking. Loading was not confirmed.",
        );
        return EXIT_REFUSED;
    }
    match crate::host::run_web_control(crate::host::Cmd::WebServiceReload, ctl) {
        Ok(o) if o.code == Some(0) => {}
        Ok(_) | Err(_) => {
            // the request may still have reached the web (a timeout after
            // systemd signalled it): the state is unknown, not unchanged
            say(err, "systemd への Web サービスの再読み込みの依頼が失敗しました（他の方法での送信はしません）。証明書の反映を確認できませんでした。", "The request to systemd to reload the web service failed (no other way is tried). Loading of the certificate was not confirmed.");
            in_use_msg(err, &st0.generation, &st0.fingerprint, UNKNOWN);
            return EXIT_REFUSED;
        }
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut last = st0.clone();
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
        match service(ctl) {
            Some(s) if same_service(&s) => {}
            Some(s) if s.alive => {
                say(err, "Web サービスが再起動しました。新しいプロセスは起動時に保存済みの世代を読み込みますが、今回の再読み込みとしては確認していません。もう一度 nagiwrap tls reload を実行して確かめてください。", "The web service restarted. The new process loads the stored generation at its start, but this reload is not confirmed. Run nagiwrap tls reload again to check.");
                return EXIT_REFUSED;
            }
            Some(_) => {
                say(
                    err,
                    "Web サービスが停止しました。反映は確認していません。",
                    "The web service stopped. Loading was not confirmed.",
                );
                return EXIT_REFUSED;
            }
            None => continue,
        }
        let Some(w) = read_status(&cfg).filter(ours) else {
            continue;
        };
        if w.seq <= st0.seq {
            continue;
        }
        last = w.clone();
        if matches(&w) {
            if service(ctl).is_some_and(|s| same_service(&s)) {
                say(
                    out,
                    "Web が新しい世代を読み込みました。既存の接続は維持されます。",
                    "The web loaded the new generation. Open connections are kept.",
                );
                return EXIT_OK;
            }
            continue;
        }
        if w.state == "failed" {
            let _ = writeln!(
                err,
                "nagiwrap: {} ({})",
                t(
                    l,
                    "Web は新しい世代を読み込めませんでした。前の世代を使い続けています",
                    "The web could not load the new generation. It keeps the previous one"
                ),
                crate::parse::sanitize(&w.reason)
            );
            in_use_msg(
                err,
                &w.generation,
                &w.fingerprint,
                ("失敗（Web の報告）", "failed (as the web reports)"),
            );
            return EXIT_REFUSED;
        }
        // loaded, but not what was stored (generation or fingerprint)
        say(err, "Web が報告した世代または指紋が保存済みのものと一致しません。成功としません。", "The generation or fingerprint the web reports does not match the stored one. Not reported as success.");
        in_use_msg(
            err,
            &w.generation,
            &w.fingerprint,
            ("一致しない（成功としません）", "mismatch (not a success)"),
        );
        return EXIT_REFUSED;
    }
    say(
        err,
        "証明書の反映を確認できませんでした（時間切れ）。",
        "Loading of the certificate was not confirmed (timed out).",
    );
    in_use_msg(err, &last.generation, &last.fingerprint, UNKNOWN);
    EXIT_REFUSED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_state_parsing() {
        let ok = "Id=nagiwrap-web.service\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=4242\nExecMainStartTimestampMonotonic=123456\n";
        assert_eq!(
            parse_service(ok),
            Some(Service {
                alive: true,
                main_pid: 4242,
                started: 123456
            })
        );
        let reloading = ok.replace("ActiveState=active", "ActiveState=reloading");
        assert!(parse_service(&reloading).unwrap().alive);
        for (from, to, alive) in [
            ("ActiveState=active", "ActiveState=inactive", Some(false)),
            ("ActiveState=active", "ActiveState=failed", Some(false)),
            ("MainPID=4242", "MainPID=0", Some(false)),
            ("MainPID=4242", "MainPID=1", Some(false)),
            ("Id=nagiwrap-web.service", "Id=httpd.service", None),
            ("LoadState=loaded", "LoadState=not-found", None),
            ("MainPID=4242", "MainPID=x", None),
            ("ExecMainStartTimestampMonotonic=123456\n", "", None),
        ] {
            let t = ok.replace(from, to);
            assert_eq!(parse_service(&t).map(|s| s.alive), alive, "{}", to);
        }
    }
}
