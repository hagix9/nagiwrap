//! Nagiwrap — read-only diagnostics (`scan`), diagnostics export for closed
//! networks (`scan --export`), offline judgment (`assess`) and the signed
//! offline vulnerability DB (`db status`, `db verify`, `db import`;
//! Phase 2-1) and its explicit online update (`db update`, Phase 2-2: the
//! only command that uses the network, `update`).
//!
//! apply, rollback, uninstall, the web front end, the CGI runner and DB
//! export are not implemented.

#![forbid(unsafe_code)]

pub mod apachecfg;
pub mod auth;
pub mod authd;
pub mod authproto;
pub mod cgi;
pub mod cgiprobe;
pub mod cmd;
pub mod cmdd;
pub mod dbdoc;
pub mod dbsig;
pub mod dbstore;
pub mod deploy;
pub mod el7;
pub mod export;
pub mod facts;
pub mod guide;
pub mod host;
pub mod install;
pub mod ledger;
pub mod parse;
pub mod plan;
pub mod privsep;
pub mod procipc;
pub mod pubcheck;
pub mod report;
pub mod safefs;
pub mod sandbox;
pub mod sjson;
pub mod snapshot;
pub mod sysops;
pub mod update;
pub mod viewd;
pub mod viewns;
pub mod vuln;
pub mod watchdog;
pub mod web;

use dbsig::TrustAnchors;
use host::Host;
use report::{Lang, EXIT_EXPORT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE};
use std::io::Write;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Commands of the design (`04` §11) that are not implemented.
const NOT_IMPLEMENTED: &[&str] = &["verify"];
/// `db` subcommands of the design (`05` §9) that are not implemented:
/// there is no DB export.
const DB_NOT_IMPLEMENTED: &[&str] = &["export"];

fn help(l: Lang) -> String {
    match l {
        Lang::Ja => format!(
            "nagiwrap {VERSION} — 既存の Nagios Core（EPEL）向け最小限のセキュリティラッパー\n\
読み取り専用の診断と、署名済みのオフライン脆弱性 DB を実装しています。\n\n\
使い方:\n\
  nagiwrap guide [--lang ja|en] [--db-dir DIR]（引数なしの nagiwrap も同じ）\n\
      現在の状況、問題、対処とコマンドを 1 画面で表示します。読み取り専用です。\n\
  nagiwrap scan [--json] [--lang ja|en] [--db-dir DIR] [--show-previous]\n\
      このホストを読み取り専用で診断し、脆弱性を判定します。何も変更しません。\n\
  nagiwrap scan --export FILE [--lang ja|en]\n\
      閉域網から持ち出すための診断ファイル（最小限の情報だけ）を新規作成します。\n\
      既存のファイルは上書きしません。判定は行いません。\n\
  nagiwrap assess FILE... [--json] [--lang ja|en] [--db-dir DIR] [--show-previous]\n\
      診断ファイルを、このマシンのローカル DB で判定します。Nagios は不要です。\n\
  nagiwrap db status [--json] [--lang ja|en] [--db-dir DIR]\n\
      ローカル DB の状態（署名・期限・情報源・ロールバック防止状態）を表示します。読み取り専用です。\n\
  nagiwrap db verify FILE [--json] [--lang ja|en] [--db-dir DIR]\n\
      DB バンドルを検証し、db import で受け入れられるかを表示します。何も書き込みません。\n\
  nagiwrap db import FILE [--json] [--lang ja|en] [--db-dir DIR]\n\
      検証に成功した DB バンドル（または失効情報だけのバンドル）をローカル DB として原子的に取り込みます。\n\
      拒否・失敗したときは使用中の DB を変更しません。ネットワークには接続しません。\n\
  nagiwrap db update --url URL [--ca-file FILE] [--json] [--lang ja|en] [--db-dir DIR]\n\
      HTTPS で署名済みバンドルを取得し、db import と同じ検証をして取り込みます。\n\
      ネットワークに接続するのはこのコマンドだけです。証明書の検証は無効にできません。\n\
      プロキシ: HTTPS_PROXY / HTTP_PROXY / NO_PROXY。既定の取得元 URL はありません。\n\
  nagiwrap plan [--mode dedicated|coexist --https-port PORT [--http-redirect-port PORT]] [--json] [--lang ja|en]\n\
      導入前の確認（読み取り専用）。予定される変更と問題を表示します。終了コード: 0 準備完了 / 2 導入不可 / 3 未確認\n\
      coexist は明示指定した別 HTTPS ポートで Apache を停止せずに共存します（HTTP リダイレクトは指定時のみ）。\n\
  nagiwrap status [--json] [--lang ja|en]\n\
      導入状態と変更台帳の状態を表示します（読み取り専用・通信なし。公開経路の応答は検査しません）。\n\
      台帳は root だけが読めるため、正確な状態は sudo nagiwrap status で確認します。\n\
      終了コード: 0 正常 / 2 復旧判断が必要・不整合 / 3 状態不明\n\
  nagiwrap tls reload [--config FILE] [--lang ja|en]\n\
      Web 基盤の証明書を検証して新しい世代として保存し、systemd 経由（nagiwrap-web.service の reload）で\n\
      動作中の Web に読み込ませます。Web のプロセスが新しい世代と指紋を報告したときだけ成功（0）です。\n\
      Nagios は再起動しません。\n\
  nagiwrap apply [--mode dedicated|coexist --https-port PORT [--http-redirect-port PORT]] [--json] [--lang ja|en]（root）\n\
      正式導入: 台帳に計画と変更前の状態を記録してから、専用ユーザー・バイナリ・設定・証明書・unit を配置し、\n\
      dedicated は Apache を mask・停止して Nagiwrap の HTTPS に切り替えます。\n\
      coexist は Apache を停止・mask せず、既存の待受を維持したまま標準 nagios.conf だけを台帳記録付きで無効化し、\n\
      明示指定ポートで Nagiwrap を公開します（構文検査後の graceful reload のみ。他アプリ・PHP は変更しません）。\n\
      事前条件はロック取得後と Apache を変更する直前に再確認します。公開経路を検証してから完了を記録します。\n\
  nagiwrap rollback [--json] [--lang ja|en]（root）\n\
      Nagiwrap を止め、導入前の Apache の公開経路に戻します。管理資産と台帳は残します（再 apply 可能）。\n\
      導入前に動いていた Apache だけを起動し、httpd -t、待受、認証なしの応答が導入前と同じ場合だけ完了を記録します。\n\
  nagiwrap uninstall [--json] [--lang ja|en]（root）\n\
      公開経路を戻し、Nagiwrap が作成したと証明できる資産だけを削除します（台帳・診断 DB・バイナリは残ります）。\n\
      作成を証明できない物は削除せず報告します。\n\
      終了コード（apply / rollback / uninstall）: 0 完了・変更不要 / 2 拒否（台帳ディレクトリの作成以外は何も変更していません）/ 4 途中で失敗（台帳に記録）/ 5 結果を確認できない\n\
  nagiwrap --help | --version\n\n\
未実装: verify, db export\n\n\
終了コード（scan / assess）: 0 問題なし / 1 影響あり / 2 未確認あり / 3 診断を完了できない / 64 使い方の誤り / 70 書き出し失敗\n\
終了コード（db）: 0 有効・成功 / 2 検証できない・拒否・使用できない / 64 使い方の誤り / 70 書き込み失敗\n\
終了コード（tls reload）: 0 Web が新しい世代を使用中 / 2 拒否・Web が動いていない・反映を確認できない / 64 使い方の誤り / 70 保存の失敗\n\
言語: --lang、無ければ LC_ALL / LC_MESSAGES / LANG が en で始まるとき英語、それ以外は日本語。\n"
        ),
        Lang::En => format!(
            "nagiwrap {VERSION} — minimal security wrapper for existing Nagios Core (EPEL)\n\
Read-only diagnostics and a signed offline vulnerability DB are implemented.\n\n\
Usage:\n\
  nagiwrap guide [--lang ja|en] [--db-dir DIR] (also nagiwrap with no arguments)\n\
      Show the situation, the problems, what to do and the commands on one screen. Read-only.\n\
  nagiwrap scan [--json] [--lang ja|en] [--db-dir DIR] [--show-previous]\n\
      Diagnose this host read-only and judge vulnerabilities. Changes nothing.\n\
  nagiwrap scan --export FILE [--lang ja|en]\n\
      Create a new diagnostics file (minimal data) to carry out of a closed network.\n\
      Never overwrites an existing file. Does not judge.\n\
  nagiwrap assess FILE... [--json] [--lang ja|en] [--db-dir DIR] [--show-previous]\n\
      Judge diagnostics files with the local DB on this machine. Nagios is not needed.\n\
  nagiwrap db status [--json] [--lang ja|en] [--db-dir DIR]\n\
      Show the local DB state (signature, validity, sources, rollback protection). Read-only.\n\
  nagiwrap db verify FILE [--json] [--lang ja|en] [--db-dir DIR]\n\
      Verify a DB bundle and show whether db import would accept it. Writes nothing.\n\
  nagiwrap db import FILE [--json] [--lang ja|en] [--db-dir DIR]\n\
      Install a DB bundle (or a revocation-only bundle) as the local DB, atomically, only if it verifies.\n\
      A refused or failed import leaves the DB in use unchanged. No network access.\n\
  nagiwrap db update --url URL [--ca-file FILE] [--json] [--lang ja|en] [--db-dir DIR]\n\
      Fetch a signed bundle over HTTPS and import it with the same checks as db import.\n\
      The only command that uses the network. Certificate checks cannot be turned off.\n\
      Proxy: HTTPS_PROXY / HTTP_PROXY / NO_PROXY. There is no built-in source URL.\n\
  nagiwrap plan [--mode dedicated|coexist --https-port PORT [--http-redirect-port PORT]] [--json] [--lang ja|en]\n\
      Pre-introduction check (read-only). Shows the planned changes and problems. Exit codes: 0 ready / 2 not ready / 3 unknown\n\
      coexist publishes Nagiwrap on an explicit alternate HTTPS port without stopping Apache (HTTP redirect only when requested).\n\
  nagiwrap status [--json] [--lang ja|en]\n\
      Shows the installation state and the change-ledger state (read-only, no connection; the publication path's answers are not checked).\n\
      The ledger is readable by root only: run sudo nagiwrap status for the exact state.\n\
      Exit codes: 0 ok / 2 recovery needed or drift / 3 unknown\n\
  nagiwrap tls reload [--config FILE] [--lang ja|en]\n\
      Validate the web certificate, save it as a new generation and have the running web load it\n\
      through systemd (reload of nagiwrap-web.service). Succeeds (0) only when the web's process reports\n\
      the new generation and fingerprint. Nagios is not restarted.\n\
  nagiwrap apply [--mode dedicated|coexist --https-port PORT [--http-redirect-port PORT]] [--json] [--lang ja|en] (root)\n\
      Formal introduction: records the plan and the state before the change in the ledger, then places the dedicated users, binary,\n\
      configuration, certificate and units. dedicated masks and stops Apache and switches to Nagiwrap's HTTPS.\n\
      coexist leaves Apache running (no stop/mask), replaces only the stock nagios.conf with a ledger-recorded placeholder,\n\
      gracefully reloads Apache after httpd -t, and publishes Nagiwrap on the explicit port without touching other apps or PHP.\n\
      The preconditions are checked again under the lock and right before Apache is changed. Completion is recorded only after the path is verified.\n\
  nagiwrap rollback [--json] [--lang ja|en] (root)\n\
      Stops Nagiwrap and restores Apache's publication path from before the introduction. The managed assets and the ledger are kept (apply again possible).\n\
      Starts only an Apache that ran before; completion is recorded only when httpd -t, the listeners and the unauthenticated answers are as before.\n\
  nagiwrap uninstall [--json] [--lang ja|en] (root)\n\
      Restores the publication path and removes only the assets Nagiwrap can prove it created (the ledger, the diagnostic DB and the binary remain).\n\
      What cannot be proven is reported, never removed.\n\
      Exit codes (apply / rollback / uninstall): 0 done or nothing to do / 2 refused (nothing changed but possibly the ledger directory) / 4 failed part-way (recorded) / 5 result not confirmed\n\
  nagiwrap --help | --version\n\n\
Not implemented: verify, db export\n\n\
Exit codes (scan / assess): 0 no issues / 1 affected / 2 unverified items / 3 diagnosis incomplete / 64 usage error / 70 export failed\n\
Exit codes (db): 0 valid / success; 2 unverifiable / refused / unusable; 64 usage error; 70 write failed\n\
Exit codes (tls reload): 0 the web uses the new generation; 2 refused / web not running / not confirmed; 64 usage error; 70 save failed\n\
Language: --lang; otherwise English when LC_ALL / LC_MESSAGES / LANG starts with \"en\", else Japanese.\n"
        ),
    }
}

/// Language from the environment (first non-empty of LC_ALL, LC_MESSAGES, LANG).
pub fn env_lang(get: &dyn Fn(&str) -> Option<String>) -> Lang {
    for k in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Some(v) = get(k).filter(|v| !v.is_empty()) {
            return if v.starts_with("en") {
                Lang::En
            } else {
                Lang::Ja
            };
        }
    }
    Lang::Ja
}

struct Opts {
    json: bool,
    lang: Option<Lang>,
    db_dir: Option<String>,
    show_previous: bool,
    export: Option<String>,
    url: Option<String>,
    ca_file: Option<String>,
    files: Vec<String>,
    help: bool,
    mode: Option<String>,
    https_port: Option<u16>,
    http_redirect_port: Option<u16>,
}

fn parse_opts(args: &[String], allow_files: bool) -> Result<Opts, String> {
    let mut o = Opts {
        json: false,
        lang: None,
        db_dir: None,
        show_previous: false,
        export: None,
        url: None,
        ca_file: None,
        files: Vec::new(),
        help: false,
        mode: None,
        https_port: None,
        http_redirect_port: None,
    };
    let mut it = args.iter();
    let mut only_files = false;
    while let Some(a) = it.next() {
        if only_files || (!a.starts_with('-') && allow_files) {
            o.files.push(a.clone());
            continue;
        }
        let mut value = |name: &str| -> Result<String, String> {
            it.next().cloned().ok_or(format!("{} needs a value", name))
        };
        match a.as_str() {
            "--" if allow_files => only_files = true,
            "--json" => o.json = true,
            "--show-previous" => o.show_previous = true,
            "--help" | "-h" => o.help = true,
            "--lang" => {
                o.lang = Some(match value("--lang")?.as_str() {
                    "ja" => Lang::Ja,
                    "en" => Lang::En,
                    _ => return Err("--lang must be ja or en".into()),
                })
            }
            "--db-dir" => o.db_dir = Some(value("--db-dir")?),
            "--mode" => o.mode = Some(value("--mode")?),
            "--https-port" => {
                let v = value("--https-port")?;
                o.https_port = Some(
                    v.parse::<u16>()
                        .ok()
                        .filter(|p| {
                            *p != 0 && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit())
                        })
                        .ok_or("--https-port must be a valid port number")?,
                );
            }
            "--http-redirect-port" => {
                let v = value("--http-redirect-port")?;
                o.http_redirect_port = Some(
                    v.parse::<u16>()
                        .ok()
                        .filter(|p| {
                            *p != 0 && !v.starts_with('0') && v.bytes().all(|b| b.is_ascii_digit())
                        })
                        .ok_or("--http-redirect-port must be a valid port number")?,
                );
            }
            "--export" if !allow_files => o.export = Some(value("--export")?),
            "--url" => o.url = Some(value("--url")?),
            "--ca-file" => o.ca_file = Some(value("--ca-file")?),
            _ => return Err(format!("unknown argument: {}", parse::sanitize(a))),
        }
    }
    Ok(o)
}

/// Entry point used by `main` and by tests. Returns the exit code.
pub fn run(
    args: &[String],
    host: &dyn Host,
    anchors: &TrustAnchors,
    env: &dyn Fn(&str) -> Option<String>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let env_l = env_lang(env);
    // Global --lang anywhere is honoured for help and errors.
    let l = args
        .windows(2)
        .find(|w| w[0] == "--lang")
        .and_then(|w| match w[1].as_str() {
            "en" => Some(Lang::En),
            "ja" => Some(Lang::Ja),
            _ => None,
        })
        .unwrap_or(env_l);
    let usage = |err: &mut dyn Write, msg: &str| -> i32 {
        let _ = writeln!(err, "nagiwrap: {}", msg);
        let _ = writeln!(
            err,
            "{}",
            if l == Lang::Ja {
                "nagiwrap --help を参照してください。"
            } else {
                "See nagiwrap --help."
            }
        );
        EXIT_USAGE
    };
    // No arguments: the guide (Owner ruling P2-2-O10). `--help` is
    // unchanged.
    let Some(cmd) = args.first() else {
        return guide_cmd(&[], host, anchors, env_l, out, err);
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "guide" => guide_cmd(rest, host, anchors, env_l, out, err),
        "plan" => plan_cmd(rest, host, env_l, out, err),
        "status" => status_cmd(rest, host, anchors, env_l, out, err),
        "apply" => formal_cmd(
            ledger::Op::Apply,
            rest,
            host,
            &sysops::RealSys,
            env_l,
            out,
            err,
        ),
        "rollback" => formal_cmd(
            ledger::Op::Rollback,
            rest,
            host,
            &sysops::RealSys,
            env_l,
            out,
            err,
        ),
        "uninstall" => formal_cmd(
            ledger::Op::Uninstall,
            rest,
            host,
            &sysops::RealSys,
            env_l,
            out,
            err,
        ),
        "--help" | "-h" | "help" => {
            let _ = write!(out, "{}", help(l));
            EXIT_OK
        }
        "--version" | "-V" => {
            let _ = writeln!(out, "nagiwrap {}", VERSION);
            EXIT_OK
        }
        "scan" => {
            let o = match parse_opts(rest, false) {
                Ok(o) => o,
                Err(e) => return usage(err, &e),
            };
            if o.help {
                let _ = write!(out, "{}", help(l));
                return EXIT_OK;
            }
            if o.url.is_some() || o.ca_file.is_some() || no_mode_flags(&o, "scan", err) {
                return usage(err, "--url and --ca-file are db update options");
            }
            let l = o.lang.unwrap_or(env_l);
            if let Some(path) = &o.export {
                if o.json || o.show_previous || o.db_dir.is_some() {
                    return usage(
                        err,
                        "--export cannot be combined with --json, --show-previous or --db-dir",
                    );
                }
                let input = facts::collect_vuln_input(host);
                let body = export::to_json(&input);
                let text = match export::render(&input) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = writeln!(err, "nagiwrap: {}", e);
                        return EXIT_EXPORT_FAILED;
                    }
                };
                return match export::write_new(path, text.as_bytes()) {
                    Ok(()) => {
                        let _ = writeln!(
                            out,
                            "{}: {}\n{}: {}  packages: {}  collected_at: {}",
                            if l == Lang::Ja {
                                "診断ファイルを作成しました"
                            } else {
                                "diagnostics file created"
                            },
                            parse::sanitize(path),
                            if l == Lang::Ja {
                                "収集状況"
                            } else {
                                "collection"
                            },
                            body["collection"],
                            body["packages"].as_array().map_or(0, Vec::len),
                            body["collected_at"].as_str().unwrap_or("")
                        );
                        if l == Lang::Ja {
                            let _ = writeln!(out, "内容はホスト名・IP アドレス・ユーザー名・設定の原文を含みません。判定は `nagiwrap assess` で行ってください。");
                        } else {
                            let _ = writeln!(out, "It contains no host name, IP address, user name or configuration text. Judge it with `nagiwrap assess`.");
                        }
                        // The file records what could not be collected, but a
                        // file that cannot support a judgment is not a success
                        // (P1a-R1 review V-06).
                        let incomplete = !input.packages_ok
                            || input.os_id.is_none()
                            || input.os_version_id.is_none();
                        if incomplete {
                            let _ = writeln!(
                                err,
                                "{}",
                                if l == Lang::Ja {
                                    "nagiwrap: 警告: OS またはパッケージ情報を収集できませんでした。このファイルでは脆弱性を判定できません（未確認になります）。"
                                } else {
                                    "nagiwrap: warning: OS or package information could not be collected; this file cannot support a vulnerability judgment (it will be unverified)."
                                }
                            );
                            EXIT_INCOMPLETE
                        } else {
                            EXIT_OK
                        }
                    }
                    Err(e) => {
                        let _ = writeln!(err, "nagiwrap: {}", e);
                        EXIT_EXPORT_FAILED
                    }
                };
            }
            let mut f = facts::collect(host);
            let names = facts::Names::load(host);
            let view = ledger_view(host, &f);
            // Root-readable ledger: recognize the exact recorded placeholder
            // as Nagiwrap's own managed disablement, and re-check the rest
            // of Apache's configuration (another route, package update).
            if let Some(l) = &view.ledger {
                if l.mode == deploy::Mode::Coexist {
                    if let Some(c) = &l.coexist {
                        let obs = install::observe(host, deploy::NAGIOS_APACHE_CONF);
                        let current = install::snap_matches(&c.placeholder, &obs);
                        if current == Some(true) {
                            let ph_sha = c.placeholder.sha256.as_deref().unwrap_or("");
                            let orig_sha = c.original.sha256.as_deref().unwrap_or("");
                            f.apache.coexist = apachecfg::inspect_applied(
                                host,
                                apachecfg::AppliedExpectation {
                                    placeholder_sha256: ph_sha,
                                    placeholder_mode: c.placeholder.mode.unwrap_or(0o644) & 0o7777,
                                    original_sha256: orig_sha,
                                    original_mode: c.original.mode.unwrap_or(0o644) & 0o7777,
                                },
                            );
                        }
                    }
                }
            }
            let db = load_vulnerability_data(host, o.db_dir.as_deref(), anchors, f.collected_at);
            let a = vuln::judge(&f.vuln_input(), &db);
            let v = report::scan(&f, &names, &db, &a, o.show_previous, Some(&view));
            emit(out, err, &v, o.json, || report::render_scan(&v, l))
        }
        "assess" => {
            let o = match parse_opts(rest, true) {
                Ok(o) => o,
                Err(e) => return usage(err, &e),
            };
            if o.help {
                let _ = write!(out, "{}", help(l));
                return EXIT_OK;
            }
            if o.files.is_empty() {
                return usage(err, "assess needs at least one FILE");
            }
            if o.url.is_some() || o.ca_file.is_some() || no_mode_flags(&o, "assess", err) {
                return usage(err, "--url and --ca-file are db update options");
            }
            if o.files.len() > 1000 {
                return usage(err, "too many files");
            }
            let l = o.lang.unwrap_or(env_l);
            let now = host.now();
            let db = load_vulnerability_data(host, o.db_dir.as_deref(), anchors, now);
            let items: Vec<report::AssessItem> = o
                .files
                .iter()
                .map(|file| {
                    // Export files are always read from the real filesystem
                    // with the same safe reader (no symlinks, no FIFOs, size
                    // cap), refused when they change while read (AT-NB05).
                    // The content is untrusted data: its authenticity is not
                    // verified and it is never an apply input.
                    let parsed = crate::safefs::read_text_stable(file, export::MAX_FILE)
                        .map_err(|e| e.code().to_string())
                        .and_then(|t| export::parse(&t))
                        .and_then(|i| {
                            if i.collected_at > now + 3600 {
                                Err("collected_at is in the future".to_string())
                            } else {
                                Ok(i)
                            }
                        });
                    match parsed {
                        Ok(input) => {
                            let assessment = vuln::judge(&input, &db);
                            report::AssessItem::Judged {
                                file: file.clone(),
                                input,
                                assessment,
                            }
                        }
                        Err(reason) => report::AssessItem::Rejected {
                            file: file.clone(),
                            reason,
                        },
                    }
                })
                .collect();
            let v = report::assess(&items, &db, now, o.show_previous);
            emit(out, err, &v, o.json, || report::render_assess(&v, l))
        }
        "db" => db_cmd(rest, host, anchors, env, env_l, l, out, err),
        "tls" => match rest.first().map(String::as_str) {
            Some("reload") => web::cli::reload_cmd(&rest[1..], l, out, err),
            _ => usage(err, "tls: expected reload"),
        },
        c if NOT_IMPLEMENTED.contains(&c) => {
            let _ = writeln!(
                err,
                "nagiwrap: {}: {}",
                parse::sanitize(c),
                if l == Lang::Ja {
                    "未実装です。何も実行していません。"
                } else {
                    "not implemented. Nothing was done."
                }
            );
            EXIT_USAGE
        }
        other => usage(err, &format!("unknown command: {}", parse::sanitize(other))),
    }
}

/// `db status`, `db verify FILE`, `db import FILE` (design `05` §9) and
/// `db update --url URL` (Phase 2-2). status and verify only read; import
/// and update are the only writers of the DB area, and update is the only
/// command that uses the network.
#[allow(clippy::too_many_arguments)]
fn db_cmd(
    rest: &[String],
    host: &dyn Host,
    anchors: &TrustAnchors,
    env: &dyn Fn(&str) -> Option<String>,
    env_l: Lang,
    l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let usage = |err: &mut dyn Write, msg: &str| -> i32 {
        let _ = writeln!(err, "nagiwrap: {}", msg);
        let _ = writeln!(
            err,
            "{}",
            if l == Lang::Ja {
                "nagiwrap --help を参照してください。"
            } else {
                "See nagiwrap --help."
            }
        );
        EXIT_USAGE
    };
    let Some(sub) = rest.first() else {
        return usage(
            err,
            "db needs a subcommand: status, verify FILE, import FILE or update --url URL",
        );
    };
    if matches!(sub.as_str(), "--help" | "-h") {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if DB_NOT_IMPLEMENTED.contains(&sub.as_str()) {
        let _ = writeln!(
            err,
            "nagiwrap: db {}: {}",
            parse::sanitize(sub),
            if l == Lang::Ja {
                "未実装です（DB の書き出しは行いません）。何も実行していません。"
            } else {
                "not implemented (no DB export). Nothing was done."
            }
        );
        return EXIT_USAGE;
    }
    if !matches!(sub.as_str(), "status" | "verify" | "import" | "update") {
        return usage(
            err,
            &format!("unknown db subcommand: {}", parse::sanitize(sub)),
        );
    }
    let o = match parse_opts(&rest[1..], !matches!(sub.as_str(), "status" | "update")) {
        Ok(o) => o,
        Err(e) => return usage(err, &e),
    };
    if o.help {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if o.export.is_some() || o.show_previous || no_mode_flags(&o, "db", err) {
        return usage(err, "--export and --show-previous are not db options");
    }
    if sub != "update" && (o.url.is_some() || o.ca_file.is_some()) {
        return usage(err, "--url and --ca-file are db update options");
    }
    let l = o.lang.unwrap_or(env_l);
    let dir = o.db_dir.as_deref().unwrap_or(vuln::DEFAULT_DB_DIR);
    let now = host.now();
    if sub == "update" {
        return db_update(&o, host, anchors, env, dir, l, out, err);
    }
    if sub == "status" {
        let db = vuln::load_db(host, dir, anchors, now);
        let v = report::db_status(&db, anchors, now);
        return emit(out, err, &v, o.json, || report::render_db(&v, l));
    }
    let [file] = o.files.as_slice() else {
        return usage(err, &format!("db {} needs exactly one FILE", sub));
    };
    // The bundle is read once into memory; that exact text is verified
    // and (import) written.
    let text = match safefs::read_text_stable(file, dbsig::MAX_BUNDLE) {
        Ok(t) => t,
        Err(e) => {
            let v = report::db_file_error(sub, file, e.code(), now);
            return emit(out, err, &v, o.json, || report::render_db(&v, l));
        }
    };
    let v = if sub == "verify" {
        // Against the rollback state of the DB in use (none: an empty
        // state). A store that exists but cannot be trusted is reported,
        // since `db import` would refuse to replace it.
        let db = vuln::load_db(host, dir, anchors, now);
        let r = if db.store_failed {
            Err(dbsig::VerifyError::new(
                "store_unreadable",
                db.reason.unwrap_or_default(),
            ))
        } else {
            match dbsig::AnyBundle::parse(&text) {
                Err(e) => Err(dbsig::VerifyError::new("malformed_bundle", e)),
                Ok(dbsig::AnyBundle::Db(b)) => {
                    dbstore::check(&b, anchors, &db.trust_state.unwrap_or_default(), now)
                }
                Ok(dbsig::AnyBundle::Revocations(rb)) => {
                    let st = db.trust_state.unwrap_or_default();
                    let r = dbsig::verify_revocations(&rb, anchors, &st, now);
                    let v = report::db_verify_revocations(file, dir, r, st.revocation_seq, now);
                    return emit(out, err, &v, o.json, || report::render_db(&v, l));
                }
            }
        };
        report::db_verify(file, dir, r, now)
    } else {
        report::db_import_any(
            file,
            dir,
            dbstore::import_any(dir, &text, anchors, now),
            now,
        )
    };
    emit(out, err, &v, o.json, || report::render_db(&v, l))
}

/// `nagiwrap guide [--lang ja|en] [--db-dir DIR]` and `nagiwrap` with no
/// arguments: the read-only scan (same collection and judgment), shown as
/// the guide (`guide::render`). Writes nothing and uses no network.
/// Exit code 0 when the guide was shown (the scan's exit codes stay with
/// `scan`).
/// Load the vulnerability judgment input. Normal operation (no explicit
/// `--db-dir` and no signed DB store) uses the release-embedded snapshot:
/// no DB, key, network or user setup is needed. If a signed DB store exists
/// at the default location it is used and keeps its existing fail-closed
/// behavior. An explicit `--db-dir DIR` selects that signed DB directory
/// only (absence/errors are reported as before). A broken/unavailable
/// embedded snapshot produces an unverified result, never safe.
fn load_vulnerability_data(
    host: &dyn Host,
    db_dir: Option<&str>,
    anchors: &TrustAnchors,
    now: i64,
) -> vuln::Db {
    if let Some(dir) = db_dir {
        return vuln::load_db(host, dir, anchors, now);
    }
    let db = vuln::load_db(host, vuln::DEFAULT_DB_DIR, anchors, now);
    if db.state == vuln::DbState::Missing && !db.store_failed {
        snapshot::embedded(now)
    } else {
        db
    }
}

/// Read-only ledger load for plan/status/guide: never creates the
/// ledger directory, the ledger file, or the lock file. Returns
/// (record, error code, lock state).
fn load_ledger_ro(host: &dyn Host) -> (Option<ledger::Ledger>, Option<String>, ledger::LockState) {
    use host::Unavail as U;
    match host.lstat(ledger::DEFAULT_DIR) {
        Err(U::NotFound) => return (None, None, ledger::LockState::NoLockFile),
        Err(_) => {
            return (
                None,
                Some("ledger_dir_unavailable".into()),
                ledger::LockState::Unknown,
            )
        }
        Ok(_) => {}
    }
    let strict = safefs::privileged();
    let store = match ledger::Store::open_existing(ledger::DEFAULT_DIR, strict) {
        Ok(s) => s,
        Err(e) => {
            return (
                None,
                Some(format!("ledger_{}", e.code())),
                ledger::LockState::Unknown,
            )
        }
    };
    let lock = store.lock_state();
    match store.load() {
        Ok(l) => (l, None, lock),
        Err(e) => (None, Some(format!("ledger_{}", e.code())), lock),
    }
}

/// Everything plan, status and guide show about the ledger, derived
/// once with the same rules (P41-B04, P41-R1-B02, R1-NB03).
pub struct LedgerView {
    pub ledger: Option<ledger::Ledger>,
    pub ledger_error: Option<String>,
    pub lock: ledger::LockState,
    pub reconcile: ledger::ReconcileStatus,
    /// Nagiwrap assets without a ledger (`Absent` when a ledger exists).
    pub unrecorded: ledger::AssetPresence,
    pub state: ledger::InstallState,
    /// The reconciliation's reasons (drift or unknown), for status
    /// (Phase 4-2-R1, P42-NB05).
    pub reasons: Vec<String>,
    /// Running as root: without it the ledger and several host facts may
    /// be unreadable (P42-NB07).
    pub privileged: bool,
    /// Phase 4-3-R1 (P43-A06): the protection and usability judged now,
    /// apart from the installation state (read-only, nothing persisted).
    pub current: Current,
}

/// Phase 4-3-R1 (P43-A06): what the installation protects and what works
/// right now, judged from the host (the record says only what was done).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CurrentKind {
    /// Applied: Apache's units masked by Nagiwrap, the CGI pages and the
    /// sign-in usable as far as the host shows.
    Protected,
    /// Applied: Apache stays masked; the EL7 CGI copies are not those of
    /// the package installed now (refused until `nagiwrap apply`).
    CgiUpdate,
    /// Applied: Apache stays masked; the sign-in refuses logins
    /// (`/etc/nagios` group-writable, as an RPM update can set it).
    AuthUnavailable,
    /// Phase 4-3-R2 (P43R1-N02): applied, Apache masked; the web runs but
    /// holds no connection to the CGI view or the command helper (lost
    /// since it started): the CGI pages or the commands answer 503.
    ConnectionLost,
    /// Phase 4-3-R2 (P43R1-N02): applied, Apache masked, nothing found
    /// wrong; whether the CGI pages and the commands work is not shown (the
    /// web has not started since the sockets did; it starts on the first
    /// request).
    ProtectedUnconfirmed,
    /// Applied, but a way to start Apache remains (a mask missing or not
    /// Nagiwrap's, an Apache unit running, an instance of its template).
    ApachePath,
    /// Applied coexistence: only the Nagiwrap placeholder was expected, but
    /// the original arrangement was restored or Apache's Nagios route is
    /// otherwise no longer confirmed disabled. Apache is NOT stopped.
    LegacyRouteExposed,
    /// Applied (or a transaction recorded), but the protection cannot be
    /// confirmed.
    Unknown,
    /// Rolled back: Apache's publication path from before is back.
    Unprotected,
    /// Nothing introduced (no ledger, or removed).
    NotInstalled,
}

impl CurrentKind {
    pub fn code(&self) -> &'static str {
        match self {
            CurrentKind::Protected => "protected",
            CurrentKind::CgiUpdate => "protected_cgi_update_needed",
            CurrentKind::AuthUnavailable => "protected_sign_in_unavailable",
            CurrentKind::ConnectionLost => "protected_connection_lost",
            CurrentKind::ProtectedUnconfirmed => "protected_usage_unconfirmed",
            CurrentKind::ApachePath => "apache_start_path_remains",
            CurrentKind::LegacyRouteExposed => "apache_legacy_route_exposed",
            CurrentKind::Unknown => "unknown",
            CurrentKind::Unprotected => "protection_removed",
            CurrentKind::NotInstalled => "not_installed",
        }
    }
    pub fn label(&self, l: Lang) -> &'static str {
        let (ja, en) = match self {
            CurrentKind::Protected => ("保護中・正常", "protected, working"),
            CurrentKind::CgiUpdate => (
                "保護中・CGI更新が必要",
                "protected, the CGI pages need an update",
            ),
            CurrentKind::AuthUnavailable => {
                ("保護中・認証利用不可", "protected, sign-in unavailable")
            }
            CurrentKind::ConnectionLost => (
                "保護中・CGI または外部コマンド利用不可",
                "protected, the CGI pages or the commands are unavailable",
            ),
            CurrentKind::ProtectedUnconfirmed => {
                ("保護中・利用状態未確認", "protected, usage not confirmed")
            }
            CurrentKind::ApachePath => (
                "保護異常・Apache起動経路が残存",
                "protection fault: a way to start Apache remains",
            ),
            CurrentKind::LegacyRouteExposed => (
                "保護異常・旧Nagios Apache公開経路が露出",
                "protection fault: the old Apache Nagios route is exposed",
            ),
            CurrentKind::Unknown => ("保護状態を確認不能", "protection cannot be confirmed"),
            CurrentKind::Unprotected => ("保護解除済み", "protection removed"),
            CurrentKind::NotInstalled => ("未導入", "not introduced"),
        };
        match l {
            Lang::Ja => ja,
            Lang::En => en,
        }
    }
}

/// The current state with its reasons (Japanese, English) and the next
/// command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub kind: CurrentKind,
    pub reasons: Vec<(String, String)>,
    pub next: (String, String),
    /// Phase 4-3-R2 (P43R1-N02): each part of the protection and the
    /// publication apart (name, state), judged now; empty when nothing is
    /// introduced
    pub facets: Vec<(&'static str, &'static str)>,
}

impl LedgerView {
    /// The start-table decision for `op` in the derived state. While
    /// another process holds the lock, or the lock cannot be confirmed
    /// or is invalid, `begin` would refuse at the lock: shown as such.
    pub fn decision(&self, op: ledger::Op) -> ledger::StartDecision {
        if matches!(
            self.lock,
            ledger::LockState::Held | ledger::LockState::Unknown | ledger::LockState::Invalid
        ) {
            return ledger::StartDecision::Refuse;
        }
        ledger::start_decision_refresh(
            self.state,
            op,
            self.ledger.as_ref().map(|l| (l.op, l.phase)),
            self.ledger.as_ref().is_some_and(ledger::is_refresh),
        )
    }
}

/// The single derivation shared by plan, status and guide (read-only:
/// creates nothing, changes nothing).
pub fn ledger_view(host: &dyn Host, _f: &facts::Facts) -> LedgerView {
    let (ledger, ledger_error, lock) = load_ledger_ro(host);
    let (reconcile, reasons) = match &ledger {
        Some(l) => {
            let c = install::reconcile(host, l);
            (c.status, c.reasons)
        }
        None => (ledger::ReconcileStatus::Unknown, Vec::new()),
    };
    let unrecorded = if ledger.is_none() && ledger_error.is_none() {
        install::presence(host)
    } else {
        ledger::AssetPresence::Absent
    };
    // Phase 4-2-R5 (R4-NB03): without a ledger, name what exists under
    // Nagiwrap's names (status lists the reasons)
    let reasons = if unrecorded == ledger::AssetPresence::Present {
        install::presence_items(host)
            .into_iter()
            .map(|p| {
                format!(
                    "{p}: exists without a ledger (Nagiwrap's or not is not known; left in place)"
                )
            })
            .collect()
    } else {
        reasons
    };
    // Phase 4-2-EL7: what an RPM update can change under an EL7
    // introduction (reported only; nothing is changed automatically)
    let mut reasons = reasons;
    if let Some(l) = &ledger {
        reasons.extend(el7::update_reasons(host, l));
    }
    let state = ledger::derive_state(&ledger::StateInputs {
        ledger: ledger.as_ref(),
        ledger_unreadable: ledger_error.is_some() && ledger.is_none(),
        lock,
        reconcile,
        unrecorded,
    });
    let current = current_state(host, ledger.as_ref(), state);
    LedgerView {
        current,
        ledger,
        ledger_error,
        lock,
        reconcile,
        unrecorded,
        state,
        reasons,
        // fixtures are not the real system: their reads are not limited
        privileged: !host.is_real_system() || rustix::process::geteuid().is_root(),
    }
}

/// Phase 1 coexistence current state. Read-only: the recorded placeholder
/// and backup, Apache unit state, Nagiwrap units/auth/CGI facets and the
/// helper connections. It never stops or reloads Apache.
fn current_state_coexist(
    host: &dyn Host,
    l: &ledger::Ledger,
    state: ledger::InstallState,
) -> Current {
    let m = |ja: &str, en: &str| (ja.to_string(), en.to_string());
    let mut reasons: Vec<(String, String)> = Vec::new();
    let unknown = |ja: &str, en: &str| (ja.to_string(), en.to_string());
    let rec = match &l.coexist {
        Some(c) => c,
        None => {
            return Current {
                kind: CurrentKind::Unknown,
                reasons: vec![unknown(
                    "共存記録がありません",
                    "the coexistence record is missing",
                )],
                next: m(
                    "nagiwrap status の理由を確認してください",
                    "see the reasons in nagiwrap status",
                ),
                facets: vec![("mode", "coexist")],
            }
        }
    };
    let mut legacy = match install::observe(host, deploy::NAGIOS_APACHE_CONF) {
        ledger::Observed::Present(s)
            if matches!(
                install::snap_matches(&rec.placeholder, &ledger::Observed::Present(s.clone())),
                Some(true)
            ) =>
        {
            "disabled"
        }
        ledger::Observed::Present(s)
            if matches!(
                install::snap_matches(&rec.original, &ledger::Observed::Present(s.clone())),
                Some(true)
            ) =>
        {
            "exposed"
        }
        ledger::Observed::Unknown => "unconfirmed",
        _ => "exposed",
    };
    let legacy_initial = legacy;
    // The backup of the original stock configuration must still be the
    // recorded one; without it rollback cannot restore.
    let backup_bad = !matches!(
        install::observe(host, deploy::APACHE_CONF_BACKUP),
        ledger::Observed::Present(s)
            if matches!(
                install::snap_matches(&rec.backup, &ledger::Observed::Present(s.clone())),
                Some(true)
            )
    );
    if backup_bad {
        reasons.push(unknown(
            "Apache の元設定バックアップが記録と一致しません（rollback で復元できません。変更はしません）",
            "the backup of the original Apache Nagios configuration is not as recorded (rollback cannot restore it; nothing is changed)",
        ));
    }
    if legacy == "disabled" {
        // The exact recorded placeholder is on disk: keep checking the rest
        // of Apache's configuration (another Nagios route, unsupported
        // directives, extra Listen ports), the signed package state and a
        // possible `.rpmnew` left by a package update.
        let ph_sha = rec.placeholder.sha256.as_deref().unwrap_or("");
        let orig_sha = rec.original.sha256.as_deref().unwrap_or("");
        let cf = crate::apachecfg::inspect_applied(
            host,
            crate::apachecfg::AppliedExpectation {
                placeholder_sha256: ph_sha,
                placeholder_mode: rec.placeholder.mode.unwrap_or(0o644) & 0o7777,
                original_sha256: orig_sha,
                original_mode: rec.original.mode.unwrap_or(0o644) & 0o7777,
            },
        );
        match cf.status {
            crate::apachecfg::CoexistStatus::Ready => {}
            crate::apachecfg::CoexistStatus::Unsupported => {
                let route = cf.reasons.iter().any(|r| {
                    r.contains("nagios_route")
                        || r.contains("nagios_conf_placeholder_missing")
                        || r.contains("htaccess_present")
                        || r.contains("documentroot_overlaps_nagios")
                });
                legacy = if route { "exposed" } else { "unconfirmed" };
                reasons.push(unknown(
                    &format!(
                        "Apache 共存構成の再確認に失敗しました: {}",
                        cf.reasons.join("; ")
                    ),
                    "the Apache coexistence configuration no longer passes its checks",
                ));
            }
            crate::apachecfg::CoexistStatus::Unknown => {
                legacy = "unconfirmed";
                reasons.push(unknown(
                    &format!(
                        "Apache 共存構成の状態を確認できません: {}",
                        cf.reasons.join("; ")
                    ),
                    "the Apache coexistence configuration cannot be confirmed",
                ));
            }
        }
        for n in &cf.notices {
            let (ja, en): (String, String) = match n.as_str() {
                "nagios_conf_rpmnew_present" => (
                    "Apache の nagios.conf.rpmnew があります（RPM 更新による新しい標準設定。Nagiwrap は変更しません。rollback では検証できる新しい標準設定のみ使います）".into(),
                    "a newer stock /etc/httpd/conf.d/nagios.conf.rpmnew exists (left untouched; rollback uses it only after verifying the signed package)".into(),
                ),
                "nagios_package_updated_newer_stock" => (
                    "nagios パッケージの署名済み nagios.conf が導入時と異なります（プレースホルダは維持されています）".into(),
                    "the signed nagios package now describes a newer stock nagios.conf than recorded (the placeholder is still in place)".into(),
                ),
                "nagios_conf_rpmnew_unconfirmed" => (
                    "Apache の nagios.conf.rpmnew の状態を確認できません".into(),
                    "the state of /etc/httpd/conf.d/nagios.conf.rpmnew cannot be confirmed".into(),
                ),
                _ => (format!("共存モードの注意: {n}"), "coexistence notice".into()),
            };
            reasons.push((ja, en));
        }
    }
    // A fresh/transition apply that was interrupted or failed before both
    // the reload and the old-route denial were verified cannot claim that
    // Apache stopped serving the old route (the running master may still
    // hold the pre-reload configuration in memory).
    if l.phase != ledger::Phase::Applied
        && legacy == "disabled"
        && l.op == ledger::Op::Apply
        && !ledger::is_refresh(l)
    {
        let done = |id: &str| {
            l.steps
                .iter()
                .any(|s| s.id == id && s.state == ledger::StepState::Done)
        };
        if !(done("apache-reload") && done("apache-legacy-disabled")) {
            legacy = "exposed";
            reasons.push(unknown(
                "Apache の旧 Nagios 経路が無効になったことを確認する前に処理が中断または失敗しました（Apache は停止しません。明示的な rollback で回復してください）",
                "the operation was interrupted or failed before the old Apache Nagios route was confirmed disabled (Apache is not stopped; recover with an explicit rollback)",
            ));
        }
    }
    let (mut apache_state, mut web_listens, mut stopped) = ("unconfirmed", None, Vec::new());
    match install::units(host) {
        Some(us) => {
            apache_state = us
                .iter()
                .find(|u| u.id == "httpd.service")
                .map(|u| {
                    if u.active_state == "active" {
                        "running"
                    } else if u.active_state == "inactive" || u.active_state == "failed" {
                        "stopped"
                    } else {
                        "unconfirmed"
                    }
                })
                .unwrap_or("unconfirmed");
            web_listens = us
                .iter()
                .find(|u| u.id == "nagiwrap-web.socket")
                .map(|u| u.active_state == "active");
            for n in [
                "nagiwrap-auth.service",
                "nagiwrap-web.socket",
                "nagiwrap-view.socket",
                "nagiwrap-cmd.socket",
            ] {
                if let Some(u) = us.iter().find(|u| u.id == n) {
                    if u.active_state == "inactive" || u.active_state == "failed" {
                        stopped.push(n);
                    }
                }
            }
        }
        None => reasons.push(unknown(
            "systemd unit の状態を確認できません",
            "the systemd unit states cannot be confirmed",
        )),
    }
    if legacy_initial == "exposed" {
        reasons.push(unknown(
            "Apache の Nagios 設定が Nagiwrap のプレースホルダではなく、旧公開経路が露出している可能性があります（Apache は自動停止しません）",
            "the Apache Nagios configuration is not Nagiwrap's placeholder and the old route may be exposed (Nagiwrap does not stop Apache automatically)",
        ));
    } else if legacy_initial == "unconfirmed" {
        reasons.push(unknown(
            "Apache の Nagios 設定の状態を確認できません",
            "the state of the Apache Nagios configuration cannot be confirmed",
        ));
    }
    if apache_state != "running" {
        reasons.push((
            format!(
                "Apache (httpd.service) は {apache_state} です（Nagiwrap は停止・起動しません）"
            ),
            format!(
                "Apache (httpd.service) is {apache_state} (Nagiwrap does not stop or start it)"
            ),
        ));
    }
    let apache_blocked_dedicated = false;
    let _ = apache_blocked_dedicated;
    let spec = Some(rec.spec);
    if let Some(spec) = spec {
        reasons.push((
            format!(
                "Nagiwrap 待受ポート: HTTPS {}{}",
                spec.https_port,
                spec.http_port
                    .map(|p| format!(" / HTTP リダイレクト {p}"))
                    .unwrap_or_default()
            ),
            format!(
                "configured Nagiwrap ports: HTTPS {}{}",
                spec.https_port,
                spec.http_port
                    .map(|p| format!(" / HTTP redirect {p}"))
                    .unwrap_or_default()
            ),
        ));
    }
    let mut auth_bad = false;
    let mut cgi_bad = false;
    if crate::el7::conf_dir_to_harden(host).is_some() {
        auth_bad = true;
        reasons.push(unknown(
            "/etc/nagios is group-writable; sign-in and command authorization fail closed until `nagiwrap apply`",
            "/etc/nagios is group-writable; sign-in and command authorization fail closed until `nagiwrap apply`",
        ));
    }
    if !crate::el7::cgi_cfg_issue(host).is_ok() {
        let (ja, _) = crate::el7::cgi_cfg_issue_words(crate::el7::cgi_cfg_issue(host));
        cgi_bad = true;
        auth_bad = true;
        reasons.push((
            format!("/etc/nagios/cgi.cfg が信頼できない状態です: {ja}"),
            "/etc/nagios/cgi.cfg is not trusted".into(),
        ));
    }
    let el7_store = l
        .managed
        .iter()
        .any(|a| a.target == deploy::EL7_STORE && a.state == ledger::AssetState::Managed);
    if el7_store {
        match crate::el7::store_currency(host) {
            Ok(crate::el7::Currency::Current) => {}
            _ => {
                cgi_bad = true;
                reasons.push(unknown(
                    "検証済み CGI 写しが現在の nagios パッケージと一致しません（`nagiwrap apply` で更新）",
                    "the verified CGI copies do not match the installed nagios package (run `nagiwrap apply`)",
                ));
            }
        }
    } else if let Some((ja, _)) = crate::el7::rpm_cgi_words(&crate::el7::rpm_cgi_writable(host)) {
        cgi_bad = true;
        reasons.push((
            ja,
            "RPM CGI permissions are not trusted; run `nagiwrap apply`".into(),
        ));
    }
    let usage = install::usage(host);
    if usage.cgi == install::Usable::No || usage.commands == install::Usable::No {
        reasons.push(unknown(
            "web は動作していますが CGI view または cmd helper との接続がありません",
            "the web runs but holds no connection to the CGI view or command helper",
        ));
    }
    for n in &stopped {
        reasons.push((format!("{n} が停止しています"), format!("{n} is stopped")));
    }
    if !matches!(
        state,
        ledger::InstallState::Applied | ledger::InstallState::DriftDetected
    ) {
        reasons.push((
            format!("台帳の状態は {} です", state.code()),
            format!("the ledger state is {}", state.code()),
        ));
    }
    let (kind, next) = if legacy == "exposed" {
        (
            CurrentKind::LegacyRouteExposed,
            m(
                "root で nagiwrap status を確認し、必要なら rollback または apply（同一モード・同一ポート）を実行してください。Apache は自動停止しません",
                "check `nagiwrap status` as root; if needed run rollback or apply (same mode and ports). Nagiwrap does not stop Apache automatically",
            ),
        )
    } else if legacy == "unconfirmed" || matches!(state, ledger::InstallState::Unknown) {
        (
            CurrentKind::Unknown,
            m(
                "root で nagiwrap status を確認してください",
                "run `nagiwrap status` as root",
            ),
        )
    } else if cgi_bad {
        (
            CurrentKind::CgiUpdate,
            m(
                "root で nagiwrap apply を実行してください（Apache は停止しません）",
                "run `nagiwrap apply` as root (Apache is not stopped)",
            ),
        )
    } else if auth_bad {
        (
            CurrentKind::AuthUnavailable,
            m(
                "root で nagiwrap apply を実行してください（Apache は停止しません）",
                "run `nagiwrap apply` as root (Apache is not stopped)",
            ),
        )
    } else if usage.cgi == install::Usable::No || usage.commands == install::Usable::No {
        (
            CurrentKind::ConnectionLost,
            m(
                "root で nagiwrap apply を実行してください（Nagiwrap の unit を起動し直します。Apache は停止しません）",
                "run `nagiwrap apply` as root (restarts Nagiwrap units; Apache is not stopped)",
            ),
        )
    } else if stopped.contains(&"nagiwrap-auth.service") {
        (
            CurrentKind::AuthUnavailable,
            m(
                "root で systemctl start nagiwrap-auth.service を実行してください",
                "run `systemctl start nagiwrap-auth.service` as root",
            ),
        )
    } else if backup_bad
        || !stopped.is_empty()
        || usage.cgi == install::Usable::Unconfirmed
        || usage.commands == install::Usable::Unconfirmed
    {
        (
            CurrentKind::ProtectedUnconfirmed,
            m(
                "root で nagiwrap status を確認してください",
                "check `nagiwrap status` as root",
            ),
        )
    } else {
        (CurrentKind::Protected, m("操作は不要です", "nothing to do"))
    };
    let usable = |b: bool| if b { "available" } else { "unavailable" };
    let audience = if web_listens == Some(true) {
        "listening"
    } else if web_listens == Some(false) {
        "stopped"
    } else {
        "unconfirmed"
    };
    let next = if matches!(
        state,
        ledger::InstallState::Failed | ledger::InstallState::Interrupted
    ) && !ledger::is_refresh(l)
    {
        m(
            "root で nagiwrap status を確認し、明示的な rollback で元の状態へ戻してください（新しい apply は開始できません）",
            "check `nagiwrap status` as root and recover with an explicit rollback (a new apply cannot start in this state)",
        )
    } else {
        next
    };
    Current {
        kind,
        reasons,
        next,
        facets: vec![
            ("mode", "coexist"),
            ("apache", "coexist"),
            ("legacy_nagios", legacy),
            ("server_apache", apache_state),
            ("publication", audience),
            (
                "sign_in",
                usable(!auth_bad && !stopped.contains(&"nagiwrap-auth.service")),
            ),
            (
                "cgi",
                if cgi_bad {
                    "unavailable"
                } else {
                    usage.cgi.code()
                },
            ),
            (
                "commands",
                if auth_bad {
                    "unavailable"
                } else {
                    usage.commands.code()
                },
            ),
        ],
    }
}

/// Phase 4-3-R1 (P43-A04 / A06): the protection judged now. Read-only:
/// unit states (`systemctl show`), the mask links and their evidence, the
/// instances of Apache's template, the configuration directory's mode and,
/// on EL7, the verified copies against the package installed now (its
/// signature and digests). No network, nothing changed.
pub fn current_state(
    host: &dyn Host,
    ledger: Option<&ledger::Ledger>,
    state: ledger::InstallState,
) -> Current {
    use ledger::InstallState as S;
    let m = |ja: String, en: String| (ja, en);
    let nothing = m("操作は不要です".into(), "nothing to do".into());
    let simple = |kind: CurrentKind, next: (String, String)| Current {
        kind,
        reasons: Vec::new(),
        next,
        facets: Vec::new(),
    };
    match state {
        S::NotInstalled | S::Removed => {
            return simple(
                CurrentKind::NotInstalled,
                m(
                    "導入する場合は nagiwrap plan で確認し、root で nagiwrap apply".into(),
                    "to introduce, check with nagiwrap plan, then run nagiwrap apply as root".into(),
                ),
            )
        }
        S::RolledBack => {
            return simple(
                CurrentKind::Unprotected,
                m(
                    "Apache の公開経路に戻っています。再導入は nagiwrap apply、削除は nagiwrap uninstall".into(),
                    "Apache's publication path is back; re-introduce with nagiwrap apply, remove with nagiwrap uninstall".into(),
                ),
            )
        }
        _ => {}
    }
    let Some(l) = ledger.filter(|l| l.op == ledger::Op::Apply) else {
        return simple(
            CurrentKind::Unknown,
            m(
                "nagiwrap status の理由を確認してください".into(),
                "see the reasons in nagiwrap status".into(),
            ),
        );
    };
    if l.mode == deploy::Mode::Coexist {
        return current_state_coexist(host, l, state);
    }
    let mut apache: Vec<(String, String)> = Vec::new();
    let mut unknown: Vec<(String, String)> = Vec::new();
    let mut cgi: Vec<(String, String)> = Vec::new();
    let mut auth: Vec<(String, String)> = Vec::new();
    let mut notes: Vec<(String, String)> = Vec::new();
    let mut apache_running = false;
    let mut instances = false;
    // Nagiwrap's own units an administrator (or a dependency) stopped: they
    // stay stopped until started again (Phase 4-3-R1, CentOS 7 run 5: with
    // the web socket stopped and started again, the authentication service
    // stayed stopped and the sign-in answered 503 while the record said
    // drift and the state said protected)
    let mut stopped: Vec<&'static str> = Vec::new();
    let mut web_listens = None;
    match install::units(host) {
        None => unknown.push(m(
            "systemd unit の状態を確認できません".into(),
            "the systemd unit states cannot be confirmed".into(),
        )),
        Some(us) => {
            web_listens = us
                .iter()
                .find(|u| u.id == "nagiwrap-web.socket")
                .map(|u| u.active_state == "active");
            for n in [
                "nagiwrap-auth.service",
                "nagiwrap-web.socket",
                "nagiwrap-view.socket",
                "nagiwrap-cmd.socket",
            ] {
                if let Some(u) = us.iter().find(|u| u.id == n) {
                    if u.active_state == "inactive" || u.active_state == "failed" {
                        stopped.push(n);
                    }
                }
            }
            for n in deploy::MASKED_UNITS {
                if let Some(u) = us.iter().find(|u| u.id == n) {
                    if u.active_state == "active" || u.active_state == "activating" {
                        apache_running = true;
                        apache.push(m(
                            format!("{n} が動作しています（{}）", u.active_state),
                            format!("{n} is running ({})", u.active_state),
                        ));
                    } else if u.load_state != "masked" && u.load_state != "not-found" {
                        let enabled = u.unit_file_state == "enabled";
                        apache.push(m(
                            format!(
                                "{n} は mask されていません（{}、{}）{}",
                                u.active_state,
                                u.unit_file_state,
                                if enabled {
                                    "。enabled のため、次の再起動で Apache が公開されます。停止中でも保護されているとは限りません"
                                } else {
                                    "。停止中でも、起動すれば Apache が公開されます"
                                }
                            ),
                            format!(
                                "{n} is not masked ({}, {}){}",
                                u.active_state,
                                u.unit_file_state,
                                if enabled {
                                    "; it is enabled, so the next boot publishes Apache. Inactive does not mean protected"
                                } else {
                                    "; inactive, but starting it publishes Apache"
                                }
                            ),
                        ));
                    }
                }
            }
        }
    }
    for link in deploy::links().into_iter().filter(deploy::is_mask) {
        let (got, id) = install::observe_link(host, &link.path);
        let ours = matches!(
            ledger::link_evidence(l, &link.path),
            ledger::LinkEvidence::Proven(ledger::Proof::Link { dev, ino, ctime_ns })
                if id == Some((dev, ino, ctime_ns))
        );
        match got {
            ledger::Observed::Unknown => unknown.push(m(
                format!("{} を確認できません", link.path),
                format!("{} cannot be confirmed", link.path),
            )),
            ledger::Observed::Absent => apache.push(m(
                format!(
                    "{} がありません（mask されていません）{}",
                    link.path,
                    if ledger::has_link_step(l, &link.path) {
                        "。導入後に第三者が unmask しました"
                    } else {
                        "。この mask を作る前の版で導入されています"
                    }
                ),
                format!(
                    "{} is missing (not masked){}",
                    link.path,
                    if ledger::has_link_step(l, &link.path) {
                        "; it was unmasked after the introduction"
                    } else {
                        "; introduced by a version that did not make this mask"
                    }
                ),
            )),
            ledger::Observed::Present(s) if !ours => {
                if s.link_target.as_deref() != Some("/dev/null") {
                    apache.push(m(
                        format!(
                            "{} は mask ではありません（Nagiwrap の物ではありません）",
                            link.path
                        ),
                        format!("{} is not a mask (not Nagiwrap's)", link.path),
                    ));
                } else {
                    // a mask, but not Nagiwrap's: it masks all the same
                    notes.push(m(
                        format!("{} は Nagiwrap が作った mask ではありません（管理者の物は変更しません）", link.path),
                        format!("{} is a mask Nagiwrap did not make (an administrator's is not changed)", link.path),
                    ));
                }
            }
            ledger::Observed::Present(_) => {}
        }
    }
    match install::apache_instances(host) {
        Ok(v) if v.is_empty() => {}
        Ok(v) => {
            instances = true;
            apache.push(m(
                format!(
                    "Apache のテンプレート unit の instance があります（{}）",
                    v.join(", ")
                ),
                format!(
                    "an instance of Apache's template unit exists ({})",
                    v.join(", ")
                ),
            ));
        }
        Err(e) => unknown.push(m(e.clone(), e)),
    }
    // everything unconfirmed so far is about Apache (the unit states, the
    // masks, the instances); what follows is about Nagiwrap itself
    let apache_unconfirmed = !unknown.is_empty();
    let conf_dir_group = el7::conf_dir_to_harden(host).is_some();
    if conf_dir_group {
        auth.push(m(
            format!("{} がグループ書込み可能です（RPM 更新で戻ることがあります）。この間 Nagiwrap のサインインはログインを拒否し、CGI の閲覧と外部コマンドの認可も拒否されます（Nagios の監視は継続し、Apache は mask したままです）", deploy::NAGIOS_CONF_DIR),
            format!("{} is group-writable (an RPM update can set it); Nagiwrap's sign-in refuses logins and CGI viewing and external command authorization are refused meanwhile (Nagios monitoring continues and Apache stays masked)", deploy::NAGIOS_CONF_DIR),
        ));
    }
    // Phase 4-6-R1 (P46-B01): the runtime trust rule of cgi.cfg. A file
    // issue (group write, ACL, owner, links, ...) stops CGI viewing and
    // external command authorization until apply repairs it; a parent
    // issue is the existing sign-in reason when the directory is the one
    // apply hardens, otherwise it is named here too.
    let cgi_cfg_issue = el7::cgi_cfg_issue(host);
    let mut commands_refused_by_config = false;
    if !cgi_cfg_issue.is_ok() {
        let (ja, en) = el7::cgi_cfg_issue_words(cgi_cfg_issue);
        if cgi_cfg_issue.is_parent() {
            commands_refused_by_config = true;
            if !(conf_dir_group && cgi_cfg_issue == el7::CgiCfgIssue::ParentGroupWritable) {
                auth.push(m(
                    format!("{} の親ディレクトリが信頼できません（{ja}）。この間 Nagiwrap の認証・認可は拒否されます", el7::CGI_CFG),
                    format!("the directory holding {} is not trusted ({en}); Nagiwrap's sign-in and authorization are refused meanwhile", el7::CGI_CFG),
                ));
            }
        } else {
            cgi.push(m(
                format!(
                    "{} が信頼できない状態です（{ja}）。この間、CGI の閲覧と外部コマンドの認可は拒否されます（Nagios の監視は継続し、Apache は mask したままです）。root で nagiwrap apply を実行してください（root:root・リンク 1 つ・ACL なしのグループ書込みは apply が外して復旧します。それ以外は apply は変更せず拒否します）",
                    el7::CGI_CFG
                ),
                format!(
                    "{} is not trusted ({en}); CGI pages and external commands are refused meanwhile (Nagios monitoring continues and Apache stays masked). Run nagiwrap apply as root (it removes the group write of a root:root single-link file without an ACL and recovers; other states are refused without a change)",
                    el7::CGI_CFG
                ),
            ));
            commands_refused_by_config = true;
        }
    }
    let el7_store = l
        .managed
        .iter()
        .any(|a| a.target == deploy::EL7_STORE && a.state == ledger::AssetState::Managed);
    if el7_store {
        match el7::store_currency(host) {
            Ok(el7::Currency::Current) => {}
            Ok(el7::Currency::Stale { held, now }) => cgi.push(m(
                format!("検証済み CGI コピーは {held} の物で、現在の nagios パッケージは {now} です（RPM 更新）。CGI ページはエラー（502）で拒否されます"),
                format!("the verified CGI copies are {held}'s and the nagios package installed now is {now} (an RPM update); the CGI pages are refused with an error (502)"),
            )),
            Ok(el7::Currency::Empty) => unknown.push(m(
                "検証済みコピーの記録がありません".into(),
                "there is no record of the verified copies".into(),
            )),
            Err(e) => unknown.push(m(
                format!("現在の nagios パッケージを検証できません: {e}"),
                format!("the nagios package installed now cannot be verified: {e}"),
            )),
        }
    }
    // EL8 to EL10: the RPM CGIs, run in place, must not be writable by others
    let mut rpm_cgi = false;
    if !el7_store {
        let r = el7::rpm_cgi_writable(host);
        if let Some(w) = el7::rpm_cgi_words(&r) {
            if r.is_ok() {
                rpm_cgi = true;
                cgi.push(w);
            } else {
                unknown.push(w);
            }
        }
    }
    let incomplete = !matches!(state, S::Applied | S::DriftDetected);
    if incomplete {
        unknown.push(m(
            format!("台帳の状態は {} です", state.code()),
            format!("the ledger state is {}", state.code()),
        ));
    }
    let start_stopped = (!stopped.is_empty()).then(|| {
        let list = stopped.join(" ");
        m(
            format!(
                "root で systemctl start {list} を実行してください（Apache は mask したままです）"
            ),
            format!("run systemctl start {list} as root (Apache stays masked)"),
        )
    });
    for n in &stopped {
        let r = if *n == "nagiwrap-auth.service" {
            m(
                format!("{n} が停止しています。この間 Nagiwrap のサインインはログインを受け付けません（503）"),
                format!("{n} is stopped; Nagiwrap's sign-in answers 503 meanwhile"),
            )
        } else {
            m(
                format!("{n} が停止しています。この間 Nagiwrap の頁や外部コマンドは使えません"),
                format!("{n} is stopped; Nagiwrap's pages or external commands are unavailable meanwhile"),
            )
        };
        if *n == "nagiwrap-auth.service" {
            auth.push(r);
        } else {
            unknown.push(r);
        }
    }
    // Phase 4-3-R2 (P43R1-N02): the parts apart, and the web's connections
    let usage = install::usage(host);
    // the Apache facet from the Apache checks alone (masks, instances,
    // units): a stopped Nagiwrap unit or an EL7 store that cannot be
    // confirmed leaves it blocked (Phase 4-3-R2, Rocky Linux 9 run)
    let apache_blocked = apache.is_empty() && !apache_unconfirmed;
    let lost_now = usage.cgi == install::Usable::No || usage.commands == install::Usable::No;
    if state == S::DriftDetected
        && apache.is_empty()
        && unknown.is_empty()
        && cgi.is_empty()
        && auth.is_empty()
    {
        // the record and the host differ in a way none of the above names:
        // not reported as protected with nothing to do (a stopped command
        // helper, which the record holds active, is the lost connection
        // below: the drift is then a note)
        let r = m(
            "台帳と現在の状態が一致しません（drift）。差異は nagiwrap status に示されます".into(),
            "the ledger and the host differ (drift); nagiwrap status shows how".into(),
        );
        if lost_now {
            notes.push(r);
        } else {
            unknown.push(r);
        }
    }
    let apache_unknown = apache.is_empty();
    let auth_ok = auth.is_empty();
    let cgi_refused = !cgi.is_empty() || commands_refused_by_config;
    let mut lost: Vec<(String, String)> = Vec::new();
    let apply_fix = m(
        "root で nagiwrap apply を実行してください（Apache は mask したまま、公開しません。Nagios は再起動しません）".into(),
        "run nagiwrap apply as root (Apache stays masked and is not published; Nagios is not restarted)".into(),
    );
    // Phase 4-4-B (P44A-N03, the real-OS check): an interrupted or failed
    // operation other than a refresh refuses apply; the next step is the
    // administrator's recovery decision, not apply
    let decision = incomplete
        && !l
            .steps
            .first()
            .is_some_and(|s| s.id == ledger::REFRESH_STEP);
    let (kind, next) = if !apache.is_empty() {
        let next = if decision {
            m(
                "中断・失敗した操作があり、apply は開始できません。その間 Apache を止めるには systemctl stop httpd を実行します。導入前の公開経路に戻すには root で nagiwrap rollback、取り除くには nagiwrap uninstall を明示的に実行してください（確認できない資産があれば、何も変えずに拒否し、手順を示します）".into(),
                "a failed or interrupted operation exists and apply cannot start: to stop Apache meanwhile, run systemctl stop httpd; to restore the publication path from before the introduction, run nagiwrap rollback as root, or nagiwrap uninstall to remove, explicitly (an asset that cannot be confirmed makes them refuse without a change, with the steps to follow)".into(),
            )
        } else if apache_running {
            m(
                "Apache を停止し（systemctl stop httpd）、root で nagiwrap apply を実行してください（mask を作り直します）".into(),
                "stop Apache (systemctl stop httpd), then run nagiwrap apply as root (it masks the units again)".into(),
            )
        } else if instances {
            m(
                "Apache の instance を管理者が停止・削除してから、root で nagiwrap apply を実行してください".into(),
                "stop and remove the instance of Apache as the administrator, then run nagiwrap apply as root".into(),
            )
        } else {
            apply_fix.clone()
        };
        (CurrentKind::ApachePath, next)
    } else if !unknown.is_empty() {
        (
            CurrentKind::Unknown,
            if let Some(n) = start_stopped.clone().filter(|_| !incomplete) {
                n
            } else if incomplete
                && l.steps
                    .first()
                    .is_some_and(|s| s.id == ledger::REFRESH_STEP)
            {
                apply_fix.clone()
            } else {
                m(
                    "下の理由を確認してください（root で nagiwrap status）".into(),
                    "check the reasons below (nagiwrap status as root)".into(),
                )
            },
        )
    } else if !cgi.is_empty() {
        // Phase 4-3-R2 (P43R1-B02): apply removes the group write of RPM
        // CGIs as the signed package lists them (EL8 to EL10) too
        let _ = rpm_cgi;
        (CurrentKind::CgiUpdate, apply_fix.clone())
    } else if !auth.is_empty() {
        (
            CurrentKind::AuthUnavailable,
            match &start_stopped {
                // the group write of /etc/nagios is apply's to repair
                Some(n) if el7::conf_dir_to_harden(host).is_none() => n.clone(),
                _ => apply_fix.clone(),
            },
        )
    } else if usage.cgi == install::Usable::No || usage.commands == install::Usable::No {
        lost.push(m(
            format!(
                "web は動作していますが、{} への接続がありません（起動後に失われました）。この間 {} は 503 になります",
                if usage.cgi == install::Usable::No { "CGI の view" } else { "外部コマンドの helper" },
                if usage.cgi == install::Usable::No { "CGI ページ" } else { "外部コマンド" }
            ),
            format!(
                "the web runs but holds no connection to the {} (lost since it started); {} answer 503 meanwhile",
                if usage.cgi == install::Usable::No { "CGI view" } else { "command helper" },
                if usage.cgi == install::Usable::No { "the CGI pages" } else { "the commands" }
            ),
        ));
        (
            CurrentKind::ConnectionLost,
            m(
                "root で nagiwrap apply を実行してください（Nagiwrap の unit と web を起動し直して確認します。Apache は mask したままです）".into(),
                "run nagiwrap apply as root (it starts the Nagiwrap units and the web again and verifies them; Apache stays masked)".into(),
            ),
        )
    } else if usage.web_running
        && (usage.cgi == install::Usable::Unconfirmed
            || usage.commands == install::Usable::Unconfirmed)
    {
        // Phase 4-4-B (P44A-N01 / N02): the web runs, but whether the
        // helpers hold its connections cannot be read (a user other than
        // root cannot read their descriptors; or /proc refused): not
        // "available", and not "the web has not started"
        lost.push(m(
            "web は動作していますが、CGI の view と外部コマンドの helper が接続を保持しているかを読めませんでした（root 以外では読めません）。CGI ページと外部コマンドの利用状態は未確認です".into(),
            "the web runs, but whether the CGI view and the command helper hold its connections could not be read (only root can read them); whether the CGI pages and the commands work is not confirmed".into(),
        ));
        (
            CurrentKind::ProtectedUnconfirmed,
            m(
                "root で nagiwrap status を実行してください（root でも未確認なら、表示された理由を確認してから root で nagiwrap apply を実行します）".into(),
                "run nagiwrap status as root (if it stays unconfirmed as root, check the reasons shown, then run nagiwrap apply as root)".into(),
            ),
        )
    } else if usage.cgi == install::Usable::Unconfirmed
        || usage.commands == install::Usable::Unconfirmed
    {
        lost.push(m(
            "web はまだ起動していません（最初の要求で起動し、そのとき view と helper に接続します）。CGI ページと外部コマンドの利用状態は未確認です".into(),
            "the web has not started yet (it starts on the first request and connects to the view and the helper then); whether the CGI pages and the commands work is not confirmed".into(),
        ));
        (
            CurrentKind::ProtectedUnconfirmed,
            m(
                "操作は不要です（ブラウザで Nagios の頁を開いたあと nagiwrap status で利用状態を確認できます）".into(),
                "nothing to do (after opening a Nagios page in a browser, nagiwrap status shows the usage)".into(),
            ),
        )
    } else {
        (CurrentKind::Protected, nothing)
    };
    let usable = |b: bool| if b { "available" } else { "unavailable" };
    let facets = vec![
        (
            "apache",
            if apache_blocked {
                "blocked"
            } else if apache_unknown {
                "unconfirmed"
            } else {
                "start_path_remains"
            },
        ),
        (
            "publication",
            match web_listens {
                Some(true) => "listening",
                Some(false) => "stopped",
                None => "unconfirmed",
            },
        ),
        ("sign_in", usable(auth_ok)),
        (
            "cgi",
            if cgi_refused {
                "unavailable"
            } else {
                usage.cgi.code()
            },
        ),
        (
            "commands",
            if commands_refused_by_config {
                "unavailable"
            } else {
                usage.commands.code()
            },
        ),
    ];
    let mut reasons = apache;
    reasons.extend(unknown);
    reasons.extend(cgi);
    reasons.extend(auth);
    reasons.extend(lost);
    reasons.extend(notes);
    Current {
        kind,
        reasons,
        next,
        facets,
    }
}

/// The production [`ledger::Reality`] for the read-only commands: the
/// manifest-based reconciliation of `install` (P42-G02), re-reading the
/// host on every call. Without the write side it never confirms a
/// completion (`verify_completion` of an apply is `Unknown`).
pub struct HostReality<'a> {
    live: install::Live<'a>,
}

impl<'a> HostReality<'a> {
    pub fn new(host: &'a dyn Host) -> Self {
        HostReality {
            live: install::Live { host, sys: None },
        }
    }
}

impl ledger::Reality for HostReality<'_> {
    fn reconcile(&self, l: &ledger::Ledger) -> ledger::ReconcileStatus {
        self.live.reconcile(l)
    }
    fn unrecorded_assets(&self) -> ledger::AssetPresence {
        self.live.unrecorded_assets()
    }
    fn observe_path(&self, path: &str) -> ledger::Observed {
        self.live.observe_path(path)
    }
    fn observe_account(&self, kind: ledger::AssetType, name: &str) -> ledger::AccountObserved {
        self.live.observe_account(kind, name)
    }
    fn verify_completion(&self, candidate: &ledger::Ledger) -> ledger::ReconcileStatus {
        self.live.verify_completion(candidate)
    }
}

/// Every formal unit has its text in this binary for the host's variant.
fn formal_units_present(f: &facts::Facts) -> bool {
    let v = match f.os.version_id().and_then(|v| v.split('.').next()) {
        Some("7") => deploy::Variant::El7,
        Some("8") => deploy::Variant::El8,
        _ => deploy::Variant::El9Plus,
    };
    deploy::unit_names_for(v)
        .iter()
        .all(|n| deploy::unit_text(n, v).is_some())
}

/// Phase 4-2-EL7 (Owner decision; Phase 4-3-R1: every OS): the diagnosis of an apply judges
/// the Nagios configuration as it will be once apply has removed the group
/// write of `/etc/nagios` (`el7::AsIfHardened`), and says so in the plan.
/// `as_if_hardened` false (the recheck right before Apache is touched, and
/// every other host): the host as it is.
fn judged(
    host: &dyn Host,
    as_if_hardened: bool,
    mode: deploy::Mode,
    spec: Option<deploy::CoexistSpec>,
) -> (facts::Facts, plan::Plan) {
    let w = el7::AsIfHardened { inner: host };
    // Phase 4-3-R1 (P43-A03, Owner decision): on every supported OS
    // Phase 4-6: also the group write of cgi.cfg (`el7::conf_file_to_harden`)
    // Phase 4-6-R1 (P46-B01): an ACL is never lifted (apply refuses it)
    let cgi_file_to_harden =
        el7::conf_file_to_harden(host).filter(|_| host.access_acl(el7::CGI_CFG) == Ok(false));
    let harden =
        as_if_hardened && (el7::conf_dir_to_harden(host).is_some() || cgi_file_to_harden.is_some());
    let h: &dyn Host = if harden { &w } else { host };
    let f = facts::collect(h);
    let coexist_reload = if mode == deploy::Mode::Coexist {
        apachecfg::reload_ready(host)
    } else {
        Ok(())
    };
    let inp = plan::PlanInputs {
        view: ledger_view(host, &f),
        formal_units_present: formal_units_present(&f),
        tls_generation: tls_generation(f.collected_at),
        mode,
        coexist: spec,
        coexist_reload,
    };
    let mut p = plan::judge(&f, &inp);
    // Phase 4-3-R1: EL8 to EL10 run the RPM CGIs in place; a group- or
    // world-writable one is refused by the view, so the plan says so before
    // any change. EL7 runs verified copies (the check passes; it is required
    // by apply on every OS, so it is always present)
    if el7::is_el7(host) {
        p.checks.push(plan::Check {
            id: "cgi-files",
            status: plan::CheckStatus::Pass,
            detail_ja: "EL7 は RPM の CGI を署名と digest で確かめた写しから実行します（RPM の CGI の mode は使いません）".into(),
            detail_en: "EL7 runs copies of the RPM CGIs verified by signature and digest (the RPM CGI modes are not used)".into(),
        });
    } else {
        let r = el7::rpm_cgi_writable(host);
        // Phase 4-3-R2 (P43R1-B02, the Owner's limited mode change): to
        // plan, the group write apply removes (only of what the signed
        // header lists with exactly that mode) counts as removed; the
        // recheck after the change judges the host as it is
        let changes = match &r {
            Ok(b) if as_if_hardened && !b.is_empty() => Some(el7::rpm_cgi_changes(host)),
            _ => None,
        };
        p.checks.push(match (changes, el7::rpm_cgi_words(&r)) {
            (Some(Ok(c)), _) if !c.is_empty() => {
                for x in &c {
                    p.planned.push((
                        format!("RPM の {} のグループ書込み権限を外します（{:04o} → {:04o}。署名済みパッケージの記録どおりであることを確認済み。所有者・グループは変更しません。元の値は台帳に記録し、rollback・uninstall で戻します）", x.path, x.from, x.to),
                        format!("remove the group write of the RPM's {} ({:04o} -> {:04o}; confirmed as the signed package lists it; owner and group unchanged; the mode before is recorded and put back by rollback and uninstall)", x.path, x.from, x.to),
                    ));
                }
                plan::Check {
                    id: "cgi-files",
                    status: plan::CheckStatus::Pass,
                    detail_ja: "RPM の CGI のグループ書込みは apply が外します（署名済みパッケージの記録どおり）".into(),
                    detail_en: "apply removes the group write of the RPM CGIs (as the signed package lists them)".into(),
                }
            }
            (Some(Err(e)), _) => {
                if p.decision == plan::Decision::Ready {
                    p.decision = plan::Decision::NotReady;
                }
                plan::Check {
                    id: "cgi-files",
                    status: plan::CheckStatus::Fail,
                    detail_ja: format!("RPM の CGI のグループ書込みを外せません（Nagiwrap はこの CGI を実行しません）: {e}"),
                    detail_en: format!("the group write of the RPM CGIs cannot be removed (Nagiwrap does not run these CGIs): {e}"),
                }
            }
            (_, None) => plan::Check {
                id: "cgi-files",
                status: plan::CheckStatus::Pass,
                detail_ja: "RPM の CGI はグループ・その他から書き込めません".into(),
                detail_en: "the RPM CGIs are not group- or world-writable".into(),
            },
            (_, Some((ja, en))) => {
                if p.decision == plan::Decision::Ready {
                    p.decision = if r.is_ok() {
                        plan::Decision::NotReady
                    } else {
                        plan::Decision::Unknown
                    };
                }
                plan::Check {
                    id: "cgi-files",
                    status: if r.is_ok() {
                        plan::CheckStatus::Fail
                    } else {
                        plan::CheckStatus::Unknown
                    },
                    detail_ja: ja,
                    detail_en: en,
                }
            }
        });
    }
    if harden {
        if let Some(m) = el7::conf_dir_to_harden(host) {
            let to = el7::hardened_mode(m.mode);
            p.planned.push((
                format!("{} のグループ書込み権限を外します（{:04o} → {:04o}。所有者・グループは変更しません。導入前の値は台帳に記録し、rollback・uninstall で戻します）", deploy::NAGIOS_CONF_DIR, m.mode, to),
                format!("remove the group write of {} ({:04o} -> {:04o}; owner and group unchanged; the mode before is recorded and put back by rollback and uninstall)", deploy::NAGIOS_CONF_DIR, m.mode, to),
            ));
        }
        // Phase 4-6 (AT-R1-NB01): cgi.cfg (EPEL7 ships it 0664 root:root)
        if let Some(m) = cgi_file_to_harden {
            let to = el7::hardened_mode(m.mode);
            p.planned.push((
                format!("{} のグループ書込み権限を外します（{:04o} → {:04o}。所有者・グループは変更しません。元の値と内容は台帳に記録し、rollback・uninstall で、内容が変わっていなければ戻します）", el7::CGI_CFG, m.mode, to),
                format!("remove the group write of {} ({:04o} -> {:04o}; owner and group unchanged; the mode and content before are recorded, and rollback and uninstall put the mode back while the content is unchanged)", el7::CGI_CFG, m.mode, to),
            ));
        }
    }
    (f, p)
}

/// Resolve the explicit mode/ports from CLI options, reusing a recorded
/// coexist cycle only when the caller did not select a different mode.
fn selected_mode(
    host: &dyn Host,
    mode_arg: Option<&str>,
    https_port: Option<u16>,
    http_port: Option<u16>,
) -> Result<(deploy::Mode, Option<deploy::CoexistSpec>), String> {
    if mode_arg.is_none() && (https_port.is_some() || http_port.is_some()) {
        return Err("--https-port / --http-redirect-port need --mode coexist".into());
    }
    let requested = match mode_arg {
        None => None,
        Some("dedicated") => {
            if https_port.is_some() || http_port.is_some() {
                return Err("dedicated mode does not accept coexist ports".into());
            }
            Some((deploy::Mode::Dedicated, None))
        }
        Some("coexist") => {
            if let Some(p) = https_port {
                Some((
                    deploy::Mode::Coexist,
                    Some(deploy::CoexistSpec {
                        https_port: p,
                        http_port,
                    }),
                ))
            } else {
                Some((deploy::Mode::Coexist, None))
            }
        }
        Some(other) => return Err(format!("unknown --mode: {}", parse::sanitize(other))),
    };
    let (ledger, _, _) = load_ledger_ro(host);
    let stored = ledger
        .as_ref()
        .filter(|l| l.phase != ledger::Phase::Removed);
    match requested {
        Some((deploy::Mode::Coexist, Some(spec))) => {
            if let Some(l) = stored {
                match l.mode {
                    deploy::Mode::Dedicated if l.phase == ledger::Phase::Applied => {
                        return Err(
                            "changing from dedicated to coexistence is not supported while applied; run `nagiwrap rollback` first, then apply with --mode coexist"
                                .into(),
                        )
                    }
                    deploy::Mode::Coexist => {
                        if l.phase == ledger::Phase::Applied
                            && l.coexist.as_ref().map(|c| c.spec) != Some(spec)
                        {
                            return Err(
                                "coexist ports cannot be changed while applied; run rollback, then apply with the new ports"
                                    .into(),
                            );
                        }
                    }
                    deploy::Mode::Dedicated if l.phase == ledger::Phase::RolledBack
                        && l.op == ledger::Op::Apply => {}
                    _ => {}
                }
            }
            Ok((deploy::Mode::Coexist, Some(spec)))
        }
        Some((deploy::Mode::Coexist, None)) => {
            match stored.filter(|l| l.mode == deploy::Mode::Coexist) {
                Some(l) => {
                    let Some(mut spec) = l.coexist.as_ref().map(|c| c.spec) else {
                        return Err("coexistence mode needs --https-port PORT".into());
                    };
                    if let Some(hp) = http_port {
                        if l.phase == ledger::Phase::Applied && spec.http_port != Some(hp) {
                            return Err(
                                "coexist ports cannot be changed while applied; run rollback, then apply with the new ports"
                                    .into(),
                            );
                        }
                        spec.http_port = Some(hp);
                    }
                    Ok((deploy::Mode::Coexist, Some(spec)))
                }
                None => {
                    if stored.is_some_and(|l| {
                        l.mode == deploy::Mode::Dedicated && l.phase == ledger::Phase::Applied
                    }) {
                        Err(
                            "changing from dedicated to coexistence is not supported while applied; run `nagiwrap rollback` first, then apply with --mode coexist"
                                .into(),
                        )
                    } else {
                        Err("coexistence mode needs --https-port PORT".into())
                    }
                }
            }
        }
        Some((deploy::Mode::Dedicated, _)) => {
            if let Some(l) = stored.filter(|l| l.mode == deploy::Mode::Coexist) {
                return Err(match l.phase {
                    ledger::Phase::Applied => {
                        "this host is installed in coexistence mode; changing to dedicated mode requires rollback and uninstall first"
                    }
                    _ => {
                        "changing from coexistence to dedicated mode is not supported in place; run `nagiwrap uninstall` first"
                    }
                }
                .into());
            }
            Ok((deploy::Mode::Dedicated, None))
        }
        None => match stored {
            Some(l) if l.mode == deploy::Mode::Coexist => {
                let spec = l.coexist.as_ref().map(|c| c.spec);
                Ok((deploy::Mode::Coexist, spec))
            }
            _ => Ok((deploy::Mode::Dedicated, None)),
        },
    }
}

fn no_mode_flags(o: &Opts, who: &str, err: &mut dyn Write) -> bool {
    if o.mode.is_some() || o.https_port.is_some() || o.http_redirect_port.is_some() {
        let _ = writeln!(
            err,
            "nagiwrap: {who} does not accept --mode or coexist port options"
        );
        true
    } else {
        false
    }
}

/// Whether in-tree self-signed generation (rcgen, the same code
/// `nagiwrap tls reload` uses) works. Probed by generating material in
/// memory — no openssl requirement, no files, no network (P41-NB02).
fn tls_generation(now: i64) -> Option<bool> {
    let name = web::config::ServerName::parse("localhost")?;
    Some(web::tls::self_signed(&[name], now).is_ok())
}

/// `nagiwrap plan [--json] [--lang ja|en]`: the read-only introduction
/// judgment (Phase 4-1). Exit 0 ready / 2 not ready / 3 unknown.
fn plan_cmd(
    rest: &[String],
    host: &dyn Host,
    env_l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let o = match parse_opts(rest, false) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "nagiwrap: {}", parse::sanitize(&e));
            return EXIT_USAGE;
        }
    };
    let l = o.lang.unwrap_or(env_l);
    if o.help {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if o.show_previous
        || o.export.is_some()
        || o.url.is_some()
        || o.ca_file.is_some()
        || o.db_dir.is_some()
    {
        let _ = writeln!(err, "nagiwrap: plan accepts only --json, --lang, --mode, --https-port and --http-redirect-port");
        return EXIT_USAGE;
    }
    let (mode, spec) =
        match selected_mode(host, o.mode.as_deref(), o.https_port, o.http_redirect_port) {
            Ok(v) => v,
            Err(e) => {
                let _ = writeln!(err, "nagiwrap: {}", parse::sanitize(&e));
                return EXIT_USAGE;
            }
        };
    let (_f, p) = judged(host, true, mode, spec);
    let text = if o.json {
        match serde_json::to_string_pretty(&plan::to_json(&p, l)) {
            Ok(s) => format!("{}\n", s),
            Err(_) => {
                let _ = writeln!(err, "nagiwrap: internal error");
                return EXIT_USAGE;
            }
        }
    } else {
        plan::render_text(&p, l)
    };
    if out
        .write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .is_err()
    {
        let _ = writeln!(err, "nagiwrap: cannot write output");
        return EXIT_USAGE;
    }
    p.decision.exit_code()
}

/// `nagiwrap status [--json] [--lang ja|en]`: the read-only installation
/// state from the ledger and reality (Phase 4-1).
fn status_cmd(
    rest: &[String],
    host: &dyn Host,
    anchors: &TrustAnchors,
    env_l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let o = match parse_opts(rest, false) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "nagiwrap: {}", parse::sanitize(&e));
            return EXIT_USAGE;
        }
    };
    let l = o.lang.unwrap_or(env_l);
    if o.help {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if o.show_previous
        || o.export.is_some()
        || o.url.is_some()
        || o.ca_file.is_some()
        || o.db_dir.is_some()
        || no_mode_flags(&o, "status", err)
    {
        let _ = writeln!(err, "nagiwrap: status accepts only --json and --lang");
        return EXIT_USAGE;
    }
    let f = facts::collect(host);
    let view = ledger_view(host, &f);
    let state = view.state;
    let names = facts::Names::load(host);
    let db = load_vulnerability_data(host, None, anchors, f.collected_at);
    let a = vuln::judge(&f.vuln_input(), &db);
    let scan_v = report::scan(&f, &names, &db, &a, false, Some(&view));
    let text = if o.json {
        let mut sj = plan::status_json(&view);
        sj["vulnerability"] = report::status_vulnerability_json(&scan_v);
        match serde_json::to_string_pretty(&sj) {
            Ok(s) => format!("{}\n", s),
            Err(_) => {
                let _ = writeln!(err, "nagiwrap: internal error");
                return EXIT_USAGE;
            }
        }
    } else {
        let mut t = plan::render_status(&view, l);
        t.push_str(&format!(
            "\n{}\n{}",
            if l == Lang::Ja {
                "[脆弱性の確認（読み取り専用）]"
            } else {
                "[Vulnerability check (read-only)]"
            },
            report::render_vulnerability_summary(&scan_v, l)
        ));
        t
    };
    if out
        .write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .is_err()
    {
        let _ = writeln!(err, "nagiwrap: cannot write output");
        return EXIT_USAGE;
    }
    if state.needs_recovery() {
        2
    } else if state == ledger::InstallState::Unknown {
        3
    } else {
        EXIT_OK
    }
}

/// Exit codes of apply / rollback / uninstall.
pub const EXIT_OP_REFUSED: i32 = 2;
pub const EXIT_OP_FAILED: i32 = 4;
pub const EXIT_OP_UNCERTAIN: i32 = 5;

/// The server names apply publishes: the host name and the global
/// addresses (`ip -o addr show scope global`). Each is validated by the
/// web's own parser before use.
pub fn host_names(host: &dyn Host, sys: &dyn sysops::Sys) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(h) = host.read_text("/proc/sys/kernel/hostname", 256) {
        let h = h.trim().to_ascii_lowercase();
        if !h.is_empty() && h != "localhost" && h != "localhost.localdomain" {
            v.push(h);
        }
    }
    if let Ok(o) = sys.admin(&host::Admin::IpAddr) {
        if o.code == Some(0) {
            for line in o.stdout.lines().take(256) {
                let f: Vec<&str> = line.split_whitespace().collect();
                if let Some(i) = f.iter().position(|x| *x == "inet" || *x == "inet6") {
                    if let Some(a) = f.get(i + 1).and_then(|a| a.split('/').next()) {
                        if a.parse::<std::net::IpAddr>().is_ok() && !v.iter().any(|x| x == a) {
                            v.push(a.to_string());
                        }
                    }
                }
            }
        }
    }
    v
}

/// `nagiwrap apply | rollback | uninstall [--json] [--lang ja|en]`
/// (Phase 4-2, design `07`). Each is one ledger transaction; there is no
/// option that overrides a refusal (no `--force`). Exit 0 done or
/// nothing to do, 2 refused (nothing changed), 4 failed (recorded; the
/// next step is `nagiwrap status`), 5 the ledger could not record the
/// outcome.
#[allow(clippy::too_many_arguments)]
pub fn formal_cmd(
    op: ledger::Op,
    rest: &[String],
    host: &dyn Host,
    sys: &dyn sysops::Sys,
    env_l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let o = match parse_opts(rest, false) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "nagiwrap: {}", parse::sanitize(&e));
            return EXIT_USAGE;
        }
    };
    let l = o.lang.unwrap_or(env_l);
    if o.help {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if o.show_previous
        || o.export.is_some()
        || o.url.is_some()
        || o.ca_file.is_some()
        || o.db_dir.is_some()
    {
        let _ = writeln!(
            err,
            "nagiwrap: {} accepts only --json, --lang and (apply/plan) coexistence options",
            op.as_str()
        );
        return EXIT_USAGE;
    }
    let refuse = |out: &mut dyn Write, ja: &str, en: &str| -> i32 {
        let r = install::Report {
            op,
            outcome: install::Outcome::Refused(vec![(ja.to_string(), en.to_string())]),
            done: Vec::new(),
            notices: Vec::new(),
            created_ledger_dir: false,
        };
        let _ =
            out.write_all(render_formal(&r, o.json, l, deploy::Mode::Dedicated, None).as_bytes());
        EXIT_OP_REFUSED
    };
    if !host.is_real_system() || !rustix::process::geteuid().is_root() {
        return refuse(
            out,
            "root 権限で実行してください（実際のシステムに対してだけ実行できます）。何も変更していません。",
            "run as root (only against the real system). Nothing was changed.",
        );
    }
    // P42-B02: the diagnosis of apply. Made once before the lock (only
    // to decide whether to take it), then again under the lock (the final
    // diagnosis the plan is built on) and once more right before Apache is
    // touched. The lock excludes other Nagiwrap operations only; anything
    // else can still change the host between these checks.
    let (req_mode, req_spec) = if op == ledger::Op::Apply {
        match selected_mode(host, o.mode.as_deref(), o.https_port, o.http_redirect_port) {
            Ok(v) => v,
            Err(e) => return refuse(out, &e, &e),
        }
    } else {
        if o.mode.is_some() || o.https_port.is_some() || o.http_redirect_port.is_some() {
            return refuse(
                out,
                "rollback / uninstall は台帳のモードで動作し、--mode / ポート指定は受け付けません。何も変更していません。",
                "rollback / uninstall use the recorded mode and do not accept --mode or port options. Nothing was changed.",
            );
        }
        (deploy::Mode::Dedicated, None)
    };
    let diagnose = |as_if_hardened: bool| {
        let (f, p) = judged(host, as_if_hardened, req_mode, req_spec);
        install::apply_inputs(&f, &p, host_names(host, sys), req_mode, req_spec)
    };
    let inputs = if op == ledger::Op::Apply {
        Some(diagnose(true))
    } else {
        None
    };
    // Nothing recorded yet: decide without creating the ledger directory
    // (a refused apply and a rollback/uninstall that has nothing to do
    // leave the host exactly as it was).
    if matches!(
        host.lstat(ledger::DEFAULT_DIR),
        Err(host::Unavail::NotFound)
    ) {
        let refused_inputs = inputs.as_ref().filter(|i| !i.refusals.is_empty());
        let early = if let Some(i) = refused_inputs {
            Some(install::Outcome::Refused(i.refusals.clone()))
        } else if op != ledger::Op::Apply {
            let f = facts::collect(host);
            let v = ledger_view(host, &f);
            Some(match v.decision(op) {
                ledger::StartDecision::NoOp => install::Outcome::NoOp(v.state),
                _ => install::Outcome::Refused(vec![(
                    format!(
                        "台帳がなく、状態 {} では開始できません（nagiwrap status を確認してください）",
                        v.state.code()
                    ),
                    format!(
                        "there is no ledger and nothing can start in state {} (see nagiwrap status)",
                        v.state.code()
                    ),
                )]),
            })
        } else {
            None
        };
        if let Some(outcome) = early {
            let r = install::Report {
                op,
                outcome,
                done: Vec::new(),
                notices: inputs.map(|i| i.notices).unwrap_or_default(),
                created_ledger_dir: false,
            };
            let _ = out
                .write_all(render_formal(&r, o.json, l, deploy::Mode::Dedicated, None).as_bytes());
            return match r.outcome {
                install::Outcome::NoOp(_) => EXIT_OK,
                _ => EXIT_OP_REFUSED,
            };
        }
    }
    let dir_was_absent = matches!(
        host.lstat(ledger::DEFAULT_DIR),
        Err(host::Unavail::NotFound)
    );
    let store = match ledger::Store::open_or_create(ledger::DEFAULT_DIR, true) {
        Ok(s) => s,
        Err(e) => {
            return refuse(
                out,
                &format!("変更台帳を開けません: {}", e.detail()),
                &format!("the change ledger cannot be opened: {}", e.detail()),
            )
        }
    };
    let now = || host.now();
    let env = install::Env {
        host,
        sys,
        store: &store,
        now: &now,
        diagnose: if op == ledger::Op::Apply {
            Some(&diagnose)
        } else {
            None
        },
    };
    let mut r = install::run(&env, op, inputs.as_ref());
    if dir_was_absent && matches!(r.outcome, install::Outcome::Refused(_)) {
        r.created_ledger_dir = true;
    }
    let text = render_formal(&r, o.json, l, req_mode, req_spec);
    if out
        .write_all(text.as_bytes())
        .and_then(|_| out.flush())
        .is_err()
    {
        let _ = writeln!(err, "nagiwrap: cannot write output");
    }
    match &r.outcome {
        install::Outcome::Done(_) | install::Outcome::NoOp(_) => EXIT_OK,
        install::Outcome::Refused(_) => EXIT_OP_REFUSED,
        install::Outcome::Failed { recorded: true, .. } => EXIT_OP_FAILED,
        install::Outcome::Failed { .. } => EXIT_OP_UNCERTAIN,
    }
}

/// Text (Japanese first, English when asked) or JSON for one formal
/// operation. The detail strings are the engine's fixed words, paths of
/// the formal layout and exit codes: no secret is ever part of them.
fn render_formal(
    r: &install::Report,
    json: bool,
    l: Lang,
    mode: deploy::Mode,
    spec: Option<deploy::CoexistSpec>,
) -> String {
    use install::Outcome as O;
    let (outcome, state, kind, detail, recorded) = match &r.outcome {
        O::Done(s) => ("done", Some(s.code()), None, None, true),
        O::NoOp(s) => ("no_op", Some(s.code()), None, None, true),
        O::Refused(_) => ("refused", None, None, None, true),
        O::Failed {
            kind,
            detail,
            recorded,
        } => (
            "failed",
            None,
            Some(kind.as_str()),
            Some(parse::sanitize(detail)),
            *recorded,
        ),
    };
    let reasons: Vec<&(String, String)> = match &r.outcome {
        O::Refused(v) => v.iter().collect(),
        _ => Vec::new(),
    };
    let after: Vec<(String, String)> = after_notes(r, mode, spec);
    if json {
        let v = serde_json::json!({
            "schema": "nagiwrap.operation.v1",
            "operation": r.op.as_str(),
            "outcome": outcome,
            "state": state,
            "failure_kind": kind,
            "detail": detail,
            "failure_recorded": recorded,
            "created_ledger_dir": r.created_ledger_dir,
            "steps_done": r.done,
            "reasons": reasons.iter().map(|(ja, en)| serde_json::json!({"ja": parse::sanitize(ja), "en": parse::sanitize(en)})).collect::<Vec<_>>(),
            "notices": r.notices.iter().map(|(ja, en)| serde_json::json!({"ja": parse::sanitize(ja), "en": parse::sanitize(en)})).collect::<Vec<_>>(),
            "next": after.iter().map(|(ja, en)| serde_json::json!({"ja": ja, "en": en})).collect::<Vec<_>>(),
        });
        return serde_json::to_string_pretty(&v).unwrap_or_default() + "\n";
    }
    let ja = l == Lang::Ja;
    let pick = |a: &str, b: &str| if ja { a.to_string() } else { b.to_string() };
    let opname = r.op.as_str();
    let mut t = String::new();
    t += &match &r.outcome {
        O::Done(_) => pick(
            &format!("nagiwrap {opname}: 完了しました（検証済み）。\n"),
            &format!("nagiwrap {opname}: done (verified).\n"),
        ),
        O::NoOp(_) => pick(
            &format!("nagiwrap {opname}: すでにその状態です。何も変更していません。\n"),
            &format!("nagiwrap {opname}: already in that state. Nothing was changed.\n"),
        ),
        O::Refused(_) if r.created_ledger_dir => pick(
            &format!(
                "nagiwrap {opname}: 中止しました。変更台帳ディレクトリ {}（空の台帳ロックファイルを含む）を作成しましたが、それ以外は変更していません。\n",
                ledger::DEFAULT_DIR
            ),
            &format!(
                "nagiwrap {opname}: refused. The ledger directory {} (with its empty lock file) was created; nothing else was changed.\n",
                ledger::DEFAULT_DIR
            ),
        ),
        O::Refused(_) => pick(
            &format!("nagiwrap {opname}: 中止しました。何も変更していません。\n"),
            &format!("nagiwrap {opname}: refused. Nothing was changed.\n"),
        ),
        O::Failed { recorded: true, .. } => pick(
            &format!("nagiwrap {opname}: 途中で停止しました。失敗として台帳に記録しました（自動では元に戻しません）。\n"),
            &format!("nagiwrap {opname}: stopped part-way. The failure is recorded in the ledger (nothing is undone automatically).\n"),
        ),
        O::Failed { .. } => pick(
            &format!("nagiwrap {opname}: 途中で停止しました。結果を台帳に記録できたか確認できません。\n"),
            &format!("nagiwrap {opname}: stopped part-way. Whether the outcome was recorded cannot be confirmed.\n"),
        ),
    };
    for (rj, re) in &reasons {
        t += &format!("  - {}\n", parse::sanitize(if ja { rj } else { re }));
    }
    if let (Some(k), Some(d)) = (kind, &detail) {
        t += &format!(
            "  {}: {k}\n  {}: {d}\n",
            pick("失敗の種類", "failure kind"),
            pick("詳細", "detail")
        );
    }
    if let Some(s) = state {
        t += &format!("  {}: {s}\n", pick("状態", "state"));
    }
    if !r.done.is_empty() {
        t += &format!(
            "  {}: {}\n",
            pick("完了した手順", "steps done"),
            r.done.len()
        );
    }
    for (nj, ne) in &r.notices {
        t += &format!(
            "  {}: {}\n",
            pick("注意", "note"),
            parse::sanitize(if ja { nj } else { ne })
        );
    }
    for (aj, ae) in after {
        t += &format!("  {}\n", if ja { aj } else { ae });
    }
    t
}

fn after_notes(
    r: &install::Report,
    mode: deploy::Mode,
    spec: Option<deploy::CoexistSpec>,
) -> Vec<(String, String)> {
    use install::Outcome as O;
    use ledger::Op;
    let p = |a: &str, b: &str| (a.to_string(), b.to_string());
    match (&r.outcome, r.op) {
        (O::Done(_), Op::Apply) if mode == deploy::Mode::Coexist => {
            let ports = match spec {
                Some(s) => match s.http_port {
                    Some(h) => format!("HTTPS {} / HTTP {}", s.https_port, h),
                    None => format!("HTTPS {}", s.https_port),
                },
                None => "the selected port".to_string(),
            };
            vec![
                p(
                    &format!("Apache は停止・mask せず稼働を続けています（標準 nagios.conf のみプレースホルダへ置換し、旧 Nagios の Apache 公開経路は無効化済み）。Nagiwrap の待受: {ports}。"),
                    &format!("Apache keeps running (never stopped or masked): only the stock nagios.conf was replaced by the placeholder and the old Nagios Apache publication route is disabled. Nagiwrap listens on: {ports}."),
                ),
                p(
                    "他アプリと PHP / PHP-FPM は変更していません。",
                    "Other applications and PHP/PHP-FPM were not changed.",
                ),
                p(
                    "サーバー全体の Apache / PHP の脆弱性は、他アプリのため稼働を続ける限り「未対策」のまま表示されます。",
                    "Whole-server Apache/PHP vulnerabilities stay displayed as not mitigated while Apache/PHP keep serving other applications.",
                ),
            ]
        }
        (O::Done(_), Op::Apply) => vec![p(
            "Apache は mask され停止しています（アンインストールはしていません）。Nagios は HTTPS（443）で Nagiwrap 経由で公開されています。",
            "Apache is masked and stopped (not uninstalled). Nagios is published over HTTPS (443) through Nagiwrap.",
        )],
        (O::Done(_), Op::Rollback) => vec![
            p(
                "警告: 導入前の Apache の公開経路（Nagiwrap が保護していた経路）に戻りました。",
                "warning: the Apache publication path from before the introduction (the path Nagiwrap protected) is back.",
            ),
            p(
                "Nagiwrap の資産と台帳は残しています。再導入は nagiwrap apply、削除は nagiwrap uninstall です。",
                "The Nagiwrap assets and the ledger are kept. Re-introduce with nagiwrap apply; remove with nagiwrap uninstall.",
            ),
        ],
        (O::Done(_), Op::Uninstall) => vec![
            p(
                "Nagiwrap が作成した資産を削除し、導入前の Apache の公開経路に戻しました。",
                "The assets Nagiwrap created are removed and the Apache publication path from before the introduction is back.",
            ),
            p(
                "残るもの: 変更台帳（/var/lib/nagiwrap/ledger.json、削除の記録）、診断 DB（/var/lib/nagiwrap/db）、実行した nagiwrap バイナリ。台帳は編集・削除しないでください。",
                "What remains: the change ledger (/var/lib/nagiwrap/ledger.json, the record of the removal), the diagnostic DB (/var/lib/nagiwrap/db) and the nagiwrap binary you ran. Do not edit or delete the ledger.",
            ),
        ],
        (O::Failed { .. }, _) => vec![p(
            "次の手順: nagiwrap status で状態を確認してください。元に戻すには nagiwrap rollback、削除するには nagiwrap uninstall を明示的に実行します。",
            "next: check the state with nagiwrap status. To restore, run nagiwrap rollback; to remove, run nagiwrap uninstall, explicitly.",
        )],
        _ => Vec::new(),
    }
}

fn guide_cmd(
    rest: &[String],
    host: &dyn Host,
    anchors: &TrustAnchors,
    env_l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let o = match parse_opts(rest, false) {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(err, "nagiwrap: {}", parse::sanitize(&e));
            return EXIT_USAGE;
        }
    };
    let l = o.lang.unwrap_or(env_l);
    if o.help {
        let _ = write!(out, "{}", help(l));
        return EXIT_OK;
    }
    if o.json || o.show_previous || o.export.is_some() || o.url.is_some() || o.ca_file.is_some() {
        let _ = writeln!(err, "nagiwrap: guide accepts only --lang and --db-dir");
        return EXIT_USAGE;
    }
    let f = facts::collect(host);
    let names = facts::Names::load(host);
    let db = load_vulnerability_data(host, o.db_dir.as_deref(), anchors, f.collected_at);
    let a = vuln::judge(&f.vuln_input(), &db);
    let view_scan = ledger_view(host, &f);
    let v = report::scan(&f, &names, &db, &a, false, Some(&view_scan));
    let mut text = guide::render(&v, !anchors.is_empty(), l);
    // Phase 4-1-R1: reflect the ledger state with the same combined
    // judgment as plan/status (read-only; changes nothing, recovers
    // nothing, and never suggests editing the ledger).
    {
        let view = &view_scan;
        let state = view.state;
        // Phase 4-3-R1 (P43-A06): the current protection, its reasons and
        // the next command (also the bare `nagiwrap`)
        text.push_str(&plan::render_current(view, l));
        let line = match state {
            ledger::InstallState::Failed | ledger::InstallState::Interrupted => Some(match l {
                Lang::Ja => "  未完了または失敗したトランザクションがあります。新しい変更は開始できません。自動変更は行われません。nagiwrap status で状態を確認してください\n",
                Lang::En => "  An incomplete or failed transaction exists. A new change cannot begin and nothing is changed automatically. Check the state with nagiwrap status\n",
            }),
            ledger::InstallState::Unknown => Some(match l {
                Lang::Ja => "  変更台帳または実態の状態を確認できませんでした。nagiwrap status で状態を確認してください\n",
                Lang::En => "  The change-ledger or reality state could not be confirmed. Check it with nagiwrap status\n",
            }),
            ledger::InstallState::DriftDetected => Some(match l {
                Lang::Ja => "  台帳と実際の状態が一致しません。nagiwrap status で差異を確認してください\n",
                Lang::En => "  The ledger and reality diverge. Check the difference with nagiwrap status\n",
            }),
            ledger::InstallState::OrphanedAssets => Some(match l {
                Lang::Ja => "  台帳がないのに Nagiwrap の管理資産の名前の物があります。nagiwrap status で一覧を確認してください\n",
                Lang::En => "  Nagiwrap-managed assets remain without a ledger. Check the state with nagiwrap status\n",
            }),
            _ => None,
        };
        if let Some(line) = line {
            text.push_str(line);
        }
    }
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|_| out.flush()) {
        let _ = writeln!(err, "nagiwrap: cannot write output: {}", e.kind());
        return EXIT_USAGE;
    }
    EXIT_OK
}

/// `db update --url URL [--ca-file FILE]`: fetch one bundle over HTTPS and
/// import it exactly as `db import FILE` does. Nothing connects before the
/// local checks pass (a build without a trust anchor, a store that cannot
/// be used, the CA bundle, the proxy setting), so that a fetch that could
/// never be accepted is not made.
#[allow(clippy::too_many_arguments)]
fn db_update(
    o: &Opts,
    host: &dyn Host,
    anchors: &TrustAnchors,
    env: &dyn Fn(&str) -> Option<String>,
    dir: &str,
    l: Lang,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let Some(url) = o.url.as_deref() else {
        let _ = writeln!(
            err,
            "nagiwrap: {}",
            if l == Lang::Ja {
                "db update: 取得元の URL が指定されていません。このビルドには既定の取得元がありません。--url で配布元の https:// URL を指定するか、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。何も実行していません。"
            } else {
                "db update: no source URL. This build has no built-in source. Give the distributor's https:// URL with --url, or get a signed bundle and import it with nagiwrap db import FILE. Nothing was done."
            }
        );
        return EXIT_USAGE;
    };
    if let Err(e) = update::check_url(url) {
        let _ = writeln!(err, "nagiwrap: db update: {}", e);
        return EXIT_USAGE;
    }
    let shown = update::display_url(url);
    let fail = |code: &str, detail: String, proxy: Option<String>| {
        report::db_update(
            &shown,
            proxy.as_deref(),
            dir,
            Err((code.to_string(), detail)),
            host.now(),
        )
    };
    let v = 'v: {
        if anchors.is_empty() {
            break 'v fail("no_trust_anchor", dbsig::NO_TRUST_ANCHOR.to_string(), None);
        }
        let db = vuln::load_db(host, dir, anchors, host.now());
        if db.store_failed {
            break 'v fail("store_unreadable", db.reason.unwrap_or_default(), None);
        }
        let ca = match &o.ca_file {
            Some(f) => update::CaSource::File(f.clone()),
            None => update::CaSource::System,
        };
        // the CA is read and checked here, with this process's rules
        let ca_pem = match update::read_ca(&ca, safefs::privileged()) {
            Ok((t, path)) => match update::parse_roots(&t, &path) {
                Ok(_) => t,
                Err(e) => break 'v fail(e.code, e.detail, None),
            },
            Err(e) => break 'v fail(e.code, e.detail, None),
        };
        let proxy = match update::proxy_for(url, env) {
            Ok(p) => p,
            Err(e) => break 'v fail(e.code, e.detail, None),
        };
        let shown_proxy = proxy.as_ref().map(update::ProxySpec::display);
        // Phase 4-6 (O02): on the real system the fetch runs in the
        // unprivileged child (no fallback to a fetch in this process); the
        // proxy of every redirect target is chosen again for its host there.
        // Test hosts fetch in this process.
        let req = update::FetchRequest::new(url, ca_pem, env, update::Limits::default());
        let fetched = if host.is_real_system() {
            update::fetch_in_child(privsep::SELF_EXE, &req)
        } else {
            update::fetch_request(&req)
        };
        let text = match fetched {
            Ok(t) => t,
            Err(e) => break 'v fail(e.code, e.detail, shown_proxy),
        };
        let now = host.now();
        report::db_update(
            &shown,
            shown_proxy.as_deref(),
            dir,
            Ok(dbstore::import_any(dir, &text, anchors, now)),
            now,
        )
    };
    emit(out, err, &v, o.json, || report::render_db(&v, l))
}

/// Entry point of the `db update` fetch child (Phase 4-6, O02; started
/// only by [`db_update`] through `update::fetch_in_child`, with
/// `privsep::FETCH_ARG`). See `update::fetch_child_main`.
pub fn db_fetch_child_main(parent: &str) -> i32 {
    update::fetch_child_main(parent)
}

fn emit(
    out: &mut dyn Write,
    err: &mut dyn Write,
    v: &serde_json::Value,
    json: bool,
    text: impl FnOnce() -> String,
) -> i32 {
    let code = report::exit_code(v);
    let s = if json {
        match serde_json::to_string_pretty(v) {
            Ok(s) => s + "\n",
            Err(e) => {
                let _ = writeln!(err, "nagiwrap: internal error: {}", e);
                return EXIT_USAGE;
            }
        }
    } else {
        text()
    };
    if let Err(e) = out.write_all(s.as_bytes()).and_then(|_| out.flush()) {
        let _ = writeln!(err, "nagiwrap: cannot write output: {}", e.kind());
        return EXIT_USAGE;
    }
    code
}
