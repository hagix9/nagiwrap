//! `nagiwrap plan` (Phase 4-1, design `docs/phase4/01`): the read-only
//! introduction judgment. It reuses the `scan` facts, adds the ledger
//! state, and lists the planned changes — it changes nothing, connects
//! nowhere, and never presents an unknown safety condition as a pass.
//! A "ready" judgment in this phase also requires the formal units to
//! be placed, which only Phase 4-2's apply does, so on a real host the
//! decision is normally "not ready" with the blockers named.

use crate::auth::Tri;
use crate::facts::{Facts, Support};
use crate::host::{Kind, PathTrust};
use crate::ledger::{AssetPresence, InstallState, LockState, Op, Phase, ReconcileStatus};
use crate::report::Lang;
use crate::LedgerView;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Fail,
    Unknown,
    Info,
}

impl CheckStatus {
    pub fn code(&self) -> &'static str {
        match self {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Unknown => "unknown",
            CheckStatus::Info => "info",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Check {
    pub id: &'static str,
    pub status: CheckStatus,
    pub detail_ja: String,
    pub detail_en: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Ready,
    NotReady,
    Unknown,
}

impl Decision {
    pub fn code(&self) -> &'static str {
        match self {
            Decision::Ready => "ready",
            Decision::NotReady => "not_ready",
            Decision::Unknown => "unknown",
        }
    }
    pub fn exit_code(&self) -> i32 {
        match self {
            Decision::Ready => 0,
            Decision::NotReady => 2,
            Decision::Unknown => 3,
        }
    }
}

pub struct Plan {
    pub decision: Decision,
    pub install_state: InstallState,
    pub mode: crate::deploy::Mode,
    pub checks: Vec<Check>,
    pub planned: Vec<(String, String)>,
    pub unchanged: Vec<(String, String)>,
}

/// Inputs the CLI layer probes with the read-only Host trait.
pub struct PlanInputs {
    /// The ledger, lock, reconciliation, unregistered-asset scan and the
    /// derived state — the same view status and guide use.
    pub view: LedgerView,
    /// The formal unit files are built into this binary for the host's
    /// variant (Phase 4-2: apply places them; an object already at their
    /// names is a conflict reported by the ledger-state checks).
    pub formal_units_present: bool,
    /// In-tree (rcgen) self-signed generation works; openssl is not
    /// required (P41-NB02). `None` = could not be confirmed.
    pub tls_generation: Option<bool>,
    /// Phase 1 coexistence selection. Dedicated is the historical default.
    pub mode: crate::deploy::Mode,
    pub coexist: Option<crate::deploy::CoexistSpec>,
    /// Runtime Apache reload preconditions (only queried for coexist plan).
    pub coexist_reload: Result<(), String>,
}

fn chk(
    id: &'static str,
    status: CheckStatus,
    ja: impl Into<String>,
    en: impl Into<String>,
) -> Check {
    Check {
        id,
        status,
        detail_ja: ja.into(),
        detail_en: en.into(),
    }
}

/// The planned changes of a formal introduction (Phase 4-2 apply).
fn planned_changes() -> Vec<(String, String)> {
    [
        (
            "変更台帳（/var/lib/nagiwrap/ledger.json）に計画と変更前の状態を記録してから変更を始める",
            "record the plan and the state before the change in the change ledger (/var/lib/nagiwrap/ledger.json) before any change",
        ),
        (
            "専用アカウント nagiwrap-web / nagiwrap-auth / nagiwrap-view / nagiwrap-cmd を作成する（既存なら中止）",
            "create the dedicated accounts nagiwrap-web / nagiwrap-auth / nagiwrap-view / nagiwrap-cmd (stops if any exists)",
        ),
        (
            "バイナリ /usr/local/libexec/nagiwrap/nagiwrap、/etc/nagiwrap/web.conf、TLS 証明書ストア、正式な systemd unit と socket（/etc/systemd/system/nagiwrap-*）を新規作成する（既存のファイルは変更しない）",
            "create the binary /usr/local/libexec/nagiwrap/nagiwrap, /etc/nagiwrap/web.conf, the TLS certificate store and the formal systemd units and sockets (/etc/systemd/system/nagiwrap-*) (no existing file is changed)",
        ),
        (
            "httpd.service / httpd.socket / httpd@.service（instance のテンプレート）を mask してから Apache を停止し、443/80 の解放を確認する（Apache と PHP はアンインストールしない）",
            "mask httpd.service / httpd.socket / httpd@.service (the template of its instances), then stop Apache and confirm ports 443/80 are released (Apache and PHP are not uninstalled)",
        ),
        (
            "Nagiwrap の unit を有効化・起動し、公開経路（HTTPS 443 / HTTP リダイレクト / ログイン必須）を loopback で検証してから完了を記録する",
            "enable and start the Nagiwrap units and verify the published path (HTTPS 443 / HTTP redirect / login required) over loopback before recording completion",
        ),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

fn planned_changes_coexist(spec: Option<crate::deploy::CoexistSpec>) -> Vec<(String, String)> {
    let ports = |ja: bool| match spec {
        Some(s) => {
            let h = s
                .http_port
                .map(|p| {
                    if ja {
                        format!("、HTTP リダイレクト {}", p)
                    } else {
                        format!(", HTTP redirect {}", p)
                    }
                })
                .unwrap_or_default();
            if ja {
                format!("HTTPS {}（明示指定）{}", s.https_port, h)
            } else {
                format!("HTTPS {} (explicit){}", s.https_port, h)
            }
        }
        None => "未指定".into(),
    };
    [
        (
            "変更台帳（/var/lib/nagiwrap/ledger.json、schema 7）に計画・変更前状態・旧設定の復元情報を記録する".to_string(),
            "record the plan, pre-change state and restoration metadata in the change ledger (/var/lib/nagiwrap/ledger.json, schema 7)".to_string(),
        ),
        (
            "専用アカウント・バイナリ・web.conf・選択ポート用の nagiwrap-web.socket・TLS ストア・その他管理資産を配置する".to_string(),
            "place the dedicated accounts, binary, web.conf, generated nagiwrap-web.socket for the selected ports, TLS store and other managed assets".to_string(),
        ),
        (
            "標準 /etc/httpd/conf.d/nagios.conf だけをバックアップ後にコメントのみのプレースホルダへ置換し、httpd -t と systemctl reload httpd で反映する（Apache は停止・restart・mask しない）".to_string(),
            "back up only the stock /etc/httpd/conf.d/nagios.conf, replace it with a comment-only placeholder, then run httpd -t and systemctl reload httpd (never stop/restart/mask Apache)".to_string(),
        ),
        (
            format!(
                "Nagiwrap の HTTPS 待受 {} を起動し、旧 Apache Nagios 経路の拒否・認証/CGI/SSI 隔離・loopback 公開経路を検証してから完了を記録する",
                ports(true)
            ),
            format!(
                "start Nagiwrap HTTPS {} and verify the old Apache Nagios route is denied plus authentication/CGI/SSI isolation and the loopback publication path before completion",
                ports(false)
            ),
        ),
    ]
    .iter()
    .map(|(a, b)| (a.clone(), b.clone()))
    .collect()
}

fn unchanged_items_coexist() -> Vec<(String, String)> {
    [
        (
            "Apache の既存 Listen IP・ポート、他 VirtualHost、DocumentRoot、他アプリの設定ファイル",
            "Apache's existing Listen IPs/ports, other VirtualHosts, DocumentRoots and other applications' configuration files",
        ),
        (
            "PHP / PHP-FPM のパッケージ・設定・プロセス・listen",
            "PHP / PHP-FPM packages, configuration, processes and listeners",
        ),
        (
            "Apache の TLS 証明書・秘密鍵・mod_ssl 設定",
            "Apache TLS certificates, private keys and mod_ssl configuration",
        ),
        (
            "Nagios Core 本体・監視設定・プラグイン・通知・履歴（再起動・reload しない）",
            "Nagios Core, monitoring configuration, plugins, notifications and history (never restarted or reloaded)",
        ),
        (
            "Apache は stop / restart / disable / mask / unmask しない（構文検査後の graceful reload のみ）",
            "Apache is never stopped, restarted, disabled, masked or unmasked (only graceful reload after syntax check)",
        ),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

fn unchanged_items() -> Vec<(String, String)> {
    [
        (
            "Nagios Core 本体と RPM 管理ファイル",
            "the Nagios Core binary and RPM-managed files",
        ),
        (
            "既存の監視設定・プラグイン・通知・イベントハンドラー・履歴",
            "existing monitoring configuration, plugins, notifications, event handlers and history",
        ),
        (
            "Apache / PHP パッケージ自体（削除しない）",
            "the Apache/PHP packages themselves (not removed)",
        ),
        (
            "Nagios の常駐プロセス（再起動・reload はしない）",
            "the running Nagios process (never restarted or reloaded)",
        ),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

/// Judge introduction readiness from scan facts + ledger state.
pub fn judge(f: &Facts, inp: &PlanInputs) -> Plan {
    use CheckStatus as S;
    let mut checks: Vec<Check> = Vec::new();

    // --- OS / architecture ---
    checks.push(match f.os.support {
        Support::Supported => chk(
            "os-arch",
            S::Pass,
            "対応対象のOS（CentOS 7 / Rocky 8・9・10、x86_64）です",
            "a supported OS (CentOS 7 / Rocky 8/9/10, x86_64)",
        ),
        Support::Planned => chk(
            "os-arch",
            S::Unknown,
            "RHEL 7 は対応予定ですがこのホストでは未確認です",
            "RHEL 7 is planned but unverified on this host",
        ),
        Support::Unsupported => chk(
            "os-arch",
            S::Fail,
            "対応対象外のOS・アーキテクチャです",
            "an unsupported OS/architecture",
        ),
        Support::Unknown => chk(
            "os-arch",
            S::Unknown,
            "OS・アーキテクチャを判定できませんでした",
            "the OS/architecture could not be determined",
        ),
    });

    // --- Nagios RPM ---
    let nagios_pkg = f
        .packages
        .as_ref()
        .ok()
        .and_then(|ps| ps.iter().find(|p| p.name == "nagios").cloned());
    let common_pkg = f
        .packages
        .as_ref()
        .ok()
        .and_then(|ps| ps.iter().find(|p| p.name == "nagios-common").cloned());
    checks.push(match (&nagios_pkg, &common_pkg, &f.nagios.source_install) {
        (Some(n), Some(_), Ok(false)) => chk(
            "nagios-rpm",
            S::Pass,
            format!("EPEL の Nagios {} が入っています", n.version),
            format!("EPEL Nagios {} is installed", n.version),
        ),
        (_, _, Ok(true)) => chk(
            "nagios-rpm",
            S::Fail,
            "RPM ではない Nagios のインストールが見つかりました",
            "a non-RPM Nagios installation was found",
        ),
        (Some(_), _, _) => chk(
            "nagios-rpm",
            S::Unknown,
            "nagios-common の状態を確認できませんでした",
            "the nagios-common state could not be confirmed",
        ),
        _ => chk(
            "nagios-rpm",
            S::Fail,
            "Nagios の RPM が見つかりません",
            "the Nagios RPM was not found",
        ),
    });

    // --- dedicated host / Apache other use (dedicated mode only) ---
    if inp.mode == crate::deploy::Mode::Dedicated {
        checks.push(match f.apache.dedicated {
            Tri::Yes => chk(
                "dedicated-host",
                S::Pass,
                "Apache は Nagios の公開にだけ使われています（専用ホスト）",
                "Apache serves only Nagios (a dedicated host)",
            ),
            Tri::No => chk(
                "dedicated-host",
                S::Fail,
                format!(
                    "Apache の他用途利用の可能性が {} 件の理由で示されました",
                    f.apache.dedicated_reasons.len()
                ),
                format!(
                    "Apache appears to serve other purposes ({} reasons)",
                    f.apache.dedicated_reasons.len()
                ),
            ),
            Tri::Unknown => chk(
                "dedicated-host",
                S::Unknown,
                "専用ホストかどうか判定できませんでした",
                "whether this is a dedicated host could not be determined",
            ),
        });
    } else {
        // --- coexistence: conservative Apache inspection + explicit ports ---
        let cf = &f.apache.coexist;
        let reasons = cf.reasons.join("; ");
        checks.push(match cf.status {
            crate::apachecfg::CoexistStatus::Ready => chk(
                "coexist-apache",
                S::Pass,
                "Apache 構成は共存モードの対応範囲内です（標準 nagios.conf、信頼済み設定、80/443 のみ）",
                "the Apache configuration is within the coexistence supported subset (stock nagios.conf, trusted configs, ports 80/443 only)",
            ),
            crate::apachecfg::CoexistStatus::Unsupported => chk(
                "coexist-apache",
                S::Fail,
                format!("Apache 構成は共存モードの対応範囲外です: {reasons}"),
                format!("the Apache configuration is outside the coexistence supported subset: {reasons}"),
            ),
            crate::apachecfg::CoexistStatus::Unknown => chk(
                "coexist-apache",
                S::Unknown,
                format!("Apache 構成の安全性を確認できませんでした: {reasons}"),
                format!("the Apache configuration could not be confirmed safe: {reasons}"),
            ),
        });
        checks.push(match &inp.coexist_reload {
            Ok(()) => chk(
                "coexist-reload",
                S::Pass,
                "Apache は active で graceful reload 可能です（MainPID あり、httpd@ instance なし）",
                "Apache is active and can be gracefully reloaded (MainPID present, no httpd@ instances)",
            ),
            Err(e) => chk(
                "coexist-reload",
                S::Fail,
                format!("Apache の稼働または reload 可否を確認できません: {e}"),
                format!("Apache running state or reload capability cannot be confirmed: {e}"),
            ),
        });
        let port_owner = f.apache.port_owners.as_ref().ok().cloned();
        let actual_ports = f.apache.listen_ports.as_ref().ok().cloned();
        let port_check = match inp.coexist {
            None => (
                S::Fail,
                "共存モードの HTTPS ポートが指定されていません".to_string(),
                "no coexistence HTTPS port was specified".to_string(),
            ),
            Some(s)
                if !s.valid()
                    || s.https_port == 80
                    || s.https_port == 443
                    || s.http_port.is_some_and(|p| p == 80 || p == 443) =>
            {
                (
                    S::Fail,
                    "共存ポートは 80/443 以外の有効なポートで指定してください".to_string(),
                    "coexistence ports must be valid and must not be 80/443".to_string(),
                )
            }
            Some(s) => {
                let candidates: Vec<u16> = [Some(s.https_port), s.http_port]
                    .into_iter()
                    .flatten()
                    .collect();
                let conflict_by_listener = port_owner
                    .as_ref()
                    .map(|m| candidates.iter().any(|p| m.contains_key(p)));
                let conflict_by_config = actual_ports
                    .as_ref()
                    .map(|ps| candidates.iter().any(|p| ps.contains(p)));
                let apache_on_old = port_owner.as_ref().map(|m| {
                    let old_ok = [80u16, 443]
                        .iter()
                        .any(|p| m.get(p).is_some_and(|v| v.iter().any(|x| x == "httpd")));
                    let other_bad = [80u16, 443].iter().any(|p| {
                        m.get(p)
                            .is_some_and(|v| v.iter().any(|x| x != "httpd" && x != "systemd"))
                    });
                    (old_ok, other_bad)
                });
                if conflict_by_listener == Some(true) || conflict_by_config == Some(true) {
                    (
                        S::Fail,
                        "指定ポートは既存の待受/ Apache Listen と競合します".to_string(),
                        "a selected port conflicts with an existing listener or Apache Listen"
                            .to_string(),
                    )
                } else if conflict_by_listener.is_none() || conflict_by_config.is_none() {
                    (
                        S::Unknown,
                        "待受ポートの競合を確認できませんでした".to_string(),
                        "port conflicts could not be confirmed".to_string(),
                    )
                } else if port_owner.is_none() {
                    (
                        S::Unknown,
                        "Apache の待受を確認できませんでした".to_string(),
                        "Apache listeners could not be confirmed".to_string(),
                    )
                } else {
                    match apache_on_old {
                        Some((true, false)) => (
                            S::Pass,
                            format!(
                                "指定ポート {} は空いており、Apache は既存 80/443 を維持しています",
                                candidates
                                    .iter()
                                    .map(u16::to_string)
                                    .collect::<Vec<_>>()
                                    .join("/")
                            ),
                            format!(
                                "selected port(s) {} are free and Apache keeps its existing 80/443 listeners",
                                candidates
                                    .iter()
                                    .map(u16::to_string)
                                    .collect::<Vec<_>>()
                                    .join("/")
                            ),
                        ),
                        Some((_, true)) => (
                            S::Fail,
                            "80/443 に Apache 以外のプロセスが待ち受けており共存構成を確認できません"
                                .to_string(),
                            "a non-Apache process listens on 80/443; coexistence cannot be established"
                                .to_string(),
                        ),
                        _ => (
                            S::Fail,
                            "Apache は 80/443 で稼働していません（共存モードは稼働中の Apache を対象にします）"
                                .to_string(),
                            "Apache is not listening on 80/443 (coexistence requires a running Apache)"
                                .to_string(),
                        ),
                    }
                }
            }
        };
        checks.push(chk(
            "coexist-ports",
            port_check.0,
            port_check.1,
            port_check.2,
        ));
    }

    // --- Apache units / current exposure / port conflict ---
    let httpd_unit = f.unit("httpd.service");
    checks.push(match httpd_unit {
        Some(u) => {
            chk(
                "apache-units",
                S::Info,
                format!(
                    "httpd.service は現在 {} です（導入時に正式な手順で扱います）",
                    u.get("ActiveState")
                        .map(String::as_str)
                        .unwrap_or("unknown")
                ),
                format!(
                "httpd.service is currently {} (handled by the formal procedure at introduction)",
                u.get("ActiveState").map(String::as_str).unwrap_or("unknown")
            ),
            )
        }
        None => chk(
            "apache-units",
            S::Unknown,
            "httpd.service の状態を確認できませんでした",
            "the httpd.service state could not be confirmed",
        ),
    });
    if inp.mode == crate::deploy::Mode::Dedicated {
        // TCP 80 and 443, IPv4 and IPv6 (the `ss` listing carries both
        // families; owners merged per port). Apache is identified by the
        // exact process name `httpd`, never a substring. An unconfirmed
        // owner is Unknown, never a pass (P41-NB01).
        let owners = f.apache.port_owners.as_ref().ok();
        let on_443 = owners.and_then(|m| m.get(&443).cloned());
        checks.push(match &on_443 {
            Some(v) if !v.is_empty() && v.iter().all(|s| s == "httpd") => chk(
                "current-exposure",
                S::Info,
                "現在は Apache が 443 を公開しています",
                "Apache currently publishes port 443",
            ),
            Some(v) if !v.is_empty() => chk(
                "current-exposure",
                S::Info,
                "443 を使用中のプロセスを確認しました（下記の競合確認を参照）",
                "a process using port 443 was confirmed (see the conflict checks below)",
            ),
            Some(_) => chk(
                "current-exposure",
                S::Unknown,
                "443 の公開プロセスの所有者を確認できませんでした",
                "the owner of the process publishing port 443 could not be confirmed",
            ),
            None => chk(
                "current-exposure",
                S::Info,
                "443 の公開プロセスは確認できませんでした",
                "no process publishing port 443 was confirmed",
            ),
        });
        for port in [80u16, 443u16] {
            let id: &'static str = if port == 80 {
                "port-80-conflict"
            } else {
                "port-443-conflict"
            };
            let verdict = match owners {
            None => (S::Unknown, format!("ポート {port} の使用状況を確認できませんでした"), format!("port {port} usage could not be confirmed")),
            Some(m) => match m.get(&port) {
                None => (
                    S::Pass,
                    format!("{port} 番ポート（IPv4/IPv6）に使用はありません"),
                    format!("no listener on port {port} (IPv4/IPv6)"),
                ),
                Some(v) if v.is_empty() => (
                    S::Unknown,
                    format!("{port} 番ポートの使用者は確認できませんでした"),
                    format!("the owner of port {port} could not be confirmed"),
                ),
                Some(v) if v.iter().all(|s| s == "httpd") => (
                    S::Pass,
                    format!("{port} 番ポートの競合はありません（Apache の使用は導入手順で扱います）"),
                    format!("no port {port} conflict (Apache's use is handled by the introduction procedure)"),
                ),
                Some(v) => {
                    let names = v
                        .iter()
                        .map(|s| crate::parse::sanitize(s))
                        .collect::<Vec<_>>()
                        .join(", ");
                    (
                        S::Fail,
                        format!("{port} 番ポートが Apache 以外（{names}）に使われており、導入時に競合します"),
                        format!("port {port} is used by non-Apache processes ({names}) and would conflict at introduction"),
                    )
                }
            },
        };
            checks.push(chk(id, verdict.0, verdict.1, verdict.2));
        }
    }

    // --- admin account / default password ---
    checks.push(match f.auth.admin_available {
        Tri::Yes => chk(
            "admin-account",
            S::Pass,
            "CGI の管理権限を持つアカウントが利用できます",
            "an account with CGI administrator rights is available",
        ),
        Tri::No => chk(
            "admin-account",
            S::Fail,
            "CGI の管理権限を持つアカウントがありません",
            "no account with CGI administrator rights exists",
        ),
        Tri::Unknown => chk(
            "admin-account",
            S::Unknown,
            "管理権限アカウントの有無を確認できませんでした",
            "administrator availability could not be confirmed",
        ),
    });
    let entries = f.auth.entries.as_ref().ok();
    let any_default = entries.is_some_and(|es| es.iter().any(|e| e.default_password == Tri::Yes));
    let any_unknown_pw =
        entries.is_some_and(|es| es.iter().any(|e| e.default_password == Tri::Unknown));
    checks.push(match (entries, any_default, any_unknown_pw) {
        (_, true, _) => chk(
            "default-password",
            S::Fail,
            "既定パスワードのアカウントが残っています。先に変更してください",
            "an account still uses the default password; change it first",
        ),
        (Some(es), false, false) if !es.is_empty() => chk(
            "default-password",
            S::Pass,
            "既定パスワードのアカウントはありません",
            "no account uses the default password",
        ),
        _ => chk(
            "default-password",
            S::Unknown,
            "パスワードの状態を確認できませんでした",
            "password states could not be confirmed",
        ),
    });

    // --- TLS generation (in-tree rcgen; openssl is not required) ---
    checks.push(match inp.tls_generation {
        Some(true) => chk(
            "tls",
            S::Pass,
            "自己署名証明書は製品内蔵の生成機能（rcgen）で用意できます。openssl は不要です",
            "a self-signed certificate can be generated with the built-in rcgen support; openssl is not required",
        ),
        Some(false) => chk(
            "tls",
            S::Fail,
            "自己署名証明書を生成できませんでした",
            "a self-signed certificate could not be generated",
        ),
        None => chk(
            "tls",
            S::Unknown,
            "証明書生成手段を確認できませんでした",
            "certificate generation could not be confirmed",
        ),
    });

    // --- systemd / isolation ---
    checks.push(match f.os.systemd {
        Ok(v) if v >= 219 => chk(
            "systemd",
            S::Pass,
            format!("systemd {} が利用できます", v),
            format!("systemd {} is available", v),
        ),
        Ok(v) => chk(
            "systemd",
            S::Fail,
            format!("systemd {} は古すぎます", v),
            format!("systemd {} is too old", v),
        ),
        Err(_) => chk(
            "systemd",
            S::Unknown,
            "systemd の版を確認できませんでした",
            "the systemd version could not be confirmed",
        ),
    });
    checks.push(chk(
        "isolation",
        S::Info,
        format!(
            "SELinux: {} / auditd: {}（隔離は unit と製品seccompで成立させます）",
            f.isolation
                .selinux_mode
                .as_ref()
                .map(|s| s.as_str())
                .unwrap_or("unknown"),
            f.isolation.auditd_state.as_deref().unwrap_or("unknown")
        ),
        format!(
            "SELinux: {} / auditd: {} (isolation comes from the units and the product seccomp)",
            f.isolation
                .selinux_mode
                .as_ref()
                .map(|s| s.as_str())
                .unwrap_or("unknown"),
            f.isolation.auditd_state.as_deref().unwrap_or("unknown")
        ),
    ));

    // --- CGI / FIFO trust ---
    checks.push(match f.nagios.cgi_cfg_trust {
        PathTrust::Verified => chk(
            "cgi-trust",
            S::Pass,
            "cgi.cfg のパスとファイルは検証済みです（root だけが変更できます）",
            "the cgi.cfg path and file are verified (only root can change them)",
        ),
        // Phase 4-6 (AT-R1-NB01): the path, or the file itself (owned by
        // root, not writable by group or others, one link). Phase 4-6-R1
        // (P46-B01): name the concrete runtime trust issue.
        PathTrust::Unverified => {
            let (ja, en) = crate::el7::cgi_cfg_issue_words(f.nagios.cgi_cfg_issue);
            chk(
                "cgi-trust",
                S::Unknown,
                format!("cgi.cfg の信頼を確認できませんでした（理由: {ja}。ファイルは root 所有、group と other の書込み不可、リンク 1 つ、ACL なし、親ディレクトリも root だけが変更できる必要があります）"),
                format!("the trust of the cgi.cfg path or file could not be confirmed (reason: {en}; the file must be owned by root, not writable by group or others, with one link, no ACL, and a parent directory only root can change)"),
            )
        }
    });
    // FIFO trust (P41-NB03): kind alone is never enough — path trust of
    // the FIFO and its directory, owner/group and mode are all
    // considered, mirroring (not replacing) the identity re-check the
    // cmd helper performs at write time in Phase 4-2.
    let fifo_fact = f.nagios.paths.iter().find(|p| p.label == "command_file");
    let fifo_dir_fact = f
        .nagios
        .paths
        .iter()
        .find(|p| p.label == "command_file_dir");
    checks.push(match fifo_fact {
        Some(pf) => match &pf.meta {
            Err(_) => chk(
                "fifo-trust",
                S::Unknown,
                "外部コマンドFIFOを確認できませんでした",
                "the external command FIFO could not be confirmed",
            ),
            Ok(m) if m.kind != Kind::Fifo => chk(
                "fifo-trust",
                S::Fail,
                "外部コマンドFIFOの種類が想定と異なります",
                "the external command FIFO has an unexpected type",
            ),
            Ok(m) if pf.trust != PathTrust::Verified => chk(
                "fifo-trust",
                S::Unknown,
                "外部コマンドFIFOのパス信頼を確認できませんでした",
                "the external command FIFO path trust could not be confirmed",
            ),
            Ok(m) if m.mode & 0o002 != 0 => chk(
                "fifo-trust",
                S::Fail,
                format!(
                    "外部コマンドFIFOが world-writable です（uid {} / gid {} / mode {:o}）",
                    m.uid, m.gid, m.mode
                ),
                format!(
                    "the external command FIFO is world-writable (uid {} / gid {} / mode {:o})",
                    m.uid, m.gid, m.mode
                ),
            ),
            Ok(m) if m.mode & 0o020 != 0 => chk(
                "fifo-trust",
                S::Unknown,
                format!(
                    "外部コマンドFIFOは group-writable です（uid {} / gid {} / mode {:o}）。所有者・group・実接続先の最終確認は送信時に行われますが、planだけでは確認できません",
                    m.uid, m.gid, m.mode
                ),
                format!(
                    "the external command FIFO is group-writable (uid {} / gid {} / mode {:o}); peer identity is re-verified at send time, which plan alone cannot confirm",
                    m.uid, m.gid, m.mode
                ),
            ),
            Ok(m) => {
                let dir_ok = fifo_dir_fact.is_none_or(|d| d.trust == PathTrust::Verified);
                if dir_ok {
                    chk(
                        "fifo-trust",
                        S::Pass,
                        format!(
                            "外部コマンドFIFOのパス・所有者・権限は想定どおりです（uid {} / gid {} / mode {:o}）",
                            m.uid, m.gid, m.mode
                        ),
                        format!(
                            "the external command FIFO path, owner and mode are as expected (uid {} / gid {} / mode {:o})",
                            m.uid, m.gid, m.mode
                        ),
                    )
                } else {
                    chk(
                        "fifo-trust",
                        S::Unknown,
                        "外部コマンドFIFOのディレクトリの信頼を確認できませんでした",
                        "the external command FIFO directory trust could not be confirmed",
                    )
                }
            }
        },
        None => chk(
            "fifo-trust",
            S::Unknown,
            "外部コマンドFIFOの情報がありません",
            "no external command FIFO information",
        ),
    });

    // --- existing installation / transaction / rollback feasibility ---
    let v = &inp.view;
    let state = v.state;
    checks.push(match &v.ledger {
        Some(l) => chk(
            "existing-installation",
            S::Info,
            format!(
                "台帳に記録があります（状態: {}、操作: {}、管理資産: {}件）",
                state.code(),
                l.op.as_str(),
                l.managed.len()
            ),
            format!(
                "a ledger record exists (state: {}, operation: {}, managed assets: {})",
                state.code(),
                l.op.as_str(),
                l.managed.len()
            ),
        ),
        None if v.ledger_error.is_some() => chk(
            "existing-installation",
            S::Fail,
            "変更台帳を確認できませんでした（破損の可能性）",
            "the change ledger could not be confirmed (possibly corrupt)",
        ),
        None => match v.unrecorded {
            AssetPresence::Present => chk(
                "existing-installation",
                S::Fail,
                "台帳がないのに Nagiwrap の管理資産が残っています（未導入とは判定しません）",
                "no ledger exists but Nagiwrap-managed assets remain (not judged simply not-installed)",
            ),
            AssetPresence::Unknown => chk(
                "existing-installation",
                S::Unknown,
                "台帳はありませんが、管理資産の有無を確認できませんでした（未導入とは判定しません）",
                "no ledger exists, but whether Nagiwrap assets remain could not be confirmed (not judged not-installed)",
            ),
            AssetPresence::Absent => chk(
                "existing-installation",
                S::Pass,
                "Nagiwrap の導入記録はありません（未導入）",
                "no Nagiwrap installation is recorded (not installed)",
            ),
        },
    });
    checks.push(match &v.ledger {
        Some(l) if l.phase.is_incomplete() => chk(
            "incomplete-transaction",
            S::Fail,
            "未完了のトランザクションがあります。復旧判断が必要です",
            "an incomplete transaction exists; a recovery decision is needed",
        ),
        Some(l) if l.phase == Phase::Failed => chk(
            "incomplete-transaction",
            S::Fail,
            format!(
                "前回のトランザクションは失敗として記録されています（{}）。復旧判断なしに新しい変更は開始できません",
                l.failure.map_or("-", |k| k.as_str())
            ),
            format!(
                "the previous transaction is recorded as failed ({}); a new change cannot begin without a recovery decision",
                l.failure.map_or("-", |k| k.as_str())
            ),
        ),
        _ => chk(
            "incomplete-transaction",
            S::Pass,
            "未完了のトランザクションはありません",
            "no incomplete transaction exists",
        ),
    });
    checks.push(match &v.ledger {
        Some(l)
            if matches!(
                l.phase,
                Phase::Preparing | Phase::Applied | Phase::RolledBack | Phase::Removed
            ) =>
        {
            match v.reconcile {
                ReconcileStatus::Drift => chk(
                    "rollback-feasibility",
                    S::Fail,
                    "台帳と実際の状態が一致せず、復帰可能性を保証できません",
                    "the ledger and reality diverge; recovery cannot be assured",
                ),
                ReconcileStatus::Unknown => chk(
                    "rollback-feasibility",
                    S::Unknown,
                    "台帳と実態の照合を確認できないため、復帰可能とは断定しません",
                    "ledger-vs-reality reconciliation is unconfirmed; recovery is not asserted",
                ),
                ReconcileStatus::Match => chk(
                    "rollback-feasibility",
                    S::Pass,
                    "導入前基準状態と管理資産が台帳に保持され、実態とも一致しています",
                    "the pre-introduction baseline and the managed assets are kept in the ledger and match reality",
                ),
            }
        }
        Some(l) if l.phase == Phase::Failed => chk(
            "rollback-feasibility",
            S::Fail,
            "失敗したトランザクションの復旧判断が先に必要です",
            "a recovery decision for the failed transaction is needed first",
        ),
        Some(_) => chk(
            "rollback-feasibility",
            S::Unknown,
            "実行中または中断したトランザクションがあるため、復帰可能性はまだ判定できません",
            "a transaction is in flight or interrupted; recovery feasibility cannot be judged yet",
        ),
        None if v.ledger_error.is_some() => chk(
            "rollback-feasibility",
            S::Fail,
            "台帳が確認できないため復帰可能性を判定できません",
            "recovery cannot be judged because the ledger cannot be confirmed",
        ),
        None if v.unrecorded != AssetPresence::Absent => chk(
            "rollback-feasibility",
            S::Unknown,
            "台帳がないため復帰可能性を確認できません",
            "recovery cannot be confirmed without a ledger",
        ),
        None => chk(
            "rollback-feasibility",
            S::Info,
            "未導入のため復帰対象はありません",
            "not installed; there is nothing to recover",
        ),
    });
    // --- ledger lock state (P41-NB04) ---
    checks.push(match v.lock {
        LockState::Held => chk(
            "ledger-lock",
            S::Info,
            "台帳のトランザクションが実行中です",
            "a ledger transaction is currently running",
        ),
        LockState::Unknown => chk(
            "ledger-lock",
            S::Unknown,
            "台帳ロックの状態を確認できませんでした（未保持とは扱いません）",
            "the ledger lock state could not be confirmed (not treated as not-held)",
        ),
        LockState::Invalid => chk(
            "ledger-lock",
            S::Fail,
            "台帳ロックファイルが不正な状態です",
            "the ledger lock file is in an invalid state",
        ),
        _ => chk(
            "ledger-lock",
            S::Pass,
            "台帳ロックは保持されていません",
            "the ledger lock is not held",
        ),
    });
    // --- operations the start table would allow (P41-R1-B02) ---
    let ops = operations_summary(v);
    checks.push(chk(
        "next-operations",
        S::Info,
        format!("開始判定: {}", ops),
        format!("start decisions: {}", ops),
    ));
    // --- publication path (Phase 4-2) ---
    // plan is read-only and uses no network: the loopback check of the
    // published path runs inside apply (before completion is recorded).
    checks.push(match (v.state, v.reconcile) {
        (InstallState::NotInstalled, _) | (InstallState::Removed, _) => chk(
            "publication-reconcile",
            S::Info,
            "apply は切替後に公開経路（HTTPS・HTTP リダイレクト・ログイン必須）を loopback で検証し、合格した場合だけ完了を記録します",
            "apply verifies the published path (HTTPS, HTTP redirect, login required) over loopback after the switch and records completion only when it passes",
        ),
        (_, ReconcileStatus::Match) => chk(
            "publication-reconcile",
            S::Pass,
            "台帳・配置・unit 状態・公開リンクが一致しています",
            "the ledger, the layout, the unit states and the publication links agree",
        ),
        (_, ReconcileStatus::Drift) => chk(
            "publication-reconcile",
            S::Fail,
            "台帳と実際の状態が一致しません（詳細は nagiwrap status）",
            "the ledger and the actual state differ (see nagiwrap status)",
        ),
        _ => chk(
            "publication-reconcile",
            S::Unknown,
            "台帳と実際の状態の一致を確認できませんでした",
            "agreement between the ledger and the actual state could not be confirmed",
        ),
    });

    // --- formal units (Phase 4-2) ---
    checks.push(if inp.formal_units_present {
        chk(
            "formal-units",
            S::Pass,
            "正式 unit はこのバイナリに同梱されています（apply が配置します）",
            "the formal units are built into this binary (apply places them)",
        )
    } else {
        chk(
            "formal-units",
            S::Fail,
            "この OS 向けの正式 unit がありません",
            "there are no formal units for this OS",
        )
    });

    let decision = if checks.iter().any(|c| c.status == CheckStatus::Fail) {
        Decision::NotReady
    } else if checks.iter().any(|c| c.status == CheckStatus::Unknown) {
        Decision::Unknown
    } else {
        Decision::Ready
    };

    let (planned, unchanged) = if inp.mode == crate::deploy::Mode::Coexist {
        (
            planned_changes_coexist(inp.coexist),
            unchanged_items_coexist(),
        )
    } else {
        (planned_changes(), unchanged_items())
    };
    Plan {
        decision,
        install_state: state,
        mode: inp.mode,
        checks,
        planned,
        unchanged,
    }
}

/// `apply=begin rollback=no_op uninstall=no_op` from the start table.
pub fn operations_summary(v: &LedgerView) -> String {
    [Op::Apply, Op::Rollback, Op::Uninstall]
        .iter()
        .map(|op| format!("{}={}", op.as_str(), v.decision(*op).code()))
        .collect::<Vec<_>>()
        .join(" ")
}

fn t<'a>(l: Lang, ja: &'a str, en: &'a str) -> &'a str {
    match l {
        Lang::Ja => ja,
        Lang::En => en,
    }
}

/// The plain-text plan (Japanese by default).
pub fn render_text(p: &Plan, l: Lang) -> String {
    let mut o = String::new();
    let head = match p.decision {
        Decision::Ready => t(l, "導入の準備ができています", "Ready for introduction"),
        Decision::NotReady => t(
            l,
            "現時点では導入できません（問題を確認してください）",
            "Cannot be introduced yet (see the problems below)",
        ),
        Decision::Unknown => t(
            l,
            "導入可否を判定できませんでした（未確認があります）",
            "Introduction readiness could not be determined (unconfirmed items exist)",
        ),
    };
    o.push_str(&format!("{}: {}\n", t(l, "判定", "Judgment"), head));
    o.push_str(&format!(
        "{}{}: {}\n",
        t(l, "現在の導入状態", "Current installation state"),
        "",
        p.install_state.code()
    ));
    o.push_str(&format!("\n{}\n", t(l, "確認項目", "Checks")));
    for c in &p.checks {
        let mark = match c.status {
            CheckStatus::Pass => "OK",
            CheckStatus::Fail => "NG",
            CheckStatus::Unknown => "? ",
            CheckStatus::Info => "i ",
        };
        let detail = match l {
            Lang::Ja => &c.detail_ja,
            Lang::En => &c.detail_en,
        };
        o.push_str(&format!("  [{}] {}: {}\n", mark, c.id, detail));
    }
    o.push_str(&format!(
        "\n{}\n",
        t(l, "予定される変更", "Planned changes")
    ));
    for (ja, en) in &p.planned {
        o.push_str(&format!(
            "  - {}\n",
            match l {
                Lang::Ja => ja,
                Lang::En => en,
            }
        ));
    }
    o.push_str(&format!("\n{}\n", t(l, "変更しないもの", "Unchanged")));
    for (ja, en) in &p.unchanged {
        o.push_str(&format!(
            "  - {}\n",
            match l {
                Lang::Ja => ja,
                Lang::En => en,
            }
        ));
    }
    let next = match p.decision {
        Decision::Ready => t(
            l,
            "次: 準備ができています。導入するときは root で nagiwrap apply を明示的に実行してください（自動では導入しません）",
            "Next: ready. To introduce, run nagiwrap apply as root explicitly (nothing is introduced automatically)",
        ),
        Decision::NotReady => t(
            l,
            "次: 上記の問題を解消してください。apply はまだ実行できません",
            "Next: resolve the problems above. apply cannot be run yet",
        ),
        Decision::Unknown => t(
            l,
            "次: 未確認項目を確認してください",
            "Next: confirm the unconfirmed items",
        ),
    };
    o.push_str(&format!("\n{}\n", next));
    o
}

/// The JSON plan: stable ids and statuses for machine judgment.
pub fn to_json(p: &Plan, l: Lang) -> serde_json::Value {
    serde_json::json!({
        "schema": 1,
        "decision": p.decision.code(),
        "install_state": p.install_state.code(),
        "checks": p.checks.iter().map(|c| serde_json::json!({
            "id": c.id,
            "status": c.status.code(),
            "detail": match l { Lang::Ja => &c.detail_ja, Lang::En => &c.detail_en },
            "detail_ja": c.detail_ja,
            "detail_en": c.detail_en,
        })).collect::<Vec<_>>(),
        "planned_changes": p.planned.iter().map(|(ja, en)| match l {
            Lang::Ja => ja.clone(),
            Lang::En => en.clone(),
        }).collect::<Vec<_>>(),
        "unchanged": p.unchanged.iter().map(|(ja, en)| match l {
            Lang::Ja => ja.clone(),
            Lang::En => en.clone(),
        }).collect::<Vec<_>>(),
    })
}

/// The plain-text `nagiwrap status` (read-only): the state, the problem
/// if any, and what the start table would allow next.
pub fn render_status(v: &LedgerView, l: Lang) -> String {
    let state = v.state;
    let mut o = String::new();
    o.push_str(&format!(
        "{}: {}\n",
        t(l, "導入状態", "Installation state"),
        state.code()
    ));
    o.push_str(&render_current(v, l));
    match &v.ledger {
        Some(lg) => {
            o.push_str(&format!(
                "{}: {} / {}\n",
                t(l, "トランザクション", "Transaction"),
                lg.op.as_str(),
                lg.phase.as_str(),
            ));
            o.push_str(&format!(
                "{}: {}\n",
                t(l, "更新時刻", "Updated at"),
                lg.updated_at
            ));
            let managed = lg
                .managed
                .iter()
                .filter(|a| a.state == crate::ledger::AssetState::Managed)
                .count();
            o.push_str(&format!(
                "{}: {} / {}\n",
                t(
                    l,
                    "管理資産（管理中/登録）",
                    "Managed assets (managed/registered)"
                ),
                managed,
                lg.managed.len()
            ));
            let unconfirmed = lg
                .managed
                .iter()
                .filter(|a| a.state == crate::ledger::AssetState::Unconfirmed)
                .count();
            if unconfirmed > 0 {
                o.push_str(&format!(
                    "{}: {}\n",
                    t(
                        l,
                        "所有を確認できない資産（中断した apply が作った可能性があり、削除しません）",
                        "Unconfirmed assets (an interrupted apply may have made them; never removed)"
                    ),
                    unconfirmed
                ));
            }
            if let Some(f) = &lg.failure {
                o.push_str(&format!(
                    "{}: {}\n",
                    t(l, "失敗の種類", "Failure kind"),
                    f.as_str()
                ));
            }
        }
        None if v.ledger_error.is_some() => {
            o.push_str(&format!(
                "{}\n",
                t(
                    l,
                    "変更台帳を確認できませんでした（未導入とは扱いません）",
                    "The change ledger could not be confirmed (not treated as not installed)"
                )
            ));
        }
        None => {
            o.push_str(&format!(
                "{}\n",
                t(
                    l,
                    "変更台帳はありません（未導入、または台帳を作成する前に失敗しました）",
                    "No change ledger exists (not installed, or a failure before it was created)"
                )
            ));
            if v.unrecorded == AssetPresence::Unknown {
                o.push_str(&format!(
                    "{}\n",
                    t(
                        l,
                        "管理資産の有無を確認できませんでした（資産なしとは扱いません）",
                        "Whether Nagiwrap assets remain could not be confirmed (not treated as none)"
                    )
                ));
            }
        }
    }
    match v.reconcile {
        ReconcileStatus::Drift => {
            o.push_str(&format!(
                "{}\n",
                t(
                    l,
                    "台帳と実際の状態が一致しません（管理対象外の変更の可能性）",
                    "The ledger and reality diverge (possible unmanaged change)"
                )
            ));
        }
        ReconcileStatus::Unknown => {
            if v.ledger.is_some() {
                o.push_str(&format!(
                    "{}\n",
                    t(
                        l,
                        "台帳と実際の状態の照合を確認できませんでした（一致とは扱いません）",
                        "Ledger-vs-reality reconciliation could not be confirmed (not treated as matching)"
                    )
                ));
            }
        }
        ReconcileStatus::Match => {}
    }
    // P42-NB05: the three things status can and cannot tell apart
    if v.ledger.is_some() {
        let units = if v
            .reasons
            .iter()
            .any(|r| r.starts_with("unit ") || r.contains("systemd"))
        {
            t(
                l,
                "記録と一致しない、または確認できません",
                "differ from the record or cannot be confirmed",
            )
        } else if v.reconcile == ReconcileStatus::Match {
            t(l, "記録と一致", "as recorded")
        } else {
            t(l, "下の理由を参照", "see the reasons below")
        };
        o.push_str(&format!(
            "{}: {}\n",
            t(l, "systemd unit の状態", "systemd unit states"),
            units
        ));
        let listeners = if v.reasons.iter().any(|r| {
            r.contains("ports 80/443")
                || r.contains("port 4")
                || r.contains("port 8")
                || r.contains("listener")
        }) {
            t(
                l,
                "記録と一致しない、または確認できません",
                "differ from the record or cannot be confirmed",
            )
        } else if v.reconcile == ReconcileStatus::Match {
            t(
                l,
                "記録と一致（待受プロセスとアドレスだけ。応答内容は確認していません）",
                "as recorded (processes and addresses only; the answers are not checked)",
            )
        } else {
            t(l, "下の理由を参照", "see the reasons below")
        };
        o.push_str(&format!(
            "{}: {}\n",
            t(l, "ポート 80/443 の待受", "Listeners on ports 80/443"),
            listeners
        ));
    }
    o.push_str(&format!(
        "{}\n",
        t(
            l,
            "公開経路の応答: status では検査しません（status は通信を行いません。応答の検査は apply / rollback / uninstall の完了時だけです）",
            "Publication path answers: not checked by status (status makes no connection; the answers are checked only when apply / rollback / uninstall complete)"
        )
    ));
    for r in v.reasons.iter().take(20) {
        o.push_str(&format!("  - {}\n", crate::parse::sanitize(r)));
    }
    if v.reasons.len() > 20 {
        o.push_str(&format!("  - … ({})\n", v.reasons.len() - 20));
    }
    // P42-NB07: what is unknown only for lack of privilege
    if !v.privileged
        && (v.ledger_error.is_some()
            || v.reconcile == ReconcileStatus::Unknown
            || v.lock == LockState::Unknown
            || v.unrecorded == AssetPresence::Unknown)
    {
        o.push_str(&format!(
            "{}\n",
            t(
                l,
                "注意: root 以外では変更台帳（root だけが読めます）や一部のファイルを確認できないため、unknown と表示されることがあります。正確な状態は sudo nagiwrap status で確認してください",
                "Note: without root the change ledger (readable by root only) and some files cannot be examined, so the state may show as unknown. Run sudo nagiwrap status for the exact state"
            )
        ));
    }
    match v.lock {
        LockState::Unknown => {
            o.push_str(&format!(
                "{}\n",
                t(
                    l,
                    "台帳ロックの状態を確認できませんでした（未保持とは扱いません）",
                    "The ledger lock state could not be confirmed (not treated as not-held)"
                )
            ));
        }
        LockState::Invalid => {
            o.push_str(&format!(
                "{}\n",
                t(
                    l,
                    "台帳ロックファイルが不正な状態です",
                    "The ledger lock file is in an invalid state"
                )
            ));
        }
        _ => {}
    }
    o.push_str(&format!(
        "{}: {}\n",
        t(l, "開始判定", "Start decisions"),
        operations_summary(v)
    ));
    let refresh = v.ledger.as_ref().is_some_and(crate::ledger::is_refresh);
    let next = match state {
        InstallState::Failed | InstallState::Interrupted if refresh => t(
            l,
            "次: 導入済みの状態での apply（更新）が失敗または中断しました。Apache は mask されたままで、公開していません。原因を取り除いてから root で nagiwrap apply を再実行すると続きから更新します。導入前の公開経路に戻すには nagiwrap rollback、削除は nagiwrap uninstall（これらは Apache を公開します）。台帳やロックファイルを手動で編集・削除しないでください",
            "Next: an apply in the applied state (a refresh) failed or was interrupted. Apache stays masked and is not published. Remove the cause, then run nagiwrap apply again as root to resume. nagiwrap rollback restores the publication path from before the introduction and nagiwrap uninstall removes (both publish Apache). Do not edit or delete the ledger or the lock file by hand",
        ),
        InstallState::Failed | InstallState::Interrupted => t(
            l,
            "次: 失敗または中断したトランザクションがあります。apply は開始できず、自動変更は行われません。導入前の公開経路に戻すには nagiwrap rollback、削除するには nagiwrap uninstall を明示的に実行してください。台帳やロックファイルを手動で編集・削除しないでください",
            "Next: a failed or interrupted transaction exists. apply cannot start and nothing is changed automatically. To restore the publication path from before the introduction, run nagiwrap rollback; to remove, run nagiwrap uninstall, explicitly. Do not edit or delete the ledger or the lock file by hand",
        ),
        InstallState::Unknown => t(
            l,
            "次: 台帳または実態の状態を確認できません。新しい変更は開始できません（台帳を手動で編集・削除しないでください）",
            "Next: the ledger or reality cannot be confirmed. A new change cannot begin (do not edit or delete the ledger by hand)",
        ),
        InstallState::DriftDetected => t(
            l,
            "次: 台帳と実際の状態の差異を確認してください。自動修復は行いません。導入済みの記録なら、Apache の mask が失われた場合などは nagiwrap apply で Apache を公開せずに直せます（それ以外の差異では何も変更せずに止まります）。nagiwrap rollback / uninstall も明示的に実行できます。いずれも変更の前にすべての資産を記録と照合し、Nagiwrap が作ったと確認できない物が 1 つでもあれば何も変更せずに止まります（その物は残します）",
            "Next: confirm the divergence between the ledger and reality. Nothing is repaired automatically. For a completed introduction, nagiwrap apply repairs a lost Apache mask and the like without publishing Apache (any other divergence stops it before any change); nagiwrap rollback / uninstall can also be run explicitly. Each checks every asset against the record before any change and stops without changing anything if one is not confirmed as Nagiwrap's (it is left in place)",
        ),
        InstallState::OrphanedAssets => t(
            l,
            "次: 台帳がないのに、上に挙げた物が Nagiwrap の管理資産の名前で存在します。以前の導入の残りか、第三者の物かを確認し、不要なら管理者が移動してから再実行してください。自動では変更・削除しません。台帳を手動で作成・編集しないでください",
            "Next: without a ledger, what is listed above exists under the names of Nagiwrap's managed assets. Check whether it is left from an earlier introduction or a third party's; if it is not needed, move it away as the administrator and run again. Nothing is changed or removed automatically. Do not create or edit a ledger by hand",
        ),
        InstallState::NotInstalled => t(
            l,
            "次: nagiwrap plan で導入前の確認ができます。導入は root で nagiwrap apply を明示的に実行します",
            "Next: run nagiwrap plan to check before introduction. To introduce, run nagiwrap apply as root explicitly",
        ),
        InstallState::RolledBack => t(
            l,
            "次: 導入前の Apache の公開経路に戻っています（Nagiwrap が保護していた経路です）。管理資産と導入前基準状態は台帳に保持されています。再導入は nagiwrap apply、削除は nagiwrap uninstall",
            "Next: Apache's publication path from before the introduction is back (the path Nagiwrap protected). The managed assets and the pre-introduction baseline are kept in the ledger. Re-introduce with nagiwrap apply; remove with nagiwrap uninstall",
        ),
        _ => t(
            l,
            "次: nagiwrap plan で状態を確認できます。変更操作（apply / rollback / uninstall）は root で明示的に実行します",
            "Next: run nagiwrap plan to check the state. The changing operations (apply / rollback / uninstall) are run explicitly as root",
        ),
    };
    o.push_str(&format!("{}\n", next));
    o
}

/// Phase 4-3-R1 (P43-A06): the current protection and usability (judged
/// now, apart from the installation state), its reasons and the next
/// command (shared by status, guide and the bare `nagiwrap`).
pub fn render_current(v: &LedgerView, l: Lang) -> String {
    let c = &v.current;
    let mut o = format!(
        "{}: {}\n",
        t(l, "現在の状態", "Current state"),
        c.kind.label(l)
    );
    for (ja, en) in c.reasons.iter().take(10) {
        o.push_str(&format!(
            "  - {}\n",
            crate::parse::sanitize(match l {
                Lang::Ja => ja,
                Lang::En => en,
            })
        ));
    }
    if !c.facets.is_empty() {
        let word = |k: &str, v: &str| -> String {
            let name = match k {
                "apache" => t(l, "Apache", "Apache"),
                "publication" => t(l, "公開", "publication"),
                "sign_in" => t(l, "認証", "sign-in"),
                "cgi" => t(l, "CGI", "CGI"),
                "mode" => t(l, "モード", "mode"),
                "legacy_nagios" => t(l, "旧Nagios経路", "legacy Nagios route"),
                "server_apache" => t(l, "Apache稼働", "Apache"),
                _ => t(l, "外部コマンド", "commands"),
            };
            let val = match v {
                "blocked" => t(l, "遮断", "blocked"),
                "start_path_remains" => t(l, "起動経路あり", "start path remains"),
                "listening" => t(l, "待受中", "listening"),
                "stopped" => t(l, "停止", "stopped"),
                "available" => t(l, "利用可", "available"),
                "unavailable" => t(l, "利用不可", "unavailable"),
                "dedicated" => t(l, "専用", "dedicated"),
                "coexist" => t(l, "共存", "coexist"),
                "disabled" => t(l, "無効化済み", "disabled"),
                "exposed" => t(l, "露出", "exposed"),
                "running" => t(l, "稼働中", "running"),
                _ => t(l, "未確認", "unconfirmed"),
            };
            format!("{name} {val}")
        };
        let parts: Vec<String> = c.facets.iter().map(|(k, v)| word(k, v)).collect();
        o.push_str(&format!(
            "{}: {}\n",
            t(l, "利用状態", "Usage"),
            parts.join(" / ")
        ));
    }
    let next = match l {
        Lang::Ja => &c.next.0,
        Lang::En => &c.next.1,
    };
    o.push_str(&format!(
        "{}: {}\n",
        t(l, "次の操作", "Next command"),
        crate::parse::sanitize(next)
    ));
    o
}

/// The JSON status.
pub fn status_json(v: &LedgerView) -> serde_json::Value {
    let ledger = v.ledger.as_ref();
    serde_json::json!({
        "schema": 2,
        "install_state": v.state.code(),
        "mode": ledger.map(|l| l.mode.as_str()),
        "coexist_ports": ledger.and_then(|l| l.coexist.as_ref()).map(|c| serde_json::json!({
            "https_port": c.spec.https_port,
            "http_port": c.spec.http_port,
        })),
        "phase": ledger.map(|l| l.phase.as_str()),
        "op": ledger.map(|l| l.op.as_str()),
        "updated_at": ledger.map(|l| l.updated_at),
        "failure": ledger.and_then(|l| l.failure.map(|k| k.as_str())),
        "managed_assets": ledger.map(|l| l.managed.len()),
        "managed_assets_active": ledger.map(|l| l.managed.iter().filter(|a| a.state == crate::ledger::AssetState::Managed).count()),
        "unrecorded_assets": if ledger.is_none() && v.ledger_error.is_none() { Some(v.unrecorded.code()) } else { None },
        "ledger_error": v.ledger_error,
        "reconcile": v.reconcile.code(),
        "drift": v.reconcile == ReconcileStatus::Drift,
        "reasons": v.reasons.iter().take(50).map(|r| crate::parse::sanitize(r)).collect::<Vec<_>>(),
        "managed_assets_unconfirmed": ledger.map(|l| l.managed.iter().filter(|a| a.state == crate::ledger::AssetState::Unconfirmed).count()),
        "publication_path_checked": false,
        "privileged": v.privileged,
        "lock_state": v.lock.code(),
        "lock_held": v.lock == LockState::Held,
        "operations": {
            "apply": v.decision(Op::Apply).code(),
            "rollback": v.decision(Op::Rollback).code(),
            "uninstall": v.decision(Op::Uninstall).code(),
        },
        "formal_operations": "available",
        "current": {
            "state": v.current.kind.code(),
            "reasons": v.current.reasons.iter().take(20).map(|(_, en)| crate::parse::sanitize(en)).collect::<Vec<_>>(),
            "next": crate::parse::sanitize(&v.current.next.1),
            "facets": v.current.facets.iter().map(|(k, x)| (k.to_string(), serde_json::Value::from(*x))).collect::<serde_json::Map<String, serde_json::Value>>(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_exit_codes() {
        assert_eq!(Decision::Ready.exit_code(), 0);
        assert_eq!(Decision::NotReady.exit_code(), 2);
        assert_eq!(Decision::Unknown.exit_code(), 3);
    }

    #[test]
    fn render_is_read_only_text() {
        let p = Plan {
            decision: Decision::NotReady,
            install_state: InstallState::NotInstalled,
            mode: crate::deploy::Mode::Dedicated,
            checks: vec![Check {
                id: "formal-units",
                status: CheckStatus::Fail,
                detail_ja: "正式unitがまだ配置されていません（Phase 4-2で実装します）".into(),
                detail_en: "the formal units are not placed yet (implemented in Phase 4-2)".into(),
            }],
            planned: planned_changes(),
            unchanged: unchanged_items(),
        };
        let ja = render_text(&p, Lang::Ja);
        assert!(ja.contains("判定:"));
        assert!(ja.contains("formal-units"));
        let en = render_text(&p, Lang::En);
        assert!(en.contains("Judgment:"));
        let j = to_json(&p, Lang::Ja);
        assert_eq!(j["decision"], "not_ready");
        assert_eq!(j["checks"][0]["status"], "fail");
    }
}
