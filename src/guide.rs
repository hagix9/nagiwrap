//! `nagiwrap guide` and `nagiwrap` with no arguments (Phase 2-2, Owner
//! ruling P2-2-O10): what the situation is, what the problem is, what to
//! do and the exact command, or that nothing is needed, in about one
//! screen. Japanese by default, English with `--lang en`.
//!
//! The guide is built only from the result of the read-only `scan`
//! (`report::scan`, the same judgment) and the number of trust anchors of
//! this build. It writes nothing, uses no network, runs no update, apply
//! or rollback, changes no permission and asks no AI. It never guesses
//! past events (nagiwrap records no history of failed updates), never
//! presents an unverified item as safe, and never proposes a command this
//! build cannot run (no DB commands without a trust anchor; no built-in
//! update URL, so `db update` is shown with a placeholder for the URL the
//! distributor gives).

use crate::report::{next_action, render_vulnerability_summary, Lang};
use serde_json::Value;

/// Most problems shown; the rest are counted.
const MAX_ITEMS: usize = 4;

struct Item {
    problem: String,
    action: String,
    commands: Vec<String>,
}

fn t(l: Lang, ja: &str, en: &str) -> String {
    if l == Lang::Ja { ja } else { en }.to_string()
}

fn count(scan: &Value, j: &str) -> u64 {
    scan["summary"]["judgments"][j].as_u64().unwrap_or(0)
}

fn has_finding(scan: &Value, id: &str) -> bool {
    scan["findings"]
        .as_array()
        .is_some_and(|a| a.iter().any(|f| f["id"] == id))
}

/// The commands that get a new signed DB; none without a trust anchor.
fn get_db_commands(anchors: bool, l: Lang) -> Vec<String> {
    if !anchors {
        return Vec::new();
    }
    vec![
        t(
            l,
            "nagiwrap db import <署名済み DB のファイル>",
            "nagiwrap db import <signed DB file>",
        ),
        t(
            l,
            "nagiwrap db update --url <配布元から案内された https:// の URL>",
            "nagiwrap db update --url <https:// URL given by the distributor>",
        ),
    ]
}

/// The DB problem, if the DB cannot support a current judgment.
fn db_item(scan: &Value, anchors: bool, l: Lang) -> Option<Item> {
    let db = &scan["db"];
    let state = db["state"].as_str().unwrap_or("");
    let code = db["reason_code"].as_str().unwrap_or("");
    if scan["snapshot"].get("origin").and_then(Value::as_str) == Some("embedded_snapshot") {
        return match scan["snapshot"]["freshness"].as_str().unwrap_or("unavailable") {
            "fresh" => None,
            "stale" => Some(Item {
                problem: t(
                    l,
                    "同梱の脆弱性情報が基準日から古くなっています。既知の影響は表示していますが、最新の安全性の確認ではありません。",
                    "The embedded vulnerability snapshot is past its freshness window. Known findings are shown, but it is not a current safety confirmation.",
                ),
                action: t(
                    l,
                    "保護機能は動作を続けています。新しい基準日の情報が必要な場合は Nagiwrap の更新を確認してください（保護は止めません）。",
                    "Protection continues to work. Check for a newer Nagiwrap release when a newer baseline is needed (protection is not stopped).",
                ),
                commands: vec!["nagiwrap scan".to_string()],
            }),
            "time_anomaly" => Some(Item {
                problem: t(
                    l,
                    "ホストの時刻が同梱の脆弱性情報の基準日より前です。脆弱性は未確認です（保護機能は動作を続けています）。",
                    "The host clock is earlier than the embedded snapshot baseline. Vulnerabilities are unverified (protection continues).",
                ),
                action: t(
                    l,
                    "ホストの時刻を確認してください。時刻が正しくても続く場合は nagiwrap scan の詳細を確認してください。",
                    "Check the host clock. If it continues with the correct time, inspect nagiwrap scan details.",
                ),
                commands: vec!["nagiwrap scan".to_string()],
            }),
            _ => Some(Item {
                problem: t(
                    l,
                    "同梱の脆弱性情報を利用できません。脆弱性は未確認です（保護機能は動作を続けています）。",
                    "The embedded vulnerability snapshot is unavailable. Vulnerabilities are unverified (protection continues).",
                ),
                action: t(
                    l,
                    "正式版の Nagiwrap を使用し、nagiwrap scan で状態を確認してください。",
                    "Use an official Nagiwrap build and check nagiwrap scan for the state.",
                ),
                commands: vec!["nagiwrap scan".to_string()],
            }),
        };
    }
    if !anchors || code == "no_trust_anchor" {
        return Some(Item {
            problem: t(
                l,
                "このビルドには脆弱性 DB を検証する鍵がありません（開発用のビルド）。脆弱性は判定できません（未確認）。",
                "This build has no key to verify a vulnerability DB (a development build). Vulnerabilities cannot be judged (unverified).",
            ),
            action: t(
                l,
                "正式版の Nagiwrap を使ってください。このビルドでは DB を取り込めません。",
                "Use an official Nagiwrap build. This build cannot import a DB.",
            ),
            commands: Vec::new(),
        });
    }
    let (problem, commands) = match (state, code) {
        ("valid", _) => return None,
        ("partial", _) => (
            t(
                l,
                "脆弱性 DB の一部の情報源の取得に失敗しています。その部分は未確認です。",
                "Some sources of the vulnerability DB failed. Those parts are unverified.",
            ),
            get_db_commands(anchors, l),
        ),
        (_, "no_db") => (
            t(
                l,
                "脆弱性 DB がまだ取り込まれていません（初めて使うときはこの状態です）。脆弱性は未確認です。",
                "No vulnerability DB has been imported yet (the state at first use). Vulnerabilities are unverified.",
            ),
            get_db_commands(anchors, l),
        ),
        ("expired", _) => (
            format!(
                "{} {}",
                t(
                    l,
                    "脆弱性 DB の期限が切れています。現在の判定には使っていません（未確認）。期限:",
                    "The vulnerability DB has expired; it is not used for a current judgment (unverified). Expired at:",
                ),
                db["expires_at"].as_str().unwrap_or("?")
            ),
            get_db_commands(anchors, l),
        ),
        (_, "time_anomaly") | ("time_anomaly", _) => (
            t(
                l,
                "ホストの時刻が、DB または最後の取り込みの時刻と矛盾しています。DB は現在の判定に使っていません（未確認）。",
                "The host clock contradicts the DB or the last import time. The DB is not used for a current judgment (unverified).",
            ),
            vec!["nagiwrap db status".to_string()],
        ),
        (_, "key_revoked" | "key_rollback" | "revocation_rollback") => (
            t(
                l,
                "使用中の DB の署名鍵は失効しています。この DB は使っていません（未確認）。",
                "The signing key of the DB in use is revoked. The DB is not used (unverified).",
            ),
            get_db_commands(anchors, l),
        ),
        (_, "db_files_not_trusted") => (
            t(
                l,
                "DB のファイルを root 以外が変更できる状態です。DB は使っていません（未確認）。",
                "Others than root can change the DB files. The DB is not used (unverified).",
            ),
            vec!["nagiwrap db status".to_string()],
        ),
        (_, "store_invalid" | "store_unreadable" | "state_mismatch" | "state_invalid" | "state_full") => (
            t(
                l,
                "DB の内部状態が壊れているか一致しません。安全のため使っていません（未確認）。",
                "The DB's internal state is damaged or inconsistent; it is not used (unverified).",
            ),
            vec!["nagiwrap db status --json".to_string()],
        ),
        _ => (
            t(
                l,
                "使用中の DB を検証できません（署名が合わない、壊れている、または正規の DB ではない）。DB は使っていません（未確認）。",
                "The DB in use cannot be verified (bad signature, damaged or not a genuine DB). It is not used (unverified).",
            ),
            get_db_commands(anchors, l),
        ),
    };
    // A damaged store: the problem line already says what is wrong; the
    // action only says what to do (P2-2 NB05: no repeated explanation).
    let damaged = matches!(
        code,
        "store_invalid" | "store_unreadable" | "state_mismatch" | "state_invalid" | "state_full"
    );
    let action = if damaged {
        Some(t(
            l,
            "内部ファイルは編集・削除しないでください。nagiwrap db status --json の結果を添えて管理者に連絡してください。",
            "Do not edit or delete the internal files. Contact the administrator with the output of nagiwrap db status --json.",
        ))
    } else {
        None
    };
    let action = action
        .or_else(|| next_action(code, l).map(str::to_string))
        .unwrap_or_else(|| {
            t(
                l,
                "新しい署名済み DB を入手して取り込んでください（どちらか一方）。",
                "Get a newer signed DB and import it (either way).",
            )
        });
    Some(Item {
        problem,
        action,
        commands,
    })
}

/// Packages left "unverified" because the DB has no complete information
/// for this host's distribution, build origin or module version.
fn gap_item(scan: &Value, l: Lang) -> Option<Item> {
    let mut names: Vec<String> = Vec::new();
    let mut kinds: Vec<&'static str> = Vec::new();
    let is_snap =
        scan["snapshot"].get("origin").and_then(Value::as_str) == Some("embedded_snapshot");
    for f in scan["findings"].as_array().into_iter().flatten() {
        let fid = f["id"].as_str().unwrap_or("");
        if fid != "NW-DB-NOT-COVERED" && fid != "NW-SNAPSHOT-NOT-COVERED" {
            continue;
        }
        let kind = match f["current"]["reason"].as_str().unwrap_or("") {
            "distribution_not_covered_by_db" | "distribution_not_covered_by_snapshot" => t_static(
                l,
                "このディストリビューション向けの網羅的な情報がない",
                "no complete information for this distribution",
            ),
            "snapshot_scope_incomplete_for_package" | "package_not_covered_by_db" => t_static(
                l,
                "同梱スナップショットの対象範囲が限定的で、このパッケージを網羅していない",
                "the embedded snapshot is curated and does not completely cover this package",
            ),
            "module_stream_unknown" | "module_stream_not_covered_by_db" => t_static(
                l,
                "導入されているモジュール版（PHP の別のバージョンなど）向けの情報を確認できない",
                "no confirmed information for the installed module version (another PHP version and others)",
            ),
            "arch_not_covered_by_db" => t_static(
                l,
                "x86_64 以外のアーキテクチャのパッケージ（i686 など）向けの情報がない",
                "no information for packages of architectures other than x86_64 (i686 and others)",
            ),
            "rpm_origin_unknown" | "rpm_origin_differs" => t_static(
                l,
                "パッケージの配布元が DB の情報の対象と一致しないか分からない",
                "the package's provider does not match the DB's information, or is unknown",
            ),
            _ => t_static(
                l,
                "DB の網羅的な情報の対象外（EPEL の Nagios など）",
                "outside the DB's complete information (the EPEL Nagios and others)",
            ),
        };
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
        if let Some(n) = f["target"].as_str() {
            if !names.iter().any(|x| x == n) {
                names.push(n.to_string());
            }
        }
    }
    if names.is_empty() {
        return None;
    }
    let shown: Vec<&str> = names.iter().take(4).map(String::as_str).collect();
    let more = if names.len() > 4 { " ..." } else { "" };
    Some(Item {
        problem: if is_snap {
            if l == Lang::Ja {
                format!(
                    "次のパッケージは、同梱スナップショットの対象範囲が限定的で安全とは判定せず未確認にしています: {}{}（{}）。",
                    shown.join(", "),
                    more,
                    kinds.join("、")
                )
            } else {
                format!(
                    "These packages are unverified, not judged safe, because the embedded snapshot has a curated scope: {}{} ({}).",
                    shown.join(", "),
                    more,
                    kinds.join("; ")
                )
            }
        } else if l == Lang::Ja {
            format!(
                "次のパッケージは、DB に情報が足りないため安全とは判定せず未確認にしています: {}{}（{}）。",
                shown.join(", "),
                more,
                kinds.join("、")
            )
        } else {
            format!(
                "These packages are unverified, not judged safe, because the DB lacks information: {}{} ({}).",
                shown.join(", "),
                more,
                kinds.join("; ")
            )
        },
        action: if is_snap {
            t(
                l,
                "同梱スナップショットは対象範囲が限定的です。未確認のパッケージを安全とは表示していません。詳細と基準日は nagiwrap scan で確認してください。",
                "The embedded snapshot has a curated scope. Unverified packages are not shown as safe. See nagiwrap scan for details and the baseline date.",
            )
        } else {
            t(
                l,
                "再実行や設定の変更では解消しません。配布元のセキュリティ情報（Rocky Linux や EPEL のお知らせなど）で修正版を確認してください。対象の一覧は scan に表示されます。",
                "Running again or changing settings does not resolve this. Check the provider's security notices (Rocky Linux, EPEL and others) for fixed versions. scan lists the packages.",
            )
        },
        commands: vec!["nagiwrap scan".to_string()],
    })
}

fn t_static(l: Lang, ja: &'static str, en: &'static str) -> &'static str {
    if l == Lang::Ja {
        ja
    } else {
        en
    }
}

fn items(scan: &Value, anchors: bool, l: Lang) -> Vec<Item> {
    let mut v = Vec::new();
    let affected =
        count(scan, "affected") + count(scan, "possibly_affected") + count(scan, "investigating");
    let unverified = count(scan, "unverified");
    let not_root = scan["running_as_root"] == Value::Bool(false);
    let nagios_absent = scan["nagios"]["installed"] == "no";
    let incomplete: Vec<String> = scan["summary"]["incomplete"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect();

    // 1. Problems found: the most important.
    if affected > 0 {
        v.push(Item {
            problem: format!(
                "{} {} {}",
                t(l, "影響ありの項目が", "Items affected:"),
                affected,
                t(l, "件あります（脆弱性または設定）。", "(vulnerabilities or settings).")
            ),
            action: t(
                l,
                "scan の結果で各項目の内容と根拠を確認し、修正版の RPM への更新や設定の見直しを行ってください（Nagiwrap は自動では変更しません）。",
                "Read each item and its evidence in the scan output, then update to the fixed RPM or review the setting (Nagiwrap changes nothing by itself).",
            ),
            commands: vec!["nagiwrap scan".to_string()],
        });
    }
    // 2. Nagios not found.
    if nagios_absent {
        v.push(Item {
            problem: t(
                l,
                "Nagios Core（EPEL の RPM）がこのホストに見つかりません。",
                "Nagios Core (the EPEL RPM) was not found on this host.",
            ),
            action: t(
                l,
                "Nagiwrap は既存の Nagios Core 向けです。Nagios のあるホストで実行するか、診断ファイルを別のマシンで判定してください（下の「閉域網」）。",
                "Nagiwrap is for an existing Nagios Core. Run it on the Nagios host, or judge a diagnostics file elsewhere (see Offline below).",
            ),
            commands: Vec::new(),
        });
    } else if has_finding(scan, "NW-DB-NAGIOS-NON-RPM") {
        v.push(Item {
            problem: t(
                l,
                "RPM 以外の方法で導入された Nagios があります。その脆弱性は判定していません（未確認）。",
                "A Nagios installed without RPM was found. Its vulnerabilities are not judged (unverified).",
            ),
            action: t(
                l,
                "上流の版だけでは安全と判断できません。導入元の情報で確認してください。",
                "The upstream version alone cannot show it is safe. Check with its provider.",
            ),
            commands: Vec::new(),
        });
    }
    // 3. The DB.
    if let Some(i) = db_item(scan, anchors, l) {
        v.push(i);
    }
    // 3b. Information the DB does not have for this host (P2-2-B01 / B02):
    // explained without internal terms; re-running cannot fix it.
    if let Some(i) = gap_item(scan, l) {
        v.push(i);
    }
    // 3c. Phase 4-6-R1 (P46-B01): an untrusted cgi.cfg refuses CGI viewing
    // and external commands until apply repairs the limited mode case.
    if !nagios_absent {
        if let Some(code) = scan["nagios"]["cgi_config_trust_reason"].as_str() {
            if code != "ok" {
                let issue = crate::el7::CgiCfgIssue::from_code(code)
                    .unwrap_or(crate::el7::CgiCfgIssue::ParentUntrusted);
                let (ja_reason, en_reason) = crate::el7::cgi_cfg_issue_words(issue);
                v.push(Item {
                    problem: t(
                        l,
                        &format!(
                            "cgi.cfg（/etc/nagios/cgi.cfg）が信頼できない状態です（理由: {ja_reason}）。この間、CGI の閲覧と外部コマンドの認可は拒否されます。Nagios の監視は継続し、Apache は mask したままです。"
                        ),
                        &format!(
                            "cgi.cfg (/etc/nagios/cgi.cfg) is not trusted (reason: {en_reason}). CGI pages and external command authorization are refused meanwhile; Nagios monitoring continues and Apache stays masked."
                        ),
                    ),
                    action: t(
                        l,
                        "root で nagiwrap apply を実行してください（root:root・リンク 1 つ・ACL なしのグループ書込みは apply が外して復旧します。それ以外の状態では apply は変更せず拒否します。その場合は表示された理由に従って管理者が直してください）。",
                        "Run nagiwrap apply as root (it removes the group write of a root:root single-link file without an ACL and recovers; other states are refused without a change — fix them as the reason shown says).",
                    ),
                    commands: vec!["nagiwrap apply".to_string()],
                });
            }
        }
    }
    // 4. Privileges.
    if not_root {
        v.push(Item {
            problem: t(
                l,
                "root で実行していないため、一部の情報を読めず未確認になっています。",
                "Not running as root: some information cannot be read and is unverified.",
            ),
            action: t(
                l,
                "管理者の権限（root）で同じコマンドを実行してください。",
                "Run the same command with administrator (root) privileges.",
            ),
            commands: vec!["nagiwrap guide".to_string()],
        });
    }
    // 5. Diagnosis incomplete.
    if !incomplete.is_empty() {
        v.push(Item {
            problem: format!(
                "{} {}",
                t(l, "診断に必要な情報を読めませんでした:", "Information needed for the diagnosis could not be read:"),
                incomplete.join(", ")
            ),
            action: t(
                l,
                "scan の「未確認の項目」で理由を確認してください。判定は安全とはしていません。",
                "See the unverified items in the scan output for the reasons. Nothing is judged safe.",
            ),
            commands: vec!["nagiwrap scan".to_string()],
        });
    }
    // 6. Unverified items (never shown as safe).
    if unverified > 0 {
        v.push(Item {
            problem: format!(
                "{} {} {}",
                t(
                    l,
                    "確認できなかった項目（未確認）が",
                    "Items that could not be verified:"
                ),
                unverified,
                t(
                    l,
                    "件あります。これらは安全とは判定していません。",
                    "(unverified). They are not judged safe."
                )
            ),
            action: t(
                l,
                "scan の結果で各項目の理由を確認してください。",
                "See the reason for each item in the scan output.",
            ),
            commands: vec!["nagiwrap scan".to_string()],
        });
    }
    v
}

/// The guide text for a `scan` result. `anchors`: this build has at least
/// one trust anchor.
pub fn render(scan: &Value, anchors: bool, l: Lang) -> String {
    let mut o = String::new();
    o.push_str(&t(
        l,
        "Nagiwrap ガイド（読み取り専用。何も変更せず、ネットワークにも接続しません）\n",
        "Nagiwrap guide (read-only: changes nothing and uses no network)\n",
    ));
    let os = scan["os"]["pretty_name"].as_str().unwrap_or("?");
    let is_snap =
        scan["snapshot"].get("origin").and_then(Value::as_str) == Some("embedded_snapshot");
    let db = if is_snap {
        match scan["snapshot"]["freshness"]
            .as_str()
            .unwrap_or("unavailable")
        {
            "fresh" => t(
                l,
                "同梱スナップショット（基準日時点）",
                "embedded snapshot (at baseline)",
            ),
            "stale" => t(
                l,
                "同梱スナップショット（古い）",
                "embedded snapshot (stale)",
            ),
            "time_anomaly" => t(
                l,
                "同梱スナップショット（時刻異常）",
                "embedded snapshot (time anomaly)",
            ),
            _ => t(
                l,
                "同梱スナップショット（利用不能）",
                "embedded snapshot (unavailable)",
            ),
        }
    } else {
        match scan["db"]["state"].as_str().unwrap_or("") {
            "valid" => t(l, "有効", "valid"),
            "partial" => t(l, "一部の情報源が失敗", "partial"),
            "expired" => t(l, "期限切れ", "expired"),
            "time_anomaly" => t(l, "時刻異常", "time anomaly"),
            "missing" => t(l, "なし", "none"),
            _ => t(l, "検証できない", "unverifiable"),
        }
    };
    o.push_str(&format!(
        "{}: OS {} / {} {} / {} {} {} {} {} {}\n",
        t(l, "状況", "Status"),
        os,
        t(l, "脆弱性情報", "vulnerability data"),
        db,
        t(l, "影響あり", "affected"),
        count(scan, "affected") + count(scan, "possibly_affected") + count(scan, "investigating"),
        t(l, "未確認", "unverified"),
        count(scan, "unverified"),
        t(l, "影響なし・修正済み", "not affected/fixed"),
        count(scan, "not_affected") + count(scan, "fixed"),
    ));
    if scan.get("vulnerability_summary").is_some() {
        o.push_str(&render_vulnerability_summary(scan, l));
    }
    let list = items(scan, anchors, l);
    if list.is_empty() {
        o.push_str(&t(
            l,
            "\n問題は見つかりませんでした。対処は不要です。\n",
            "\nNo problems were found. Nothing needs to be done.\n",
        ));
        if let Some(e) = scan["db"]["expires_at"].as_str() {
            o.push_str(&format!("{} {}\n", t(l, "DB の期限:", "DB expires at:"), e));
        }
    } else {
        for (n, i) in list.iter().take(MAX_ITEMS).enumerate() {
            o.push_str(&format!("\n[{}] {}\n", n + 1, i.problem));
            o.push_str(&format!(
                "    {}: {}\n",
                t(l, "対処", "What to do"),
                i.action
            ));
            for c in &i.commands {
                o.push_str(&format!("    {}: {}\n", t(l, "コマンド", "Command"), c));
            }
        }
        if list.len() > MAX_ITEMS {
            o.push_str(&format!(
                "\n{} {}\n",
                t(l, "ほかの問題:", "More problems:"),
                list.len() - MAX_ITEMS
            ));
        }
    }
    o.push_str(&t(l, "\n[よく使う操作]\n", "\n[Common tasks]\n"));
    if is_snap {
        o.push_str(&t(
            l,
            "  詳しい診断: nagiwrap scan\n",
            "  Full diagnosis: nagiwrap scan\n",
        ));
    } else {
        o.push_str(&t(
            l,
            "  詳しい診断: nagiwrap scan    DB の状態: nagiwrap db status\n",
            "  Full diagnosis: nagiwrap scan    DB state: nagiwrap db status\n",
        ));
    }
    if anchors && !is_snap {
        o.push_str(&t(
            l,
            "  閉域網: 署名済み DB のファイルを媒体で運び nagiwrap db import <ファイル>（ネットワーク不要）\n",
            "  Offline: carry the signed DB file and run nagiwrap db import <file> (no network)\n",
        ));
    }
    o.push_str(&t(
        l,
        "  別のマシンで判定: nagiwrap scan --export <ファイル> → そのファイルを nagiwrap assess <ファイル>\n",
        "  Judge elsewhere: nagiwrap scan --export <file>, then nagiwrap assess <file> there\n",
    ));
    if anchors && !is_snap {
        o.push_str(&t(
            l,
            "  db update が失敗したとき: 表示された「次の操作」に従うか、DB のファイルを db import で取り込む\n",
            "  If db update fails: follow the next step it shows, or import a DB file with db import\n",
        ));
    }
    o.push_str(&t(
        l,
        "  すべてのコマンド: nagiwrap --help\n",
        "  All commands: nagiwrap --help\n",
    ));
    // Phase 4-2-EL7: the CGI runner as the formal apply introduces it (EL7
    // included: verified copies in a minimal root, design `19`).
    o.push_str(&t(
        l,
        "  Web 経由の Nagios の画面: 読み取り専用の Nagios の CGI（status、tac、extinfo など 13 種）は、nagiwrap apply で導入した隔離された CGI 実行側で動きます（EL7 は RPM の署名で確認した CGI と HTML の写しを最小限の root の中で実行し、元のファイルとは要求ごとに照合します。）。導入時に /etc/nagios がグループ書込み可能なら、どの OS でもそのグループ書込みだけを外し、解除時に（Nagiwrap が変えたままなら）元へ戻します。EL8〜10 で CGI とその置き場所がグループ書込み可能な場合も、署名済みのパッケージが同じ mode と digest で示すものだけ同じように扱います（ACL や複数のリンクがあれば変更せずに拒否します）。CGI 起動後の任意のプログラム実行の完全な禁止と同等であることは、どの OS でも保証していません（実行の制限は seccomp、ファイルの隠蔽、mount の noexec と権限によります）。EL7 の view は、最小限の root の mount を Nagiwrap のものだけと確かめ、その属性（読み取り専用、noexec など）を設定してから起動します。外部コマンド（cmd.cgi）は、GETの確認画面とPOSTの確定だけで、安全なRust実装で提供しています（既存のcmd.cgiバイナリは実行しません。シャットダウン／再起動などの一部操作は未対応です）。コマンドの送信結果を確認できない場合、重複操作を防ぐため自動では再送しません（Nagios の現在の状態を確認してください）。JSON / WML / VRML の画面とマップなどの一部の JavaScript の機能は無効です。Nagios の更新（yum update / dnf upgrade）で CGI の元のファイルや /etc/nagios の権限が変わった場合は、nagiwrap status の「現在の状態」が知らせます（未確認の CGI は実行しません。Apache は mask したままです）。使えるように戻すには root で nagiwrap apply を実行します。現在の RPM を署名と digest で確認し、EL7 では写しを入れ替え、/etc/nagios のグループ書込みを再び外します。この間 Apache は公開せず、Nagios も再起動しません（CGI の画面は一時的に 503 になります）。何も必要なければ apply は何も変更しません\n",
        "  Nagios pages through the web: the 13 read-only Nagios CGIs (status, tac, extinfo, ...) run in the isolated CGI runner that nagiwrap apply introduces (on EL7 the CGI and HTML copies verified against the RPM signature run in a minimal root and are compared with their sources on every request; ). On every OS, apply removes only the group write permission of /etc/nagios when it has one, and uninstall puts it back (while it is as Nagiwrap set it). On EL8 to EL10 the group-writable CGIs and their directory are treated the same way, only when the signed package lists them with that mode and digest (an ACL or more than one link is refused without a change). On no OS is it guaranteed to equal a complete ban on running other programs after a CGI starts (the restriction rests on seccomp, hidden files, noexec mounts and permissions). On EL7 the view starts only after the minimal root's mounts are shown to be Nagiwrap's and given their flags (read-only, noexec and so on). External commands (cmd.cgi) are provided by a safe Rust replacement (GET shows a confirm page, POST commits; the upstream cmd.cgi binary is never run; a few operations such as shutdown/restart are not supported; if the result of sending a command cannot be confirmed, it is not resent automatically — check the current Nagios state). The JSON / WML / VRML pages and some JavaScript features (e.g. the map) are disabled. If a Nagios update (yum update / dnf upgrade) changes the CGI sources or the mode of /etc/nagios, the current state in nagiwrap status reports it (an unverified CGI is never run; Apache stays masked). To make them usable again, run nagiwrap apply as root: it verifies the package installed now by its signature and digests, replaces the copies on EL7 and removes the group write of /etc/nagios again, without publishing Apache or restarting Nagios (the CGI pages answer 503 meanwhile). When nothing is needed, apply changes nothing\n",
    ));
    // Phase 3-4-R2 (NB01): without its view connections the web cannot
    // reconnect (it connects once, before its filters); CGI pages then
    // answer 503. Phase 4-4-A (P43R2-N04) / 4-4-B-R1 (P44B-N03): the
    // recovery is `nagiwrap apply` (it starts the web again and verifies
    // it), not a restart of the web by an administrator.
    o.push_str(&t(
        l,
        "  CGI の画面が 503 で表示できない場合: Web と CGI 実行側の接続が切れている可能性があります。原因（ログ: journalctl -u nagiwrap-web.service）を取り除いてから、root で nagiwrap apply を実行します（Nagiwrap の unit と Web を起動し直して確認します。Apache は mask したままです。接続は起動時に1回だけ作るため、自動では復旧しません。nagiwrap status が「CGI または外部コマンド利用不可」と示します。status の「利用可」は、helper が接続を保持し停止していないことを示し、応答することまでは確かめていません）\n",
        "  If CGI pages answer 503: the connection to the CGI runner may be lost. Remove the cause (journalctl -u nagiwrap-web.service), then run nagiwrap apply as root (it starts the Nagiwrap units and the web again and verifies them; Apache stays masked; connections are made once at startup and are not remade automatically; nagiwrap status shows the CGI pages or the commands as unavailable; available in status means the helpers hold the connections and are not stopped, not that they answered)\n",
    ));
    // Phase 4-3-R2 (P43R1-B01): Nagiwrap itself is updated by apply with the
    // new binary; its authenticity is checked by the administrator.
    o.push_str(&t(
        l,
        "  Nagiwrap 自身の更新: 新しいバイナリの SHA-256 を配布元の公開値と照合してから（Nagiwrap は自分自身の真正性を確かめません）、root でその新しいバイナリの apply を実行します（uninstall は不要です）。導入済みのバイナリと unit を置き換え、Apache は mask のまま公開せず、Nagios も再起動しません（その間の短い時間、443 / 80 は応答しません）。中断したときは同じ apply をもう一度実行します。この方法で更新できるのは、導入する物の構成（ファイルと unit の組）が同じ版どうしで、バイナリと unit の中身の入れ替えです。構成の変わる版への更新には対応しておらず、apply は何も変えずに拒否し、今の保護をそのまま保ちます（その場合に uninstall してから apply するのは、その間 Apache を公開するので更新の手順ではありません）\n",
        "  Updating Nagiwrap itself: check the SHA-256 of the new binary against the value the distributor publishes (Nagiwrap does not verify its own authenticity), then run apply with that new binary as root (no uninstall). It replaces the installed binary and units, keeps Apache masked and unpublished and does not restart Nagios (ports 443 / 80 do not answer for a short time). If it is interrupted, run the same apply again. This updates versions that install the same set of files and units, replacing the binary and the units' contents. An update to a version that installs a different set is not supported: apply refuses it without a change and keeps the current protection (uninstall followed by apply is not an update procedure: it publishes Apache in between)\n",
    ));
    // Phase 4-4-A (P43R2-N03): the repair of a mask an interruption left
    // unrecorded keeps Apache masked (a runtime mask meanwhile). Phase 4-4-B
    // (P44A-N03): rollback / uninstall publish Apache at their end, so their
    // repair removes the link and runs the operation again. The text names
    // no such command: the guide suggests no recovery command for a host
    // without a ledger (plan_p41_r1).
    o.push_str(&t(
        l,
        "  異常時だけ: 中断で記録の無い Apache の mask（/etc/systemd/system/httpd*.service などから /dev/null へのリンク）が残り、plan / apply が「Nagiwrap の物と確認できない」と拒否した場合: Nagiwrap はそれを引き取らず、削除もしません（Apache は mask されたままです）。root で、パッケージの更新が動いていないときに、終わるまで OS を再起動せずに（runtime の mask は再起動で消えます）: 1. `systemctl mask --runtime <unit>`（/run/systemd/system に二つ目の mask を作り、その間も Apache を mask します）、/run/systemd/system/<unit> が /dev/null へのリンクであることを確認 2. 示されたリンクが /dev/null へのリンクであることを確かめ、それだけを削除 3. `systemctl daemon-reload` の後、`systemctl is-enabled <unit>` が masked-runtime と示すことを確認（違えば直ちに `systemctl mask <unit>` で戻し、ここで止めます） 4. nagiwrap apply を再実行し、`systemctl is-enabled <unit>` が masked と示し、nagiwrap status が Apache を遮断中と示すことを確認 5. `systemctl unmask --runtime <unit>` の後も masked と示すことを確認。どこかで失敗したとき、または確信が持てないときは、そこで止めてリンクを残します（Apache は mask のままです）。導入前に戻す操作、または取り除く操作が同じ理由で拒否した場合は、どちらも導入前の公開経路に戻す（最後に Apache の mask を外して起動する）操作なので、runtime の mask は使いません: 示されたリンクが /dev/null へのリンクであることを確かめてそれだけを削除し、`systemctl daemon-reload` の後に同じ操作を再実行します（Apache を公開しないままにするなら、その操作を実行せずリンクを残します）\n",
        "  Only after an interruption: if plan / apply refuses an Apache mask (a link from /etc/systemd/system/httpd*.service or similar to /dev/null) that Nagiwrap cannot confirm as its own, Nagiwrap neither takes it over nor removes it (Apache stays masked). As root, while no package update runs and without restarting the OS until the end (a runtime mask does not survive a restart): 1. `systemctl mask --runtime <unit>` (a second mask in /run/systemd/system keeps Apache masked meanwhile), and check that /run/systemd/system/<unit> points to /dev/null 2. check that the link shown points to /dev/null and remove only it 3. `systemctl daemon-reload`, and check that `systemctl is-enabled <unit>` prints masked-runtime (anything else: `systemctl mask <unit>` at once, and stop) 4. run nagiwrap apply again, and check that `systemctl is-enabled <unit>` prints masked and nagiwrap status shows Apache blocked 5. `systemctl unmask --runtime <unit>`, and check that it still prints masked. If a step fails, or you are not sure, stop and leave the links as they are (Apache stays masked). If the operation that restores or removes the introduction refuses for the same reason: it restores the publication path from before the introduction (it unmasks Apache and starts it at its end), so no runtime mask is used: check that the link shown points to /dev/null, remove only it, run `systemctl daemon-reload`, then run the same operation again (to keep Apache unpublished, do not run it and leave the link)\n",
    ));
    // Phase 3-3-R1: users stay managed with htpasswd; any change of the
    // passwd file ends every login (P3-3-B01), with nothing to restart.
    o.push_str(&t(
        l,
        "  ログインのユーザー: これまでどおり htpasswd で追加・削除・パスワード変更します（Nagiwrap 独自のユーザー登録はありません）。passwd が変わると、それまでのログインはすべて終わり、もう一度ログインが必要です。Nagiwrap の再起動は不要です\n",
        "  Login users: added, removed and given new passwords with htpasswd as before (Nagiwrap has no user list of its own). When the passwd file changes, every login ends and users log in again; nothing needs restarting\n",
    ));
    o.push_str(&t(
        l,
        "  Apache 共存モード（v0.2.0）: `nagiwrap plan --mode coexist --https-port 8443` で確認し、`nagiwrap apply --mode coexist --https-port 8443`（HTTP リダイレクトは `--http-redirect-port PORT` を明示した場合のみ）で導入します。Apache を他のアプリにも使っている場合は共存モードを選びます（Nagios 専用ホストでは既定の専用モード）。Apache は停止・mask せず、標準 /etc/httpd/conf.d/nagios.conf だけを台帳記録付きのプレースホルダに置換し、`httpd -t` 後に graceful reload します。他 VirtualHost・DocumentRoot・PHP/PHP-FPM は変更しません。対応範囲は信頼できる設定・80/443 の Apache・標準 nagios.conf・.htaccess 上書きなし等に限定し、曖昧な設定は理由を表示して拒否します。Apache/PHP が他アプリのため稼働する限り、サーバー全体の Apache/PHP 脆弱性は「未対策」のまま表示し、保護済みとは表示しません。指定ポートを外部に公開する場合は利用者側で firewalld 等の必要なポートを許可してください（Nagiwrap は firewalld と SELinux ポリシーを変更しません）。v0.1.1 の専用モードはフラグなし CLI のまま維持されます。v0.1.1 から移行するには、先に専用モードを導入前の公開経路へ戻してから共存モードの apply を実行します（適用中のモード変更は拒否され、台帳は schema 6 から schema 7 に移行します）。導入後の復元・解除は台帳のモードで動作し、共存モードでは Apache を停止せず nagios.conf を復元して graceful reload します。RPM 更新では %config(noreplace) によりプレースホルダを維持し、.rpmnew を検出して通知しますが、実バージョンが上がる更新は受入環境のリポジトリに候補がなく未検証です（再インストールは確認済み）。実機 VM で確認したのは CentOS 7.9 と Rocky Linux 8.10 / 9.9 / 10.3 で、RHEL 実機は未確認です。\n",
        "  Apache coexistence mode (v0.2.0): check with `nagiwrap plan --mode coexist --https-port 8443`, then `nagiwrap apply --mode coexist --https-port 8443` (HTTP redirect only when `--http-redirect-port PORT` is explicit). Choose coexistence when Apache also serves other applications (dedicated mode stays the default for Nagios-only hosts); Apache is never stopped or masked: only the stock /etc/httpd/conf.d/nagios.conf is replaced by a ledger-recorded placeholder, followed by httpd -t and a graceful reload. Other VirtualHosts, DocumentRoots and PHP/PHP-FPM are untouched. Supported scope is limited to trusted configs, Apache on 80/443, stock nagios.conf and no .htaccess overrides; ambiguous configs are refused with reasons. While Apache/PHP keep serving other apps, whole-server Apache/PHP vulnerabilities stay displayed as not mitigated, not protected. If the selected ports are published externally, allow them in firewalld or other firewall settings yourself (Nagiwrap does not change firewalld or SELinux policy). The v0.1.1 dedicated mode remains the flag-less CLI default. To migrate from v0.1.1, roll back the dedicated mode first, then apply coexistence (changing mode while applied is refused; the ledger moves from schema 6 to schema 7). Restoration and removal after introduction use the recorded mode; in coexistence they restore nagios.conf and gracefully reload Apache without stopping it. RPM updates keep the placeholder via %config(noreplace) and report .rpmnew, but a real version-increasing update is not verified because the acceptance repositories had no newer candidate (reinstallation is verified). Real VM acceptance covers CentOS 7.9 and Rocky Linux 8.10 / 9.9 / 10.3; RHEL real hosts are not verified.\n",
    ));
    // Phase 3-4 (P3-3-R2-A04): a start limit is not recovered automatically.
    o.push_str(&t(
        l,
        "  認証のサービスが起動回数の上限に達して止まった場合: 原因（ログ: journalctl -u nagiwrap-auth.service）を取り除いてから、管理者が `systemctl reset-failed nagiwrap-auth.service` と `systemctl start nagiwrap-auth.service` で再開します。Nagiwrap は自動では再開しません\n",
        "  If the authentication service stopped after reaching its start limit: remove the cause (journalctl -u nagiwrap-auth.service), then an administrator restarts it with `systemctl reset-failed nagiwrap-auth.service` and `systemctl start nagiwrap-auth.service`. Nagiwrap does not restart it automatically\n",
    ));
    o
}
