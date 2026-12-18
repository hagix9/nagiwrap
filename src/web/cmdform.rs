//! The cmd.cgi compatibility pages (Phase 3-5, design `31` §5, §13):
//! the GET confirm form (no state change) and the POST result pages.
//! No script, no external resources; the pages work without JavaScript
//! and keep the existing CSP (`form-action 'self'`, no `unsafe-inline`).

use super::respond::escape_html;
use crate::cmd::{self, CmdRequest, Spec};

/// The normalized pair string forwarded to the helper: the validated
/// pairs (without the web's own csrf/lang fields), values re-encoded
/// with the single rule of [`crate::cgi::encode_value`].
pub fn normalized_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (k, v) in pairs {
        if matches!(k.as_str(), "csrf" | "lang") {
            continue;
        }
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(&crate::cgi::encode_value(v.as_bytes()));
    }
    out
}

/// What the helper's check answered (form defaults and comment policy).
#[derive(Clone, Debug, Default)]
pub struct CheckInfo {
    pub cmt: u8,
    pub lock_author: bool,
    pub author: String,
    pub start: String,
    pub end: String,
}

/// Parse the helper's check argument (`cmt=..&lock=..&author=..&start=..&end=..`).
pub fn parse_check_arg(arg: &str) -> CheckInfo {
    // The helper's own answer (`cmdd`: cmt, lock, author, start, end, each
    // value encoded with `cgi::encode_value`). It is not a command request:
    // reading it with the command parser (`cmd::parse_pairs`, which knows
    // only the command's names) lost every field, so the confirm form had
    // no start time, no author and no comment inputs (Phase 4-4-B-R1, the
    // real browser). A field that is missing, repeated or not clean text
    // keeps its default.
    let mut c = CheckInfo::default();
    let mut seen: Vec<&str> = Vec::new();
    for pair in arg.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if seen.contains(&k) {
            continue;
        }
        seen.push(k);
        let Some(v) = crate::cgi::decode(v).and_then(|b| String::from_utf8(b).ok()) else {
            continue;
        };
        if v.chars().any(char::is_control) {
            continue;
        }
        match k {
            "cmt" => c.cmt = v.parse().unwrap_or(0),
            "lock" => c.lock_author = v == "1",
            "author" => c.author = v,
            "start" => c.start = v,
            "end" => c.end = v,
            _ => {}
        }
    }
    c
}

fn text_row(label: &str, name: &str, value: &str, required: bool, readonly: bool) -> String {
    let cls = if required {
        "optBoxRequiredItem"
    } else {
        "optBoxItem"
    };
    let req = if required { " required" } else { "" };
    let ro = if readonly { " readonly" } else { "" };
    format!(
        "<tr><td class=\"{cls}\">{label}:</td><td><b><input type=\"text\" name=\"{name}\" value=\"{v}\"{req}{ro}></b></td></tr>",
        cls = cls,
        label = escape_html(label),
        name = name,
        v = escape_html(value),
        req = req,
        ro = ro
    )
}

fn check_row(label: &str, name: &str, checked: bool) -> String {
    let c = if checked { " checked" } else { "" };
    format!(
        "<tr><td class=\"optBoxItem\">{label}:</td><td><b><input type=\"checkbox\" name=\"{name}\"{c}></b></td></tr>",
        label = escape_html(label),
        name = name,
        c = c
    )
}

fn select_row(label: &str, name: &str, options: &[(&str, &str)], selected: &str) -> String {
    let mut opts = String::new();
    for (v, l) in options {
        let sel = if *v == selected { " selected" } else { "" };
        opts.push_str(&format!(
            "<option value=\"{}\"{}>{}</option>",
            escape_html(v),
            sel,
            escape_html(l)
        ));
    }
    format!(
        "<tr><td class=\"optBoxItem\">{label}:</td><td><b><select name=\"{name}\">{opts}</select></b></td></tr>",
        label = escape_html(label),
        name = name,
        opts = opts
    )
}

/// The confirm form for one operation (GET: nothing is changed).
#[allow(clippy::too_many_lines)]
pub fn confirm_form(sp: &Spec, r: &CmdRequest, csrf: &str, info: &CheckInfo) -> String {
    use crate::cmd::fld as f;
    let mut rows = String::new();
    let host = r.host.as_deref().unwrap_or("");
    let svc = r.service.as_deref().unwrap_or("");
    if sp.fields & f::HOST != 0 {
        rows.push_str(&text_row("Host Name", "host", host, true, false));
    }
    if sp.fields & f::SERVICE != 0 {
        rows.push_str(&text_row("Service", "service", svc, true, false));
    }
    if sp.fields & f::HOSTGROUP != 0 {
        rows.push_str(&text_row(
            "Hostgroup Name",
            "hostgroup",
            r.hostgroup.as_deref().unwrap_or(""),
            true,
            false,
        ));
    }
    if sp.fields & f::SERVICEGROUP != 0 {
        rows.push_str(&text_row(
            "Servicegroup Name",
            "servicegroup",
            r.servicegroup.as_deref().unwrap_or(""),
            true,
            false,
        ));
    }
    if sp.fields & f::COM_ID != 0 {
        rows.push_str(&text_row(
            "Comment ID",
            "com_id",
            &r.com_id.map(|n| n.to_string()).unwrap_or_default(),
            true,
            false,
        ));
    }
    if sp.fields & f::DOWN_ID != 0 {
        rows.push_str(&text_row(
            "Scheduled Downtime ID",
            "down_id",
            &r.down_id.map(|n| n.to_string()).unwrap_or_default(),
            true,
            false,
        ));
    }
    if sp.fields & f::NOT_DLY != 0 {
        rows.push_str(&text_row(
            "Notification Delay (minutes from now)",
            "not_dly",
            &r.not_dly.map(|n| n.to_string()).unwrap_or_default(),
            true,
            false,
        ));
    }
    if sp.fields & f::PLUGIN_STATE != 0 {
        let opts: &[(&str, &str)] = if sp.typ == 30 {
            &[
                ("0", "OK"),
                ("1", "WARNING"),
                ("3", "UNKNOWN"),
                ("2", "CRITICAL"),
            ]
        } else {
            &[("0", "UP"), ("1", "DOWN"), ("2", "UNREACHABLE")]
        };
        rows.push_str(&select_row("Check Result", "plugin_state", opts, "0"));
        rows.push_str(&text_row("Check Output", "plugin_output", "", true, false));
        rows.push_str(&text_row(
            "Performance Data",
            "performance_data",
            "",
            false,
            false,
        ));
    }
    let is_downtime = matches!(sp.typ, 55 | 56 | 84 | 85 | 86 | 121 | 122);
    if is_downtime {
        if sp.fields & f::TRIGGER != 0 {
            rows.push_str(&text_row(
                "Triggered By (downtime id, 0 = none)",
                "trigger",
                &r.trigger
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "0".into()),
                false,
                false,
            ));
        }
        rows.push_str(&text_row(
            "Start Time (YYYY-MM-DD HH:MM:SS)",
            "start_time",
            r.start_time.as_deref().unwrap_or(&info.start),
            true,
            false,
        ));
        rows.push_str(&text_row(
            "End Time (YYYY-MM-DD HH:MM:SS)",
            "end_time",
            r.end_time.as_deref().unwrap_or(&info.end),
            true,
            false,
        ));
        rows.push_str(&select_row(
            "Type",
            "fixed",
            &[("1", "Fixed"), ("0", "Flexible")],
            "1",
        ));
        rows.push_str(&text_row(
            "If Flexible, Duration Hours",
            "hours",
            &r.hours.map(|n| n.to_string()).unwrap_or_else(|| "2".into()),
            false,
            false,
        ));
        rows.push_str(&text_row(
            "If Flexible, Duration Minutes",
            "minutes",
            &r.minutes
                .map(|n| n.to_string())
                .unwrap_or_else(|| "0".into()),
            false,
            false,
        ));
        if sp.fields & f::CHILDOPTIONS != 0 {
            rows.push_str(&select_row(
                "Child Hosts",
                "childoptions",
                &[
                    ("0", "Do nothing with child hosts"),
                    ("1", "Schedule triggered downtime for all child hosts"),
                    ("2", "Schedule non-triggered downtime for all child hosts"),
                ],
                "0",
            ));
        }
    } else if sp.fields & f::START_TIME != 0 {
        rows.push_str(&text_row(
            "Check Time (YYYY-MM-DD HH:MM:SS)",
            "start_time",
            r.start_time.as_deref().unwrap_or(&info.start),
            true,
            false,
        ));
    }
    if sp.fields & f::STICKY != 0 {
        rows.push_str(&check_row("Sticky Acknowledgement", "sticky_ack", true));
    }
    if sp.fields & f::SEND_NOTIF != 0 {
        rows.push_str(&check_row("Send Notification", "send_notification", true));
    }
    if sp.fields & f::PERSISTENT != 0 {
        let label = if matches!(sp.typ, 33 | 34) {
            "Persistent Comment"
        } else {
            "Persistent"
        };
        let checked = matches!(sp.typ, 1 | 3);
        rows.push_str(&check_row(label, "persistent", checked));
    }
    if sp.fields & f::FORCE_CHECK != 0 {
        rows.push_str(&check_row("Force Check", "force_check", r.force_check));
    }
    if sp.fields & f::AHAS != 0 {
        rows.push_str(&check_row("For Host Too / Also for Hosts", "ahas", r.ahas));
    }
    if sp.fields & f::PTC != 0 {
        rows.push_str(&check_row("For Child Hosts Too", "ptc", r.ptc));
    }
    if sp.fields & f::FORCE_NOTIF != 0 {
        rows.push_str(&check_row("Forced", "force_notification", false));
        rows.push_str(&check_row("Broadcast", "broadcast_notification", false));
    }
    // comment field (policy decided fresh by the helper at commit)
    if sp.fields & f::COM_DATA != 0 {
        if info.cmt == 0 {
            rows.push_str(
                "<tr><td class=\"optBoxItem\" colspan=\"2\">コメントはこの操作では受け付けません。</td></tr>",
            );
        } else {
            let required = info.cmt == 2;
            rows.push_str(&text_row(
                "Author (Your Name)",
                "com_author",
                &info.author,
                false,
                info.lock_author,
            ));
            rows.push_str(&text_row("Comment", "com_data", "", required, false));
        }
    }
    let target = match sp.scope {
        cmd::Scope::Host => format!("ホスト: {}", escape_html(host)),
        cmd::Scope::Service => format!(
            "ホスト: {} / サービス: {}",
            escape_html(host),
            escape_html(svc)
        ),
        cmd::Scope::HostGroup => {
            format!(
                "ホストグループ: {}",
                escape_html(r.hostgroup.as_deref().unwrap_or(""))
            )
        }
        cmd::Scope::ServiceGroup => format!(
            "サービスグループ: {}",
            escape_html(r.servicegroup.as_deref().unwrap_or(""))
        ),
        cmd::Scope::DelComment => format!("コメントID: {}", r.com_id.unwrap_or(0)),
        cmd::Scope::DelDowntime => format!("ダウンタイムID: {}", r.down_id.unwrap_or(0)),
        cmd::Scope::System => "システム全体".to_string(),
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"ja\"><head><meta charset=\"utf-8\">\
<title>External Command Interface</title>\
<link rel=\"stylesheet\" href=\"/nagios/stylesheets/common.css\">\
<link rel=\"stylesheet\" href=\"/nagios/stylesheets/cmd.css\">\
<link rel=\"stylesheet\" href=\"/nagiwrap/static/nagiwrap.css\"></head>\
<body class=\"cmd\"><p>External Command Interface</p>\
<h1>You are requesting to {title}</h1><p>{target}</p>\
<p>内容を確認して「Commit」を押してください。実際にNagiosが処理するまで少し時間がかかることがあります。</p>\
<form method=\"post\" action=\"/nagios/cgi-bin/cmd.cgi\">\
<input type=\"hidden\" name=\"cmd_typ\" value=\"{typ}\">\
<input type=\"hidden\" name=\"cmd_mod\" value=\"2\">\
<input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
<table>{rows}\
<tr><td></td><td><input type=\"submit\" value=\"Commit\"> \
<input type=\"reset\" value=\"Reset\"></td></tr></table></form>\
<p><a href=\"/nagios/\">Nagiosトップへ戻る</a></p></body></html>\n",
        title = escape_html(sp.title),
        target = target,
        typ = sp.typ,
        csrf = escape_html(csrf),
        rows = rows
    )
}

fn back_link(r: &CmdRequest, sp: &Spec) -> String {
    let enc = |s: &str| crate::cgi::encode_value(s.as_bytes());
    let href = if sp.scope == cmd::Scope::Service {
        format!(
            "/nagios/cgi-bin/extinfo.cgi?type=2&host={}&service={}",
            enc(r.host.as_deref().unwrap_or("")),
            enc(r.service.as_deref().unwrap_or(""))
        )
    } else if sp.scope == cmd::Scope::Host {
        format!(
            "/nagios/cgi-bin/extinfo.cgi?type=1&host={}",
            enc(r.host.as_deref().unwrap_or(""))
        )
    } else {
        "/nagios/".to_string()
    };
    format!("<p><a href=\"{}\">戻る</a></p>", escape_html(&href))
}

/// The result page after a commit attempt. `code` is the helper's fixed
/// result word; nothing of the request beyond the validated target
/// summary is shown, and the comment text is never shown.
pub fn result_page(sp: &Spec, r: &CmdRequest, code: &str) -> (u16, String) {
    let (status, ja, en) = match code {
        "ok" => (
            200,
            "コマンドを送信しました。Nagios が実際に処理するまで少し時間がかかることがあります（送信の完了は処理の完了ではありません）。",
            "The command was sent to Nagios for processing. It may take a while before the command is actually processed.",
        ),
        "not_sent" => (
            503,
            "コマンドは送信されませんでした。もう一度お試しください。",
            "The command was not sent. Please try again.",
        ),
        "sent_unknown" => (
            200,
            "コマンドの送信結果が不明です。重複を避けるため自動では再送しません。Nagios の状態を確認してください。",
            "The result of sending the command is unknown. It was not resent automatically; check the Nagios state.",
        ),
        "denied" | "readonly" => (
            403,
            "この操作を行う権限がありません。",
            "You are not authorized to commit this command.",
        ),
        "auth_disabled" => (
            403,
            "Nagios の認証が無効な設定のため、外部コマンドは受け付けません。",
            "Nagios authentication is disabled, so external commands are refused.",
        ),
        "config_untrusted" => (
            503,
            "cgi.cfg の信頼を確認できないため、外部コマンドは受け付けません（root で nagiwrap apply を実行してください。Nagios の監視は継続します）。",
            "cgi.cfg is not trusted, so external commands are refused (run nagiwrap apply as root; Nagios monitoring continues).",
        ),
        "unknown_target" => (400, "対象が見つかりません。", "The target was not found."),
        "unsupported" => (
            400,
            "この操作は未対応です。",
            "This operation is not supported.",
        ),
        "external_disabled" => (
            503,
            "Nagios が外部コマンドを受け付けない設定です。",
            "Nagios is not checking external commands.",
        ),
        "fifo_missing" | "fifo_no_reader" => (
            503,
            "Nagios の外部コマンド受付が利用できません（Nagios 停止中など）。",
            "The Nagios external command interface is unavailable.",
        ),
        "fifo_timeout" => (
            503,
            "外部コマンドの送信が時間内に終わりませんでした。再送せず、Nagios の状態を確認してください。",
            "Sending the command timed out. Do not resend; check the Nagios state.",
        ),
        _ => (
            503,
            "コマンドを送信できませんでした。",
            "The command could not be sent.",
        ),
    };
    let body = format!(
        "<!DOCTYPE html>\n<html lang=\"ja\"><head><meta charset=\"utf-8\">\
<title>External Command Interface</title>\
<link rel=\"stylesheet\" href=\"/nagios/stylesheets/common.css\">\
<link rel=\"stylesheet\" href=\"/nagiwrap/static/nagiwrap.css\"></head>\
<body class=\"cmd\"><h1>{title}</h1><p>{ja}</p><p lang=\"en\">{en}</p>{back}</body></html>\n",
        title = escape_html(sp.title),
        ja = ja,
        en = en,
        back = back_link(r, sp)
    );
    (status, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_escape_and_carry_csrf() {
        let sp = cmd::spec_of(33).unwrap();
        let r = CmdRequest {
            typ: 33,
            host: Some("h<script>".into()),
            ..Default::default()
        };
        let info = CheckInfo {
            cmt: 2,
            author: "alice".into(),
            ..Default::default()
        };
        let h = confirm_form(sp, &r, "tok", &info);
        assert!(h.contains("name=\"csrf\" value=\"tok\""));
        assert!(h.contains("value=\"2\"")); // cmd_mod=2 (POST)
        assert!(!h.contains("<script>\""));
        assert!(h.contains("&lt;script&gt;"));
        assert!(h.contains("required"));
        // cmt=0 hides the comment inputs
        let info0 = CheckInfo {
            cmt: 0,
            ..Default::default()
        };
        let h0 = confirm_form(sp, &r, "tok", &info0);
        assert!(!h0.contains("name=\"com_data\""));
    }

    /// Phase 4-4-B-R1 (the real browser): what a browser sends when the
    /// administrator presses Commit must be accepted for every command:
    /// every named input of the form (a submit button with a name would be
    /// sent too, and the parser refuses such names).
    #[test]
    fn what_a_browser_sends_from_each_form_is_accepted() {
        let val = |n: &str| -> &str {
            match n {
                "com_id" | "down_id" | "fixed" | "not_dly" | "hours" => "1",
                "trigger" | "childoptions" | "plugin_state" | "minutes" => "0",
                "start_time" => "2026-01-01 00:00:00",
                "end_time" => "2026-01-01 01:00:00",
                "persistent"
                | "sticky_ack"
                | "send_notification"
                | "force_check"
                | "ahas"
                | "ptc"
                | "force_notification"
                | "broadcast_notification" => "on",
                _ => "x",
            }
        };
        let mut n = 0;
        for typ in 0u16..256 {
            let Some(sp) = crate::cmd::spec_of(typ) else {
                continue;
            };
            let r = CmdRequest {
                typ,
                ..Default::default()
            };
            let info = CheckInfo {
                cmt: 2,
                author: "alice".into(),
                ..Default::default()
            };
            let h = confirm_form(sp, &r, "tok", &info);
            assert!(
                !h.contains("type=\"submit\" name="),
                "{typ}: a named submit button"
            );
            let mut body = String::new();
            for part in h.split("name=\"").skip(1) {
                let name = &part[..part.find('"').unwrap()];
                assert!(
                    name.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                    "{typ}: {name}"
                );
                let v = match name {
                    "cmd_typ" => typ.to_string(),
                    "cmd_mod" => "2".into(),
                    "csrf" => "tok".into(),
                    _ => val(name).into(),
                };
                if !body.is_empty() {
                    body.push('&');
                }
                body.push_str(name);
                body.push('=');
                body.push_str(&v.replace(' ', "+").replace(':', "%3A"));
            }
            let pairs = crate::cmd::parse_pairs(body.as_bytes(), true)
                .unwrap_or_else(|e| panic!("{typ}: {e}: {body}"));
            let res = crate::cmd::request_from_pairs(&pairs, true);
            assert!(
                !matches!(res, Err("unknown_parameter") | Err("bad_pairs")),
                "{typ}: {res:?}"
            );
            n += 1;
        }
        assert_eq!(n, crate::cmd::SPECS.len(), "every command form");
    }

    /// Phase 4-4-B-R1 (the real browser): the helper's answer, in the exact
    /// form `cmdd` writes it, gives the confirm form its start time, end time,
    /// author and comment inputs; and the form's defaults then pass the
    /// command's own checks (the start time of 96 was refused as empty).
    #[test]
    fn the_helpers_answer_fills_the_form() {
        let enc = crate::cgi::encode_value;
        let (s, e) = (
            cmd::format_wall(1_765_000_000),
            cmd::format_wall(1_765_007_200),
        );
        let arg = format!(
            "cmt={}&lock={}&author={}&start={}&end={}",
            2,
            1,
            enc("nagios admin".as_bytes()),
            enc(s.as_bytes()),
            enc(e.as_bytes())
        );
        let info = parse_check_arg(&arg);
        assert_eq!((info.cmt, info.lock_author), (2, true));
        assert_eq!(info.author, "nagios admin");
        assert_eq!(
            (info.start.as_str(), info.end.as_str()),
            (s.as_str(), e.as_str())
        );
        assert!(cmd::parse_datetime_wall(&info.start).is_some());
        // the form carries them
        let sp = cmd::spec_of(96).unwrap();
        let r = CmdRequest {
            typ: 96,
            host: Some("localhost".into()),
            ..Default::default()
        };
        let h = confirm_form(sp, &r, "tok", &info);
        assert!(h.contains(&format!("value=\"{s}\"")), "{h}");
        let sp1 = cmd::spec_of(1).unwrap();
        let h1 = confirm_form(
            sp1,
            &CmdRequest {
                typ: 1,
                host: Some("localhost".into()),
                ..Default::default()
            },
            "tok",
            &info,
        );
        assert!(h1.contains("name=\"com_data\""));
        // what a browser sends back from the 96 form (start time as given) is accepted
        let body = format!(
            "cmd_typ=96&cmd_mod=2&csrf=tok&host=localhost&start_time={}",
            s.replace(' ', "+").replace(':', "%3A")
        );
        let pairs = cmd::parse_pairs(body.as_bytes(), true).unwrap();
        let req = cmd::request_from_pairs(&pairs, true).unwrap();
        assert_eq!(req.start_time.as_deref(), Some(s.as_str()));
        // broken or foreign input keeps the defaults; the first of a repeated name wins
        for bad in ["", "&&", "cmt", "start=%zz", "author=a%0ab", "x=1"] {
            let i = parse_check_arg(bad);
            assert_eq!(
                (i.cmt, i.author.as_str(), i.start.as_str()),
                (0, "", ""),
                "{bad}"
            );
        }
        assert_eq!(parse_check_arg("cmt=2&cmt=0").cmt, 2);
    }
}
