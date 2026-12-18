//! Nagiwrap's replacements for the Nagios PHP pages (Phase 3-4, design `03`
//! §3): the frame page (`index`), the navigation (`side`) and the start page
//! (`main`). PHP is never executed and no PHP source is served.
//!
//! Everything here is fixed text: no request value is put into a page. The
//! links go to the CGIs of the allowlist (or to the notice page of a
//! disabled one), so the existing Nagios URLs keep their meaning.

use super::respond::escape_html;

/// The frame page: two frames named `side` and `main`, as the CGI's
/// `target="main"` expects.
pub const INDEX: &str = r#"<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>Nagios</title>
<link rel="stylesheet" href="/nagios/stylesheets/common.css">
<link rel="stylesheet" href="/nagiwrap/static/nagiwrap.css"></head>
<frameset cols="230,*" id="frameset">
<frame src="/nagios/side.php" name="side" id="side">
<frame src="/nagios/main.php" name="main" id="main">
<noframes><body><p>この画面はフレームを使います。Nagios の各 CGI へは <a href="/nagios/cgi-bin/tac.cgi">tac.cgi</a> から移動できます。</p></body></noframes>
</frameset></html>
"#;

/// (label, href) of the side menu: the standard Nagios entries, with the
/// read-only CGIs.
pub const MENU: &[(&str, &str)] = &[
    ("Tactical Overview", "/nagios/cgi-bin/tac.cgi"),
    (
        "Hosts",
        "/nagios/cgi-bin/status.cgi?hostgroup=all&style=hostdetail",
    ),
    ("Services", "/nagios/cgi-bin/status.cgi?host=all"),
    (
        "Host Groups",
        "/nagios/cgi-bin/status.cgi?hostgroup=all&style=overview",
    ),
    (
        "Service Groups",
        "/nagios/cgi-bin/status.cgi?servicegroup=all&style=overview",
    ),
    (
        "Host Detail",
        "/nagios/cgi-bin/status.cgi?hostgroup=all&style=servicedetail",
    ),
    (
        "Service Detail",
        "/nagios/cgi-bin/status.cgi?host=all&servicestatustypes=28",
    ),
    (
        "Problems",
        "/nagios/cgi-bin/status.cgi?host=all&servicestatustypes=28&hoststatustypes=7",
    ),
    (
        "Host Problems",
        "/nagios/cgi-bin/status.cgi?hostgroup=all&style=hostdetail&hoststatustypes=4",
    ),
    ("Network Outages", "/nagios/cgi-bin/outages.cgi"),
    ("Status Map", "/nagios/cgi-bin/statusmap.cgi?host=all"),
    ("Availability", "/nagios/cgi-bin/avail.cgi"),
    ("Trends", "/nagios/cgi-bin/trends.cgi"),
    ("Histogram", "/nagios/cgi-bin/histogram.cgi"),
    ("History", "/nagios/cgi-bin/history.cgi?host=all"),
    (
        "Notifications",
        "/nagios/cgi-bin/notifications.cgi?contact=all",
    ),
    ("Event Log", "/nagios/cgi-bin/showlog.cgi"),
    ("Summary", "/nagios/cgi-bin/summary.cgi"),
    ("Configuration", "/nagios/cgi-bin/config.cgi"),
];

/// The side page: the menu and the quick search form of the Nagios side.
pub fn side() -> String {
    let mut links = String::new();
    for (label, href) in MENU {
        links.push_str(&format!(
            "<li><a href=\"{}\" target=\"main\">{}</a></li>",
            escape_html(href),
            escape_html(label)
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>Nagios side</title>
<link rel="stylesheet" href="/nagios/stylesheets/common.css">
<link rel="stylesheet" href="/nagiwrap/static/nagiwrap.css"></head>
<body class="side">
<div id="logo"><a href="/nagios/main.php" target="main">Nagios</a></div>
<form method="get" action="/nagios/cgi-bin/status.cgi" target="main" class="search">
<input type="hidden" name="navbarsearch" value="1">
<input type="text" name="host" size="10" placeholder="Quick Search">
<button type="submit">検索 / Search</button>
</form>
<ul class="menu">{}</ul>
<p class="note">Nagiwrap 経由の Nagios 画面です。外部コマンドは確認画面からPOSTで操作します。JSON / WML / VRML の画面は無効です。</p>
</body></html>
"#,
        links
    )
}

/// The main page: a start page without external calls.
pub fn main(version: Option<&str>) -> String {
    let v = version
        .map(|v| format!("<p>Nagios: {}</p>", escape_html(v)))
        .unwrap_or_default();
    format!(
        r#"<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8"><title>Nagios</title>
<link rel="stylesheet" href="/nagios/stylesheets/common.css">
<link rel="stylesheet" href="/nagiwrap/static/nagiwrap.css"></head>
<body class="main">
<h1>Nagios</h1>
{}
<p>左のメニューから画面を選んでください。<a href="/nagios/cgi-bin/tac.cgi" target="main">Tactical Overview</a> で全体の状態を見られます。</p>
<p lang="en">Choose a page from the menu on the left. The Tactical Overview shows the whole state.</p>
</body></html>
"#,
        v
    )
}
