//! Safe cmd.cgi compatibility (Phase 3-5, design `31`): the fixed table of
//! supported `cmd_typ` values, strict request validation, typed external
//! command generation, the Nagios authorization rules of `cgi/cgiauth.c`,
//! parsers for `cgi.cfg` / `nagios.cfg` / `objects.cache` / `status.dat`,
//! and local-time conversion through a TZif file.
//!
//! Nothing here takes a command string, a path or a program name from a
//! request: an operation is a `cmd_typ` index into [`SPECS`], every field
//! is validated, and the external command line is built only from the
//! fixed template of that entry. The web role and the cmd helper share
//! this module; the helper additionally re-validates everything and
//! re-checks authorization from the files it reads itself.

use std::collections::HashMap;

/// Who may issue an operation (cgiauth.c: host / service / system /
/// hostgroup / servicegroup commands).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Host,
    Service,
    System,
    HostGroup,
    ServiceGroup,
    /// Delete a comment by id (2: host, 4: service).
    DelComment,
    /// Delete a downtime by id (78: host, 79: service).
    DelDowntime,
}

/// Form fields an operation accepts (upstream `request_command_data`).
pub mod fld {
    pub const HOST: u32 = 1 << 0;
    pub const SERVICE: u32 = 1 << 1;
    pub const HOSTGROUP: u32 = 1 << 2;
    pub const SERVICEGROUP: u32 = 1 << 3;
    pub const COM_ID: u32 = 1 << 4;
    pub const DOWN_ID: u32 = 1 << 5;
    pub const COM_AUTHOR: u32 = 1 << 6;
    pub const COM_DATA: u32 = 1 << 7;
    pub const PERSISTENT: u32 = 1 << 8;
    pub const STICKY: u32 = 1 << 9;
    pub const SEND_NOTIF: u32 = 1 << 10;
    pub const FORCE_CHECK: u32 = 1 << 11;
    pub const AHAS: u32 = 1 << 12;
    pub const PTC: u32 = 1 << 13;
    pub const FIXED: u32 = 1 << 14;
    pub const TRIGGER: u32 = 1 << 15;
    pub const CHILDOPTIONS: u32 = 1 << 16;
    pub const HOURS: u32 = 1 << 17;
    pub const MINUTES: u32 = 1 << 18;
    pub const START_TIME: u32 = 1 << 19;
    pub const END_TIME: u32 = 1 << 20;
    pub const PLUGIN_STATE: u32 = 1 << 21;
    pub const PLUGIN_OUTPUT: u32 = 1 << 22;
    pub const PERF_DATA: u32 = 1 << 23;
    pub const NOT_DLY: u32 = 1 << 24;
    pub const FORCE_NOTIF: u32 = 1 << 25;
    pub const BROADCAST_NOTIF: u32 = 1 << 26;
    /// `com_author` + `com_data` (the comment field of the form).
    pub const COMMENT: u32 = COM_AUTHOR | COM_DATA;
}

/// One supported operation.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// The `cmd_typ` value.
    pub typ: u16,
    /// The primary external command name.
    pub ext: &'static str,
    pub scope: Scope,
    /// Allowed form fields (upstream form of this operation).
    pub fields: u32,
    /// Upstream default `CMT_` policy: 0 not allowed, 2 required.
    pub cmt_default: u8,
    /// A short human title (English, as upstream, for the confirm page).
    pub title: &'static str,
}

const fn spec(
    typ: u16,
    ext: &'static str,
    scope: Scope,
    fields: u32,
    cmt: u8,
    title: &'static str,
) -> Spec {
    Spec {
        typ,
        ext,
        scope,
        fields,
        cmt_default: cmt,
        title,
    }
}

use fld::*;

/// The supported operations (design `31` §3). Unsupported `cmd_typ`
/// values (including direct forced/propagated types, `CHANGE_*`,
/// shutdown/restart) are refused by [`spec_of`].
pub const SPECS: &[Spec] = &[
    spec(
        1,
        "ADD_HOST_COMMENT",
        Scope::Host,
        HOST | PERSISTENT | COMMENT,
        2,
        "add a host comment",
    ),
    spec(
        2,
        "DEL_HOST_COMMENT",
        Scope::DelComment,
        COM_ID,
        0,
        "delete a host comment",
    ),
    spec(
        3,
        "ADD_SVC_COMMENT",
        Scope::Service,
        HOST | SERVICE | PERSISTENT | COMMENT,
        2,
        "add a service comment",
    ),
    spec(
        4,
        "DEL_SVC_COMMENT",
        Scope::DelComment,
        COM_ID,
        0,
        "delete a service comment",
    ),
    spec(
        5,
        "ENABLE_SVC_CHECK",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "enable active checks of a service",
    ),
    spec(
        6,
        "DISABLE_SVC_CHECK",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "disable active checks of a service",
    ),
    spec(
        7,
        "SCHEDULE_SVC_CHECK",
        Scope::Service,
        HOST | SERVICE | START_TIME | FORCE_CHECK | COMMENT,
        0,
        "schedule a service check",
    ),
    spec(
        9,
        "DELAY_SVC_NOTIFICATION",
        Scope::Service,
        HOST | SERVICE | NOT_DLY | COMMENT,
        0,
        "delay a service notification",
    ),
    spec(
        10,
        "DELAY_HOST_NOTIFICATION",
        Scope::Host,
        HOST | NOT_DLY | COMMENT,
        0,
        "delay a host notification",
    ),
    spec(
        11,
        "DISABLE_NOTIFICATIONS",
        Scope::System,
        COMMENT,
        0,
        "disable notifications",
    ),
    spec(
        12,
        "ENABLE_NOTIFICATIONS",
        Scope::System,
        COMMENT,
        0,
        "enable notifications",
    ),
    spec(
        15,
        "ENABLE_HOST_SVC_CHECKS",
        Scope::Host,
        HOST | AHAS | COMMENT,
        0,
        "enable active checks of all services on a host",
    ),
    spec(
        16,
        "DISABLE_HOST_SVC_CHECKS",
        Scope::Host,
        HOST | AHAS | COMMENT,
        0,
        "disable active checks of all services on a host",
    ),
    spec(
        17,
        "SCHEDULE_HOST_SVC_CHECKS",
        Scope::Host,
        HOST | START_TIME | FORCE_CHECK | COMMENT,
        0,
        "schedule a check of all services for a host",
    ),
    spec(
        20,
        "DEL_ALL_HOST_COMMENTS",
        Scope::Host,
        HOST | COMMENT,
        0,
        "delete all comments for a host",
    ),
    spec(
        21,
        "DEL_ALL_SVC_COMMENTS",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "delete all comments for a service",
    ),
    spec(
        22,
        "ENABLE_SVC_NOTIFICATIONS",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "enable notifications for a service",
    ),
    spec(
        23,
        "DISABLE_SVC_NOTIFICATIONS",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "disable notifications for a service",
    ),
    spec(
        24,
        "ENABLE_HOST_NOTIFICATIONS",
        Scope::Host,
        HOST | PTC | COMMENT,
        0,
        "enable notifications for a host",
    ),
    spec(
        25,
        "DISABLE_HOST_NOTIFICATIONS",
        Scope::Host,
        HOST | PTC | COMMENT,
        0,
        "disable notifications for a host",
    ),
    spec(
        26,
        "ENABLE_ALL_NOTIFICATIONS_BEYOND_HOST",
        Scope::Host,
        HOST | COMMENT,
        0,
        "enable notifications for all hosts and services beyond a host",
    ),
    spec(
        27,
        "DISABLE_ALL_NOTIFICATIONS_BEYOND_HOST",
        Scope::Host,
        HOST | COMMENT,
        0,
        "disable notifications for all hosts and services beyond a host",
    ),
    spec(
        28,
        "ENABLE_HOST_SVC_NOTIFICATIONS",
        Scope::Host,
        HOST | AHAS | COMMENT,
        0,
        "enable notifications for all services on a host",
    ),
    spec(
        29,
        "DISABLE_HOST_SVC_NOTIFICATIONS",
        Scope::Host,
        HOST | AHAS | COMMENT,
        0,
        "disable notifications for all services on a host",
    ),
    spec(
        30,
        "PROCESS_SERVICE_CHECK_RESULT",
        Scope::Service,
        HOST | SERVICE | PLUGIN_STATE | PLUGIN_OUTPUT | PERF_DATA,
        0,
        "submit a passive service check result",
    ),
    spec(
        33,
        "ACKNOWLEDGE_HOST_PROBLEM",
        Scope::Host,
        HOST | STICKY | SEND_NOTIF | PERSISTENT | COMMENT,
        2,
        "acknowledge a host problem",
    ),
    spec(
        34,
        "ACKNOWLEDGE_SVC_PROBLEM",
        Scope::Service,
        HOST | SERVICE | STICKY | SEND_NOTIF | PERSISTENT | COMMENT,
        2,
        "acknowledge a service problem",
    ),
    spec(
        35,
        "START_EXECUTING_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start executing active service checks",
    ),
    spec(
        36,
        "STOP_EXECUTING_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop executing active service checks",
    ),
    spec(
        37,
        "START_ACCEPTING_PASSIVE_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start accepting passive service checks",
    ),
    spec(
        38,
        "STOP_ACCEPTING_PASSIVE_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop accepting passive service checks",
    ),
    spec(
        39,
        "ENABLE_PASSIVE_SVC_CHECKS",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "enable passive service checks",
    ),
    spec(
        40,
        "DISABLE_PASSIVE_SVC_CHECKS",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "disable passive service checks",
    ),
    spec(
        41,
        "ENABLE_EVENT_HANDLERS",
        Scope::System,
        COMMENT,
        0,
        "enable event handlers",
    ),
    spec(
        42,
        "DISABLE_EVENT_HANDLERS",
        Scope::System,
        COMMENT,
        0,
        "disable event handlers",
    ),
    spec(
        43,
        "ENABLE_HOST_EVENT_HANDLER",
        Scope::Host,
        HOST | COMMENT,
        0,
        "enable the event handler for a host",
    ),
    spec(
        44,
        "DISABLE_HOST_EVENT_HANDLER",
        Scope::Host,
        HOST | COMMENT,
        0,
        "disable the event handler for a host",
    ),
    spec(
        45,
        "ENABLE_SVC_EVENT_HANDLER",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "enable the event handler for a service",
    ),
    spec(
        46,
        "DISABLE_SVC_EVENT_HANDLER",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "disable the event handler for a service",
    ),
    spec(
        47,
        "ENABLE_HOST_CHECK",
        Scope::Host,
        HOST | COMMENT,
        0,
        "enable active checks of a host",
    ),
    spec(
        48,
        "DISABLE_HOST_CHECK",
        Scope::Host,
        HOST | COMMENT,
        0,
        "disable active checks of a host",
    ),
    spec(
        49,
        "START_OBSESSING_OVER_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start obsessing over service checks",
    ),
    spec(
        50,
        "STOP_OBSESSING_OVER_SVC_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop obsessing over service checks",
    ),
    spec(
        51,
        "REMOVE_HOST_ACKNOWLEDGEMENT",
        Scope::Host,
        HOST | COMMENT,
        0,
        "remove a host acknowledgement",
    ),
    spec(
        52,
        "REMOVE_SVC_ACKNOWLEDGEMENT",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "remove a service acknowledgement",
    ),
    spec(
        55,
        "SCHEDULE_HOST_DOWNTIME",
        Scope::Host,
        HOST | COMMENT | TRIGGER | START_TIME | END_TIME | FIXED | HOURS | MINUTES | CHILDOPTIONS,
        2,
        "schedule host downtime",
    ),
    spec(
        56,
        "SCHEDULE_SVC_DOWNTIME",
        Scope::Service,
        HOST | SERVICE | COMMENT | TRIGGER | START_TIME | END_TIME | FIXED | HOURS | MINUTES,
        2,
        "schedule service downtime",
    ),
    spec(
        57,
        "ENABLE_HOST_FLAP_DETECTION",
        Scope::Host,
        HOST | COMMENT,
        0,
        "enable flap detection for a host",
    ),
    spec(
        58,
        "DISABLE_HOST_FLAP_DETECTION",
        Scope::Host,
        HOST | COMMENT,
        0,
        "disable flap detection for a host",
    ),
    spec(
        59,
        "ENABLE_SVC_FLAP_DETECTION",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "enable flap detection for a service",
    ),
    spec(
        60,
        "DISABLE_SVC_FLAP_DETECTION",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "disable flap detection for a service",
    ),
    spec(
        61,
        "ENABLE_FLAP_DETECTION",
        Scope::System,
        COMMENT,
        0,
        "enable flap detection",
    ),
    spec(
        62,
        "DISABLE_FLAP_DETECTION",
        Scope::System,
        COMMENT,
        0,
        "disable flap detection",
    ),
    spec(
        63,
        "ENABLE_HOSTGROUP_SVC_NOTIFICATIONS",
        Scope::HostGroup,
        HOSTGROUP | AHAS | COMMENT,
        0,
        "enable notifications for all services in a hostgroup",
    ),
    spec(
        64,
        "DISABLE_HOSTGROUP_SVC_NOTIFICATIONS",
        Scope::HostGroup,
        HOSTGROUP | AHAS | COMMENT,
        0,
        "disable notifications for all services in a hostgroup",
    ),
    spec(
        65,
        "ENABLE_HOSTGROUP_HOST_NOTIFICATIONS",
        Scope::HostGroup,
        HOSTGROUP | COMMENT,
        0,
        "enable notifications for all hosts in a hostgroup",
    ),
    spec(
        66,
        "DISABLE_HOSTGROUP_HOST_NOTIFICATIONS",
        Scope::HostGroup,
        HOSTGROUP | COMMENT,
        0,
        "disable notifications for all hosts in a hostgroup",
    ),
    spec(
        67,
        "ENABLE_HOSTGROUP_SVC_CHECKS",
        Scope::HostGroup,
        HOSTGROUP | AHAS | COMMENT,
        0,
        "enable active checks of all services in a hostgroup",
    ),
    spec(
        68,
        "DISABLE_HOSTGROUP_SVC_CHECKS",
        Scope::HostGroup,
        HOSTGROUP | AHAS | COMMENT,
        0,
        "disable active checks of all services in a hostgroup",
    ),
    spec(
        78,
        "DEL_HOST_DOWNTIME",
        Scope::DelDowntime,
        DOWN_ID | COMMENT,
        0,
        "delete a host scheduled downtime",
    ),
    spec(
        79,
        "DEL_SVC_DOWNTIME",
        Scope::DelDowntime,
        DOWN_ID | COMMENT,
        0,
        "delete a service scheduled downtime",
    ),
    spec(
        82,
        "ENABLE_PERFORMANCE_DATA",
        Scope::System,
        COMMENT,
        0,
        "enable performance data processing",
    ),
    spec(
        83,
        "DISABLE_PERFORMANCE_DATA",
        Scope::System,
        COMMENT,
        0,
        "disable performance data processing",
    ),
    spec(
        84,
        "SCHEDULE_HOSTGROUP_HOST_DOWNTIME",
        Scope::HostGroup,
        HOSTGROUP | COMMENT | START_TIME | END_TIME | FIXED | HOURS | MINUTES,
        2,
        "schedule downtime for all hosts in a hostgroup",
    ),
    spec(
        85,
        "SCHEDULE_HOSTGROUP_SVC_DOWNTIME",
        Scope::HostGroup,
        HOSTGROUP | COMMENT | START_TIME | END_TIME | FIXED | HOURS | MINUTES | AHAS,
        2,
        "schedule downtime for all services in a hostgroup",
    ),
    spec(
        86,
        "SCHEDULE_HOST_SVC_DOWNTIME",
        Scope::Host,
        HOST | COMMENT | TRIGGER | START_TIME | END_TIME | FIXED | HOURS | MINUTES,
        2,
        "schedule downtime for all services on a host",
    ),
    spec(
        87,
        "PROCESS_HOST_CHECK_RESULT",
        Scope::Host,
        HOST | PLUGIN_STATE | PLUGIN_OUTPUT | PERF_DATA,
        0,
        "submit a passive host check result",
    ),
    spec(
        88,
        "START_EXECUTING_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start executing active host checks",
    ),
    spec(
        89,
        "STOP_EXECUTING_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop executing active host checks",
    ),
    spec(
        90,
        "START_ACCEPTING_PASSIVE_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start accepting passive host checks",
    ),
    spec(
        91,
        "STOP_ACCEPTING_PASSIVE_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop accepting passive host checks",
    ),
    spec(
        92,
        "ENABLE_PASSIVE_HOST_CHECKS",
        Scope::Host,
        HOST | COMMENT,
        0,
        "enable passive host checks",
    ),
    spec(
        93,
        "DISABLE_PASSIVE_HOST_CHECKS",
        Scope::Host,
        HOST | COMMENT,
        0,
        "disable passive host checks",
    ),
    spec(
        94,
        "START_OBSESSING_OVER_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "start obsessing over host checks",
    ),
    spec(
        95,
        "STOP_OBSESSING_OVER_HOST_CHECKS",
        Scope::System,
        COMMENT,
        0,
        "stop obsessing over host checks",
    ),
    spec(
        96,
        "SCHEDULE_HOST_CHECK",
        Scope::Host,
        HOST | START_TIME | FORCE_CHECK | COMMENT,
        0,
        "schedule a host check",
    ),
    spec(
        99,
        "START_OBSESSING_OVER_SVC",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "start obsessing over a service",
    ),
    spec(
        100,
        "STOP_OBSESSING_OVER_SVC",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "stop obsessing over a service",
    ),
    spec(
        101,
        "START_OBSESSING_OVER_HOST",
        Scope::Host,
        HOST | COMMENT,
        0,
        "start obsessing over a host",
    ),
    spec(
        102,
        "STOP_OBSESSING_OVER_HOST",
        Scope::Host,
        HOST | COMMENT,
        0,
        "stop obsessing over a host",
    ),
    spec(
        109,
        "ENABLE_SERVICEGROUP_SVC_NOTIFICATIONS",
        Scope::ServiceGroup,
        SERVICEGROUP | AHAS | COMMENT,
        0,
        "enable notifications for all services in a servicegroup",
    ),
    spec(
        110,
        "DISABLE_SERVICEGROUP_SVC_NOTIFICATIONS",
        Scope::ServiceGroup,
        SERVICEGROUP | AHAS | COMMENT,
        0,
        "disable notifications for all services in a servicegroup",
    ),
    spec(
        111,
        "ENABLE_SERVICEGROUP_HOST_NOTIFICATIONS",
        Scope::ServiceGroup,
        SERVICEGROUP | COMMENT,
        0,
        "enable notifications for all hosts in a servicegroup",
    ),
    spec(
        112,
        "DISABLE_SERVICEGROUP_HOST_NOTIFICATIONS",
        Scope::ServiceGroup,
        SERVICEGROUP | COMMENT,
        0,
        "disable notifications for all hosts in a servicegroup",
    ),
    spec(
        113,
        "ENABLE_SERVICEGROUP_SVC_CHECKS",
        Scope::ServiceGroup,
        SERVICEGROUP | AHAS | COMMENT,
        0,
        "enable active checks of all services in a servicegroup",
    ),
    spec(
        114,
        "DISABLE_SERVICEGROUP_SVC_CHECKS",
        Scope::ServiceGroup,
        SERVICEGROUP | AHAS | COMMENT,
        0,
        "disable active checks of all services in a servicegroup",
    ),
    spec(
        121,
        "SCHEDULE_SERVICEGROUP_HOST_DOWNTIME",
        Scope::ServiceGroup,
        SERVICEGROUP | COMMENT | START_TIME | END_TIME | FIXED | HOURS | MINUTES,
        2,
        "schedule downtime for all hosts in a servicegroup",
    ),
    spec(
        122,
        "SCHEDULE_SERVICEGROUP_SVC_DOWNTIME",
        Scope::ServiceGroup,
        SERVICEGROUP | COMMENT | START_TIME | END_TIME | FIXED | HOURS | MINUTES | AHAS,
        2,
        "schedule downtime for all services in a servicegroup",
    ),
    spec(
        159,
        "SEND_CUSTOM_HOST_NOTIFICATION",
        Scope::Host,
        HOST | FORCE_NOTIF | BROADCAST_NOTIF | COMMENT,
        0,
        "send a custom host notification",
    ),
    spec(
        160,
        "SEND_CUSTOM_SVC_NOTIFICATION",
        Scope::Service,
        HOST | SERVICE | FORCE_NOTIF | BROADCAST_NOTIF | COMMENT,
        0,
        "send a custom service notification",
    ),
    spec(
        173,
        "CLEAR_HOST_FLAPPING_STATE",
        Scope::Host,
        HOST | COMMENT,
        0,
        "clear host flapping state",
    ),
    spec(
        174,
        "CLEAR_SVC_FLAPPING_STATE",
        Scope::Service,
        HOST | SERVICE | COMMENT,
        0,
        "clear service flapping state",
    ),
];

/// The spec of a supported `cmd_typ`.
pub fn spec_of(typ: u16) -> Option<&'static Spec> {
    SPECS.iter().find(|s| s.typ == typ)
}

/// Bounds for a generated external command line ( design `31` §6).
/// The line plus its trailing newline must fit PIPE_BUF (4096) so one
/// write is atomic against other writers.
pub const MAX_LINE: usize = 4095;
pub const MAX_PAIRS: usize = 20;
pub const MAX_NAME: usize = 512;
pub const MAX_COMMENT: usize = 1024;
pub const MAX_OUTPUT: usize = 2048;
const MAX_VALUE: usize = 2048;

/// A validated operation request (values as submitted; times are still
/// strings here — the helper converts them with the local zone).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CmdRequest {
    pub typ: u16,
    pub host: Option<String>,
    pub service: Option<String>,
    pub hostgroup: Option<String>,
    pub servicegroup: Option<String>,
    pub com_id: Option<u64>,
    pub down_id: Option<u64>,
    pub com_author: Option<String>,
    pub com_data: Option<String>,
    pub persistent: bool,
    pub sticky_ack: bool,
    pub send_notification: bool,
    pub force_check: bool,
    pub ahas: bool,
    pub ptc: bool,
    pub force_notification: bool,
    pub broadcast_notification: bool,
    pub fixed: Option<u64>,
    pub trigger: Option<u64>,
    pub childoptions: Option<u64>,
    pub plugin_state: Option<i64>,
    pub plugin_output: Option<String>,
    pub performance_data: Option<String>,
    pub not_dly: Option<i64>,
    pub hours: Option<u64>,
    pub minutes: Option<u64>,
    pub start_time: Option<String>,
    pub end_time: Option<String>,
}

fn bad_char(b: u8) -> bool {
    b < 0x20 || b == 0x7f
}

/// A field that becomes one `;`-separated word of the external command:
/// no `;`, no controls (CR/LF/NUL included), no leading/trailing space
/// surprises are left to the caller; non-empty is checked by callers.
fn name_ok(v: &str, allow_pipe: bool) -> bool {
    !v.is_empty()
        && v.len() <= MAX_NAME
        && v.bytes()
            .all(|b| !bad_char(b) && b != b';' && (allow_pipe || b != b'|'))
        && v.trim() == v
        && !v.contains("..")
}

fn text_ok(v: &str, max: usize, allow_pipe: bool) -> bool {
    v.len() <= max
        && v.bytes()
            .all(|b| !bad_char(b) && b != b';' && (allow_pipe || b != b'|'))
}

fn digits(v: &str) -> Option<u64> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    v.parse().ok()
}

/// Strict decoding of `a=b&c=d` pairs (query or form body): decode `%XX`
/// once (`+` is a space only in form bodies), at most [`MAX_PAIRS`]
/// pairs, no duplicates, no empty pairs, names from the fixed list,
/// valid UTF-8 without control characters.
pub fn parse_pairs(raw: &[u8], form: bool) -> Result<Vec<(String, String)>, &'static str> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for part in raw.split(|b| *b == b'&') {
        if out.len() >= MAX_PAIRS || part.is_empty() {
            return Err("bad_pairs");
        }
        // upstream links carry bare checkboxes (`&force_check`): a pair
        // without '=' is accepted only for the checkbox field names
        let (k, v): (&[u8], &[u8]) = match part.iter().position(|b| *b == b'=') {
            Some(eq) => (&part[..eq], &part[eq + 1..]),
            None => {
                let bare = std::str::from_utf8(part).unwrap_or("");
                if matches!(
                    bare,
                    "persistent"
                        | "sticky_ack"
                        | "send_notification"
                        | "force_check"
                        | "ahas"
                        | "ptc"
                        | "force_notification"
                        | "broadcast_notification"
                ) {
                    (part, b"on")
                } else {
                    return Err("bad_pairs");
                }
            }
        };
        let known = [
            "cmd_typ",
            "cmd_mod",
            "host",
            "service",
            "hostgroup",
            "servicegroup",
            "com_id",
            "down_id",
            "com_author",
            "com_data",
            "persistent",
            "sticky_ack",
            "send_notification",
            "force_check",
            "ahas",
            "ptc",
            "fixed",
            "trigger",
            "childoptions",
            "plugin_state",
            "plugin_output",
            "performance_data",
            "not_dly",
            "hours",
            "minutes",
            "start_time",
            "end_time",
            "force_notification",
            "broadcast_notification",
            "csrf",
            "lang",
        ];
        let ks = std::str::from_utf8(k).map_err(|_| "bad_pairs")?;
        if !known.contains(&ks) || out.iter().any(|(n, _)| n == ks) {
            return Err("bad_pairs");
        }
        let dec = |b: &[u8]| -> Result<String, &'static str> {
            let mut v: Vec<u8> = Vec::with_capacity(b.len());
            let mut i = 0;
            while i < b.len() {
                match b[i] {
                    b'%' => {
                        let h = |c: u8| match c {
                            b'0'..=b'9' => Some(c - b'0'),
                            b'a'..=b'f' => Some(c - b'a' + 10),
                            b'A'..=b'F' => Some(c - b'A' + 10),
                            _ => None,
                        };
                        let (Some(x), Some(y)) = (
                            b.get(i + 1).copied().and_then(h),
                            b.get(i + 2).copied().and_then(h),
                        ) else {
                            return Err("bad_pairs");
                        };
                        v.push(x << 4 | y);
                        i += 3;
                    }
                    b'+' if form => {
                        v.push(b' ');
                        i += 1;
                    }
                    c if c >= 0x20 && c != 0x7f => {
                        v.push(c);
                        i += 1;
                    }
                    _ => return Err("bad_pairs"),
                }
            }
            if v.len() > MAX_VALUE {
                return Err("bad_pairs");
            }
            let s = String::from_utf8(v).map_err(|_| "bad_pairs")?;
            if s.chars().any(|c| c.is_control()) {
                return Err("bad_pairs");
            }
            Ok(s)
        };
        out.push((ks.to_string(), dec(v)?));
    }
    Ok(out)
}

fn get<'a>(pairs: &'a [(String, String)], k: &str) -> Option<&'a str> {
    pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
}

/// Build a request from decoded pairs and validate it for one spec.
/// `commit` distinguishes POST confirmation (all required fields) from
/// the GET confirm display (`cmd_mod` absent/1): identification fields
/// are required either way, schedule fields may still be defaults on GET.
pub fn request_from_pairs(
    pairs: &[(String, String)],
    commit: bool,
) -> Result<CmdRequest, &'static str> {
    let typ_s = get(pairs, "cmd_typ").ok_or("missing_typ")?;
    let typ: u16 = digits(typ_s)
        .and_then(|n| u16::try_from(n).ok())
        .ok_or("bad_typ")?;
    let sp = spec_of(typ).ok_or("unsupported_typ")?;
    // every presented field must be allowed for this operation
    let field_of = |k: &str| -> u32 {
        match k {
            "host" => HOST,
            "service" => SERVICE,
            "hostgroup" => HOSTGROUP,
            "servicegroup" => SERVICEGROUP,
            "com_id" => COM_ID,
            "down_id" => DOWN_ID,
            "com_author" => COM_AUTHOR,
            "com_data" => COM_DATA,
            "persistent" => PERSISTENT,
            "sticky_ack" => STICKY,
            "send_notification" => SEND_NOTIF,
            "force_check" => FORCE_CHECK,
            "ahas" => AHAS,
            "ptc" => PTC,
            "fixed" => FIXED,
            "trigger" => TRIGGER,
            "childoptions" => CHILDOPTIONS,
            "plugin_state" => PLUGIN_STATE,
            "plugin_output" => PLUGIN_OUTPUT,
            "performance_data" => PERF_DATA,
            "not_dly" => NOT_DLY,
            "hours" => HOURS,
            "minutes" => MINUTES,
            "start_time" => START_TIME,
            "end_time" => END_TIME,
            "force_notification" => FORCE_NOTIF,
            "broadcast_notification" => BROADCAST_NOTIF,
            _ => 0,
        }
    };
    for (k, _) in pairs {
        if matches!(k.as_str(), "cmd_typ" | "cmd_mod" | "csrf" | "lang") {
            continue;
        }
        if sp.fields & field_of(k) == 0 {
            return Err("unknown_parameter");
        }
    }
    let mut r = CmdRequest {
        typ,
        ..Default::default()
    };
    let name = |k: &str, allow_pipe: bool| -> Result<Option<String>, &'static str> {
        match get(pairs, k) {
            None => Ok(None),
            Some(v) => {
                if !name_ok(v, allow_pipe) {
                    return Err("bad_value");
                }
                Ok(Some(v.to_string()))
            }
        }
    };
    r.host = name("host", false)?;
    r.service = name("service", false)?;
    r.hostgroup = name("hostgroup", false)?;
    r.servicegroup = name("servicegroup", false)?;
    if let Some(v) = get(pairs, "com_author") {
        if !text_ok(v, MAX_COMMENT, false) {
            return Err("bad_value");
        }
        r.com_author = Some(v.to_string());
    }
    if let Some(v) = get(pairs, "com_data") {
        if !text_ok(v, MAX_COMMENT, false) {
            return Err("bad_value");
        }
        r.com_data = Some(v.to_string());
    }
    if let Some(v) = get(pairs, "plugin_output") {
        // ';' is safe here (the core parser takes the rest of the line as
        // the output) but '|' would forge the perfdata split.
        if v.len() > MAX_OUTPUT || v.bytes().any(|b| bad_char(b) || b == b'|') {
            return Err("bad_value");
        }
        r.plugin_output = Some(v.to_string());
    }
    if let Some(v) = get(pairs, "performance_data") {
        if v.len() > MAX_OUTPUT || v.bytes().any(|b| bad_char(b) || b == b'|') {
            return Err("bad_value");
        }
        r.performance_data = Some(v.to_string());
    }
    r.persistent = get(pairs, "persistent").is_some();
    r.sticky_ack = get(pairs, "sticky_ack").is_some();
    r.send_notification = get(pairs, "send_notification").is_some();
    r.force_check = get(pairs, "force_check").is_some();
    r.ahas = get(pairs, "ahas").is_some();
    r.ptc = get(pairs, "ptc").is_some();
    r.force_notification = get(pairs, "force_notification").is_some();
    r.broadcast_notification = get(pairs, "broadcast_notification").is_some();
    r.com_id = match get(pairs, "com_id") {
        None => None,
        Some(v) => Some(digits(v).ok_or("bad_value")?),
    };
    r.down_id = match get(pairs, "down_id") {
        None => None,
        Some(v) => Some(digits(v).ok_or("bad_value")?),
    };
    r.trigger = match get(pairs, "trigger") {
        None => None,
        Some(v) => Some(digits(v).ok_or("bad_value")?),
    };
    r.fixed = match get(pairs, "fixed") {
        None => None,
        Some("0") => Some(0),
        Some("1") => Some(1),
        Some(_) => return Err("bad_value"),
    };
    r.childoptions = match get(pairs, "childoptions") {
        None => None,
        Some(v) => {
            let n = digits(v).ok_or("bad_value")?;
            if n > 2 {
                return Err("bad_value");
            }
            Some(n)
        }
    };
    r.plugin_state = match get(pairs, "plugin_state") {
        None => None,
        Some(v) => {
            let neg = v.starts_with('-');
            let n = digits(v.strip_prefix('-').unwrap_or(v)).ok_or("bad_value")?;
            let n = i64::try_from(n).map_err(|_| "bad_value")?;
            Some(if neg { -n } else { n })
        }
    };
    r.not_dly = match get(pairs, "not_dly") {
        None => None,
        Some(v) => {
            let neg = v.starts_with('-');
            let n = digits(v.strip_prefix('-').unwrap_or(v)).ok_or("bad_value")?;
            let n = i64::try_from(n).map_err(|_| "bad_value")?;
            Some(if neg { -n } else { n })
        }
    };
    r.hours = match get(pairs, "hours") {
        None => None,
        Some(v) => {
            let n = digits(v).ok_or("bad_value")?;
            if n > 100_000 {
                return Err("bad_value");
            }
            Some(n)
        }
    };
    r.minutes = match get(pairs, "minutes") {
        None => None,
        Some(v) => {
            let n = digits(v).ok_or("bad_value")?;
            if n > 100_000 {
                return Err("bad_value");
            }
            Some(n)
        }
    };
    r.start_time = get(pairs, "start_time").map(str::to_string);
    r.end_time = get(pairs, "end_time").map(str::to_string);
    validate(&r, sp, commit)?;
    Ok(r)
}

/// Operation-specific required fields and value ranges.
pub fn validate(r: &CmdRequest, sp: &Spec, commit: bool) -> Result<(), &'static str> {
    let need_name = |v: &Option<String>| -> Result<(), &'static str> {
        match v {
            Some(s) if name_ok(s, false) => Ok(()),
            _ => Err("missing_target"),
        }
    };
    match sp.scope {
        Scope::Host => need_name(&r.host)?,
        Scope::Service => {
            need_name(&r.host)?;
            need_name(&r.service)?;
        }
        Scope::HostGroup => need_name(&r.hostgroup)?,
        Scope::ServiceGroup => need_name(&r.servicegroup)?,
        Scope::DelComment => {
            if r.com_id.unwrap_or(0) == 0 {
                return Err("missing_id");
            }
        }
        Scope::DelDowntime => {
            if r.down_id.unwrap_or(0) == 0 {
                return Err("missing_id");
            }
        }
        Scope::System => {}
    }
    if matches!(sp.typ, 9 | 10) && commit {
        match r.not_dly {
            Some(n) if n > 0 && n <= 1_000_000 => {}
            _ => return Err("bad_delay"),
        }
    }
    if matches!(sp.typ, 7 | 17 | 96) && commit {
        match &r.start_time {
            Some(s) if parse_datetime_wall(s).is_some() => {}
            _ => return Err("bad_start_time"),
        }
    }
    if matches!(sp.typ, 55 | 56 | 84 | 85 | 86 | 121 | 122) && commit {
        let (sw, ew) = (
            parse_datetime_wall(r.start_time.as_deref().unwrap_or("")),
            parse_datetime_wall(r.end_time.as_deref().unwrap_or("")),
        );
        let ok = matches!((sw, ew), (Some(a), Some(b)) if b >= a) && r.fixed.is_some();
        if !ok {
            return Err("bad_downtime_time");
        }
    }
    if matches!(sp.typ, 30 | 87) && commit {
        let max = if sp.typ == 30 { 3 } else { 2 };
        match r.plugin_state {
            Some(n) if (0..=max).contains(&n) => {}
            _ => return Err("bad_plugin_state"),
        }
        match &r.plugin_output {
            Some(s) if !s.is_empty() => {}
            _ => return Err("bad_plugin_output"),
        }
    }
    Ok(())
}

/// Duration of a (flexible) downtime in seconds.
pub fn duration_secs(r: &CmdRequest) -> u64 {
    r.hours.unwrap_or(0) * 3600 + r.minutes.unwrap_or(0) * 60
}

/// Build the external command lines for a validated request. `start` /
/// `end` are epoch seconds (already converted by the helper);
/// `comment` is the resolved (author, data) to append, if any.
pub fn build_lines(
    r: &CmdRequest,
    sp: &Spec,
    now: i64,
    start: i64,
    end: i64,
    comment: Option<(&str, &str)>,
) -> Result<Vec<String>, &'static str> {
    let host = r.host.as_deref().unwrap_or("");
    let svc = r.service.as_deref().unwrap_or("");
    let hg = r.hostgroup.as_deref().unwrap_or("");
    let sg = r.servicegroup.as_deref().unwrap_or("");
    let dur = duration_secs(r);
    let trig = r.trigger.unwrap_or(0);
    let fixed = r.fixed.unwrap_or(0);
    let mut v: Vec<String> = Vec::new();
    let mut line = |name: &str, args: &str| {
        let mut s = if args.is_empty() {
            format!("[{}] {}", now, name)
        } else {
            format!("[{}] {};", now, name) + args
        };
        if let Some((a, d)) = comment {
            if sp.fields & COM_DATA != 0 {
                s.push(';');
                s.push_str(a);
                s.push(';');
                s.push_str(d);
            }
        }
        v.push(s);
    };
    let b01 = |b: bool| if b { "1" } else { "0" };
    match sp.typ {
        1 => line(
            "ADD_HOST_COMMENT",
            &format!("{};{}", host, b01(r.persistent)),
        ),
        3 => line(
            "ADD_SVC_COMMENT",
            &format!("{};{};{}", host, svc, b01(r.persistent)),
        ),
        2 | 4 => line(sp.ext, &r.com_id.unwrap_or(0).to_string()),
        5 | 6 | 20 | 21 | 22 | 23 | 39 | 40 | 45 | 46 | 52 | 59 | 60 | 99 | 100 | 174 => {
            if sp.scope == Scope::Host {
                line(sp.ext, host)
            } else {
                line(sp.ext, &format!("{};{}", host, svc))
            }
        }
        7 => {
            let n = if r.force_check {
                "SCHEDULE_FORCED_SVC_CHECK"
            } else {
                "SCHEDULE_SVC_CHECK"
            };
            line(n, &format!("{};{};{}", host, svc, start))
        }
        96 => {
            let n = if r.force_check {
                "SCHEDULE_FORCED_HOST_CHECK"
            } else {
                "SCHEDULE_HOST_CHECK"
            };
            line(n, &format!("{};{}", host, start))
        }
        17 => {
            let n = if r.force_check {
                "SCHEDULE_FORCED_HOST_SVC_CHECKS"
            } else {
                "SCHEDULE_HOST_SVC_CHECKS"
            };
            line(n, &format!("{};{}", host, start))
        }
        9 => line(
            "DELAY_SVC_NOTIFICATION",
            &format!("{};{};{}", host, svc, now + r.not_dly.unwrap_or(0) * 60),
        ),
        10 => line(
            "DELAY_HOST_NOTIFICATION",
            &format!("{};{}", host, now + r.not_dly.unwrap_or(0) * 60),
        ),
        11 | 12 => line(sp.ext, &now.to_string()),
        15 | 16 => {
            line(sp.ext, host);
            if r.ahas {
                line(
                    if sp.typ == 15 {
                        "ENABLE_HOST_CHECK"
                    } else {
                        "DISABLE_HOST_CHECK"
                    },
                    host,
                );
            }
        }
        24 | 25 => {
            let n = if r.ptc {
                if sp.typ == 24 {
                    "ENABLE_HOST_AND_CHILD_NOTIFICATIONS"
                } else {
                    "DISABLE_HOST_AND_CHILD_NOTIFICATIONS"
                }
            } else {
                sp.ext
            };
            line(n, host);
        }
        28 | 29 => {
            line(sp.ext, host);
            if r.ahas {
                line(
                    if sp.typ == 28 {
                        "ENABLE_HOST_NOTIFICATIONS"
                    } else {
                        "DISABLE_HOST_NOTIFICATIONS"
                    },
                    host,
                );
            }
        }
        30 => line(
            "PROCESS_SERVICE_CHECK_RESULT",
            &format!(
                "{};{};{};{}|{}",
                host,
                svc,
                r.plugin_state.unwrap_or(0),
                r.plugin_output.as_deref().unwrap_or(""),
                r.performance_data.as_deref().unwrap_or("")
            ),
        ),
        87 => line(
            "PROCESS_HOST_CHECK_RESULT",
            &format!(
                "{};{};{}|{}",
                host,
                r.plugin_state.unwrap_or(0),
                r.plugin_output.as_deref().unwrap_or(""),
                r.performance_data.as_deref().unwrap_or("")
            ),
        ),
        33 => line(
            "ACKNOWLEDGE_HOST_PROBLEM",
            &format!(
                "{};{};{};{}",
                host,
                if r.sticky_ack { 2 } else { 1 },
                b01(r.send_notification),
                b01(r.persistent)
            ),
        ),
        34 => line(
            "ACKNOWLEDGE_SVC_PROBLEM",
            &format!(
                "{};{};{};{};{}",
                host,
                svc,
                if r.sticky_ack { 2 } else { 1 },
                b01(r.send_notification),
                b01(r.persistent)
            ),
        ),
        55 => {
            let n = match r.childoptions.unwrap_or(0) {
                1 => "SCHEDULE_AND_PROPAGATE_TRIGGERED_HOST_DOWNTIME",
                2 => "SCHEDULE_AND_PROPAGATE_HOST_DOWNTIME",
                _ => "SCHEDULE_HOST_DOWNTIME",
            };
            line(
                n,
                &format!("{};{};{};{};{};{}", host, start, end, fixed, trig, dur),
            )
        }
        56 => line(
            "SCHEDULE_SVC_DOWNTIME",
            &format!(
                "{};{};{};{};{};{};{}",
                host, svc, start, end, fixed, trig, dur
            ),
        ),
        86 => line(
            "SCHEDULE_HOST_SVC_DOWNTIME",
            &format!("{};{};{};{};{};{}", host, start, end, fixed, trig, dur),
        ),
        78 | 79 => line(sp.ext, &r.down_id.unwrap_or(0).to_string()),
        63 | 64 => {
            line(sp.ext, hg);
            if r.ahas {
                line(
                    if sp.typ == 63 {
                        "ENABLE_HOSTGROUP_HOST_NOTIFICATIONS"
                    } else {
                        "DISABLE_HOSTGROUP_HOST_NOTIFICATIONS"
                    },
                    hg,
                );
            }
        }
        65 | 66 => line(sp.ext, hg),
        67 | 68 => {
            line(sp.ext, hg);
            if r.ahas {
                line(
                    if sp.typ == 67 {
                        "ENABLE_HOSTGROUP_HOST_CHECKS"
                    } else {
                        "DISABLE_HOSTGROUP_HOST_CHECKS"
                    },
                    hg,
                );
            }
        }
        84 => line(
            "SCHEDULE_HOSTGROUP_HOST_DOWNTIME",
            &format!("{};{};{};{};0;{}", hg, start, end, fixed, dur),
        ),
        85 => {
            line(
                "SCHEDULE_HOSTGROUP_SVC_DOWNTIME",
                &format!("{};{};{};{};0;{}", hg, start, end, fixed, dur),
            );
            if r.ahas {
                line(
                    "SCHEDULE_HOSTGROUP_HOST_DOWNTIME",
                    &format!("{};{};{};{};0;{}", hg, start, end, fixed, dur),
                );
            }
        }
        109 | 110 => {
            line(sp.ext, sg);
            if r.ahas {
                line(
                    if sp.typ == 109 {
                        "ENABLE_SERVICEGROUP_HOST_NOTIFICATIONS"
                    } else {
                        "DISABLE_SERVICEGROUP_HOST_NOTIFICATIONS"
                    },
                    sg,
                );
            }
        }
        111 | 112 => line(sp.ext, sg),
        113 | 114 => {
            line(sp.ext, sg);
            if r.ahas {
                line(
                    if sp.typ == 113 {
                        "ENABLE_SERVICEGROUP_HOST_CHECKS"
                    } else {
                        "DISABLE_SERVICEGROUP_HOST_CHECKS"
                    },
                    sg,
                );
            }
        }
        121 => line(
            "SCHEDULE_SERVICEGROUP_HOST_DOWNTIME",
            &format!("{};{};{};{};0;{}", sg, start, end, fixed, dur),
        ),
        122 => {
            line(
                "SCHEDULE_SERVICEGROUP_SVC_DOWNTIME",
                &format!("{};{};{};{};0;{}", sg, start, end, fixed, dur),
            );
            if r.ahas {
                line(
                    "SCHEDULE_SERVICEGROUP_HOST_DOWNTIME",
                    &format!("{};{};{};{};0;{}", sg, start, end, fixed, dur),
                );
            }
        }
        159 => line(
            "SEND_CUSTOM_HOST_NOTIFICATION",
            &format!(
                "{};{}",
                host,
                (if r.force_notification { 2 } else { 0 })
                    | (if r.broadcast_notification { 1 } else { 0 })
            ),
        ),
        160 => line(
            "SEND_CUSTOM_SVC_NOTIFICATION",
            &format!(
                "{};{};{}",
                host,
                svc,
                (if r.force_notification { 2 } else { 0 })
                    | (if r.broadcast_notification { 1 } else { 0 })
            ),
        ),
        _ => {
            // simple host / service / system operations by scope
            match sp.scope {
                Scope::Host => line(sp.ext, host),
                Scope::Service => line(sp.ext, &format!("{};{}", host, svc)),
                Scope::System => line(sp.ext, ""),
                _ => return Err("unsupported_typ"),
            }
        }
    }
    if v.iter()
        .any(|l| l.len() > MAX_LINE || l.bytes().any(bad_char))
    {
        return Err("line_too_long");
    }
    Ok(v)
}

// ---------------------------------------------------------------------
// Configuration parsers (pure text → typed values)

fn lines_kv(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let l = raw.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    out
}

fn kv_last<'a>(pairs: &'a [(String, String)], k: &str) -> Option<&'a str> {
    pairs
        .iter()
        .rev()
        .find(|(n, _)| n == k)
        .map(|(_, v)| v.as_str())
}

/// `cgi.cfg` authorization surface (cgiauth.c).
#[derive(Clone, Debug, Default)]
pub struct CgiCfg {
    pub use_authentication: bool,
    pub lock_author_names: bool,
    pub all_hosts: Vec<String>,
    pub all_services: Vec<String>,
    pub all_host_commands: Vec<String>,
    pub all_service_commands: Vec<String>,
    pub system_commands: Vec<String>,
    pub system_information: Vec<String>,
    pub configuration_information: Vec<String>,
    pub read_only: Vec<String>,
    pub cg_all_hosts: Vec<String>,
    pub cg_all_services: Vec<String>,
    pub cg_all_host_commands: Vec<String>,
    pub cg_all_service_commands: Vec<String>,
    pub cg_system_commands: Vec<String>,
    pub cg_system_information: Vec<String>,
    pub cg_configuration_information: Vec<String>,
    pub cg_read_only: Vec<String>,
    /// `CMT_<NAME>` option (0, 1, 2) from the file.
    pub cmt: HashMap<String, u8>,
}

fn split_list(v: &str) -> Vec<String> {
    // Upstream tokenizes on ',' without trimming each token (the whole
    // line was stripped). Replicate that exactly.
    v.split(',').map(str::to_string).collect()
}

pub fn parse_cgi_cfg(text: &str) -> CgiCfg {
    let pairs = lines_kv(text);
    let mut c = CgiCfg {
        // upstream default when the key is absent: use_authentication is
        // parsed by the shared config reader; the sample sets 1 and the
        // variable's initializer is 1. Treat absence as enabled.
        use_authentication: true,
        ..Default::default()
    };
    for (k, v) in &pairs {
        match k.as_str() {
            "use_authentication" => c.use_authentication = v != "0",
            "lock_author_names" => c.lock_author_names = v == "1",
            "authorized_for_all_hosts" => c.all_hosts.extend(split_list(v)),
            "authorized_for_all_services" => c.all_services.extend(split_list(v)),
            "authorized_for_all_host_commands" => c.all_host_commands.extend(split_list(v)),
            "authorized_for_all_service_commands" => c.all_service_commands.extend(split_list(v)),
            "authorized_for_system_commands" => c.system_commands.extend(split_list(v)),
            "authorized_for_system_information" => c.system_information.extend(split_list(v)),
            "authorized_for_configuration_information" => {
                c.configuration_information.extend(split_list(v))
            }
            "authorized_for_read_only" => c.read_only.extend(split_list(v)),
            "authorized_contactgroup_for_all_hosts" => c.cg_all_hosts.extend(split_list(v)),
            "authorized_contactgroup_for_all_services" => c.cg_all_services.extend(split_list(v)),
            "authorized_contactgroup_for_all_host_commands" => {
                c.cg_all_host_commands.extend(split_list(v))
            }
            "authorized_contactgroup_for_all_service_commands" => {
                c.cg_all_service_commands.extend(split_list(v))
            }
            "authorized_contactgroup_for_system_commands" => {
                c.cg_system_commands.extend(split_list(v))
            }
            "authorized_contactgroup_for_system_information" => {
                c.cg_system_information.extend(split_list(v))
            }
            "authorized_contactgroup_for_configuration_information" => {
                c.cg_configuration_information.extend(split_list(v))
            }
            "authorized_contactgroup_for_read_only" => c.cg_read_only.extend(split_list(v)),
            _ => {
                // list keys accumulate over repeated lines (upstream sets
                // flags per line and never clears them)
                if let Some(name) = k.strip_prefix("CMT_") {
                    let opt = v.trim_start_matches(|ch: char| ch.is_ascii_digit()).len();
                    let num: String = v.chars().take_while(|ch| ch.is_ascii_digit()).collect();
                    let _ = opt;
                    if let Ok(n) = num.parse::<u8>() {
                        if n <= 2 {
                            c.cmt.insert(name.to_string(), n);
                        }
                    }
                }
            }
        }
    }
    c
}

/// `nagios.cfg` surface the helper needs.
#[derive(Clone, Debug, Default)]
pub struct MainCfg {
    pub command_file: Option<String>,
    pub object_cache_file: Option<String>,
    pub status_file: Option<String>,
    pub nagios_user: Option<String>,
    pub nagios_group: Option<String>,
    pub check_external_commands: bool,
}

pub fn parse_main_cfg(text: &str) -> MainCfg {
    let pairs = lines_kv(text);
    let abs = |k: &str| {
        kv_last(&pairs, k)
            .filter(|v| v.starts_with('/') && !v.bytes().any(bad_char))
            .map(str::to_string)
    };
    MainCfg {
        command_file: abs("command_file"),
        object_cache_file: abs("object_cache_file"),
        status_file: abs("status_file"),
        nagios_user: kv_last(&pairs, "nagios_user").map(str::to_string),
        nagios_group: kv_last(&pairs, "nagios_group").map(str::to_string),
        // upstream default is enabled (1) when absent
        check_external_commands: kv_last(&pairs, "check_external_commands") != Some("0"),
    }
}

// ---------------------------------------------------------------------
// objects.cache

/// (contacts, contact_groups) of an escalation definition.
pub type EscDef = (Vec<String>, Vec<String>);

#[derive(Clone, Debug, Default)]
pub struct HostDef {
    pub contacts: Vec<String>,
    pub contact_groups: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct ServiceDef {
    pub contacts: Vec<String>,
    pub contact_groups: Vec<String>,
}
#[derive(Clone, Debug, Default)]
pub struct ContactDef {
    pub alias: String,
    pub can_submit_commands: bool,
}
#[derive(Clone, Debug, Default)]
pub struct Objects {
    pub hosts: HashMap<String, Vec<HostDef>>,
    pub services: HashMap<(String, String), Vec<ServiceDef>>,
    pub contacts: HashMap<String, Vec<ContactDef>>,
    pub contactgroups: HashMap<String, Vec<String>>,
    pub hostgroups: HashMap<String, Vec<Vec<String>>>,
    pub servicegroups: HashMap<String, Vec<Vec<(String, String)>>>,
    pub hostesc: HashMap<String, Vec<EscDef>>,
    pub svcesc: HashMap<(String, String), Vec<EscDef>>,
}

fn list_of(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parse `objects.cache` definitions. Keys are the first whitespace
/// separated token; the value is the rest of the line, trailing space
/// trimmed (service descriptions contain spaces).
pub fn parse_objects(text: &str) -> Objects {
    let mut o = Objects::default();
    let mut cur: Option<(String, Vec<(String, String)>)> = None;
    let finish = |cur: &mut Option<(String, Vec<(String, String)>)>, o: &mut Objects| {
        let Some((kind, kv)) = cur.take() else { return };
        let get = |k: &str| -> String {
            kv.iter()
                .rev()
                .find(|(n, _)| n == k)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        match kind.as_str() {
            "host" => {
                let n = get("host_name");
                if !n.is_empty() {
                    o.hosts.entry(n).or_default().push(HostDef {
                        contacts: list_of(&get("contacts")),
                        contact_groups: list_of(&get("contact_groups")),
                    });
                }
            }
            "service" => {
                let h = get("host_name");
                let s = get("service_description");
                if !h.is_empty() && !s.is_empty() {
                    o.services.entry((h, s)).or_default().push(ServiceDef {
                        contacts: list_of(&get("contacts")),
                        contact_groups: list_of(&get("contact_groups")),
                    });
                }
            }
            "contact" => {
                let n = get("contact_name");
                if !n.is_empty() {
                    o.contacts.entry(n).or_default().push(ContactDef {
                        alias: get("alias"),
                        can_submit_commands: get("can_submit_commands") != "0",
                    });
                }
            }
            "contactgroup" => {
                let n = get("contactgroup_name");
                if !n.is_empty() {
                    o.contactgroups
                        .entry(n)
                        .or_default()
                        .extend(list_of(&get("members")));
                }
            }
            "hostgroup" => {
                let n = get("hostgroup_name");
                if !n.is_empty() {
                    o.hostgroups
                        .entry(n)
                        .or_default()
                        .push(list_of(&get("members")));
                }
            }
            "servicegroup" => {
                let n = get("servicegroup_name");
                if !n.is_empty() {
                    let raw = get("members");
                    let mut members = Vec::new();
                    if raw.contains(';') {
                        for p in raw.split(',') {
                            if let Some((h, s)) = p.trim().split_once(';') {
                                members.push((h.trim().to_string(), s.trim().to_string()));
                            }
                        }
                    } else {
                        let toks = list_of(&raw);
                        let mut it = toks.iter();
                        while let (Some(h), Some(s)) = (it.next(), it.next()) {
                            members.push((h.clone(), s.clone()));
                        }
                    }
                    o.servicegroups.entry(n).or_default().push(members);
                }
            }
            "hostescalation" => {
                let n = get("host_name");
                if !n.is_empty() {
                    o.hostesc
                        .entry(n)
                        .or_default()
                        .push((list_of(&get("contacts")), list_of(&get("contact_groups"))));
                }
            }
            "serviceescalation" => {
                let h = get("host_name");
                let s = get("service_description");
                if !h.is_empty() && !s.is_empty() {
                    o.svcesc
                        .entry((h, s))
                        .or_default()
                        .push((list_of(&get("contacts")), list_of(&get("contact_groups"))));
                }
            }
            _ => {}
        }
    };
    for line in text.lines() {
        let l = line.trim_end();
        if let Some(rest) = l.strip_prefix("define ") {
            finish(&mut cur, &mut o);
            let kind = rest.trim_end_matches('{').trim().to_string();
            cur = Some((kind, Vec::new()));
            continue;
        }
        let Some((_, kv)) = cur.as_mut() else {
            continue;
        };
        if l.trim() == "}" {
            finish(&mut cur, &mut o);
            continue;
        }
        let t = l.trim_start();
        if t.is_empty() {
            continue;
        }
        match t.split_once(|c: char| c.is_whitespace()) {
            Some((k, v)) => kv.push((k.to_string(), v.trim().to_string())),
            None => kv.push((t.to_string(), String::new())),
        }
    }
    finish(&mut cur, &mut o);
    o
}

/// `status.dat` comment/downtime sections: id → (host, service).
#[derive(Clone, Debug, Default)]
pub struct StatusIds {
    pub host_comments: HashMap<u64, String>,
    pub svc_comments: HashMap<u64, (String, String)>,
    pub host_downtimes: HashMap<u64, String>,
    pub svc_downtimes: HashMap<u64, (String, String)>,
}

pub fn parse_status_ids(text: &str) -> StatusIds {
    let mut s = StatusIds::default();
    let mut section = "";
    let mut host = String::new();
    let mut svc: Option<String> = None;
    let mut id: Option<u64> = None;
    for line in text.lines() {
        let l = line.trim();
        if l.ends_with('{') && !l.contains('=') {
            section = l.trim_end_matches('{').trim();
            host.clear();
            svc = None;
            id = None;
            continue;
        }
        if l == "}" {
            if let Some(i) = id {
                match section {
                    "hostcomment" if !host.is_empty() => {
                        s.host_comments.insert(i, host.clone());
                    }
                    "servicecomment" => {
                        if let Some(sv) = &svc {
                            s.svc_comments.insert(i, (host.clone(), sv.clone()));
                        }
                    }
                    "hostdowntime" if !host.is_empty() => {
                        s.host_downtimes.insert(i, host.clone());
                    }
                    "servicedowntime" => {
                        if let Some(sv) = &svc {
                            s.svc_downtimes.insert(i, (host.clone(), sv.clone()));
                        }
                    }
                    _ => {}
                }
            }
            section = "";
            continue;
        }
        if section.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once('=') {
            match k.trim() {
                "host_name" => host = v.trim().to_string(),
                "service_description" => svc = Some(v.trim().to_string()),
                "comment_id" if section.ends_with("comment") => id = v.trim().parse().ok(),
                "downtime_id" if section.ends_with("downtime") => id = v.trim().parse().ok(),
                _ => {}
            }
        }
    }
    s
}

// ---------------------------------------------------------------------
// Authorization (cgiauth.c)

#[derive(Clone, Debug, Default)]
pub struct AuthInfo {
    pub all_hosts: bool,
    pub all_services: bool,
    pub all_host_commands: bool,
    pub all_service_commands: bool,
    pub system_commands: bool,
    pub read_only: bool,
}

fn in_list(list: &[String], user: &str) -> bool {
    list.iter().any(|x| x == user || x == "*")
}

fn in_cg_list(list: &[String], user: &str, o: &Objects) -> bool {
    // only when the contact exists (upstream's else-if structure)
    if !o.contacts.contains_key(user) {
        return false;
    }
    list.iter().any(|g| {
        o.contactgroups
            .get(g.as_str())
            .is_some_and(|m| m.iter().any(|x| x == user))
    })
}

pub fn auth_info(user: &str, c: &CgiCfg, o: &Objects) -> AuthInfo {
    AuthInfo {
        all_hosts: in_list(&c.all_hosts, user) || in_cg_list(&c.cg_all_hosts, user, o),
        all_services: in_list(&c.all_services, user) || in_cg_list(&c.cg_all_services, user, o),
        all_host_commands: in_list(&c.all_host_commands, user)
            || in_cg_list(&c.cg_all_host_commands, user, o),
        all_service_commands: in_list(&c.all_service_commands, user)
            || in_cg_list(&c.cg_all_service_commands, user, o),
        system_commands: in_list(&c.system_commands, user)
            || in_cg_list(&c.cg_system_commands, user, o),
        read_only: in_list(&c.read_only, user) || in_cg_list(&c.cg_read_only, user, o),
    }
}

fn member(user: &str, contacts: &[String], groups: &[String], o: &Objects) -> bool {
    if contacts.iter().any(|x| x == user) {
        return true;
    }
    groups.iter().any(|g| {
        o.contactgroups
            .get(g.as_str())
            .is_some_and(|m| m.iter().any(|x| x == user))
    })
}

/// Unique definition lookup: 0 = unknown, >1 = conflict.
fn unique<T: Clone>(v: &[T]) -> Result<Option<T>, &'static str> {
    match v.len() {
        0 => Ok(None),
        1 => Ok(Some(v[0].clone())),
        _ => Err("conflicting_definition"),
    }
}

fn contact_for_host(h: &str, user: &str, o: &Objects) -> Result<bool, &'static str> {
    let Some(d) = unique(o.hosts.get(h).map(Vec::as_slice).unwrap_or(&[]))? else {
        return Ok(false);
    };
    if member(user, &d.contacts, &d.contact_groups, o) {
        return Ok(true);
    }
    Ok(o.hostesc
        .get(h)
        .is_some_and(|escs| escs.iter().any(|(c, g)| member(user, c, g, o))))
}

fn contact_for_service(h: &str, s: &str, user: &str, o: &Objects) -> Result<bool, &'static str> {
    let Some(d) = unique(
        o.services
            .get(&(h.to_string(), s.to_string()))
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    )?
    else {
        return Ok(false);
    };
    if member(user, &d.contacts, &d.contact_groups, o) {
        return Ok(true);
    }
    Ok(o.svcesc
        .get(&(h.to_string(), s.to_string()))
        .is_some_and(|escs| escs.iter().any(|(c, g)| member(user, c, g, o))))
}

/// The alias of the user's unique contact definition, if any.
pub fn unique_contact_alias(user: &str, o: &Objects) -> Option<String> {
    unique(o.contacts.get(user).map(Vec::as_slice).unwrap_or(&[]))
        .ok()
        .flatten()
        .map(|d| d.alias)
}

fn can_submit(user: &str, o: &Objects) -> bool {
    match unique(o.contacts.get(user).map(Vec::as_slice).unwrap_or(&[])) {
        Ok(Some(d)) => d.can_submit_commands,
        _ => true, // upstream: only an existing contact with 0 is rejected
    }
}

fn authorized_for_host(
    h: &str,
    user: &str,
    a: &AuthInfo,
    o: &Objects,
) -> Result<bool, &'static str> {
    if unique(o.hosts.get(h).map(Vec::as_slice).unwrap_or(&[]))?.is_none() {
        return Ok(false);
    }
    Ok(a.all_hosts || contact_for_host(h, user, o)?)
}

fn authorized_for_service(
    h: &str,
    s: &str,
    user: &str,
    a: &AuthInfo,
    o: &Objects,
) -> Result<bool, &'static str> {
    if unique(
        o.services
            .get(&(h.to_string(), s.to_string()))
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    )?
    .is_none()
    {
        return Ok(false);
    }
    Ok(
        a.all_services
            || authorized_for_host(h, user, a, o)?
            || contact_for_service(h, s, user, o)?,
    )
}

/// Upstream `is_authorized_for_host_commands`.
pub fn host_commands(h: &str, user: &str, a: &AuthInfo, o: &Objects) -> Result<bool, &'static str> {
    if !authorized_for_host(h, user, a, o)? || !can_submit(user, o) {
        return Ok(false);
    }
    Ok(contact_for_host(h, user, o)? || a.all_host_commands)
}

/// Upstream `is_authorized_for_service_commands`.
pub fn service_commands(
    h: &str,
    s: &str,
    user: &str,
    a: &AuthInfo,
    o: &Objects,
) -> Result<bool, &'static str> {
    if !authorized_for_service(h, s, user, a, o)? || !can_submit(user, o) {
        return Ok(false);
    }
    Ok(contact_for_host(h, user, o)?
        || contact_for_service(h, s, user, o)?
        || a.all_service_commands)
}

/// Upstream `is_authorized_for_hostgroup_commands`: every member must pass.
pub fn hostgroup_commands(
    g: &str,
    user: &str,
    a: &AuthInfo,
    o: &Objects,
) -> Result<bool, &'static str> {
    let defs = o.hostgroups.get(g).ok_or("unknown_target")?;
    if defs.len() != 1 {
        return Err("conflicting_definition");
    }
    for h in &defs[0] {
        if !host_commands(h, user, a, o)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Upstream `is_authorized_for_servicegroup_commands`.
pub fn servicegroup_commands(
    g: &str,
    user: &str,
    a: &AuthInfo,
    o: &Objects,
) -> Result<bool, &'static str> {
    let defs = o.servicegroups.get(g).ok_or("unknown_target")?;
    if defs.len() != 1 {
        return Err("conflicting_definition");
    }
    for (h, s) in &defs[0] {
        if !service_commands(h, s, user, a, o)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Existence of the addressed object (for a precise refusal).
pub fn target_exists(r: &CmdRequest, sp: &Spec, o: &Objects) -> Result<bool, &'static str> {
    match sp.scope {
        Scope::Host => Ok(unique(
            o.hosts
                .get(r.host.as_deref().unwrap_or(""))
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        )?
        .is_some()),
        Scope::Service => Ok(unique(
            o.services
                .get(&(
                    r.host.clone().unwrap_or_default(),
                    r.service.clone().unwrap_or_default(),
                ))
                .map(Vec::as_slice)
                .unwrap_or(&[]),
        )?
        .is_some()
            && unique(
                o.hosts
                    .get(r.host.as_deref().unwrap_or(""))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            )?
            .is_some()),
        Scope::HostGroup => Ok(o
            .hostgroups
            .contains_key(r.hostgroup.as_deref().unwrap_or(""))),
        Scope::ServiceGroup => Ok(o
            .servicegroups
            .contains_key(r.servicegroup.as_deref().unwrap_or(""))),
        Scope::System => Ok(true),
        Scope::DelComment | Scope::DelDowntime => Ok(true),
    }
}

// ---------------------------------------------------------------------
// Local time (TZif)

#[derive(Clone, Debug)]
pub struct TzInfo {
    pub offset: i64,
    pub isdst: bool,
}
#[derive(Clone, Debug)]
pub struct Tz {
    pub transitions: Vec<(i64, usize)>,
    pub types: Vec<TzInfo>,
}

/// TZif header counts (transitions, types, ...).
#[derive(Clone, Copy)]
struct TzCounts {
    isgmt: u32,
    isstd: u32,
    leap: u32,
    timecnt: u32,
    typecnt: u32,
    charcnt: u32,
}

/// One TZif body: transitions and local-time types.
type TzBody = (Vec<(i64, usize)>, Vec<TzInfo>);

struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}
impl<'a> Cursor<'a> {
    fn u32(&mut self) -> Option<u32> {
        let s = self.b.get(self.i..self.i + 4)?;
        self.i += 4;
        Some(u32::from_be_bytes(s.try_into().ok()?))
    }
    fn i64(&mut self) -> Option<i64> {
        let s = self.b.get(self.i..self.i + 8)?;
        self.i += 8;
        Some(i64::from_be_bytes(s.try_into().ok()?))
    }
    fn block(&mut self, time_size: usize, counts: TzCounts) -> Option<TzBody> {
        let (leapcnt, timecnt, typecnt, charcnt) =
            (counts.leap, counts.timecnt, counts.typecnt, counts.charcnt);
        let mut times = Vec::new();
        for _ in 0..timecnt {
            let t = if time_size == 8 {
                self.i64()?
            } else {
                i64::from(self.u32()? as i32)
            };
            times.push(t);
        }
        let mut idx = Vec::new();
        for _ in 0..timecnt {
            idx.push(*self.b.get(self.i)? as usize);
            self.i += 1;
        }
        let mut types = Vec::new();
        for _ in 0..typecnt {
            let off = self.u32()? as i32;
            let isdst = *self.b.get(self.i)? != 0;
            self.i += 2; // isdst + abbreviation index
            types.push(TzInfo {
                offset: i64::from(off),
                isdst,
            });
        }
        self.i += charcnt as usize;
        self.i += leapcnt as usize * (time_size + 4);
        // ttisstdcnt / ttisgmtcnt follow; accounted by caller skip below
        let trans: Vec<(i64, usize)> = times.into_iter().zip(idx).collect();
        Some((trans, types))
    }
}

fn tz_header(c: &mut Cursor) -> Option<(u8, TzCounts)> {
    if c.b.get(c.i..c.i + 4)? != b"TZif" {
        return None;
    }
    let version = *c.b.get(c.i + 4)?;
    c.i += 20;
    let isgmt = c.u32()?;
    let isstd = c.u32()?;
    let leap = c.u32()?;
    let time = c.u32()?;
    let ty = c.u32()?;
    let ch = c.u32()?;
    Some((
        version,
        TzCounts {
            isgmt,
            isstd,
            leap,
            timecnt: time,
            typecnt: ty,
            charcnt: ch,
        },
    ))
}

/// Parse a TZif file (v1 bodies skipped for v2+). Bounds everything.
pub fn parse_tzif(b: &[u8]) -> Option<Tz> {
    if b.len() < 44 || b.len() > 1024 * 1024 {
        return None;
    }
    let mut c = Cursor { b, i: 0 };
    let (version, counts) = tz_header(&mut c)?;
    if version == 0 || version == b'1' {
        let (transitions, types) = c.block(4, counts)?;
        return Some(Tz { transitions, types });
    }
    // skip the v1 body, then read the second header and the 64-bit body
    let (isgmt, isstd, leap, timecnt, typecnt, charcnt) = (
        counts.isgmt,
        counts.isstd,
        counts.leap,
        counts.timecnt,
        counts.typecnt,
        counts.charcnt,
    );
    c.i += (timecnt as usize) * 5
        + (typecnt as usize) * 6
        + charcnt as usize
        + leap as usize * 8
        + (isgmt as usize + isstd as usize);
    let (_v2, counts2) = tz_header(&mut c)?;
    let (transitions, types) = c.block(8, counts2)?;
    Some(Tz { transitions, types })
}

impl Tz {
    pub fn offset_at(&self, t: i64) -> Option<i64> {
        if self.types.is_empty() {
            return None;
        }
        if self.transitions.is_empty() {
            return Some(self.types[0].offset);
        }
        let mut cur = &self.types[self.transitions[0].1.min(self.types.len() - 1)];
        // before the first transition: first standard type, else first type
        for ty in &self.types {
            if !ty.isdst {
                cur = ty;
                break;
            }
        }
        for &(tt, idx) in &self.transitions {
            if t >= tt {
                cur = &self.types[idx.min(self.types.len() - 1)];
            } else {
                break;
            }
        }
        Some(cur.offset)
    }
    /// Wall-clock seconds (as if UTC) → epoch. `None` when the local time
    /// does not exist or is ambiguous (DST gap/overlap).
    pub fn wall_to_epoch(&self, wall: i64) -> Option<i64> {
        let mut found: Vec<i64> = Vec::new();
        for ty in &self.types {
            let e = wall - ty.offset;
            if self.offset_at(e) == Some(ty.offset) && !found.contains(&e) {
                found.push(e);
            }
        }
        match found.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }
    /// Epoch → wall bracketed for display / form defaults.
    pub fn epoch_to_wall(&self, t: i64) -> Option<i64> {
        self.offset_at(t).map(|o| t + o)
    }
}

/// Civil date ↔ days (Howard Hinnant's algorithms).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// `YYYY-MM-DD HH:MM:SS`, `YYYY-MM-DDTHH:MM:SS` or `MM/DD/YYYY HH:MM:SS`
/// → wall-clock seconds (as if UTC). Strict fixed widths and ranges.
pub fn parse_datetime_wall(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |a: usize, n: usize| -> Option<i64> {
        let part = b.get(a..a + n)?;
        if !part.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(part).ok()?.parse().ok()
    };
    let (y, mo, d, h, mi, se) = if b.len() == 19
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b' ' || b[10] == b'T')
        && b[13] == b':'
        && b[16] == b':'
    {
        (
            num(0, 4)?,
            num(5, 2)? as u32,
            num(8, 2)? as u32,
            num(11, 2)?,
            num(14, 2)?,
            num(17, 2)?,
        )
    } else if b.len() == 19
        && b[2] == b'/'
        && b[5] == b'/'
        && b[10] == b' '
        && b[13] == b':'
        && b[16] == b':'
    {
        (
            num(6, 4)?,
            num(0, 2)? as u32,
            num(3, 2)? as u32,
            num(11, 2)?,
            num(14, 2)?,
            num(17, 2)?,
        )
    } else {
        return None;
    };
    if !(1970..=2100).contains(&y)
        || !(1..=12).contains(&mo)
        || d < 1
        || d > days_in_month(y, mo)
        || h > 23
        || mi > 59
        || se > 59
    {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

/// Wall-clock seconds → `YYYY-MM-DD HH:MM:SS`.
pub fn format_wall(wall: i64) -> String {
    let days = wall.div_euclid(86400);
    let secs = wall.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

// ---------------------------------------------------------------------
// IPC framing (web ↔ cmd helper), one request/response line each.

pub const MAX_IPC_LINE: usize = 16384;

/// Encode a cmd IPC request line:
/// `M <id> <mode:C|K> <corr> <user-hex> <typ> <pairs-hex>\n`
/// `pairs` is the normalized `k=v&…` string (web side, already strict).
pub fn encode_ipc_request(
    id: u64,
    commit: bool,
    corr: &str,
    user: &str,
    typ: u16,
    pairs: &str,
) -> String {
    let hex = |s: &str| -> String {
        let mut o = String::with_capacity(s.len() * 2);
        for b in s.as_bytes() {
            o.push_str(&format!("{:02x}", b));
        }
        o
    };
    format!(
        "M {} {} {} {} {} {}\n",
        id,
        if commit { "K" } else { "C" },
        corr,
        hex(user),
        typ,
        hex(pairs)
    )
}

pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) || b.len() > MAX_IPC_LINE * 2 {
        return None;
    }
    let h = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    (0..b.len() / 2)
        .map(|i| Some(h(b[2 * i])? << 4 | h(b[2 * i + 1])?))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpcRequest {
    pub id: u64,
    pub commit: bool,
    pub corr: String,
    pub user: String,
    pub typ: u16,
    pub pairs: String,
}

/// Parse one IPC request line (helper side). `None` is a protocol error.
pub fn parse_ipc_request(line: &[u8]) -> Option<IpcRequest> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() > MAX_IPC_LINE {
        return None;
    }
    let s = std::str::from_utf8(line).ok()?;
    let f: Vec<&str> = s.split(' ').collect();
    let ["M", id, mode, corr, user, typ, pairs] = f.as_slice() else {
        return None;
    };
    let id: u64 = id.parse().ok().filter(|v| *v > 0)?;
    let commit = match *mode {
        "K" => true,
        "C" => false,
        _ => return None,
    };
    if corr.is_empty()
        || corr.len() > 64
        || !corr.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let user_b = unhex(user)?;
    let user = String::from_utf8(user_b).ok()?;
    if !crate::authproto::valid_user(&user) {
        return None;
    }
    let typ: u16 = typ.parse().ok()?;
    let pairs_b = unhex(pairs)?;
    let pairs = String::from_utf8(pairs_b).ok()?;
    Some(IpcRequest {
        id,
        commit,
        corr: corr.to_string(),
        user,
        typ,
        pairs,
    })
}

/// Encode an IPC response: `R <id> <code> <arg-hex>\n` (`-` for no arg).
/// Codes are the fixed words handled by `web::cmdipc`.
pub fn encode_ipc_response(id: u64, code: &str, arg: &str) -> String {
    let hex = |s: &str| -> String {
        let mut o = String::with_capacity(s.len() * 2);
        for b in s.as_bytes() {
            o.push_str(&format!("{:02x}", b));
        }
        o
    };
    if arg.is_empty() {
        format!("R {} {} -\n", id, code)
    } else {
        format!("R {} {} {}\n", id, code, hex(arg))
    }
}

/// Parse an IPC response line (web side).
pub fn parse_ipc_response(line: &[u8], id: u64) -> Option<(String, String)> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() > MAX_IPC_LINE {
        return None;
    }
    let s = std::str::from_utf8(line).ok()?;
    let f: Vec<&str> = s.split(' ').collect();
    let ["R", rid, code, arg] = f.as_slice() else {
        return None;
    };
    if rid.parse::<u64>().ok() != Some(id) {
        return None;
    }
    if code.is_empty() || !code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return None;
    }
    let arg = if *arg == "-" {
        String::new()
    } else {
        String::from_utf8(unhex(arg)?).ok()?
    };
    Some((code.to_string(), arg))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs_of(s: &str) -> Vec<(String, String)> {
        parse_pairs(s.as_bytes(), true).unwrap()
    }

    #[test]
    fn spec_table_is_consistent() {
        let mut seen = std::collections::BTreeSet::new();
        for sp in SPECS {
            assert!(seen.insert(sp.typ), "dup {}", sp.typ);
            assert!(!sp.ext.is_empty());
            assert!(!sp.ext.starts_with("CHANGE"), "{}", sp.ext);
            assert_ne!(sp.typ, 13);
            assert_ne!(sp.typ, 14);
            // every spec that takes a target has the matching field bit
            match sp.scope {
                Scope::Host | Scope::Service | Scope::DelComment | Scope::DelDowntime => {}
                Scope::HostGroup => assert_ne!(sp.fields & HOSTGROUP, 0, "{}", sp.typ),
                Scope::ServiceGroup => assert_ne!(sp.fields & SERVICEGROUP, 0, "{}", sp.typ),
                Scope::System => {}
            }
        }
        assert_eq!(SPECS.len(), 92);
    }

    #[test]
    fn request_validation() {
        let r = request_from_pairs(
            &pairs_of("cmd_typ=33&cmd_mod=2&host=host-a&sticky_ack=on&send_notification=on&persistent=on&com_author=alice&com_data=looking"),
            true,
        )
        .unwrap();
        assert_eq!(r.host.as_deref(), Some("host-a"));
        // semicolon and control injection are refused in every field
        for bad in [
            "cmd_typ=33&host=a%3Bb",
            "cmd_typ=33&host=a%0Ab",
            "cmd_typ=33&host=a%00b",
            "cmd_typ=33&host=",
            "cmd_typ=33&host=a&service=x",
            "cmd_typ=13&host=a",
            "cmd_typ=54&host=a&service=b",
            "cmd_typ=999",
            "cmd_typ=abc",
            "cmd_typ=7&host=a&service=b&bogus=1",
            "cmd_typ=30&host=a&service=b&plugin_state=0&plugin_output=x%7Cy",
            "cmd_typ=2&com_id=0",
            "cmd_typ=55&host=a&start_time=2026-01-01%2002%3A00%3A00&end_time=2026-01-01%2001%3A00%3A00&fixed=1&com_data=x",
        ] {
            assert!(parse_pairs(bad.as_bytes(), true).is_err() || request_from_pairs(&pairs_of(bad), true).is_err(), "accepted: {}", bad);
        }
        // duplicates and double encoding
        assert!(parse_pairs(b"host=a&host=b", true).is_err());
        assert!(parse_pairs(b"host=a%25253Bb", true).is_ok()); // decodes once to a%253Bb (harmless text)
        let r = request_from_pairs(&pairs_of("cmd_typ=33&host=a%25253Bb"), false).unwrap();
        assert_eq!(r.host.as_deref(), Some("a%253Bb"));
        // passive result: ';' in output is kept (core parser takes the rest)
        let r = request_from_pairs(
            &pairs_of("cmd_typ=30&host=a&service=b&plugin_state=2&plugin_output=Check%20failed%3B%20see%20log&performance_data=t%3D1%3Bs%3D2"),
            true,
        )
        .unwrap();
        assert_eq!(r.plugin_state, Some(2));
    }

    #[test]
    fn build_lines_match_upstream() {
        let sp = spec_of(33).unwrap();
        let r = request_from_pairs(
            &pairs_of(
                "cmd_typ=33&host=h&sticky_ack=on&send_notification=on&com_author=a&com_data=work",
            ),
            true,
        )
        .unwrap();
        let lines = build_lines(&r, sp, 1_700_000_000, 0, 0, Some(("a", "work"))).unwrap();
        assert_eq!(
            lines,
            vec!["[1700000000] ACKNOWLEDGE_HOST_PROBLEM;h;2;1;0;a;work"]
        );

        let sp = spec_of(15).unwrap();
        let r = request_from_pairs(&pairs_of("cmd_typ=15&host=h&ahas=on"), true).unwrap();
        let lines = build_lines(&r, sp, 5, 0, 0, None).unwrap();
        assert_eq!(
            lines,
            vec!["[5] ENABLE_HOST_SVC_CHECKS;h", "[5] ENABLE_HOST_CHECK;h"]
        );

        let sp = spec_of(55).unwrap();
        let r = request_from_pairs(
            &pairs_of("cmd_typ=55&host=h&childoptions=1&fixed=1&trigger=0&hours=2&minutes=30&start_time=2026-01-01%2000%3A00%3A00&end_time=2026-01-01%2002%3A00%3A00&com_data=maint"),
            true,
        )
        .unwrap();
        let lines = build_lines(&r, sp, 9, 100, 200, Some(("alice", "maint"))).unwrap();
        assert_eq!(
            lines,
            vec![
                "[9] SCHEDULE_AND_PROPAGATE_TRIGGERED_HOST_DOWNTIME;h;100;200;1;0;9000;alice;maint"
            ]
        );

        let sp = spec_of(24).unwrap();
        let r = request_from_pairs(&pairs_of("cmd_typ=24&host=h&ptc=on"), true).unwrap();
        let lines = build_lines(&r, sp, 3, 0, 0, None).unwrap();
        assert_eq!(lines, vec!["[3] ENABLE_HOST_AND_CHILD_NOTIFICATIONS;h"]);

        // ahas on a hostgroup service operation also sends the host-level
        // hostgroup command (upstream commit_command), same group only
        let sp = spec_of(63).unwrap();
        let r = request_from_pairs(&pairs_of("cmd_typ=63&hostgroup=hg1&ahas=on"), true).unwrap();
        let lines = build_lines(&r, sp, 4, 0, 0, None).unwrap();
        assert_eq!(
            lines,
            vec![
                "[4] ENABLE_HOSTGROUP_SVC_NOTIFICATIONS;hg1",
                "[4] ENABLE_HOSTGROUP_HOST_NOTIFICATIONS;hg1"
            ]
        );

        // group downtime with ahas sends the host downtime too
        let sp = spec_of(85).unwrap();
        let r = request_from_pairs(
            &pairs_of("cmd_typ=85&hostgroup=hg1&ahas=on&fixed=1&hours=2&minutes=0&start_time=2026-01-01%2000%3A00%3A00&end_time=2026-01-01%2002%3A00%3A00&com_data=m"),
            true,
        )
        .unwrap();
        let lines = build_lines(&r, sp, 4, 100, 200, Some(("alice", "m"))).unwrap();
        assert_eq!(
            lines,
            vec![
                "[4] SCHEDULE_HOSTGROUP_SVC_DOWNTIME;hg1;100;200;1;0;7200;alice;m",
                "[4] SCHEDULE_HOSTGROUP_HOST_DOWNTIME;hg1;100;200;1;0;7200;alice;m"
            ]
        );

        // custom notification option bits: forced=2, broadcast=1
        let sp = spec_of(160).unwrap();
        let r = request_from_pairs(
            &pairs_of("cmd_typ=160&host=h&service=s&force_notification=on&broadcast_notification=on&com_data=n"),
            true,
        )
        .unwrap();
        let lines = build_lines(&r, sp, 4, 0, 0, Some(("alice", "n"))).unwrap();
        assert_eq!(
            lines,
            vec!["[4] SEND_CUSTOM_SVC_NOTIFICATION;h;s;3;alice;n"]
        );
    }

    const OBJ: &str = "define host {\n\thost_name\thost-a \n\tcontacts\thostuser \n\t}\n\
        define host {\n\thost_name\thost-b \n\tcontact_groups\tgrp1 \n\t}\n\
        define service {\n\thost_name\thost-a \n\tservice_description\tsvc-ok \n\tcontacts\thostuser \n\t}\n\
        define service {\n\thost_name\thost-a \n\tservice_description\tsvc-warn \n\tcontacts\tsvcuser \n\t}\n\
        define service {\n\thost_name\thost-b \n\tservice_description\tsvc-ok2 \n\t}\n\
        define contact {\n\tcontact_name\tadminc \n\talias\tAdmin C \n\tcan_submit_commands\t1 \n\t}\n\
        define contact {\n\tcontact_name\thostuser \n\tcan_submit_commands\t1 \n\t}\n\
        define contact {\n\tcontact_name\tsvcuser \n\tcan_submit_commands\t0 \n\t}\n\
        define contact {\n\tcontact_name\tgroupuser \n\tcan_submit_commands\t1 \n\t}\n\
        define contact {\n\tcontact_name\treadonlyc \n\tcan_submit_commands\t1 \n\t}\n\
        define contactgroup {\n\tcontactgroup_name\tgrp1 \n\tmembers\tgroupuser \n\t}\n\
        define hostgroup {\n\thostgroup_name\thg1 \n\tmembers\thost-a,host-b \n\t}\n\
        define servicegroup {\n\tservicegroup_name\tsg1 \n\tmembers\thost-a;svc-ok,host-a;svc-warn \n\t}\n\
        define hostescalation {\n\thost_name\thost-b \n\tcontacts\thostuser \n\t}\n";

    fn cfg() -> CgiCfg {
        parse_cgi_cfg(
            "use_authentication=1\n\
             authorized_for_system_commands=adminc\n\
             authorized_for_all_services=adminc,readonlyc\n\
             authorized_for_all_hosts=adminc,readonlyc\n\
             authorized_for_all_service_commands=adminc\n\
             authorized_for_all_host_commands=adminc\n\
             authorized_for_read_only=readonlyc\n",
        )
    }

    #[test]
    fn authorization_matches_cgiauth() {
        let o = parse_objects(OBJ);
        let c = cfg();
        let a = |u: &str| auth_info(u, &c, &o);
        // host commands
        assert!(host_commands("host-a", "adminc", &a("adminc"), &o).unwrap());
        assert!(host_commands("host-a", "hostuser", &a("hostuser"), &o).unwrap());
        assert!(host_commands("host-b", "hostuser", &a("hostuser"), &o).unwrap()); // escalated contact
        assert!(host_commands("host-b", "groupuser", &a("groupuser"), &o).unwrap());
        assert!(!host_commands("host-a", "svcuser", &a("svcuser"), &o).unwrap());
        // readonlyc is authorized_for_all_hosts but not all_host_commands and not a contact
        assert!(!host_commands("host-a", "readonlyc", &a("readonlyc"), &o).unwrap());
        // service commands
        assert!(service_commands("host-a", "svc-ok", "hostuser", &a("hostuser"), &o).unwrap());
        // svcuser may not submit commands (can_submit_commands=0)
        assert!(!service_commands("host-a", "svc-warn", "svcuser", &a("svcuser"), &o).unwrap());
        // hostuser is an escalated contact for host-b: that confers service commands too
        assert!(service_commands("host-b", "svc-ok2", "hostuser", &a("hostuser"), &o).unwrap());
        assert!(service_commands("host-b", "svc-ok2", "groupuser", &a("groupuser"), &o).unwrap());
        // system + read-only flag
        assert!(a("adminc").system_commands);
        assert!(!a("hostuser").system_commands);
        assert!(a("readonlyc").read_only);
        // hostgroup requires ALL members
        assert!(hostgroup_commands("hg1", "adminc", &a("adminc"), &o).unwrap());
        assert!(hostgroup_commands("hg1", "hostuser", &a("hostuser"), &o).unwrap()); // contact on a, escalated on b
        assert!(!hostgroup_commands("hg1", "svcuser", &a("svcuser"), &o).unwrap());
        assert!(!hostgroup_commands("hg1", "groupuser", &a("groupuser"), &o).unwrap());
        assert!(servicegroup_commands("sg1", "adminc", &a("adminc"), &o).unwrap());
        assert!(servicegroup_commands("sg1", "hostuser", &a("hostuser"), &o).unwrap()); // host contact covers both services
        assert!(!servicegroup_commands("sg1", "groupuser", &a("groupuser"), &o).unwrap());
        // unknown target
        assert!(hostgroup_commands("nope", "adminc", &a("adminc"), &o).is_err());
    }

    #[test]
    fn status_ids_parse() {
        let s = parse_status_ids(
            "hostcomment {\n\thost_name=h1\n\tcomment_id=42\n\t}\n\
             servicecomment {\n\thost_name=h1\n\tservice_description=svc x\n\tcomment_id=43\n\t}\n\
             hostdowntime {\n\thost_name=h2\n\tdowntime_id=7\n\tcomment_id=9\n\t}\n\
             servicedowntime {\n\thost_name=h2\n\tservice_description=s\n\tdowntime_id=8\n\t}\n",
        );
        assert_eq!(s.host_comments.get(&42).map(String::as_str), Some("h1"));
        assert_eq!(
            s.svc_comments.get(&43),
            Some(&("h1".to_string(), "svc x".to_string()))
        );
        assert_eq!(s.host_downtimes.get(&7).map(String::as_str), Some("h2"));
        assert_eq!(s.svc_downtimes.get(&8).map(|x| x.0.as_str()), Some("h2"));
    }

    #[test]
    fn datetime_and_civil() {
        assert_eq!(parse_datetime_wall("2026-02-29 00:00:00"), None);
        assert_eq!(parse_datetime_wall("2024-02-29 12:00:00"), Some(1709208000));
        assert_eq!(parse_datetime_wall("02/29/2024 12:00:00"), Some(1709208000));
        assert_eq!(parse_datetime_wall("2024-13-01 00:00:00"), None);
        assert_eq!(parse_datetime_wall("2024-01-01 24:00:00"), None);
        for (y, m, d) in [(1970, 1, 1), (2026, 12, 10), (2000, 2, 29), (2099, 12, 31)] {
            assert_eq!(civil_from_days(days_from_civil(y, m, d)), (y, m, d));
        }
        assert_eq!(format_wall(1709208000), "2024-02-29 12:00:00");
        assert_eq!(format_wall(0), "1970-01-01 00:00:00");
    }

    fn tzif_v2() -> Vec<u8> {
        // minimal TZif v2: one standard type (+9h, no DST), no transitions
        let mut b = Vec::new();
        let hdr = |b: &mut Vec<u8>, ver: u8, timecnt: u32, typecnt: u32, charcnt: u32| {
            b.extend_from_slice(b"TZif");
            b.push(ver);
            b.extend_from_slice(&[0u8; 15]);
            for v in [0u32, 0, 0, timecnt, typecnt, charcnt] {
                b.extend_from_slice(&v.to_be_bytes());
            }
        };
        hdr(&mut b, b'2', 0, 1, 4);
        // v1 body: one type (offset 32400, std, abbr 0) + 4 chars
        b.extend_from_slice(&32400i32.to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(b"JST\0");
        hdr(&mut b, b'2', 0, 1, 4);
        b.extend_from_slice(&32400i32.to_be_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(b"JST\0");
        b
    }

    #[test]
    fn tzif_fixed_offset() {
        let tz = parse_tzif(&tzif_v2()).unwrap();
        assert_eq!(tz.offset_at(0), Some(32400));
        // 2024-02-29 12:00 JST = 03:00 UTC
        assert_eq!(tz.wall_to_epoch(1709208000), Some(1709208000 - 32400));
        assert_eq!(tz.epoch_to_wall(1709208000 - 32400), Some(1709208000));
    }

    #[test]
    fn ipc_round_trip() {
        let line = encode_ipc_request(7, true, "corr-1", "alice", 33, "cmd_typ=33&host=h");
        let r = parse_ipc_request(line.as_bytes()).unwrap();
        assert_eq!(r.id, 7);
        assert!(r.commit);
        assert_eq!(r.user, "alice");
        assert_eq!(r.pairs, "cmd_typ=33&host=h");
        let resp = encode_ipc_response(7, "ok", "cmt=2&lock=1");
        assert_eq!(
            parse_ipc_response(resp.as_bytes(), 7),
            Some(("ok".to_string(), "cmt=2&lock=1".to_string()))
        );
        assert_eq!(parse_ipc_response(resp.as_bytes(), 8), None);
        assert_eq!(parse_ipc_request(b"M 0 K c alice 33 -\n"), None);
    }
}
