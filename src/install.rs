//! The formal operations (Phase 4-2, design `docs/phase4/07`): `apply`,
//! `rollback` and `uninstall`, and the reconciliation and orphan
//! detection that `plan` and `status` share with them.
//!
//! Every operation runs as one ledger transaction (`ledger`): the plan —
//! every step with the asset it intends and that asset's state before
//! the change — is made and persisted under the ledger lock before the
//! first external change (P42-G01); every change is followed by an
//! observation; nothing is recorded as done that was not observed; a
//! transaction is complete only when the ledger's own verification
//! through [`Live`] agrees (the formal layout, the register, the unit
//! states and, for apply, the publication path checked over loopback).
//! A failure stops the operation and is recorded as `failed` with its
//! kind; nothing is undone automatically and Apache is never started
//! by a failure. `rollback` and `uninstall` are the explicit recovery.
//!
//! What each operation changes (and nothing else):
//!
//! - apply: the dedicated groups and users, the formal layout's
//!   directories and files (`deploy::path_items`), wants directories only
//!   when absent, the enable links and the masks of `httpd.service` /
//!   `httpd.socket`; it stops Apache only after the masks are in place
//!   and starts the Nagiwrap units only after ports 443/80 are free. An
//!   existing object at any of those names refuses the apply (it is
//!   never taken over: P42-G02, design #4). Nagios is never restarted.
//! - rollback: stops and disables the Nagiwrap units, confirms the ports
//!   are released, removes the masks and starts the Apache units that
//!   were active before the introduction (only those). The managed
//!   assets and the baseline stay for a later re-apply.
//! - uninstall: everything rollback does (when needed), then removes the
//!   created assets one by one with their identity checked, and the
//!   accounts; ends in `removed`. The ledger file stays (the record of
//!   the removal), with the diagnostic DB.

use crate::apachecfg;
use crate::deploy::{self, CoexistSpec, Content, LinkItem, Mode, Owner, Variant};
use crate::host::{Admin, Cmd, Host, Kind, Unavail};
use crate::ledger::{
    self, AccountObserved, AccountSnap, AssetPresence, AssetState, AssetType, BaselineSeed,
    FailureKind, Ledger, LedgerError, Observed, Op, Origin, Phase, Planned, ReconcileStatus,
    Snapshot, StepAsset, StepRecord, StepState, UnitSnap,
};
use crate::sysops::{Sys, MAX_FILE};
use std::collections::BTreeMap;

// ------------------------------------------------------------ observation

/// Observe one path (no symlink followed; P42-G03 on the real host).
pub fn observe(host: &dyn Host, path: &str) -> Observed {
    match host.observe_entry(path, MAX_FILE) {
        Ok(None) => Observed::Absent,
        Ok(Some(e)) => {
            if e.meta.kind == Kind::File && e.nlink != 1 {
                return Observed::Unknown;
            }
            Observed::Present(Snapshot {
                path: path.to_string(),
                exists: true,
                kind: Some(e.meta.kind.code().to_string()),
                uid: Some(e.meta.uid),
                gid: Some(e.meta.gid),
                mode: Some(e.meta.mode),
                sha256: e.sha256,
                link_target: e.link_target,
            })
        }
        Err(_) => Observed::Unknown,
    }
}

/// [`observe`] with the identity of a symlink (device, inode, change
/// time; schema 6, P42-R1-B01). The identity is `None` unless the object
/// is a symlink observed in full.
pub fn observe_link(host: &dyn Host, path: &str) -> (Observed, Option<(u64, u64, i64)>) {
    match host.observe_entry(path, MAX_FILE) {
        Ok(None) => (Observed::Absent, None),
        Ok(Some(e)) => {
            if e.meta.kind == Kind::File && e.nlink != 1 {
                return (Observed::Unknown, None);
            }
            let id = (e.meta.kind == Kind::Symlink && e.ctime_ns > 0)
                .then_some((e.dev, e.ino, e.ctime_ns));
            (
                Observed::Present(Snapshot {
                    path: path.to_string(),
                    exists: true,
                    kind: Some(e.meta.kind.code().to_string()),
                    uid: Some(e.meta.uid),
                    gid: Some(e.meta.gid),
                    mode: Some(e.meta.mode),
                    sha256: e.sha256,
                    link_target: e.link_target,
                }),
                id,
            )
        }
        Err(_) => (Observed::Unknown, None),
    }
}

/// One dedicated user as NSS reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserInfo {
    pub uid: u32,
    pub gid: u32,
    /// The token of a Nagiwrap account comment (`ledger::comment_token`).
    pub tag: Option<u64>,
    pub home: String,
    pub shell: String,
}

/// One dedicated group as NSS reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupInfo {
    pub gid: u32,
    /// Supplementary members (the `group` line's member list).
    pub members: Vec<String>,
}

/// [`observe`] with the device/inode of the very object observed (one
/// observation; schema 5 creation evidence).
pub fn observe_id(host: &dyn Host, path: &str) -> (Observed, Option<(u64, u64)>) {
    entry_observed(path, host.observe_entry(path, MAX_FILE))
}

/// Phase 4-3-R2 (P43R1-B02): [`observe_id`] of an RPM CGI directory or CGI
/// under the view's rule (`el7::source_entry`: the CGI directory of an RPM
/// with 0775 CGIs is group-writable).
fn observe_rpm_id(host: &dyn Host, path: &str) -> (Observed, Option<(u64, u64)>) {
    entry_observed(path, crate::el7::source_entry(host, path))
}

fn entry_observed(
    path: &str,
    e: Result<Option<crate::safefs::Entry>, Unavail>,
) -> (Observed, Option<(u64, u64)>) {
    match e {
        Ok(None) => (Observed::Absent, None),
        Ok(Some(e)) => {
            if e.meta.kind == Kind::File && e.nlink != 1 {
                return (Observed::Unknown, None);
            }
            (
                Observed::Present(Snapshot {
                    path: path.to_string(),
                    exists: true,
                    kind: Some(e.meta.kind.code().to_string()),
                    uid: Some(e.meta.uid),
                    gid: Some(e.meta.gid),
                    mode: Some(e.meta.mode),
                    sha256: e.sha256,
                    link_target: e.link_target,
                }),
                Some((e.dev, e.ino)),
            )
        }
        Err(_) => (Observed::Unknown, None),
    }
}

/// The dedicated accounts as NSS reports them (`getent`; SSSD and LDAP
/// included). `None`: could not be confirmed (never "absent").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Accounts {
    pub users: BTreeMap<String, UserInfo>,
    pub groups: BTreeMap<String, GroupInfo>,
}

fn getent_ok(o: &crate::host::CmdOut) -> bool {
    // 0: all found; 2: one or more not found (the found ones printed)
    matches!(o.code, Some(0) | Some(2))
}

/// What "not found" from NSS means for the dedicated accounts
/// (Phase 4-2-R2, P42-R1-B02). `getent` exits 2 both for a name that does
/// not exist and when a source cannot answer, so absence is trusted only
/// when every source of `passwd` and `group` can be shown, from the
/// current configuration, to know every account that exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NssAbsence {
    /// Every source is local (`files`, `systemd`, `altfiles`), or `sss`
    /// while SSSD has no configuration at all right now (no
    /// `/etc/sssd/sssd.conf`, nothing in `/etc/sssd/conf.d`): it cannot
    /// know any account, running or not (the stock EL7 to EL10 host).
    Trusted,
    /// A directory or other external source may know the names and its
    /// state cannot be confirmed (`ldap`, `nis`, `winbind`, `compat`, any
    /// other module, or `sss` with a configuration — an active SSSD
    /// answers "not found" from an incomplete cache while its backend is
    /// offline, and a stopped one cannot answer at all).
    External(String),
    /// The configuration cannot be read (nsswitch.conf, or whether SSSD
    /// has a configuration).
    Unconfirmable(String),
    /// nsswitch.conf cannot be interpreted safely (a database missing or
    /// given twice, action items such as `[NOTFOUND=return]`, no `files`).
    Uninterpretable(String),
}

impl NssAbsence {
    /// Why absence is not trusted (`None` when it is).
    pub fn reason(&self) -> Option<&str> {
        match self {
            NssAbsence::Trusted => None,
            NssAbsence::External(r)
            | NssAbsence::Unconfirmable(r)
            | NssAbsence::Uninterpretable(r) => Some(r),
        }
    }
}

/// [`NssAbsence`] of this host, from the current configuration only:
/// never from whether SSSD runs, never from systemd's last evaluation of
/// its start conditions (P42-R1-B02). Nothing is changed and no network
/// is used.
pub fn nss_absence(host: &dyn Host) -> NssAbsence {
    let text = match host.read_text("/etc/nsswitch.conf", 64 * 1024) {
        Ok(t) => t,
        Err(_) => return NssAbsence::Unconfirmable("/etc/nsswitch.conf cannot be read".into()),
    };
    let mut dbs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let Some((db, rest)) = line.split_once(':') else {
            continue;
        };
        let db = db.trim();
        let key = match db {
            "passwd" => "passwd",
            "group" => "group",
            _ => continue,
        };
        let mut sources = Vec::new();
        for w in rest.split_whitespace() {
            if w.contains('[') || w.contains(']') || w.contains('=') {
                return NssAbsence::Uninterpretable(format!(
                    "nsswitch.conf gives {key} an action item ({}); its effect on \"not found\" is not interpreted",
                    crate::parse::sanitize(w)
                ));
            }
            sources.push(w.to_ascii_lowercase());
        }
        if dbs.insert(key, sources).is_some() {
            return NssAbsence::Uninterpretable(format!("nsswitch.conf names {key} twice"));
        }
    }
    let mut needs_sssd = false;
    for key in ["passwd", "group"] {
        let Some(sources) = dbs.get(key) else {
            return NssAbsence::Uninterpretable(format!("nsswitch.conf has no {key} line"));
        };
        if !sources.iter().any(|x| x == "files") {
            return NssAbsence::Uninterpretable(format!("{key} does not use files"));
        }
        for x in sources {
            match x.as_str() {
                "files" | "systemd" | "altfiles" => {}
                "sss" => needs_sssd = true,
                other => {
                    return NssAbsence::External(format!(
                        "{key} uses the source {} (a directory or external service whose answers cannot be confirmed)",
                        crate::parse::sanitize(other)
                    ))
                }
            }
        }
    }
    if !needs_sssd {
        return NssAbsence::Trusted;
    }
    match host.sssd_configured() {
        Ok(false) => sssd_startup(host),
        Ok(true) => NssAbsence::External(
            "SSSD is configured: whether its directory knows the dedicated account names cannot be confirmed (an offline backend answers \"not found\" from its cache)".into(),
        ),
        Err(_) => NssAbsence::Unconfirmable(
            "whether SSSD has a configuration (/etc/sssd) cannot be confirmed".into(),
        ),
    }
}

/// Phase 4-2-R3 (P42-R2-NB02): no standard SSSD configuration exists.
/// SSSD that does not run (or is not installed) answers nothing; SSSD
/// that runs with its standard command line has no domain but the files
/// (EL8's implicit files domain). SSSD that runs with a configuration
/// named on its command line (`-c` / `--config`), or whose state cannot
/// be read, cannot be confirmed.
fn sssd_startup(host: &dyn Host) -> NssAbsence {
    let unconfirmable = |why: &str| {
        NssAbsence::Unconfirmable(format!("no standard SSSD configuration exists, but {why}"))
    };
    let o = match host.run(Cmd::SssdShow) {
        Ok(o) if o.code == Some(0) => o,
        _ => return unconfirmable("the state of sssd.service cannot be read"),
    };
    let get = |k: &str| {
        o.stdout
            .lines()
            .find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
    };
    match get("LoadState") {
        Some("not-found") => return NssAbsence::Trusted,
        Some("loaded") => {}
        _ => return unconfirmable("sssd.service is in an unexpected load state"),
    }
    match get("ActiveState") {
        Some("inactive") | Some("failed") => return NssAbsence::Trusted,
        Some("active") | Some("activating") | Some("reloading") | Some("deactivating") => {}
        _ => return unconfirmable("sssd.service is in an unexpected state"),
    }
    // ExecStart={ path=... ; argv[]=/usr/sbin/sssd -i ... ; ... }
    let Some(argv) = get("ExecStart")
        .and_then(|e| e.split_once("argv[]="))
        .and_then(|(_, r)| r.split(" ;").next())
    else {
        return unconfirmable("the command line of the running SSSD cannot be read");
    };
    // `-c PATH`, `-cPATH` or `--config[=PATH]` (compared byte by byte:
    // this file never spells a shell option, see `db_export`'s check)
    let named_config = argv.split_whitespace().skip(1).any(|a| {
        let b = a.as_bytes();
        (b.len() >= 2 && b[0] == b'-' && b[1] == b'c') || a.starts_with("--config")
    });
    if named_config {
        return unconfirmable("SSSD runs with a configuration named on its command line");
    }
    NssAbsence::Trusted
}

/// Whether "not found" from NSS can be read as "absent" (`Some(true)`),
/// cannot (`Some(false)`: an external source or an uninterpretable
/// configuration), or cannot be decided (`None`). See [`nss_absence`].
pub fn nss_absence_trusted(host: &dyn Host) -> Option<bool> {
    match nss_absence(host) {
        NssAbsence::Trusted => Some(true),
        NssAbsence::External(_) | NssAbsence::Uninterpretable(_) => Some(false),
        NssAbsence::Unconfirmable(_) => None,
    }
}

pub fn accounts(host: &dyn Host) -> Option<Accounts> {
    let p = host.run(Cmd::GetentPasswd).ok().filter(getent_ok)?;
    let g = host.run(Cmd::GetentGroup).ok().filter(getent_ok)?;
    let mut a = Accounts::default();
    for line in p.stdout.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 7 || !crate::host::ACCOUNT_NAMES.contains(&f[0]) {
            return None;
        }
        let (Ok(u), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else {
            return None;
        };
        let info = UserInfo {
            uid: u,
            gid,
            tag: crate::ledger::comment_token(f[4]),
            home: f[5].to_string(),
            shell: f[6].to_string(),
        };
        if a.users.insert(f[0].to_string(), info).is_some() {
            return None;
        }
    }
    for line in g.stdout.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() != 4 || !crate::host::ACCOUNT_NAMES.contains(&f[0]) {
            return None;
        }
        let Ok(gid) = f[2].parse::<u32>() else {
            return None;
        };
        let members = f[3]
            .split(',')
            .filter(|m| !m.is_empty())
            .map(str::to_string)
            .collect();
        if a.groups
            .insert(f[0].to_string(), GroupInfo { gid, members })
            .is_some()
        {
            return None;
        }
    }
    // exit 0 means every key was found
    let all = crate::host::ACCOUNT_NAMES.len();
    if p.code == Some(0) && a.users.len() != all {
        return None;
    }
    if g.code == Some(0) && a.groups.len() != all {
        return None;
    }
    // something is missing: is "missing" trustworthy (P42-NB04)?
    if (a.users.len() != all || a.groups.len() != all) && nss_absence_trusted(host) != Some(true) {
        return None;
    }
    Some(a)
}

fn account_observed(a: &Option<Accounts>, kind: AssetType, name: &str) -> AccountObserved {
    let Some(a) = a else {
        return AccountObserved::Unknown;
    };
    match kind {
        AssetType::User => match a.users.get(name) {
            Some(u) => AccountObserved::Present {
                uid: Some(u.uid),
                gid: Some(u.gid),
                tag: u.tag,
            },
            None => AccountObserved::Absent,
        },
        _ => match a.groups.get(name) {
            Some(g) => AccountObserved::Present {
                uid: None,
                gid: Some(g.gid),
                tag: None,
            },
            None => AccountObserved::Absent,
        },
    }
}

/// The publication units (`host::PUBLICATION_UNITS`) as systemd reports
/// them. `None`: could not be confirmed.
/// Phase 4-3-R1 (P43-A02): what shows an instance of Apache's template
/// service (`httpd@NAME.service`) is in use or could bypass the template's
/// mask: a unit file of an instance in a unit directory (it is loaded instead
/// of the masked template), an instance enabled in a `.wants` / `.requires`
/// directory of `/etc/systemd/system`, or an instance that systemd has
/// loaded or runs (`systemctl list-units`: a running instance of the
/// template has no unit file of its own). Read-only. An
/// empty list: none found. `Err`: a place cannot be read (never "none").
/// Phase 4-3-R2 (§8.1): the directories of `systemctl show -p UnitPath`
/// (one line `UnitPath=<dir> <dir> ...`); anything else than absolute
/// plain paths is refused (never guessed).
pub fn unit_path(out: &str) -> Result<Vec<String>, String> {
    let line = out
        .lines()
        .find_map(|l| l.strip_prefix("UnitPath="))
        .ok_or("systemd's unit search path is not shown")?;
    let mut v = Vec::new();
    for d in line.split_whitespace() {
        if !d.starts_with('/') || d.split('/').any(|c| c == ".." || c == ".") || d.len() > 256 {
            return Err(format!(
                "systemd's unit search path has an unexpected entry ({})",
                crate::parse::sanitize(d)
            ));
        }
        v.push(d.trim_end_matches('/').to_string());
    }
    if v.is_empty() {
        return Err("systemd's unit search path is empty".into());
    }
    Ok(v)
}

pub fn apache_instances(host: &dyn Host) -> Result<Vec<String>, String> {
    let is_instance = |n: &str| {
        n.starts_with("httpd@")
            && n != "httpd@.service"
            && (n.ends_with(".service") || n.ends_with(".service.d"))
    };
    let list = |d: &str| -> Result<Vec<String>, String> {
        match host.list_dir(d) {
            Ok(v) => Ok(v),
            Err(crate::host::Unavail::NotFound) => Ok(Vec::new()),
            Err(e) => Err(format!("{d} cannot be read ({})", e.code())),
        }
    };
    let mut found = Vec::new();
    // Phase 4-3-R2 (§8.1): every directory systemd loads units from (its
    // UnitPath: the generator, transient and control directories too), not
    // only the three fixed ones
    let o = host
        .run(Cmd::UnitPathShow)
        .map_err(|e| format!("systemd's unit search path cannot be read ({})", e.code()))?;
    if o.code != Some(0) {
        return Err("systemd's unit search path cannot be read (systemctl show failed)".into());
    }
    let mut dirs: Vec<String> = vec![
        deploy::UNIT_DIR.into(),
        "/run/systemd/system".into(),
        "/usr/lib/systemd/system".into(),
    ];
    for d in unit_path(&o.stdout)? {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    for d in dirs.iter().map(String::as_str) {
        for n in list(d)? {
            if is_instance(&n) {
                found.push(format!("{d}/{n}"));
            }
            if d == deploy::UNIT_DIR && (n.ends_with(".wants") || n.ends_with(".requires")) {
                let sub = format!("{d}/{n}");
                for m in list(&sub)? {
                    if is_instance(&m) {
                        found.push(format!("{sub}/{m}"));
                    }
                }
            }
        }
    }
    // the instances systemd has loaded or runs (a running instance has no
    // unit file of its own when it comes from the template)
    let o = host
        .run(Cmd::ApacheInstancesList)
        .map_err(|e| format!("the Apache instances cannot be listed ({})", e.code()))?;
    if o.code != Some(0) {
        return Err("the Apache instances cannot be listed (systemctl list-units failed)".into());
    }
    for u in loaded_instances(&o.stdout)? {
        found.push(format!("{u} (loaded by systemd)"));
    }
    Ok(found)
}

/// The instances of `httpd@.service` in `systemctl list-units --all
/// --no-legend` output that systemd has loaded or that are not inactive.
/// A unit that is only referenced (`not-found` or `masked`, and inactive:
/// what an instance of the masked template is) is not one. A line that
/// cannot be read refuses.
pub fn loaded_instances(out: &str) -> Result<Vec<String>, String> {
    let mut v = Vec::new();
    for line in out.lines() {
        let mut w = line.split_whitespace().peekable();
        // a failed unit is marked with a leading bullet
        if w.peek().is_some_and(|t| !t.is_ascii()) {
            w.next();
        }
        let (Some(id), Some(load), Some(active)) = (w.next(), w.next(), w.next()) else {
            if line.trim().is_empty() {
                continue;
            }
            return Err("the list of Apache instances cannot be read".into());
        };
        if !id.starts_with("httpd@") || id == "httpd@.service" {
            continue;
        }
        if load == "loaded" || active != "inactive" {
            v.push(crate::parse::sanitize(id));
        }
    }
    Ok(v)
}

pub fn units(host: &dyn Host) -> Option<Vec<UnitSnap>> {
    let o = host.run(Cmd::FormalUnitsShow).ok()?;
    if o.code != Some(0) {
        return None;
    }
    let mut out = Vec::new();
    let mut cur: BTreeMap<String, String> = BTreeMap::new();
    let flush = |cur: &mut BTreeMap<String, String>, out: &mut Vec<UnitSnap>| -> bool {
        if cur.is_empty() {
            return true;
        }
        let g = |k: &str| cur.get(k).cloned();
        let ok = match (
            g("Id"),
            g("LoadState"),
            g("ActiveState"),
            g("UnitFileState"),
        ) {
            (Some(id), Some(l), Some(a), uf) => {
                out.push(UnitSnap {
                    id,
                    load_state: l,
                    active_state: a,
                    unit_file_state: uf
                        .filter(|x| !x.is_empty())
                        .unwrap_or_else(|| "none".into()),
                });
                true
            }
            _ => false,
        };
        cur.clear();
        ok
    };
    for line in o.stdout.lines() {
        if line.is_empty() {
            if !flush(&mut cur, &mut out) {
                return None;
            }
            continue;
        }
        let (k, v) = line.split_once('=')?;
        cur.insert(k.to_string(), v.to_string());
    }
    if !flush(&mut cur, &mut out) {
        return None;
    }
    let ids: Vec<&str> = out.iter().map(|u| u.id.as_str()).collect();
    if ids != crate::host::PUBLICATION_UNITS {
        return None;
    }
    Some(out)
}

fn unit<'a>(us: &'a [UnitSnap], id: &str) -> Option<&'a UnitSnap> {
    us.iter().find(|u| u.id == id)
}

/// After the start: how long the listeners, and then the probe, may take
/// to settle (each at most 20 x 0.5 s).
const SETTLE_TRIES: u32 = 20;
const SETTLE_STEP: std::time::Duration = std::time::Duration::from_millis(500);

/// A unit in a transition (a job of an earlier, possibly crashed operation
/// may still run): never read as settled (§14).
fn transient(u: &UnitSnap) -> bool {
    matches!(
        u.active_state.as_str(),
        "activating" | "deactivating" | "reloading" | "refreshing"
    )
}

/// The `MainPID` of each publication service unit (`systemctl show`;
/// 0: none).
fn main_pids(host: &dyn Host) -> Option<BTreeMap<String, u32>> {
    let o = host.run(Cmd::ServicePidsShow).ok()?;
    if o.code != Some(0) {
        return None;
    }
    // `systemctl show` prints the properties in its own order (MainPID
    // before Id on real hosts), not in the order asked: each block (one
    // unit, ended by an empty line) is read whole before it is used.
    let mut out = BTreeMap::new();
    let (mut id, mut pid): (Option<String>, Option<u32>) = (None, None);
    for line in o.stdout.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let (Some(i), Some(p)) = (id.take(), pid.take()) {
                out.insert(i, p);
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("Id=") {
            id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("MainPID=") {
            pid = Some(v.parse::<u32>().ok()?);
        }
    }
    Some(out)
}

/// The socket units listening on any TCP port, by port
/// (`systemctl list-sockets`; R1-NB05): `(port, address, unit)`. The unit
/// is the first field ending in `.socket` (an address may contain a
/// space, as netlink ones do). `None`: could not be confirmed.
fn socket_units_all(host: &dyn Host) -> Option<Vec<(u16, String, String)>> {
    let o = host.run(Cmd::ListSockets).ok()?;
    if o.code != Some(0) {
        return None;
    }
    let mut out = Vec::new();
    for line in o.stdout.lines() {
        let w: Vec<&str> = line.split_whitespace().collect();
        if w.is_empty() {
            continue;
        }
        // the unit is the first token after the address ending in
        // `.socket` (an AF_UNIX address may itself end in `.socket`: EL10's
        // `/run/lvm/lvmpolld.socket`). A line without one is a continuation
        // line — a further unit the socket above activates (indented, one
        // unit name) — or is not understood.
        let Some(at) = w
            .iter()
            .skip(1)
            .position(|x| x.ends_with(".socket"))
            .map(|i| i + 1)
        else {
            if line.starts_with(char::is_whitespace) && w.len() == 1 && w[0] != "-" {
                continue;
            }
            return None;
        };
        if at != 1 {
            continue; // an address with a space: not TCP
        }
        let addr = w[0];
        if addr.starts_with('/') || addr.starts_with('@') {
            continue;
        }
        let Some((_, port)) = addr.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        out.push((port, addr.to_string(), w[at].to_string()));
    }
    Some(out)
}

/// Every listener on the given TCP ports (IPv4 and IPv6, `ss -ltnp`).
/// `None`: could not be confirmed.
pub fn listeners_on(host: &dyn Host, ports: &[u16]) -> Option<Vec<crate::parse::Listen>> {
    let o = host.run(Cmd::SsListen).ok()?;
    if o.code != Some(0) {
        return None;
    }
    let all = crate::parse::ss_listen_detail(&o.stdout)?;
    Some(
        all.into_iter()
            .filter(|l| ports.contains(&l.port))
            .collect(),
    )
}

/// Every listener on ports 443 and 80 (IPv4 and IPv6, `ss -ltnp`).
/// `None`: could not be confirmed.
pub fn listeners(host: &dyn Host) -> Option<Vec<crate::parse::Listen>> {
    listeners_on(host, &[443, 80])
}

/// The listeners as the baseline records them (sorted, one entry per
/// address and port; the holders' process names).
pub fn listen_snaps(ls: &[crate::parse::Listen]) -> Option<Vec<ledger::ListenSnap>> {
    let mut out = Vec::new();
    for l in ls {
        let mut names: Vec<&str> = l.procs.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        if names.is_empty() {
            // a listener whose holder cannot be seen is not established
            return None;
        }
        out.push(ledger::ListenSnap {
            addr: l.addr.clone(),
            port: l.port,
            process: names.join("/"),
        });
    }
    out.sort();
    out.dedup();
    Some(out)
}

/// The addresses the web socket unit binds (`ListenStream=443` / `=80`:
/// every address, dual-stack; `0.0.0.0` / `[::]` when the kernel splits
/// the families).
const WILDCARD: [&str; 3] = ["*", "0.0.0.0", "[::]"];

/// Ports 443 and 80 are exactly Nagiwrap's (P42-NB01): each port has a
/// listener on a wildcard address held by systemd (pid 1, the web
/// socket); every listener on those ports is on a wildcard address and
/// held only by pid 1 or by the main process of `nagiwrap-web.service`;
/// nothing else listens there. `None`: could not be confirmed. This does
/// not prove what a client gets on every address: that is the loopback
/// probe's part, and it covers loopback only.
fn ports_are_nagiwrap_set(host: &dyn Host, expected_ports: &[u16]) -> Option<Result<(), String>> {
    let ls = listeners_on(host, expected_ports)?;
    let pids = main_pids(host)?;
    let socks = socket_units_all(host)?;
    let web = pids.get("nagiwrap-web.service").copied().unwrap_or(0);
    for port in expected_ports {
        if !ls
            .iter()
            .any(|l| l.port == *port && l.procs.iter().any(|(n, p)| n == "systemd" && *p == 1))
        {
            return Some(Err(format!("port {port} is not held by the web socket")));
        }
        // R1-NB05: what PID 1 holds there is Nagiwrap's own socket unit
        // (its unit file is a registered asset, compared by hash, so its
        // Listen= lines are Nagiwrap's), and no other socket unit
        let on: Vec<&(u16, String, String)> = socks.iter().filter(|s| s.0 == *port).collect();
        if on.is_empty() {
            return Some(Err(format!("port {port}: no socket unit is listed for it")));
        }
        if let Some(other) = on.iter().find(|s| s.2 != "nagiwrap-web.socket") {
            return Some(Err(format!(
                "port {port} is held by the socket unit {} (not Nagiwrap's)",
                crate::parse::sanitize(&other.2)
            )));
        }
    }
    for l in &ls {
        if !WILDCARD.contains(&l.addr.as_str()) {
            return Some(Err(format!(
                "an unexpected listener on {}:{}",
                l.addr, l.port
            )));
        }
        if l.procs.is_empty() {
            return None;
        }
        for (n, p) in &l.procs {
            let ours = (n == "systemd" && *p == 1) || (n == "nagiwrap" && web != 0 && *p == web);
            if !ours {
                return Some(Err(format!(
                    "port {} is also held by another process ({})",
                    l.port,
                    crate::parse::sanitize(n)
                )));
            }
        }
    }
    Some(Ok(()))
}

fn ports_are_nagiwrap(host: &dyn Host) -> Option<Result<(), String>> {
    ports_are_nagiwrap_set(host, &[443, 80])
}

/// The TCP ports the web socket must hold for a ledger's mode.
fn nagiwrap_ports(l: &Ledger) -> Option<Vec<u16>> {
    match l.mode {
        Mode::Dedicated => Some(vec![443, 80]),
        Mode::Coexist => {
            let s = l.coexist.as_ref()?.spec;
            let mut v = vec![s.https_port];
            if let Some(h) = s.http_port {
                v.push(h);
            }
            Some(v)
        }
    }
}

fn ports_are_nagiwrap_for(host: &dyn Host, l: &Ledger) -> Option<Result<(), String>> {
    let ports = nagiwrap_ports(l)?;
    ports_are_nagiwrap_set(host, &ports)
}

/// The listeners on 80/443 are those before the introduction (P42-B03):
/// the same addresses and ports, held by the same programs.
fn listeners_as_before(host: &dyn Host, l: &Ledger) -> Option<Result<(), String>> {
    let now = listen_snaps(&listeners(host)?)?;
    if now == l.baseline.listeners {
        Some(Ok(()))
    } else {
        Some(Err(format!(
            "the listeners on ports 80/443 are not those before the introduction (before: {}; now: {})",
            describe_listeners(&l.baseline.listeners),
            describe_listeners(&now)
        )))
    }
}

fn describe_listeners(v: &[ledger::ListenSnap]) -> String {
    if v.is_empty() {
        return "none".into();
    }
    v.iter()
        .map(|x| format!("{}:{} {}", x.addr, x.port, x.process))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The loopback address a listener can be probed on (wildcard and
/// loopback listeners only): `Some(v6)`.
fn probe_family(addr: &str) -> Option<bool> {
    match addr {
        "*" | "0.0.0.0" | "127.0.0.1" => Some(false),
        "[::]" | "[::1]" => Some(true),
        _ => None,
    }
}

/// The unauthenticated answer of the Nagios CGI on every port Apache
/// listens on that loopback reaches (P42-B03; recorded before the
/// introduction).
fn auth_snaps(sys: &dyn Sys, ls: &[ledger::ListenSnap]) -> Vec<ledger::AuthSnap> {
    let mut out: Vec<ledger::AuthSnap> = Vec::new();
    for port in [80u16, 443] {
        let fam = ls
            .iter()
            .filter(|x| x.port == port)
            .filter_map(|x| probe_family(&x.addr))
            .min();
        if let Some(v6) = fam {
            let tls = port == 443;
            out.push(ledger::AuthSnap {
                port,
                tls,
                result: sys.auth_probe(port, tls, v6),
            });
        }
    }
    out
}

/// Whether the recorded pre-introduction answers cover every port Apache
/// listened on (R1-NB01): each port with a listener has an answer taken
/// over loopback, and none of them is an error. Nothing listened before:
/// covered (nothing to compare — not "unconfirmable"). A port reached
/// only at a specific address, or an answer that could not be taken:
/// the restoration of the authentication boundary cannot be confirmed.
pub fn auth_coverage(ls: &[ledger::ListenSnap], auth: &[ledger::AuthSnap]) -> Result<(), String> {
    for port in [80u16, 443] {
        let on: Vec<&ledger::ListenSnap> = ls.iter().filter(|x| x.port == port).collect();
        if on.is_empty() {
            continue;
        }
        match auth.iter().find(|a| a.port == port) {
            Some(a) if !a.result.starts_with("error") => {}
            Some(a) => {
                return Err(format!(
                    "the unauthenticated answer of Apache on port {port} cannot be taken over loopback ({}); whether a restoration brings the authentication boundary back cannot be confirmed",
                    crate::parse::sanitize(&a.result)
                ))
            }
            None => {
                return Err(format!(
                    "Apache listens on port {port} only at {} (not reachable over loopback); whether a restoration brings the authentication boundary back cannot be confirmed",
                    on.iter().map(|x| x.addr.as_str()).collect::<Vec<_>>().join(", ")
                ))
            }
        }
    }
    Ok(())
}

/// What a completed restoration verified (R1-NB01), for the report:
/// `(ja, en)`.
pub fn restoration_scope(l: &Ledger) -> (String, String) {
    if l.baseline.listeners.is_empty() {
        return (
            "復元確認: 導入前は 80/443 に待受がなかったため、待受がないことを確認しました（未認証応答の比較対象なし）。Apache unit は導入前に稼働していたものだけを起動しています。認証済み CGI 操作は確認していません。".into(),
            "restoration check: nothing listened on 80/443 before the introduction, and nothing does now (no unauthenticated answer to compare). Only the Apache units active before were started. Authenticated CGI operations were not checked.".into(),
        );
    }
    let ports = l
        .baseline
        .auth
        .iter()
        .map(|a| a.port.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    (
        format!("復元確認: 導入前に稼働していた Apache unit の起動、80/443 の待受（アドレス・ポート・プログラム）の一致、loopback での Nagios CGI の未認証応答（port {ports}）の一致を確認しました。認証済み CGI 操作は確認していません。"),
        format!("restoration check: the Apache units active before were started, the listeners on 80/443 (address, port, program) match, and the unauthenticated answer of the Nagios CGI over loopback (port {ports}) matches. Authenticated CGI operations were not checked."),
    )
}

/// The authentication boundary answers as before the introduction.
fn auth_as_before(sys: &dyn Sys, l: &Ledger) -> Result<(), String> {
    // R1-NB01: an empty comparison is no success where Apache listened
    auth_coverage(&l.baseline.listeners, &l.baseline.auth)?;
    let now = auth_snaps(sys, &l.baseline.listeners);
    for want in &l.baseline.auth {
        match now.iter().find(|x| x.port == want.port && x.tls == want.tls) {
            Some(got) if got.result == want.result => {}
            Some(got) => {
                return Err(format!(
                    "the unauthenticated answer of {} on port {} differs from before the introduction (before: {}; now: {})",
                    crate::pubcheck::AUTH_PATH,
                    want.port,
                    want.result,
                    got.result
                ))
            }
            None => {
                return Err(format!(
                    "port {} cannot be probed as before the introduction",
                    want.port
                ))
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------- reconciliation

/// The reconciliation result with its reasons (shown by `status`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub status: ReconcileStatus,
    pub reasons: Vec<String>,
}

struct Acc {
    drift: Vec<String>,
    unknown: Vec<String>,
}

impl Acc {
    fn note(&mut self, m: Option<bool>, what: impl Into<String>) {
        match m {
            Some(true) => {}
            Some(false) => self.drift.push(what.into()),
            None => self.unknown.push(what.into()),
        }
    }
    fn result(self) -> Check {
        if !self.drift.is_empty() {
            Check {
                status: ReconcileStatus::Drift,
                reasons: self.drift,
            }
        } else if !self.unknown.is_empty() {
            Check {
                status: ReconcileStatus::Unknown,
                reasons: self.unknown,
            }
        } else {
            Check {
                status: ReconcileStatus::Match,
                reasons: Vec::new(),
            }
        }
    }
}

/// Exact snapshot comparison (kind, owner, group, mode, hash, link).
pub fn snap_matches(want: &Snapshot, got: &Observed) -> Option<bool> {
    match got {
        Observed::Unknown => None,
        Observed::Absent => Some(!want.exists),
        Observed::Present(g) => Some(
            want.exists
                && want.kind == g.kind
                && want.uid == g.uid
                && want.gid == g.gid
                && want.mode == g.mode
                && want.sha256 == g.sha256
                && want.link_target == g.link_target,
        ),
    }
}

/// Ledger-vs-reality over the whole formal layout (P42-G02). Checked:
///
/// - every registered asset in its recorded state (managed: as
///   established; released: gone);
/// - every path of the formal layout and every dedicated account that is
///   not registered: absent (an unregistered object is drift — never
///   adopted, never presumed ours);
/// - the publication links: present with the exact target while applied,
///   absent otherwise;
/// - the recorded unit states (`units_after`), and no unit in a
///   transition;
/// - removed: the runtime directories are gone too.
///
/// Anything that cannot be observed is `Unknown`, never a match. Failed
/// and in-flight records are not reconciled (`Unknown`).
pub fn reconcile(host: &dyn Host, l: &Ledger) -> Check {
    let mut acc = Acc {
        drift: Vec::new(),
        unknown: Vec::new(),
    };
    if !matches!(
        l.phase,
        Phase::Preparing | Phase::Applied | Phase::RolledBack | Phase::Removed
    ) {
        acc.unknown.push("the record is not settled".into());
        return acc.result();
    }
    let accts = accounts(host);
    let mut registered_paths = std::collections::BTreeSet::new();
    for a in &l.managed {
        if a.asset_type.is_account() {
            let got = account_observed(&accts, a.asset_type, &a.target);
            let m = match (a.state, got) {
                (_, AccountObserved::Unknown) => None,
                (AssetState::Released, g) => Some(g == AccountObserved::Absent),
                (AssetState::Unconfirmed, AccountObserved::Absent) => Some(true),
                (AssetState::Unconfirmed, AccountObserved::Present { .. }) => {
                    acc.unknown.push(unconfirmed_reason(a));
                    continue;
                }
                (AssetState::Managed, AccountObserved::Present { uid, gid, tag }) => Some(
                    gid == a.gid
                        && (a.asset_type == AssetType::Group
                            || (uid == a.uid && token_of(a.proof).is_none_or(|t| tag == Some(t)))),
                ),
                (AssetState::Managed, AccountObserved::Absent) => Some(false),
            };
            acc.note(m, format!("{} {}", a.asset_type.as_str(), a.target));
            continue;
        }
        registered_paths.insert(a.target.clone());
        let got = observe(host, &a.target);
        let m = match a.state {
            AssetState::Unconfirmed => match got {
                Observed::Absent => Some(true),
                Observed::Unknown => None,
                Observed::Present(_) => {
                    acc.unknown.push(unconfirmed_reason(a));
                    continue;
                }
            },
            AssetState::Managed => a.expected.as_ref().and_then(|w| snap_matches(w, &got)),
            AssetState::Released => match (a.origin, &got) {
                (_, Observed::Unknown) => None,
                (Origin::Created, g) => Some(*g == Observed::Absent),
                (Origin::Preexisting, g) => a.before.as_ref().and_then(|w| snap_matches(w, g)),
            },
        };
        acc.note(m, a.target.clone());
    }
    // unregistered objects at the formal layout's names
    for p in deploy::path_items_for(l.mode) {
        if registered_paths.contains(p.path) {
            continue;
        }
        match observe(host, p.path) {
            Observed::Absent => {}
            Observed::Unknown => acc.unknown.push(p.path.to_string()),
            Observed::Present(_) => acc.drift.push(format!("{} (not registered)", p.path)),
        }
    }
    for (name, _) in deploy::ACCOUNTS {
        for kind in [AssetType::User, AssetType::Group] {
            if l.managed
                .iter()
                .any(|a| a.asset_type == kind && a.target == name)
            {
                continue;
            }
            match account_observed(&accts, kind, name) {
                AccountObserved::Absent => {}
                AccountObserved::Unknown => acc.unknown.push(format!("{} {name}", kind.as_str())),
                AccountObserved::Present { .. } => acc
                    .drift
                    .push(format!("{} {name} (not registered)", kind.as_str())),
            }
        }
    }
    // publication links: while applied, the very links the record
    // proves Nagiwrap made (schema 6, P42-R1-B01: identity, not target);
    // otherwise absent. After a removal the Apache masks are the
    // administrator's business (R1-NB02): only the enable links of
    // Nagiwrap's own units are checked.
    if l.phase != Phase::Preparing {
        let want_present = l.phase == Phase::Applied;
        for link in deploy::links_for(l.mode) {
            if l.phase == Phase::Removed && deploy::is_mask(&link) {
                continue;
            }
            // Phase 4-3-R1 (P43-A02): a record made before the template's
            // mask existed has no step for it; while applied that mask is
            // not part of the record (status reports it, and an apply adds
            // it), so it is not drift
            if l.phase == Phase::Applied
                && deploy::is_mask(&link)
                && !ledger::has_link_step(l, &link.path)
            {
                continue;
            }
            let (got, id) = observe_link(host, &link.path);
            let m = match &got {
                Observed::Unknown => None,
                Observed::Absent => Some(!want_present),
                Observed::Present(g) => Some(
                    want_present
                        && g.kind.as_deref() == Some("symlink")
                        && g.link_target.as_deref() == Some(link.target.as_str())
                        && matches!(
                            ledger::link_evidence(l, &link.path),
                            ledger::LinkEvidence::Proven(ledger::Proof::Link { dev, ino, ctime_ns })
                                if id == Some((dev, ino, ctime_ns))
                        ),
                ),
            };
            acc.note(m, link.path.clone());
        }
    }
    // units
    match units(host) {
        None => acc.unknown.push("systemd unit states".into()),
        Some(us) => {
            for u in &us {
                if transient(u) {
                    acc.unknown.push(format!("{} is in a transition", u.id));
                }
            }
            if matches!(l.phase, Phase::Applied | Phase::RolledBack | Phase::Removed) {
                for want in &l.units_after {
                    // R1-NB02: after a verified removal, Apache is the
                    // administrator's again (started, stopped, enabled,
                    // disabled, reconfigured: no drift of Nagiwrap's);
                    // only Nagiwrap's own units stay checked (gone)
                    if (l.phase == Phase::Removed || l.mode == Mode::Coexist)
                        && !want.id.starts_with("nagiwrap-")
                    {
                        continue;
                    }
                    match unit(&us, &want.id) {
                        None => acc.unknown.push(want.id.clone()),
                        Some(got) => acc.note(
                            Some(unit_state_matches(want, got)),
                            format!("unit {}", want.id),
                        ),
                    }
                }
            }
        }
    }
    // the listeners on 80/443 (P42-NB01): exactly Nagiwrap's while
    // applied. After a rollback or removal the restoration was verified
    // when it completed (P42-B03: listeners and answers as before); what
    // the administrator does with Apache afterwards (stopping it, moving
    // it to another port) is theirs and no drift of Nagiwrap's.
    if l.phase == Phase::Applied {
        if l.mode == Mode::Coexist {
            let Some(c) = &l.coexist else {
                acc.drift.push("coexistence record missing".into());
                return acc.result();
            };
            match observe(host, deploy::NAGIOS_APACHE_CONF) {
                Observed::Present(s) => match snap_matches(&c.placeholder, &Observed::Present(s)) {
                    Some(true) => {}
                    Some(false) => acc.drift.push(
                        "the Apache Nagios configuration is not Nagiwrap's placeholder".into(),
                    ),
                    None => acc.unknown.push("the Apache Nagios configuration".into()),
                },
                Observed::Absent => acc
                    .drift
                    .push("the Apache Nagios configuration is missing".into()),
                Observed::Unknown => acc.unknown.push("the Apache Nagios configuration".into()),
            }
            let ports = match c.spec.http_port {
                Some(h) => vec![c.spec.https_port, h],
                None => vec![c.spec.https_port],
            };
            match ports_are_nagiwrap_set(host, &ports) {
                None => acc.unknown.push(format!(
                    "the listeners on ports {}",
                    ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join("/")
                )),
                Some(Ok(())) => {}
                Some(Err(e)) => acc.drift.push(e),
            }
        } else {
            match ports_are_nagiwrap(host) {
                None => acc.unknown.push("the listeners on ports 80/443".into()),
                Some(Ok(())) => {}
                Some(Err(e)) => acc.drift.push(e),
            }
        }
    }
    if l.phase == Phase::Removed {
        for p in [deploy::RUN_DIR, deploy::RUN_WEB_DIR] {
            match observe(host, p) {
                Observed::Absent => {}
                Observed::Unknown => acc.unknown.push(p.to_string()),
                Observed::Present(_) => acc.drift.push(p.to_string()),
            }
        }
    }
    acc.result()
}

/// The token of an account's creation evidence.
fn token_of(p: Option<ledger::Proof>) -> Option<u64> {
    match p {
        Some(ledger::Proof::Token(t)) => Some(t),
        _ => None,
    }
}

/// Why an `unconfirmed` entry blocks completion (P42-B01).
fn unconfirmed_reason(a: &ledger::ManagedAsset) -> String {
    let what = if a.asset_type.is_account() {
        format!("{} {}", a.asset_type.as_str(), a.target)
    } else {
        a.target.clone()
    };
    format!(
        "{what}: may have been created by an interrupted apply, but Nagiwrap cannot confirm it is its own; left in place (check it, remove it if it is not in use, then run the operation again)"
    )
}

/// Without a ledger: does anything of the formal layout exist (P42-G02)?
/// Paths, links (the Apache masks excluded: an administrator may mask
/// Apache on their own), runtime directories, dedicated accounts, loaded
/// formal units. A name match does not make it Nagiwrap's: present means
/// "not simply not installed", never "ours". Unconfirmed: `Unknown`.
pub fn presence(host: &dyn Host) -> AssetPresence {
    let mut unknown = false;
    for p in deploy::known_paths() {
        match observe(host, &p) {
            Observed::Absent => {}
            Observed::Present(_) => return AssetPresence::Present,
            Observed::Unknown => unknown = true,
        }
    }
    match accounts(host) {
        Some(a) if !a.users.is_empty() || !a.groups.is_empty() => return AssetPresence::Present,
        Some(_) => {}
        None => unknown = true,
    }
    match units(host) {
        Some(us) => {
            if us
                .iter()
                .any(|u| u.id.starts_with("nagiwrap-") && u.load_state != "not-found")
            {
                return AssetPresence::Present;
            }
        }
        None => unknown = true,
    }
    if unknown {
        AssetPresence::Unknown
    } else {
        AssetPresence::Absent
    }
}

/// Phase 4-2-R5 (R4-NB03): what [`presence`] found, for the guidance of
/// `status` without a ledger: the paths, the dedicated accounts and the
/// loaded formal units that exist under Nagiwrap's names. Listing changes
/// nothing; an entry is not judged Nagiwrap's (nor removed).
pub fn presence_items(host: &dyn Host) -> Vec<String> {
    let mut out = Vec::new();
    for p in deploy::known_paths() {
        if let Observed::Present(_) = observe(host, &p) {
            out.push(p.to_string());
        }
    }
    if let Some(a) = accounts(host) {
        out.extend(a.users.keys().map(|n| format!("user {n}")));
        out.extend(a.groups.keys().map(|n| format!("group {n}")));
    }
    if let Some(us) = units(host) {
        out.extend(
            us.iter()
                .filter(|u| u.id.starts_with("nagiwrap-") && u.load_state != "not-found")
                .map(|u| format!("unit {}", u.id)),
        );
    }
    out
}

/// The ledger's view of reality for the formal operations: re-reads the
/// host on every call. With `sys`, the completion of an apply also runs
/// the publication probe; without it (plan, status) a completion is never
/// confirmed.
pub struct Live<'a> {
    pub host: &'a dyn Host,
    pub sys: Option<&'a dyn Sys>,
}

impl ledger::Reality for Live<'_> {
    fn reconcile(&self, l: &Ledger) -> ReconcileStatus {
        reconcile(self.host, l).status
    }
    fn unrecorded_assets(&self) -> AssetPresence {
        presence(self.host)
    }
    fn observe_path(&self, path: &str) -> Observed {
        observe(self.host, path)
    }
    fn observe_path_id(&self, path: &str) -> (Observed, Option<(u64, u64)>) {
        observe_id(self.host, path)
    }
    fn observe_link_id(&self, path: &str) -> Option<(u64, u64, i64)> {
        observe_link(self.host, path).1
    }
    fn observe_account(&self, kind: AssetType, name: &str) -> AccountObserved {
        account_observed(&accounts(self.host), kind, name)
    }
    fn verify_completion(&self, candidate: &Ledger) -> ReconcileStatus {
        // reconcile covers the layout, the register, the units and the
        // listeners (Nagiwrap's while applied, those before otherwise)
        let r = reconcile(self.host, candidate).status;
        if r != ReconcileStatus::Match {
            return r;
        }
        let Some(sys) = self.sys else {
            // read-only callers never confirm a completion
            return ReconcileStatus::Unknown;
        };
        match candidate.phase {
            Phase::Applied => {
                if publication_failures(self.host, sys, candidate).is_empty()
                    && readiness_failures(self.host, sys).is_empty()
                {
                    ReconcileStatus::Match
                } else {
                    ReconcileStatus::Drift
                }
            }
            // P42-B03: the authentication boundary answers as before
            Phase::RolledBack | Phase::Removed => match auth_as_before(sys, candidate) {
                Ok(()) => ReconcileStatus::Match,
                Err(_) => ReconcileStatus::Drift,
            },
            _ => ReconcileStatus::Match,
        }
    }
}

fn publication_failures(host: &dyn Host, sys: &dyn Sys, l: &Ledger) -> Vec<String> {
    let fp = match sys.tls_fingerprint(deploy::TLS_DIR) {
        Ok(f) => f,
        Err(e) => return vec![format!("TLS generation in use: {e}")],
    };
    let name = match web_conf_name(host) {
        Some(h) => h,
        None => return vec!["web.conf server name".into()],
    };
    if l.mode == Mode::Coexist {
        let Some(spec) = l.coexist.as_ref().map(|c| c.spec) else {
            return vec!["coexistence record missing".into()];
        };
        sys.probe_ports(&name, &fp, spec.https_port, spec.http_port)
    } else {
        sys.probe(&name, &fp)
    }
}

/// Phase 4-2-EL7-R1 (P42-EL7-B04): what a published web does not show by
/// itself — the helpers behind it are usable. The view helper serves a CGI
/// page (status.cgi once, read-only, through its own socket:
/// `pubcheck::view_probe`); the authentication and command helpers are
/// running and stay running (each validates its configuration, its
/// credential file or the command FIFO when it starts and exits otherwise;
/// a helper that keeps failing is restarted with a new process). Run once
/// the publication probe passed (each check starts helper instances, so it
/// is never repeated in a tight loop). Sends no external command and needs
/// no password.
fn readiness_failures(host: &dyn Host, sys: &dyn Sys) -> Vec<String> {
    let mut v = Vec::new();
    let helpers = ["nagiwrap-auth.service", "nagiwrap-cmd.service"];
    let first = main_pids(host);
    if let Err(e) = sys.view_probe() {
        v.push(format!("the CGI pages cannot be served: {e}"));
    }
    // Phase 4-3-R2 (P43R1-N02): and the web itself holds its connections
    // (the publication probe started it): the direct view probe alone does
    // not show the web can serve the CGI pages and send commands
    // Phase 4-4-A (P43R2-B01): a helper the web's first connection started
    // accepts that connection once it has started (socket activation): the
    // connections are read again for a few seconds before they count as
    // missing (never longer; unconfirmed is never accepted)
    let mut u = usage(host);
    for _ in 0..5 {
        if u.cgi == Usable::Yes && u.commands == Usable::Yes {
            break;
        }
        sys.pause(std::time::Duration::from_secs(1));
        u = usage(host);
    }
    if u.cgi != Usable::Yes {
        v.push(format!(
            "the web holds no connection to the CGI view ({})",
            u.cgi.code()
        ));
    }
    if u.commands != Usable::Yes {
        v.push(format!(
            "the web holds no connection to the command helper ({})",
            u.commands.code()
        ));
    }
    sys.pause(std::time::Duration::from_secs(1));
    let second = main_pids(host);
    let ups = units(host);
    for h in helpers {
        let active = ups
            .as_ref()
            .and_then(|u| u.iter().find(|x| x.id == h))
            .is_some_and(|x| x.active_state == "active");
        let pid = |m: &Option<BTreeMap<String, u32>>| m.as_ref().and_then(|m| m.get(h).copied());
        match (pid(&first), pid(&second)) {
            (Some(a), Some(b)) if a != 0 && a == b && active => {}
            _ => v.push(format!(
                "{h} is not running steadily (it could not start or keeps restarting)"
            )),
        }
    }
    v
}

/// Phase 4-3-R2 (P43R1-N02): whether a part of the publication is usable
/// as far as the host shows (read-only: systemd's state only; nothing is
/// started, no connection is made).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usable {
    Yes,
    No,
    /// not shown either way (for example the web has not started since the
    /// sockets did: it connects to the view and the command helper when it
    /// starts, on the first request)
    Unconfirmed,
}

impl Usable {
    pub fn code(&self) -> &'static str {
        match self {
            Usable::Yes => "available",
            Usable::No => "unavailable",
            Usable::Unconfirmed => "unconfirmed",
        }
    }
}

/// Phase 4-3-R2 (P43R1-N02): the web's connections; Phase 4-4-A
/// (P43R2-B01): judged from what the kernel shows, not from start times.
/// The web opens its connections to the view (an instance of
/// `nagiwrap-view@.service` per connection, named after the connecting
/// process: `<n>-<pid>-<uid>`) and to the command helper only when it
/// starts; a connection lost later is not opened again (the CGI pages, the
/// commands answer 503 until the web restarts). A helper that ended and was
/// started again (`Restart=always`, 1 s) holds none of the web's
/// connections, however soon after the web it started.
///
/// - CGI: the web runs, and a process of an active view instance named
///   after the web's process holds an accepted connection on the view socket
///   and is not stopped; none: unavailable.
/// - commands: the web runs, and the command helper's main process itself
///   holds an accepted connection on the command socket (the helper keeps a
///   connection only from the web's user: `SO_PEERCRED`) and is not stopped;
///   the helper not running, holding none, or stopped: unavailable.
/// - the web not running, systemd's state or `/proc` not readable:
///   unconfirmed (never available).
///
/// What this shows: the kernel holds the connections between those
/// processes. Phase 4-4-B (P44A-N02), what it does not show, and is never
/// reported as shown:
/// - that a helper answers: nothing is exchanged on the connections (status
///   never connects and sends nothing); a helper that holds them but hangs
///   while running (a loop) is not seen here (the web answers 503 after its
///   exchange deadline);
/// - that every connection the web opened is still held (one held
///   connection is enough here);
/// - the state after the reading: a helper may end or stop just after it;
/// - which of the web's connections is the other end of each: the accepted
///   end is matched by the socket's path and the namespace, not paired with
///   the web's own descriptor.
///   A descriptor or a table that cannot be read (other than one that ended
///   meanwhile) is unconfirmed (P44A-N01).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub web_running: bool,
    pub cgi: Usable,
    pub commands: Usable,
}

/// The sockets the web connects to (`deploy`'s web.conf: `view_ipc`,
/// `cmd_ipc`).
pub const VIEW_SOCK: &str = "/run/nagiwrap/view.sock";
pub const CMD_SOCK: &str = "/run/nagiwrap/cmd.sock";

pub fn usage(host: &dyn Host) -> Usage {
    let unknown = Usage {
        web_running: false,
        cgi: Usable::Unconfirmed,
        commands: Usable::Unconfirmed,
    };
    let Ok(o) = host.run(Cmd::HelperStartsShow) else {
        return unknown;
    };
    if o.code != Some(0) {
        return unknown;
    }
    // blocks of Id, ActiveState, MainPID (ExecMainStartTimestampMonotonic is
    // asked as before and not used)
    let mut units: BTreeMap<String, (String, u32)> = BTreeMap::new();
    let mut cur: BTreeMap<&str, &str> = BTreeMap::new();
    for line in o.stdout.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let (Some(id), Some(a), Some(p)) = (
                cur.get("Id"),
                cur.get("ActiveState"),
                cur.get("MainPID").and_then(|v| v.parse::<u32>().ok()),
            ) {
                units.insert(id.to_string(), (a.to_string(), p));
            }
            cur.clear();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            cur.insert(k, v);
        }
    }
    let Some((wa, wpid)) = units.get("nagiwrap-web.service").cloned() else {
        return unknown;
    };
    if wa != "active" || wpid == 0 {
        return unknown;
    }
    let held = |path: &str, ok: &dyn Fn(&crate::procipc::IpcHolder) -> bool| -> Usable {
        match host.ipc_holders(path, wpid) {
            Ok(v) if v.iter().any(|h| ok(h) && h.held > 0 && !h.halted) => Usable::Yes,
            Ok(_) => Usable::No,
            Err(_) => Usable::Unconfirmed,
        }
    };
    let cgi = match host.run(Cmd::ViewInstancesList) {
        Ok(o) if o.code == Some(0) => {
            let mine = format!("-{wpid}-");
            let active: Vec<String> = o
                .stdout
                .lines()
                .filter_map(|l| {
                    let mut f = l.split_whitespace().filter(|w| *w != "●" && *w != "*");
                    let name = f.next().unwrap_or("");
                    let _load = f.next();
                    let act = f.next().unwrap_or("");
                    (name.starts_with("nagiwrap-view@") && name.contains(&mine) && act == "active")
                        .then(|| name.to_string())
                })
                .collect();
            if active.is_empty() {
                Usable::No
            } else {
                held(VIEW_SOCK, &|h| active.contains(&h.unit))
            }
        }
        _ => Usable::Unconfirmed,
    };
    let commands = match units.get("nagiwrap-cmd.service") {
        Some((a, p)) if a == "active" && *p != 0 => {
            let p = *p;
            held(CMD_SOCK, &|h| {
                h.unit == "nagiwrap-cmd.service" && h.pid == p
            })
        }
        Some(_) => Usable::No,
        None => Usable::Unconfirmed,
    };
    Usage {
        web_running: true,
        cgi,
        commands,
    }
}

/// The first server name of the installed web.conf, in the form a Host
/// header carries (IPv6 in brackets).
fn web_conf_name(host: &dyn Host) -> Option<String> {
    let text = host.read_text(deploy::WEB_CONF, 64 * 1024).ok()?;
    let cfg = crate::web::config::parse(&text, true).ok()?;
    cfg.server_names.first().map(|n| n.authority())
}

// ------------------------------------------------------------------ inputs

/// What the host-level preconditions said (computed from the facts by
/// [`apply_inputs`]; tests build it directly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyInputs {
    pub variant: Option<Variant>,
    pub server_names: Vec<String>,
    pub auth_passwd: String,
    /// Phase 1 coexistence mode and explicitly selected ports.
    pub mode: Mode,
    pub coexist: Option<CoexistSpec>,
    /// (ja, en): any refusal stops apply before anything is changed.
    pub refusals: Vec<(String, String)>,
    /// (ja, en): shown, not blocking.
    pub notices: Vec<(String, String)>,
}

fn msg(ja: impl Into<String>, en: impl Into<String>) -> (String, String) {
    (ja.into(), en.into())
}

/// The preconditions of apply (§8) from the scan facts and the plan
/// checks. Nothing here is overridable (there is no `--force`).
pub fn apply_inputs(
    f: &crate::facts::Facts,
    p: &crate::plan::Plan,
    host_names: Vec<String>,
    mode: Mode,
    coexist: Option<CoexistSpec>,
) -> ApplyInputs {
    use crate::plan::CheckStatus as S;
    let mut refusals = Vec::new();
    let mut notices = Vec::new();
    let required: &[&str] = match mode {
        Mode::Dedicated => &[
            "os-arch",
            "nagios-rpm",
            "dedicated-host",
            "systemd",
            "tls",
            "admin-account",
            "default-password",
            "port-80-conflict",
            "port-443-conflict",
            "cgi-trust",
            "cgi-files",
        ],
        Mode::Coexist => &[
            "os-arch",
            "nagios-rpm",
            "systemd",
            "tls",
            "admin-account",
            "default-password",
            "coexist-apache",
            "coexist-ports",
            "coexist-reload",
            "cgi-trust",
            "cgi-files",
        ],
    };
    for c in &p.checks {
        if required.contains(&c.id) && c.status != S::Pass {
            refusals.push(msg(
                format!("事前条件 {} が満たされていません: {}", c.id, c.detail_ja),
                format!("precondition {} is not met: {}", c.id, c.detail_en),
            ));
        }
        if c.id == "fifo-trust" {
            match c.status {
                S::Fail => refusals.push(msg(
                    format!("外部コマンド FIFO が安全ではありません: {}", c.detail_ja),
                    format!("the external command FIFO is not safe: {}", c.detail_en),
                )),
                S::Unknown => notices.push(msg(
                    format!(
                        "外部コマンド FIFO: {}（コマンド送信は送信時の同一性確認に合格した場合だけ行われます）",
                        c.detail_ja
                    ),
                    format!(
                        "external command FIFO: {} (commands are sent only when the send-time identity check passes)",
                        c.detail_en
                    ),
                )),
                _ => {}
            }
        }
    }
    for id in required.iter().copied() {
        if !p.checks.iter().any(|c| c.id == id) {
            refusals.push(msg(
                format!("事前条件 {id} を確認できませんでした"),
                format!("precondition {id} could not be checked"),
            ));
        }
    }
    let major =
        f.os.version_id()
            .and_then(|v| v.split('.').next())
            .and_then(|m| m.parse::<u32>().ok());
    let variant = match major {
        Some(8) => Some(Variant::El8),
        Some(9) | Some(10) => Some(Variant::El9Plus),
        // Phase 4-2-EL7: the view root and verified copies (design 19)
        Some(7) => Some(Variant::El7),
        _ => {
            refusals.push(msg(
                "OS の版を確認できませんでした",
                "the OS version could not be determined",
            ));
            None
        }
    };
    // an administrator the Nagiwrap login can verify (bcrypt / SHA-crypt)
    let usable_admin = f.auth.entries.as_ref().ok().is_some_and(|es| {
        es.iter().any(|e| {
            f.auth.admins.contains(&e.user)
                && matches!(
                    e.format,
                    crate::auth::Format::Bcrypt
                        | crate::auth::Format::Sha256Crypt
                        | crate::auth::Format::Sha512Crypt
                )
                && e.default_password == crate::auth::Tri::No
        })
    });
    if !usable_admin {
        refusals.push(msg(
            "Nagiwrap でログインできる管理者がいません（管理権限を持ち、bcrypt または SHA-crypt で保存され、既定パスワードではないアカウントが必要です。例: htpasswd -B）",
            "no administrator can log in to Nagiwrap (an account with administrator rights stored as bcrypt or SHA-crypt, not the default password, is needed; for example htpasswd -B)",
        ));
    }
    let mut server_names = Vec::new();
    for n in host_names {
        if crate::web::config::ServerName::parse(&n).is_some() && !server_names.contains(&n) {
            server_names.push(n);
        }
    }
    if server_names.is_empty() {
        refusals.push(msg(
            "公開するサーバー名（ホスト名またはアドレス）を決められませんでした",
            "no server name (host name or address) could be determined",
        ));
    }
    if mode == Mode::Coexist {
        match coexist {
            None => refusals.push(msg(
                "共存モードには --https-port PORT の指定が必要です",
                "coexistence mode needs --https-port PORT",
            )),
            Some(s) if !s.valid() || s.https_port == 80 || s.https_port == 443 => {
                refusals.push(msg(
                    "共存モードの HTTPS ポートは 80/443 以外の有効なポートを指定してください",
                    "coexistence needs a valid HTTPS port other than 80/443",
                ))
            }
            Some(s) if s.http_port.is_some_and(|p| p == 80 || p == 443) => refusals.push(msg(
                "共存モードの HTTP リダイレクトポートは 80/443 以外を指定してください",
                "the coexistence HTTP redirect port must not be 80/443",
            )),
            _ => {}
        }
    } else if coexist.is_some() {
        refusals.push(msg(
            "専用モードでは --https-port / --http-redirect-port を指定できません",
            "dedicated mode does not accept --https-port / --http-redirect-port",
        ));
    }
    ApplyInputs {
        variant,
        server_names,
        auth_passwd: f.auth.passwd_path.clone(),
        mode,
        coexist: if mode == Mode::Coexist { coexist } else { None },
        refusals,
        notices,
    }
}

// ------------------------------------------------------------------ engine

/// The outcome of one formal operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Recorded complete and verified.
    Done(ledger::InstallState),
    /// Nothing to do (confirmed against reality; nothing written).
    NoOp(ledger::InstallState),
    /// Refused before any change.
    Refused(Vec<(String, String)>),
    /// Stopped after changes began; recorded as failed (or, when even
    /// that could not be recorded, the ledger is uncertain).
    Failed {
        kind: FailureKind,
        detail: String,
        recorded: bool,
    },
}

/// One operation's result for the CLI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub op: Op,
    pub outcome: Outcome,
    /// The steps done, in order (ids).
    pub done: Vec<String>,
    pub notices: Vec<(String, String)>,
    /// P42-B02: this run created the (empty) ledger directory before it
    /// was refused, so "nothing was changed" would not be true.
    pub created_ledger_dir: bool,
}

/// The environment of an operation.
pub struct Env<'a> {
    pub host: &'a dyn Host,
    pub sys: &'a dyn Sys,
    pub store: &'a ledger::Store,
    pub now: &'a dyn Fn() -> i64,
    /// Apply's diagnosis (P42-B02), run again under the exclusive lock
    /// (the final diagnosis, inside the plan) and right before Apache is
    /// masked and stopped. `None`: the inputs given to [`run`] are used
    /// as they are (tests).
    /// The diagnosis; `true`: as apply will leave the EL7 configuration
    /// directory (planning), `false`: the host as it is (the recheck).
    pub diagnose: Option<&'a dyn Fn(bool) -> ApplyInputs>,
}

/// What one step does.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Action {
    /// Confirm the private group `useradd -U` made with the user.
    GroupOf(&'static str),
    /// `useradd -r -U -c "Nagiwrap TOKEN"` (the step's token).
    User(&'static str, Option<&'static str>),
    Mkdir(&'static str, Owner, u32),
    /// A file: path, content, owning user, group, mode.
    WriteFile(&'static str, Content, Owner, Owner, u32),
    WantsDir(&'static str),
    Link(LinkItem),
    /// Confirm an asset registered earlier in the cycle is as recorded.
    Reuse,
    DaemonReload,
    StageTls,
    StopApache,
    PortsFree,
    StartNagiwrap,
    StopNagiwrap(Vec<&'static str>),
    PortsReleased,
    Unlink(LinkItem),
    StartApache(Vec<&'static str>),
    Remove,
    ClearTls,
    /// Phase 4-2-R3: systemd removed the runtime directories when the
    /// units stopped (Nagiwrap never removes them).
    RuntimeGone,
    UserDel(&'static str),
    GroupDel(&'static str),
    /// P42-B02: the diagnosis again, right before Apache is touched.
    Recheck,
    /// P42-B03: Apache's configuration passes `httpd -t`.
    ConfigTest,
    /// P42-B03: the unauthenticated answers are those before.
    AuthRestored,
    /// An `unconfirmed` entry (P42-B01): released when gone; while
    /// present, the step fails and the object is left in place.
    Unconfirmed,
    /// Phase 4-2-EL7: build the skeleton of the view root.
    El7Root,
    /// Phase 4-2-EL7: the verified CGI and HTML copies (the installed
    /// package authenticated, every file checked against its signed digest).
    El7Copies,
    /// Phase 4-2-EL7 (Owner decision): the Nagios configuration directory's
    /// mode from `from` to `to`, only while it still has (uid, gid, from).
    ConfMode {
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        /// R1 (NB02): a restoration (only on the directory apply recorded).
        restore: bool,
    },
    /// Phase 4-2-EL7: stop the mount units of the view root (deepest first).
    StopViewRoot(Vec<&'static str>),
    /// Phase 4-2-EL7: nothing is mounted below the view root any more.
    ViewRootUnmounted,
    /// Phase 4-2-EL7: remove what the store's record shows / the skeleton.
    ClearEl7Store,
    ClearEl7Root,
    /// Phase 4-2-EL7: a recorded decision that changes nothing (shown to
    /// the administrator as a notice).
    Note,
    /// Phase 4-3-R1 (P43-A03): the configuration directory's mode on EL8 to
    /// EL10, its identity in the change ledger (the step's evidence): from
    /// `from` to `to` while it still has (uid, gid, from); a restoration
    /// acts only on the directory the record proves.
    ///
    /// Phase 4-3-R2 (P43R1-B02): also an RPM CGI directory or CGI on EL8 to
    /// EL10 (`file`: a CGI, whose content must have `digest`, the signed
    /// one, when its mode is changed).
    ConfModeLedger {
        path: String,
        file: bool,
        digest: Option<String>,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        restore: bool,
    },
    /// Phase 4-3-R1 (P43-A01): a refresh keeps a link the record proves
    /// (its evidence carried over): confirmed, unchanged.
    KeepLink(LinkItem),
    /// Phase 4-3-R1 (P43-A03): a refresh carries the evidence of the
    /// configuration directory's earlier mode change over (changes nothing).
    KeepConf,
    /// Phase 4-3-R1 (P43-A01): remove the verified copies, keeping the
    /// store and the view root's record.
    ClearEl7Copies,
    /// Phase 4-3-R1 (P43-A01): the store holds the verified copies of the
    /// package installed now (after the services started again).
    El7Current,
    /// Phase 4-3-R2 (P43R1-B01): a refresh replaces a managed file (the
    /// binary, a unit file) with this version's: written beside it under
    /// `ledger::UPDATE_TEMP_SUFFIX` (`O_EXCL`, its identity persisted before
    /// it is filled), then renamed over it while it is still the object the
    /// register holds; the register then holds the new object.
    ReplaceFile(&'static str, Content, Owner, Owner, u32, Variant),
    /// Phase 4-3-R2 (P43R1-B01): an interrupted refresh renamed its new
    /// version over the managed file but did not record it: the register
    /// takes that very object (the evidence carried over).
    AdoptReplaced,
    /// Phase 4-3-R2 (P43R1-B01): an interrupted refresh left its new
    /// version under the temporary name (the evidence carried over): removed.
    RemoveUpdateTemp,
    /// Phase 4-3-R2 (P43R1-B01): every process that runs a nagiwrap binary
    /// at the installed path runs the installed one (no process of an
    /// earlier version is left).
    BinaryCurrent,
    /// Phase 1 coexistence: write the original stock nagios.conf bytes to
    /// Nagiwrap's managed backup file.
    WriteFileRaw(&'static str, Vec<u8>, Owner, Owner, u32),
    /// Replace the stock Apache Nagios configuration with the managed
    /// comment-only placeholder after checking its expected snapshot.
    ReplaceNagiosConf {
        expected: Snapshot,
        placeholder: Vec<u8>,
        mode: u32,
    },
    /// Restore the original stock nagios.conf from the managed backup after
    /// checking the placeholder snapshot.
    RestoreNagiosConf {
        expected: Snapshot,
        original: Vec<u8>,
        mode: u32,
    },
    /// Remove a proven temporary file left by an interrupted apply or
    /// restoration. Only empty bytes, the placeholder or the original
    /// recorded bytes are accepted.
    RemoveNagiosTemp {
        path: &'static str,
        proof: (u64, u64),
        original_sha: String,
    },
    /// Graceful reload of the running Apache (never stop/restart/mask).
    ReloadApache,
    /// Verify the old Apache Nagios route is denied on every recorded
    /// listener (configuration proof plus live HTTP(S) probes).
    VerifyLegacyDisabled,
}

struct PlannedStep {
    rec: StepRecord,
    action: Action,
}

fn step(
    id: &str,
    title: &str,
    action: Action,
    asset: Option<(AssetType, &str)>,
    before: Option<Snapshot>,
) -> PlannedStep {
    PlannedStep {
        rec: StepRecord {
            id: id.to_string(),
            title: title.to_string(),
            state: StepState::Planned,
            before,
            after: None,
            asset: asset.map(|(t, x)| StepAsset {
                asset_type: t,
                target: x.to_string(),
            }),
            proof: None,
        },
        action,
    }
}

/// A step id from the last two components of a path (unique within the
/// formal layout; at most 64 bytes).
/// The title of a refresh's first step: what it repairs, within the
/// ledger's 256 characters (Phase 4-3-R2, Rocky Linux 9 run 3: the group
/// write of the 13 RPM CGIs, their directory and /etc/nagios made a longer
/// title and the transaction was refused); the rest is counted.
fn refresh_title(needed: &[String]) -> String {
    const MAX: usize = 256;
    if needed.is_empty() {
        return "refresh: resume (start and verify)".to_string();
    }
    let mut t = String::from("refresh: ");
    for (i, n) in needed.iter().enumerate() {
        let sep = if i == 0 { "" } else { ", " };
        let rest = needed.len() - i - 1;
        // room for this one and, after it, the count of the rest
        let tail = if rest == 0 { 0 } else { 24 };
        if t.len() + sep.len() + n.len() + tail > MAX {
            t.push_str(&format!("{sep}and {} more", needed.len() - i));
            return t;
        }
        t.push_str(sep);
        t.push_str(n);
    }
    t
}

fn step_id(prefix: &str, path: &str) -> String {
    let mut parts = path.rsplit('/').take(2).collect::<Vec<_>>();
    parts.reverse();
    let tail: String = parts
        .join("-")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut id = format!("{prefix}-{tail}");
    id.truncate(64);
    id
}

fn managed<'a>(
    l: Option<&'a Ledger>,
    t: AssetType,
    target: &str,
) -> Option<&'a ledger::ManagedAsset> {
    l?.managed
        .iter()
        .find(|a| a.asset_type == t && a.target == target && a.state == AssetState::Managed)
}

/// The content a file item must have.
struct Desired {
    web_conf: Option<String>,
    binary: Option<Vec<u8>>,
    variant: Variant,
    mode: Mode,
    spec: Option<CoexistSpec>,
    apache_backup: Option<Vec<u8>>,
}

impl Desired {
    fn bytes(&self, c: Content) -> Option<Vec<u8>> {
        match c {
            Content::Unit(n) => deploy::unit_text(n, self.variant).map(|t| t.as_bytes().to_vec()),
            Content::WebSocket => {
                deploy::web_socket_text(self.mode, self.spec).map(String::into_bytes)
            }
            Content::WebConf => self.web_conf.clone().map(String::into_bytes),
            Content::Binary => self.binary.clone(),
            Content::ApacheConfBackup => self.apache_backup.clone(),
            // made when written (never compared with a desired content)
            Content::Lock => None,
        }
    }
}

/// The content of a new lock file: one random line (see `Content::Lock`).
fn lock_content() -> Option<Vec<u8>> {
    let (a, b) = (ledger::new_token()?, ledger::new_token()?);
    Some(format!("nagiwrap lock {a:016x}{b:016x}\n").into_bytes())
}

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest as _;
    crate::authproto::hex_encode(&sha2::Sha256::digest(b))
}

fn gid_of(a: &Option<Accounts>, o: Owner) -> Option<u32> {
    match o {
        Owner::Root => Some(0),
        Owner::Account(n) => a.as_ref()?.groups.get(n).map(|g| g.gid),
    }
}

type ApplyPlan = (
    Vec<PlannedStep>,
    Option<BaselineSeed>,
    Vec<UnitSnap>,
    Option<Mode>,
    Option<ledger::CoexistRecord>,
);

/// Build the apply plan under the lock. Refusals: any object at a
/// formal name that this cycle did not register; a registered asset not
/// as recorded or not what this version would install.
/// The step that removes the group write of the Nagios configuration
/// directory, when it has one (Owner decisions, Phase 4-2-EL7 and Phase
/// 4-3-R1): owner and group unchanged, nothing recursive; a world-writable
/// directory is refused (Nagiwrap does not change that). On EL7 the
/// directory's mode before the introduction is in the baseline and its
/// identity in the view root's record; on EL8 to EL10 both are the step's
/// own (its state before, and the evidence recorded before the change).
fn conf_mode_step(
    host: &dyn Host,
    cycle: Option<&Ledger>,
    fresh: bool,
    variant: Variant,
    seed: &mut BaselineSeed,
) -> Result<Option<PlannedStep>, String> {
    let d = deploy::NAGIOS_CONF_DIR;
    let now = match observe(host, d) {
        Observed::Present(s) if s.kind.as_deref() == Some("directory") && s.uid == Some(0) => s,
        Observed::Unknown => return Err(format!("{d} cannot be confirmed")),
        _ => return Err(format!("{d} is not a directory of root's")),
    };
    if variant == Variant::El7 {
        if fresh {
            seed.assets.push(now.clone());
        } else if !cycle.is_some_and(|l| l.baseline.assets.iter().any(|a| a.path == d)) {
            return Err(format!(
                "the mode of {d} before the introduction is not recorded; run `nagiwrap uninstall` first"
            ));
        }
    }
    let (uid, gid, mode) = (
        now.uid.unwrap_or(0),
        now.gid.unwrap_or(0),
        now.mode.unwrap_or(0),
    );
    if mode & 0o002 != 0 {
        return Err(format!(
            "{d} is writable by everybody ({mode:04o}); Nagiwrap does not change that (fix it, then apply)"
        ));
    }
    if mode & 0o020 == 0 {
        return Ok(None);
    }
    // Phase 4-3-R2 (Rocky Linux 9 run 2): an access ACL refuses before any
    // change (the change itself refuses it too, but then after others)
    match host.access_acl(d) {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "{d} has an access ACL; Nagiwrap does not change its mode (the group bits are the ACL mask there)"
            ))
        }
        Err(_) => return Err(format!("the ACL of {d} cannot be confirmed")),
    }
    let to = crate::el7::hardened_mode(mode);
    let title =
        format!("{d}: remove the group write ({mode:04o} -> {to:04o}; owner and group unchanged)");
    Ok(Some(if variant == Variant::El7 {
        step(
            "conf-mode",
            &title,
            Action::ConfMode {
                uid,
                gid,
                from: mode,
                to,
                restore: false,
            },
            None,
            None,
        )
    } else {
        step(
            "conf-mode",
            &title,
            Action::ConfModeLedger {
                path: d.to_string(),
                file: false,
                digest: None,
                uid,
                gid,
                from: mode,
                to,
                restore: false,
            },
            Some((AssetType::Directory, d)),
            Some(now),
        )
    }))
}

/// Phase 4-6 (AT-R1-NB01; the Owner's limited mode change of Phase 4-2-EL7,
/// which names cgi.cfg): every OS — the step that removes the group write of
/// the CGI configuration when it has one (EPEL7 ships it 0664 root:root),
/// recorded in the change ledger like an RPM CGI: its state before (with its
/// content) and, persisted before the change, its identity. This one file,
/// owner and group unchanged, nothing recursive. The content read at the plan
/// is compared again through the descriptor the change is made with (a file
/// rewritten meanwhile is left as it is). In a refresh (`l`) the evidence of
/// an earlier change is carried over. An access ACL, more than one link or
/// anything that cannot be confirmed refuses before any change.
fn conf_file_step(host: &dyn Host, l: Option<&Ledger>) -> Result<Option<PlannedStep>, String> {
    let p = crate::el7::CGI_CFG;
    let Some(m) = crate::el7::conf_file_to_harden(host) else {
        return Ok(l
            .and_then(|l| ledger::conf_record(l, p))
            .map(|(dev, ino, b)| {
                let mut st = step(
                    "cgi-cfg-held",
                    &format!("{p}: the record of Nagiwrap's earlier mode change"),
                    Action::KeepConf,
                    Some((AssetType::File, p)),
                    Some(b),
                );
                st.rec.proof = Some(ledger::Proof::Inode { dev, ino });
                st
            }));
    };
    let before = match observe_rpm_id(host, p).0 {
        Observed::Present(s)
            if s.kind.as_deref() == Some("file")
                && s.uid == Some(0)
                && s.gid == Some(0)
                && s.mode == Some(m.mode)
                && s.sha256.is_some() =>
        {
            s
        }
        _ => {
            return Err(format!(
                "{p} cannot be confirmed (one link of root's is needed)"
            ))
        }
    };
    match host.access_acl(p) {
        Ok(false) => {}
        Ok(true) => {
            return Err(format!(
                "{p} has an access ACL; Nagiwrap does not change its mode (the group bits are the ACL mask there)"
            ))
        }
        Err(_) => return Err(format!("the ACL of {p} cannot be confirmed")),
    }
    let to = crate::el7::hardened_mode(m.mode);
    Ok(Some(step(
        "cgi-cfg-mode",
        &format!(
            "{p}: remove the group write ({:04o} -> {to:04o}; owner and group unchanged)",
            m.mode
        ),
        Action::ConfModeLedger {
            path: p.to_string(),
            file: true,
            digest: before.sha256.clone(),
            uid: 0,
            gid: 0,
            from: m.mode,
            to,
            restore: false,
        },
        Some((AssetType::File, p)),
        Some(before),
    )))
}

/// Phase 4-3-R2 (P43R1-B02, the Owner's limited mode change): EL8 to EL10 —
/// the steps that remove the group write of the RPM CGI directory and CGIs
/// that have it (each judged against the authenticated package by
/// `el7::rpm_cgi_changes`; the content of a CGI is compared with its signed
/// digest again through the descriptor its mode is changed with), and, in a
/// refresh (`l`), the evidence of earlier changes carried over. One path
/// per step, nothing recursive, owner and group unchanged. Anything that
/// is not as the signed header lists it refuses before any change.
fn rpm_mode_steps(
    host: &dyn Host,
    l: Option<&Ledger>,
    needed: &mut Vec<String>,
) -> Result<Vec<PlannedStep>, String> {
    let changes = crate::el7::rpm_cgi_changes(host)
        .map_err(|e| format!("{e} (the RPM CGIs stay refused; Apache stays masked)"))?;
    let mut out = Vec::new();
    for p in crate::el7::rpm_cgi_paths() {
        let file = p != crate::el7::CGI_SRC_DIR;
        let ty = if file {
            AssetType::File
        } else {
            AssetType::Directory
        };
        if let Some(c) = changes.iter().find(|c| c.path == p) {
            let before = match observe_rpm_id(host, &p).0 {
                Observed::Present(s) => s,
                _ => return Err(format!("{p} cannot be confirmed")),
            };
            needed.push(format!("{p}: group write"));
            out.push(step(
                &step_id("rpm-mode", &p),
                &format!(
                    "{p}: remove the group write ({:04o} -> {:04o}; as the signed package lists it; owner and group unchanged)",
                    c.from, c.to
                ),
                Action::ConfModeLedger {
                    path: p.clone(),
                    file,
                    digest: c.digest.clone(),
                    uid: 0,
                    gid: 0,
                    from: c.from,
                    to: c.to,
                    restore: false,
                },
                Some((ty, &p)),
                Some(before),
            ));
        } else if let Some((dev, ino, b)) = l.and_then(|l| ledger::conf_record(l, &p)) {
            let mut st = step(
                &step_id("rpm-held", &p),
                &format!("{p}: the record of Nagiwrap's earlier mode change"),
                Action::KeepConf,
                Some((ty, &p)),
                Some(b),
            );
            st.rec.proof = Some(ledger::Proof::Inode { dev, ino });
            out.push(st);
        }
    }
    Ok(out)
}

fn plan_apply(
    host: &dyn Host,
    sys: &dyn Sys,
    inp: &ApplyInputs,
    binary: &[u8],
    old: Option<&Ledger>,
) -> Result<ApplyPlan, String> {
    let variant = inp.variant.ok_or("the OS is not supported for apply")?;
    let mode = inp.mode;
    let spec = if mode == Mode::Coexist {
        Some(inp.coexist.ok_or("coexistence ports are missing")?)
    } else {
        None
    };
    // EL8 to EL10 run the RPM CGIs in place: a group- or world-writable one
    // is refused by the view. Phase 4-3-R2 (P43R1-B02): the group write of
    // those the signed header lists with exactly that mode is removed below
    // (`rpm_mode_steps`); anything else is refused before any change.
    let cycle = old.filter(|l| l.phase != Phase::Removed);
    let fresh = cycle.is_none();
    if let Some(o) = cycle {
        match (mode, o.mode, o.phase) {
            (Mode::Coexist, Mode::Coexist, Phase::RolledBack) => {
                if o.coexist.as_ref().map(|c| c.spec) != spec {
                    return Err(
                        "the coexistence ports differ from the recorded cycle; ports cannot be changed in place"
                            .into(),
                    );
                }
            }
            (Mode::Coexist, Mode::Dedicated, Phase::RolledBack) => {}
            (Mode::Dedicated, Mode::Dedicated, Phase::RolledBack) => {}
            (Mode::Dedicated, Mode::Coexist, _) => {
                return Err(
                    "changing from coexistence to dedicated mode is not supported in place; run `nagiwrap uninstall` first"
                        .into(),
                )
            }
            _ => {
                return Err(format!(
                    "this recorded state cannot start apply in {} mode (run rollback or uninstall first)",
                    mode.as_str()
                ))
            }
        }
    }
    if mode == Mode::Coexist {
        let Some(s) = spec else {
            return Err("coexistence ports are missing".into());
        };
        if !s.valid()
            || s.https_port == 80
            || s.https_port == 443
            || s.http_port.is_some_and(|p| p == 80 || p == 443)
        {
            return Err("coexistence ports must be valid and must not be 80/443".into());
        }
    }
    let mut steps = Vec::new();
    let mut seed = BaselineSeed::default();
    let mut apache_original_bytes: Option<Vec<u8>> = None;
    let mut coexist_record: Option<ledger::CoexistRecord> = None;
    if let Some(spec) = spec {
        let (got, _) = observe_id(host, deploy::NAGIOS_APACHE_CONF);
        let original = match got {
            Observed::Present(s) if s.kind.as_deref() == Some("file") => s,
            Observed::Unknown => {
                return Err("the Apache Nagios configuration cannot be confirmed".into())
            }
            Observed::Absent => return Err("the Apache Nagios configuration is missing".into()),
            Observed::Present(_) => {
                return Err("the Apache Nagios configuration is not a regular file".into())
            }
        };
        if original.uid != Some(0)
            || original.gid != Some(0)
            || original.mode.is_none_or(|m| m & 0o022 != 0)
        {
            return Err(
                "the Apache Nagios configuration has untrusted owner, group or mode".into(),
            );
        }
        if host.access_acl(deploy::NAGIOS_APACHE_CONF) != Ok(false) {
            return Err("the Apache Nagios configuration ACL cannot be confirmed".into());
        }
        let (text, trust) = host
            .read_text_diag(deploy::NAGIOS_APACHE_CONF, 1024 * 1024)
            .map_err(|e| {
                format!(
                    "the Apache Nagios configuration cannot be read: {}",
                    e.code()
                )
            })?;
        if trust != crate::host::PathTrust::Verified {
            return Err("the Apache Nagios configuration path is not trusted".into());
        }
        if original.sha256.as_deref() != Some(sha_hex(text.as_bytes()).as_str()) {
            return Err("the Apache Nagios configuration changed while it was read".into());
        }
        if text == deploy::NAGIOS_APACHE_PLACEHOLDER {
            return Err("the Apache Nagios configuration is already a Nagiwrap placeholder; run rollback first".into());
        }
        let ph_bytes = deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes().to_vec();
        let placeholder = Snapshot {
            path: deploy::NAGIOS_APACHE_CONF.to_string(),
            exists: true,
            kind: Some("file".into()),
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o644),
            sha256: Some(sha_hex(&ph_bytes)),
            link_target: None,
        };
        let backup = Snapshot {
            path: deploy::APACHE_CONF_BACKUP.to_string(),
            exists: true,
            kind: Some("file".into()),
            uid: Some(0),
            gid: Some(0),
            mode: Some(0o600),
            sha256: original.sha256.clone(),
            link_target: None,
        };
        apache_original_bytes = Some(text.into_bytes());
        coexist_record = Some(ledger::CoexistRecord {
            spec,
            original: original.clone(),
            placeholder,
            backup,
        });
        if fresh {
            seed.assets.push(original);
        }
    }
    // The TLS store and the view directory live below the ledger
    // directory: the service users must be able to traverse it. An
    // existing directory is never changed by apply; refuse instead.
    match host.lstat(ledger::DEFAULT_DIR) {
        Ok(m) if m.kind == Kind::Dir && m.uid == 0 && m.mode & 0o022 == 0 && m.mode & 0o001 != 0 => {}
        Ok(_) => {
            return Err(format!(
                "{} must be a root-owned directory that others can traverse and nobody else can write (for example 0755)",
                ledger::DEFAULT_DIR
            ))
        }
        Err(Unavail::NotFound) => {}
        Err(e) => {
            return Err(format!(
                "{} cannot be confirmed: {}",
                ledger::DEFAULT_DIR,
                e.code()
            ))
        }
    }
    // P42-B01: an object an interrupted apply may have made but that
    // cannot be shown to be Nagiwrap's is settled by uninstall first
    if let Some(a) = cycle.and_then(|l| {
        l.managed
            .iter()
            .find(|a| a.state == AssetState::Unconfirmed)
    }) {
        return Err(format!(
            "{} {} is recorded as unconfirmed (an interrupted apply may have made it); run `nagiwrap uninstall` first",
            a.asset_type.as_str(),
            a.target
        ));
    }
    let accts = accounts(host).ok_or_else(|| match nss_absence(host).reason() {
        Some(r) => format!("the dedicated accounts cannot be confirmed (NSS: {r}); nothing was changed — Nagiwrap does not stop SSSD or change nsswitch.conf"),
        None => "the dedicated accounts cannot be confirmed (getent failed)".to_string(),
    })?;
    let us = units(host).ok_or("the systemd unit states cannot be confirmed")?;
    if let Some(u) = us.iter().find(|u| transient(u)) {
        return Err(format!("{} is in a transition; try again later", u.id));
    }
    // accounts (schema 5, P42-B01): each user is created together with
    // its private group (`useradd -U`) and carries the step's token in its
    // comment; the group step then confirms that group. A group that
    // exists without its user (or the reverse) is a conflict.
    for (name, _) in deploy::ACCOUNTS {
        if fresh {
            seed.accounts.push(AccountSnap {
                name: name.to_string(),
                kind: "group".into(),
                exists: accts.groups.contains_key(name),
                uid: None,
                gid: accts.groups.get(name).map(|g| g.gid),
            });
            seed.accounts.push(AccountSnap {
                name: name.to_string(),
                kind: "user".into(),
                exists: accts.users.contains_key(name),
                uid: accts.users.get(name).map(|x| x.uid),
                gid: accts.users.get(name).map(|x| x.gid),
            });
        }
    }
    let mut account_steps = Vec::new();
    for (name, supp) in deploy::ACCOUNTS {
        let reg = managed(cycle, AssetType::User, name);
        let greg = managed(cycle, AssetType::Group, name);
        if accts.users.contains_key(name) && reg.is_none() {
            return Err(format!(
                "user {name} already exists and is not Nagiwrap's (conflict)"
            ));
        }
        if accts.groups.contains_key(name) && greg.is_none() {
            return Err(format!(
                "group {name} already exists and is not Nagiwrap's (conflict)"
            ));
        }
        if reg.is_some() != greg.is_some() {
            return Err(format!(
                "user {name} and its group are not both Nagiwrap's; run `nagiwrap uninstall` first"
            ));
        }
        let mut us = step(
            &format!("user-{name}"),
            &format!("user {name}"),
            if reg.is_some() {
                Action::Reuse
            } else {
                Action::User(name, supp)
            },
            Some((AssetType::User, name)),
            None,
        );
        if reg.is_none() {
            let t = ledger::new_token().ok_or("random source unavailable")?;
            us.rec.proof = Some(ledger::Proof::Token(t));
        }
        account_steps.push(us);
    }
    for (name, _) in deploy::ACCOUNTS {
        let greg = managed(cycle, AssetType::Group, name);
        account_steps.push(step(
            &format!("group-{name}"),
            &format!("group {name}"),
            if greg.is_some() {
                Action::Reuse
            } else {
                Action::GroupOf(name)
            },
            Some((AssetType::Group, name)),
            None,
        ));
    }
    steps.extend(account_steps);
    // the runtime directories the units make: a fresh introduction
    // starts without them (otherwise they are somebody else's)
    if fresh {
        for p in [deploy::RUN_DIR, deploy::RUN_WEB_DIR] {
            match observe(host, p) {
                Observed::Absent => {}
                Observed::Unknown => return Err(format!("{p} cannot be confirmed")),
                Observed::Present(_) => {
                    return Err(format!(
                        "{p} already exists and is not Nagiwrap's (conflict)"
                    ))
                }
            }
        }
        // P42-B03: what listens on 80/443 now and how the Nagios CGI
        // answers without credentials, for the restoration to compare with
        let ls = listeners(host).ok_or("the listeners on ports 80/443 cannot be confirmed")?;
        seed.listeners =
            listen_snaps(&ls).ok_or("a listener on ports 80/443 has no visible owner")?;
        seed.auth = auth_snaps(sys, &seed.listeners);
        // R1-NB01: a restoration that could not be confirmed is never
        // recorded complete, so an introduction whose restoration could
        // not be confirmed is not started (nothing changed)
        auth_coverage(&seed.listeners, &seed.auth)
            .map_err(|e| format!("{e}; apply is not started (nothing was changed)"))?;
    }
    // files and directories (web.conf content needs the account ids; an
    // existing registered web.conf is compared after the accounts exist)
    let desired = Desired {
        web_conf: None,
        binary: Some(binary.to_vec()),
        variant,
        mode,
        spec,
        apache_backup: apache_original_bytes.clone(),
    };
    let transition = mode == Mode::Coexist
        && old.is_some_and(|o| o.mode != Mode::Coexist && o.phase == Phase::RolledBack);
    for item in deploy::path_items_for(mode) {
        let before = observe(host, item.path);
        // a name of another variant's layout (Phase 4-2-EL7) is not
        // placed here; an object there is still a conflict (it would be
        // reported as an unregistered object at a layout name)
        if !item.only.is_empty() && !item.only.contains(&variant) {
            match before {
                Observed::Absent => continue,
                Observed::Unknown => return Err(format!("{} cannot be confirmed", item.path)),
                Observed::Present(_) => {
                    return Err(format!(
                        "{} already exists and is not Nagiwrap's (conflict)",
                        item.path
                    ))
                }
            }
        }
        let snap = match &before {
            Observed::Unknown => return Err(format!("{} cannot be confirmed", item.path)),
            Observed::Absent => Snapshot::absent(item.path),
            Observed::Present(s) => s.clone(),
        };
        if fresh {
            seed.assets.push(snap.clone());
        }
        let reg = managed(cycle, item.asset_type, item.path);
        let action = match (reg, &before) {
            (Some(m), Observed::Present(_)) => {
                if m.expected
                    .as_ref()
                    .is_none_or(|w| snap_matches(w, &before) != Some(true))
                {
                    return Err(format!("{} is not as recorded", item.path));
                }
                let is_webconf = item.content.is_some_and(|c| matches!(c, Content::WebConf));
                let is_websocket = item.path == "/etc/systemd/system/nagiwrap-web.socket";
                if is_webconf && transition {
                    Action::ReplaceFile(
                        item.path,
                        Content::WebConf,
                        item.owner,
                        item.group,
                        item.mode,
                        variant,
                    )
                } else if transition && matches!(item.content, Some(Content::Binary)) {
                    // Phase 1-R1 (real v0.1.1 migration): the dedicated
                    // installation's binary is the earlier version; the
                    // coexistence transition replaces it with the running
                    // candidate, like web.conf and the socket unit.
                    let c = Content::Binary;
                    let want = desired.bytes(c).ok_or("binary missing")?;
                    if m.expected.as_ref().and_then(|w| w.sha256.clone()) != Some(sha_hex(&want)) {
                        Action::ReplaceFile(
                            item.path, c, item.owner, item.group, item.mode, variant,
                        )
                    } else {
                        Action::Reuse
                    }
                } else if is_websocket && transition {
                    let c = Content::WebSocket;
                    let want = desired.bytes(c).ok_or("web socket text missing")?;
                    if m.expected.as_ref().and_then(|w| w.sha256.clone()) != Some(sha_hex(&want)) {
                        Action::ReplaceFile(
                            item.path, c, item.owner, item.group, item.mode, variant,
                        )
                    } else {
                        Action::Reuse
                    }
                } else if let Some(c) = item
                    .content
                    .filter(|c| !matches!(c, Content::WebConf | Content::Lock))
                {
                    let want = desired.bytes(c).ok_or("unit text missing")?;
                    if m.expected.as_ref().and_then(|w| w.sha256.clone()) != Some(sha_hex(&want)) {
                        return Err(format!(
                            "{} differs from what this version installs: nothing was changed; finish with the same mode/ports, or rollback/uninstall",
                            item.path
                        ));
                    }
                    Action::Reuse
                } else {
                    Action::Reuse
                }
            }
            (Some(_), _) => return Err(format!("{} is registered but missing", item.path)),
            (None, Observed::Present(_)) => {
                return Err(format!(
                    "{} already exists and is not Nagiwrap's (conflict)",
                    item.path
                ))
            }
            (None, _) => match item.content {
                None => Action::Mkdir(item.path, item.group, item.mode),
                Some(Content::ApacheConfBackup) => Action::WriteFileRaw(
                    item.path,
                    apache_original_bytes
                        .clone()
                        .ok_or("the original Apache Nagios configuration is missing")?,
                    item.owner,
                    item.group,
                    item.mode,
                ),
                Some(c) => Action::WriteFile(item.path, c, item.owner, item.group, item.mode),
            },
        };
        steps.push(step(
            &step_id("path", item.path),
            item.path,
            action,
            Some((item.asset_type, item.path)),
            Some(snap),
        ));
    }
    // Phase 4-2-EL7: the view root's skeleton and the verified copies, in
    // the two directories just registered. Phase 4-3 (P43-B01): copies of
    // an older package (an RPM update since the introduction) refuse the
    // apply here, before anything is changed.
    if variant == Variant::El7 {
        crate::el7::check_store_current(host)?;
        steps.push(step(
            "el7-root",
            "the skeleton of the EL7 view root",
            Action::El7Root,
            None,
            None,
        ));
        steps.push(step(
            "el7-copies",
            "the verified CGI and HTML copies (RPM signature and digests)",
            Action::El7Copies,
            None,
            None,
        ));
    }
    // wants directories: created only when absent
    for d in deploy::WANTS_DIRS {
        let before = observe(host, d);
        let reg = managed(cycle, AssetType::Directory, d);
        match (&before, reg) {
            (Observed::Unknown, _) => return Err(format!("{d} cannot be confirmed")),
            (Observed::Present(s), None) => {
                if s.kind.as_deref() != Some("directory") || s.uid != Some(0) {
                    return Err(format!("{d} is not a root-owned directory"));
                }
                if fresh {
                    seed.assets.push(s.clone());
                }
            }
            (Observed::Present(s), Some(m)) => {
                if m.expected.as_ref() != Some(s) {
                    return Err(format!("{d} is not as recorded"));
                }
                steps.push(step(
                    &step_id("wants", d),
                    d,
                    Action::Reuse,
                    Some((AssetType::Directory, d)),
                    Some(s.clone()),
                ));
            }
            (Observed::Absent, Some(_)) => return Err(format!("{d} is registered but missing")),
            (Observed::Absent, None) => {
                if fresh {
                    seed.assets.push(Snapshot::absent(d));
                }
                steps.push(step(
                    &step_id("wants", d),
                    d,
                    Action::WantsDir(d),
                    Some((AssetType::Directory, d)),
                    Some(Snapshot::absent(d)),
                ));
            }
        }
    }
    steps.push(step(
        "daemon-reload-1",
        "systemctl daemon-reload",
        Action::DaemonReload,
        None,
        None,
    ));
    steps.push(step(
        "tls-stage",
        "TLS generation",
        Action::StageTls,
        None,
        None,
    ));
    // Phase 4-2-EL7 (Owner decision): the group write of /etc/nagios is
    // removed (owner and group unchanged; this one directory, nothing
    // recursive). Its mode before the introduction is in the baseline; the
    // recheck below then judges the preconditions with the real mode.
    // Phase 4-3-R1 (P43-A03, Owner decision): the same change on EL8 to
    // EL10, its evidence (the directory's identity and its state before) in
    // the change ledger instead of the EL7 view root's record.
    if let Some(st) = conf_mode_step(host, cycle, fresh, variant, &mut seed)? {
        steps.push(st);
    }
    // Phase 4-6 (AT-R1-NB01): the group write of cgi.cfg, on every OS
    if let Some(st) = conf_file_step(host, None)? {
        steps.push(st);
    }
    if variant != Variant::El7 {
        steps.extend(rpm_mode_steps(host, None, &mut Vec::new())?);
    }
    // P42-B02: the preconditions once more, right before Apache is changed
    steps.push(step(
        "recheck",
        if mode == Mode::Coexist {
            "the preconditions, right before Apache's Nagios configuration is changed"
        } else {
            "the preconditions, right before Apache is masked"
        },
        Action::Recheck,
        None,
        None,
    ));
    // Phase 4-3-R1 (P43-A02): an instance of Apache's template service in
    // use, or one with a unit file of its own (loaded instead of the masked
    // template), means Apache is used here beyond httpd.service: refused
    let inst = apache_instances(host)?;
    if !inst.is_empty() {
        return Err(format!(
            "an instance of Apache's template service exists ({}); Nagiwrap takes over only a host where Apache serves Nagios alone, and leaves it as it is",
            inst.join(", ")
        ));
    }
    let links = deploy::links_for(mode);
    if mode == Mode::Dedicated {
        // masks first, then Apache is stopped and the ports confirmed free
        for l in links.iter().filter(|l| deploy::is_mask(l)) {
            let before = observe(host, &l.path);
            match &before {
                Observed::Absent => {}
                Observed::Unknown => return Err(format!("{} cannot be confirmed", l.path)),
                Observed::Present(_) => {
                    return Err(format!(
                        "{} already exists (Apache is masked or overridden by the administrator); not changed",
                        l.path
                    ))
                }
            }
            if fresh {
                seed.assets.push(Snapshot::absent(&l.path));
            }
            steps.push(step(
                &step_id("mask", &l.path),
                &format!("mask {}", l.path),
                Action::Link(l.clone()),
                Some((AssetType::Link, &l.path)),
                Some(Snapshot::absent(&l.path)),
            ));
        }
        steps.push(step(
            "daemon-reload-2",
            "systemctl daemon-reload",
            Action::DaemonReload,
            None,
            None,
        ));
        steps.push(step(
            "stop-apache",
            "stop httpd",
            Action::StopApache,
            None,
            None,
        ));
        steps.push(step(
            "ports-free",
            "ports 443/80 released",
            Action::PortsFree,
            None,
            None,
        ));
    } else {
        let Some(rec) = &coexist_record else {
            return Err("the coexistence record is missing".into());
        };
        let ph = deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes().to_vec();
        steps.push(step(
            "apache-conf-replace",
            "replace the stock Apache Nagios configuration with Nagiwrap's placeholder",
            Action::ReplaceNagiosConf {
                expected: rec.original.clone(),
                placeholder: ph,
                mode: 0o644,
            },
            None,
            Some(rec.original.clone()),
        ));
        steps.push(step(
            "apache-config-test",
            "httpd -t with the Nagios publication disabled",
            Action::ConfigTest,
            None,
            None,
        ));
        steps.push(step(
            "apache-reload",
            "systemctl reload httpd (graceful, no stop)",
            Action::ReloadApache,
            None,
            None,
        ));
        steps.push(step(
            "apache-legacy-disabled",
            "the old Apache Nagios publication route is disabled and Apache kept running",
            Action::VerifyLegacyDisabled,
            None,
            None,
        ));
    }
    for l in links.iter().filter(|l| !deploy::is_mask(l)) {
        let before = observe(host, &l.path);
        match &before {
            Observed::Absent => {}
            Observed::Unknown => return Err(format!("{} cannot be confirmed", l.path)),
            Observed::Present(_) => {
                return Err(format!(
                    "{} already exists and is not Nagiwrap's (conflict)",
                    l.path
                ))
            }
        }
        if fresh {
            seed.assets.push(Snapshot::absent(&l.path));
        }
        steps.push(step(
            &step_id("enable", &l.path),
            &format!("enable {}", l.path),
            Action::Link(l.clone()),
            Some((AssetType::Link, &l.path)),
            Some(Snapshot::absent(&l.path)),
        ));
    }
    steps.push(step(
        "daemon-reload-3",
        "systemctl daemon-reload",
        Action::DaemonReload,
        None,
        None,
    ));
    steps.push(step(
        "start",
        "start the Nagiwrap units",
        Action::StartNagiwrap,
        None,
        None,
    ));
    Ok((steps, fresh.then_some(seed), us, Some(mode), coexist_record))
}

/// The rollback steps (also the first part of an uninstall from applied
/// or from a failed transaction): stop, confirm released, unlink, restore.
/// The links of a refresh: each one the record proves is kept (its
/// evidence carried over), a missing mask is made, and anything else stops
/// the refresh before any change. Returns the steps, what is needed and
/// whether a mask is made.
fn plan_refresh_links(
    host: &dyn Host,
    l: &Ledger,
) -> Result<(Vec<PlannedStep>, Vec<String>, bool), String> {
    let mut steps: Vec<PlannedStep> = Vec::new();
    let mut needed: Vec<String> = Vec::new();
    // the links: those the record proves are kept (their evidence carried
    // over); a missing mask is made; anything else stops the refresh
    let mut made_mask = false;
    for link in deploy::links_for(l.mode) {
        let (got, id) = observe_link(host, &link.path);
        match got {
            Observed::Unknown => return Err(format!("{} cannot be confirmed", link.path)),
            Observed::Absent => {
                if !deploy::is_mask(&link) {
                    return Err(format!(
                        "{} is missing (Nagiwrap's unit was disabled); apply does not enable it again: run `nagiwrap rollback` or `nagiwrap uninstall`",
                        link.path
                    ));
                }
                needed.push(format!("mask {}", link.path));
                made_mask = true;
                steps.push(step(
                    &step_id("mask", &link.path),
                    &format!("mask {}", link.path),
                    Action::Link(link.clone()),
                    Some((AssetType::Link, &link.path)),
                    Some(Snapshot::absent(&link.path)),
                ));
            }
            Observed::Present(s) => match ledger::link_evidence(l, &link.path) {
                ledger::LinkEvidence::Proven(p @ ledger::Proof::Link { dev, ino, ctime_ns })
                    if s.kind.as_deref() == Some("symlink")
                        && s.uid == Some(0)
                        && s.link_target.as_deref() == Some(link.target.as_str())
                        && id == Some((dev, ino, ctime_ns)) =>
                {
                    let mut st = step(
                        &step_id("keep", &link.path),
                        &format!("keep {}", link.path),
                        Action::KeepLink(link.clone()),
                        Some((AssetType::Link, &link.path)),
                        Some(s),
                    );
                    st.rec.proof = Some(p);
                    steps.push(st);
                }
                ledger::LinkEvidence::Unconfirmed if deploy::is_mask(&link) => {
                    return Err(mask_recovery(&link.path, "nagiwrap apply"))
                }
                _ => {
                    return Err(format!(
                        "{} is not the link Nagiwrap made (the administrator's or another program's, or it was replaced); left in place. Nothing was changed; decide what to do with it, then run `nagiwrap apply` again",
                        link.path
                    ))
                }
            },
        }
    }
    Ok((steps, needed, made_mask))
}

/// Phase 4-3-R1 (P43-A01): the plan of an apply in the applied state (a
/// refresh), or of the apply that resumes a failed or interrupted refresh.
/// It never touches Apache's masks except to add one the record lacks,
/// never starts Apache, never restarts or reloads Nagios, and keeps the
/// baseline and the register. What it may do, each only when needed:
///
/// - mask an Apache unit name whose mask is missing (the template's mask of
///   a record made before it existed, or one a third party removed);
/// - remove the group write of `/etc/nagios` again (an RPM update set it);
/// - on EL7, replace the verified CGI and HTML copies with those of the
///   package installed now (verified by its signature and digests), with
///   the CGI view and its mounts stopped meanwhile (the CGI pages answer
///   503; the web keeps the ports) and the web restarted after;
/// - start Nagiwrap's units again.
///
/// Before any change it checks every managed asset against the record (a
/// changed one refuses the whole refresh), every link against the evidence
/// the record holds (each kept link carries it over), that no Apache unit
/// runs and that no instance of Apache's template service is in use. With
/// nothing to do, the plan is empty: a confirmed no-op (no transaction).
fn plan_refresh(
    host: &dyn Host,
    sys: &dyn Sys,
    l: &Ledger,
    binary: &[u8],
) -> Result<ApplyPlan, String> {
    let us = units(host).ok_or("the systemd unit states cannot be confirmed")?;
    if l.mode == Mode::Dedicated {
        for n in deploy::MASKED_UNITS {
            match unit(&us, n) {
                None => return Err(format!("{n} cannot be confirmed")),
                Some(u) if transient(u) || u.active_state == "active" => {
                    return Err(format!(
                        "{n} is {} (Apache runs although Nagiwrap is introduced); Nagiwrap does not stop it in an apply: stop it, then run `nagiwrap apply` again",
                        u.active_state
                    ))
                }
                Some(_) => {}
            }
        }
        let inst = apache_instances(host)?;
        if !inst.is_empty() {
            return Err(format!(
                "an instance of Apache's template service exists ({}); Nagiwrap leaves it as it is: remove it, then run `nagiwrap apply` again",
                inst.join(", ")
            ));
        }
    } else {
        let rec = l
            .coexist
            .as_ref()
            .ok_or("the coexistence record is missing")?;
        match observe(host, deploy::NAGIOS_APACHE_CONF) {
            Observed::Present(s)
                if snap_matches(&rec.placeholder, &Observed::Present(s.clone())) == Some(true) => {}
            Observed::Unknown => return Err("the Apache Nagios configuration cannot be confirmed".into()),
            _ => {
                return Err(
                    "the Apache Nagios configuration is not the placeholder recorded by Nagiwrap; apply does not repair it: check `nagiwrap status`, then run rollback or uninstall"
                        .into(),
                )
            }
        }
        apachecfg::reload_ready(host)
            .map_err(|e| format!("{e}; coexistence refresh leaves Apache as it is"))?;
        let cf = apachecfg::inspect_applied(
            host,
            apachecfg::AppliedExpectation {
                placeholder_sha256: rec.placeholder.sha256.as_deref().unwrap_or(""),
                placeholder_mode: rec.placeholder.mode.unwrap_or(0o644) & 0o7777,
                original_sha256: rec.original.sha256.as_deref().unwrap_or(""),
                original_mode: rec.original.mode.unwrap_or(0o644) & 0o7777,
            },
        );
        if cf.status != apachecfg::CoexistStatus::Ready {
            return Err(format!(
                "the Apache coexistence configuration no longer passes its checks ({}): apply does not repair it; check `nagiwrap status` and scan the reasons before rollback/uninstall",
                cf.reasons.join("; ")
            ));
        }
    }
    assets_as_recorded(host, l, false)?;
    if l.managed.iter().any(|a| a.state == AssetState::Unconfirmed) {
        return Err(
            "an asset is recorded as unconfirmed (an interrupted apply may have made it); run `nagiwrap uninstall` first"
                .into(),
        );
    }
    // Phase 4-6-R1 (P46-B01): the runtime trust rule of cgi.cfg. A refresh
    // must not report a no-op while status names an untrusted cgi.cfg: a
    // state apply cannot repair (an ACL, a wrong owner, another link, ...)
    // refuses before any change; the group-write cases are repaired by the
    // steps below (or refused by them, for example with an ACL).
    let cgi_issue = crate::el7::cgi_cfg_issue(host);
    let cgi_repairable = match cgi_issue {
        crate::el7::CgiCfgIssue::None | crate::el7::CgiCfgIssue::Missing => true,
        crate::el7::CgiCfgIssue::GroupWritable => crate::el7::conf_file_to_harden(host).is_some(),
        crate::el7::CgiCfgIssue::ParentGroupWritable => {
            crate::el7::conf_dir_to_harden(host).is_some()
        }
        _ => false,
    };
    if !cgi_repairable {
        let (_, en) = crate::el7::cgi_cfg_issue_words(cgi_issue);
        return Err(format!(
            "{} is not trusted ({en}); Nagiwrap does not change that state: fix it as the reason says, then run `nagiwrap apply` again",
            crate::el7::CGI_CFG
        ));
    }
    let el7 = l
        .managed
        .iter()
        .any(|a| a.target == deploy::EL7_STORE && a.state == AssetState::Managed);
    // Phase 4-3-R2 (P43R1-B01): the variant whose unit texts this version
    // installs (EL7 by its store; otherwise the OS major version)
    let variant = if el7 {
        Variant::El7
    } else {
        match crate::el7::os_major(host).as_deref() {
            Some("8") => Variant::El8,
            Some("9") | Some("10") => Variant::El9Plus,
            _ => return Err("the OS version could not be determined".into()),
        }
    };
    let (mut steps, mut needed, made_mask) = plan_refresh_links(host, l)?;
    // Phase 4-3-R2 (P43R1-B01): this version's binary and unit files
    // replace the installed ones that differ (Apache stays masked)
    let (update, units_changed) = plan_update(host, l, binary, variant, &mut needed)?;
    // the configuration directory (EL7: the view root's record; EL8 to
    // EL10: the ledger, an earlier change's evidence carried over)
    let d = deploy::NAGIOS_CONF_DIR;
    let mut seed = BaselineSeed::default();
    match conf_mode_step(host, Some(l), false, variant, &mut seed)? {
        Some(st) => {
            needed.push(format!("{d}: group write"));
            steps.push(st);
        }
        None if !el7 => {
            if let Some((dev, ino, b)) = ledger::conf_record(l, d) {
                let mut st = step(
                    "conf-held",
                    &format!("{d}: the record of Nagiwrap's earlier mode change"),
                    Action::KeepConf,
                    Some((AssetType::Directory, d)),
                    Some(b),
                );
                st.rec.proof = Some(ledger::Proof::Inode { dev, ino });
                steps.push(st);
            }
        }
        None => {}
    }
    // Phase 4-6 (AT-R1-NB01): cgi.cfg (an RPM update that installed it
    // group-writable again: its group write is removed here; an earlier
    // change's evidence carried over), on every OS
    if let Some(st) = conf_file_step(host, Some(l))? {
        if matches!(st.action, Action::ConfModeLedger { .. }) {
            needed.push(format!("{}: group write", crate::el7::CGI_CFG));
        }
        steps.push(st);
    }
    // Phase 4-3-R2 (P43R1-B02): EL8 to EL10 — the RPM CGIs (an RPM update
    // that installed a group-writable build: its group write is removed
    // here; earlier changes' evidence carried over)
    if !el7 {
        steps.extend(rpm_mode_steps(host, Some(l), &mut needed)?);
    }
    // EL7: the verified copies of the package installed now
    let mut copies = false;
    if el7 {
        match crate::el7::store_currency(host).map_err(|e| {
            format!("{e}; the CGI pages stay refused (Apache stays masked)")
        })? {
            crate::el7::Currency::Current => {}
            // resuming a refresh interrupted after the earlier copies were
            // removed: the copies are made (the store is checked to hold
            // nothing but the view root's record first)
            crate::el7::Currency::Empty if l.phase != Phase::Applied && ledger::is_refresh(l) => {
                needed.push("verified copies: none -> the package installed now".to_string());
                copies = true;
            }
            crate::el7::Currency::Empty => {
                return Err(format!(
                    "{} holds no record of verified copies although Nagiwrap is introduced: Nagiwrap does not leave this state; nothing was changed and Apache stays masked (check the directory; `uninstall` then `apply` would publish Apache in between)",
                    deploy::EL7_STORE
                ))
            }
            crate::el7::Currency::Stale { held, now } => {
                needed.push(format!("verified copies: {held} -> {now}"));
                copies = true;
            }
        }
    }
    // Phase 4-3-R2 (P43R1-N02, c7): the web lost its connection to the
    // view or the command helper (a stopped view instance or helper): the
    // refresh starts the Nagiwrap units and the web again and verifies them
    // (an apply that did nothing here left the CGI pages 503)
    let u = usage(host);
    if u.cgi == Usable::No || u.commands == Usable::No {
        needed.push(format!(
            "the web holds no connection to the {}: the units and the web are started again",
            if u.cgi == Usable::No {
                "CGI view"
            } else {
                "command helper"
            }
        ));
    }
    let ours = |n: &str| {
        let path = format!("{}/{}", deploy::UNIT_DIR, n.replace("@*", "@"));
        l.managed
            .iter()
            .any(|a| a.target == path && a.state == AssetState::Managed)
    };
    // resuming a failed or interrupted refresh whose changes are all made:
    // the units are started again and everything verified
    let resume = l.phase != Phase::Applied && ledger::is_refresh(l);
    if needed.is_empty() && !resume {
        // under drift a refresh repairs only what is above: anything else
        // is for rollback or uninstall
        let c = reconcile(host, l);
        return match c.status {
            ReconcileStatus::Match => Ok((Vec::new(), None, us, None, None)),
            _ => Err(format!(
                "the ledger and reality diverge in a way apply does not repair ({}); nothing was changed: see `nagiwrap status`, then run `nagiwrap rollback` or `nagiwrap uninstall`",
                c.reasons.join("; ")
            )),
        };
    }
    let mut out = vec![step(
        ledger::REFRESH_STEP,
        &refresh_title(&needed),
        Action::Note,
        None,
        None,
    )];
    // the masks (and kept links) first: Apache is covered before anything
    // else changes
    let (links, rest): (Vec<PlannedStep>, Vec<PlannedStep>) = steps
        .into_iter()
        .partition(|s| matches!(s.action, Action::Link(_) | Action::KeepLink(_)));
    out.extend(links);
    if made_mask {
        out.push(step(
            "daemon-reload-m",
            "systemctl daemon-reload",
            Action::DaemonReload,
            None,
            None,
        ));
    }
    out.extend(rest);
    if !update.is_empty() {
        // every Nagiwrap unit is stopped (the web side first: nothing
        // listens on 443/80 meanwhile; Apache stays masked), the files are
        // replaced, and the units start again from the new files
        let all: Vec<&'static str> = deploy::STOP_ORDER
            .iter()
            .copied()
            .filter(|n| ours(n))
            .collect();
        out.push(step(
            "stop-update",
            "stop the Nagiwrap units (443/80 do not answer meanwhile; Apache stays masked)",
            Action::StopNagiwrap(all),
            None,
            None,
        ));
        out.extend(update);
        if units_changed {
            out.push(step(
                "daemon-reload-u",
                "systemctl daemon-reload",
                Action::DaemonReload,
                None,
                None,
            ));
        }
    }
    if copies {
        let view: Vec<&'static str> = ["nagiwrap-view@*.service", "nagiwrap-view.socket"]
            .into_iter()
            .filter(|n| ours(n))
            .collect();
        let mounts: Vec<&'static str> = deploy::el7_mount_stop_order()
            .into_iter()
            .filter(|n| ours(n))
            .collect();
        // before any change, whatever is mounted below the view root must be
        // Nagiwrap's own mount units' (checked again before each stop)
        sys.el7_own_mounts().map_err(|e| {
            format!(
                "{e}: remove that mount (it is not Nagiwrap's), then run `nagiwrap apply` again"
            )
        })?;
        out.push(step(
            "stop-view",
            "stop the CGI view (the CGI pages answer 503 meanwhile)",
            Action::StopNagiwrap(view),
            None,
            None,
        ));
        if !mounts.is_empty() {
            out.push(step(
                "stop-view-root",
                "stop the mount units of the EL7 view root",
                Action::StopViewRoot(mounts),
                None,
                None,
            ));
        }
        out.push(step(
            "view-root-unmounted",
            "nothing is mounted below the EL7 view root",
            Action::ViewRootUnmounted,
            None,
            None,
        ));
        out.push(step(
            "el7-copies-clear",
            "remove the verified copies of the earlier package (the store's record)",
            Action::ClearEl7Copies,
            None,
            None,
        ));
        out.push(step(
            "el7-copies",
            "the verified CGI and HTML copies of the package installed now (RPM signature and digests)",
            Action::El7Copies,
            None,
            None,
        ));
        // the web lists the HTML copies when it starts: restarted after
        // the copies are complete (the socket stays held by systemd)
        out.push(step(
            "stop-web",
            "stop the web service (its socket stays; it starts again on demand)",
            Action::StopNagiwrap(vec!["nagiwrap-web.service"]),
            None,
            None,
        ));
    }
    if !copies {
        // Phase 4-3-R1 (c7 run 2s): the web connects to the view only when
        // it starts; while the host needed this refresh (an unverified CGI
        // source, a group-writable /etc/nagios), or while an earlier refresh
        // failed, the view may have refused and left the web without its
        // view connections: its pages then stay 503 although the view itself
        // answers. Every refresh starts the web again (the EL7 copies above
        // do it already; the socket stays held by systemd).
        out.push(step(
            "stop-web",
            "stop the web service, so that it connects to the view anew (its socket stays; it starts again on demand)",
            Action::StopNagiwrap(vec!["nagiwrap-web.service"]),
            None,
            None,
        ));
    }
    out.push(step(
        "start",
        "start the Nagiwrap units",
        Action::StartNagiwrap,
        None,
        None,
    ));
    // Phase 4-3-R2 (P43R1-B01): no process of an earlier binary is left
    // (every refresh: a resumed update is checked too)
    out.push(step(
        "binary-current",
        "every Nagiwrap process runs the installed binary",
        Action::BinaryCurrent,
        None,
        None,
    ));
    if copies {
        out.push(step(
            "el7-current",
            "the verified copies are those of the package installed now",
            Action::El7Current,
            None,
            None,
        ));
    }
    Ok((out, None, us, None, None))
}

/// Phase 4-3-R2 (P43R1-B01): the steps of a refresh that put this version's
/// binary and unit files (for `variant`) in place of the installed ones that
/// differ, and whether a unit file is among them. Only a file Nagiwrap
/// created and the register holds as the very object found (checked by
/// `assets_as_recorded` before) is replaced, with the owner, group and mode
/// it has; a file this version would add, or one whose owner or mode
/// differs, is not an update a refresh makes (refused: uninstall, then
/// apply). Resuming an interrupted update (`ledger::update_evidence`): the
/// new version already renamed in place is adopted, or the one left under
/// the temporary name (that very object) removed and written again; a
/// temporary file without evidence is somebody else's (refused, left).
fn plan_update(
    host: &dyn Host,
    l: &Ledger,
    binary: &[u8],
    variant: Variant,
    needed: &mut Vec<String>,
) -> Result<(Vec<PlannedStep>, bool), String> {
    let mode = l.mode;
    let spec = l.coexist.as_ref().map(|c| c.spec);
    let desired = Desired {
        web_conf: None,
        binary: Some(binary.to_vec()),
        variant,
        mode,
        spec,
        apache_backup: None,
    };
    let mut out = Vec::new();
    let mut units_changed = false;
    for item in deploy::path_items_for(l.mode) {
        let content = match item.content {
            Some(c @ (Content::Binary | Content::Unit(_) | Content::WebSocket)) => c,
            _ => continue,
        };
        let applies = item.only.is_empty() || item.only.contains(&variant);
        let reg = managed(Some(l), item.asset_type, item.path);
        let want = if applies {
            desired.bytes(content)
        } else {
            None
        };
        let temp = format!("{}{}", item.path, ledger::UPDATE_TEMP_SUFFIX);
        let (temp_seen, temp_id) = observe_id(host, &temp);
        let evidence = ledger::update_evidence(l, item.path);
        let (now, now_id) = observe_id(host, item.path);
        let Some(m) = reg else {
            if want.is_some() {
                return Err(format!(
                    "{} differs from what this version installs (this version adds it): an update that changes what Nagiwrap installs is not supported in place. Nothing was changed; the protection stays as it is (Apache stays masked). Keep the installed version; `uninstall` then `apply` would publish Apache in between and is not an update",
                    item.path
                ));
            }
            continue;
        };
        let Some(want) = want else {
            return Err(format!(
                "{} differs from what this version installs (this version does not install it): an update that changes what Nagiwrap installs is not supported in place. Nothing was changed; the protection stays as it is (Apache stays masked). Keep the installed version; `uninstall` then `apply` would publish Apache in between and is not an update",
                item.path
            ));
        };
        let expected = m
            .expected
            .clone()
            .ok_or_else(|| format!("{}: no record of its state", item.path))?;
        let want_sha = sha_hex(&want);
        let label = match content {
            Content::Binary => "binary".to_string(),
            Content::WebSocket => "nagiwrap-web.socket".to_string(),
            _ => item
                .path
                .rsplit('/')
                .next()
                .unwrap_or(item.path)
                .to_string(),
        };
        // an interrupted update of this file: what its evidence proves
        if let Some(ev) = evidence {
            if now_id == Some(ev) {
                match &now {
                    Observed::Present(s) if s.sha256.as_deref() == Some(want_sha.as_str()) => {}
                    _ => {
                        return Err(format!(
                            "{}: an interrupted update put another version in place than this one; nothing was changed and Apache stays masked: run that version's apply",
                            item.path
                        ))
                    }
                }
                needed.push(format!("{label}: the interrupted update is recorded"));
                let mut st = step(
                    &step_id("update-adopt", item.path),
                    &format!("{}: the new version an interrupted update put in place (SHA-256 {want_sha})", item.path),
                    Action::AdoptReplaced,
                    Some((item.asset_type, item.path)),
                    Some(expected),
                );
                st.rec.proof = Some(ledger::Proof::Inode {
                    dev: ev.0,
                    ino: ev.1,
                });
                out.push(st);
                units_changed |= matches!(content, Content::Unit(_) | Content::WebSocket);
                continue;
            }
            if temp_id == Some(ev) {
                let Observed::Present(ts) = temp_seen.clone() else {
                    return Err(format!("{temp} cannot be confirmed"));
                };
                let mut st = step(
                    &step_id("update-temp", item.path),
                    &format!(
                        "{temp}: the unfinished new version an interrupted update wrote (removed)"
                    ),
                    Action::RemoveUpdateTemp,
                    Some((item.asset_type, temp.as_str())),
                    Some(ts),
                );
                st.rec.proof = Some(ledger::Proof::Inode {
                    dev: ev.0,
                    ino: ev.1,
                });
                out.push(st);
            }
        } else {
            match temp_seen {
                Observed::Absent => {}
                Observed::Unknown => return Err(format!("{temp} cannot be confirmed")),
                Observed::Present(_) => {
                    return Err(format!(
                        "{temp} exists and the record does not prove Nagiwrap wrote it; Nagiwrap leaves it as it is (check it: an update interrupted before its evidence was recorded leaves a file there; remove it yourself, then run `nagiwrap apply` again)"
                    ))
                }
            }
        }
        if expected.sha256.as_deref() == Some(want_sha.as_str()) {
            continue;
        }
        // the owner, group and mode stay those this version installs
        let accts = accounts(host);
        let uid = match item.owner {
            Owner::Root => Some(0),
            Owner::Account(n) => accts.as_ref().and_then(|a| a.users.get(n)).map(|u| u.uid),
        };
        if expected.uid != uid
            || expected.gid != gid_of(&accts, item.group)
            || expected.mode != Some(item.mode)
            || !matches!(now, Observed::Present(_))
        {
            return Err(format!(
                "{} differs from what this version installs (owner or mode): an update that changes what Nagiwrap installs is not supported in place. Nothing was changed; the protection stays as it is (Apache stays masked). Keep the installed version; `uninstall` then `apply` would publish Apache in between and is not an update",
                item.path
            ));
        }
        let from = expected.sha256.clone().unwrap_or_default();
        needed.push(format!(
            "{label}: SHA-256 {} -> {}",
            from.get(..12).unwrap_or(&from),
            want_sha.get(..12).unwrap_or(&want_sha)
        ));
        out.push(step(
            &step_id("update", item.path),
            &format!(
                "{}: this version's file (SHA-256 {want_sha}; before {from})",
                item.path
            ),
            Action::ReplaceFile(
                item.path, content, item.owner, item.group, item.mode, variant,
            ),
            Some((item.asset_type, item.path)),
            Some(expected),
        ));
        units_changed |= matches!(content, Content::Unit(_) | Content::WebSocket);
    }
    Ok((out, units_changed))
}

/// Every file, directory and account Nagiwrap manages is as recorded (the
/// very objects it created), checked before anything changes (Phase 4-2-R2;
/// shared by the restorations and, Phase 4-3-R1, the refresh). `removing`:
/// one already gone is accepted (an uninstall).
fn assets_as_recorded(host: &dyn Host, l: &Ledger, removing: bool) -> Result<(), String> {
    // Phase 4-2-R2: every file and directory Nagiwrap manages is as
    // recorded before anything changes — the same check the removal makes
    // (an uninstall also accepts one already gone; a rollback keeps the
    // assets, so it needs them all). A restoration may start under drift (`start_decision`),
    // so a changed asset stops it here, before any change; a stopped or
    // unmasked unit, a removed link are what a restoration repairs anyway.
    let mut items: Vec<(AssetType, String)> = deploy::path_items_for(l.mode)
        .iter()
        .map(|p| (p.asset_type, p.path.to_string()))
        .collect();
    for d in deploy::WANTS_DIRS {
        items.push((AssetType::Directory, d.to_string()));
    }
    for (ty, path) in items {
        let Some(m) = managed(Some(l), ty, &path) else {
            continue;
        };
        let (got, id) = observe_id(host, &path);
        match got {
            Observed::Unknown => return Err(format!("{path} cannot be confirmed")),
            Observed::Absent if removing => {}
            // Phase 4-2-R3: and the very object Nagiwrap created (its
            // recorded device/inode): a same-named object with the same
            // attributes is somebody else's
            Observed::Present(s) if m.expected.as_ref() == Some(&s) && same_object(m, id) => {}
            // Phase 4-3-R2 (P43R1-B01): the new version an interrupted
            // update of Nagiwrap renamed in place (the very object its
            // evidence proves; the refresh resuming it adopts it)
            Observed::Present(_)
                if !removing && id.is_some() && ledger::update_evidence(l, &path) == id => {}
            Observed::Absent | Observed::Present(_) => {
                return Err(format!(
                    "{path} is not as Nagiwrap recorded it (changed by somebody else); nothing was changed. Check it, then run the operation again"
                ))
            }
        }
    }
    // the same for the accounts Nagiwrap made: one that changed (another
    // uid or gid, or its creation mark gone) is somebody else's now
    let accts = accounts(host);
    for a in l
        .managed
        .iter()
        .filter(|a| a.asset_type.is_account() && a.state == AssetState::Managed)
    {
        let ok = match account_observed(&accts, a.asset_type, &a.target) {
            AccountObserved::Unknown => {
                return Err(format!(
                    "{} {} cannot be confirmed",
                    a.asset_type.as_str(),
                    a.target
                ))
            }
            AccountObserved::Absent => removing,
            AccountObserved::Present { uid, gid, tag } => {
                gid == a.gid
                    && (a.asset_type == AssetType::Group
                        || (uid == a.uid && token_of(a.proof).is_none_or(|t| tag == Some(t))))
            }
        };
        if !ok {
            return Err(format!(
                "{} {} is not as Nagiwrap recorded it (changed by somebody else); nothing was changed. Check it, then run the operation again",
                a.asset_type.as_str(),
                a.target
            ));
        }
    }
    Ok(())
}

fn plan_restore(
    host: &dyn Host,
    sys: &dyn Sys,
    l: &Ledger,
    us: &[UnitSnap],
    removing: bool,
    steps: &mut Vec<PlannedStep>,
) -> Result<(), String> {
    if l.mode == Mode::Coexist {
        return plan_restore_coexist(host, sys, l, us, removing, steps);
    }
    assets_as_recorded(host, l, removing)?;
    // only the Apache units that were active before the introduction
    let was_active: Vec<&'static str> = deploy::MASKED_UNITS
        .iter()
        .copied()
        .filter(|n| {
            l.baseline
                .units_before
                .iter()
                .any(|u| u.id == *n && u.active_state == "active")
        })
        .collect();
    // P42-B03: an Apache that will be started must accept its own
    // configuration; checked before Nagiwrap is stopped, so a broken
    // configuration never takes the running web away
    if !was_active.is_empty() {
        config_test(sys).map_err(|e| {
            format!("{e}; Nagiwrap is left running (fix the Apache configuration, then run the operation again)")
        })?;
    }
    // P42-B01: only units whose unit file is proven Nagiwrap's (managed
    // in the ledger; for the view instances, the template) are stopped.
    // A unit a third party placed at a planned name after a crash is
    // never stopped (nor removed): it is not Nagiwrap's.
    let ours = |n: &str| {
        let path = format!("{}/{}", deploy::UNIT_DIR, n.replace("@*", "@"));
        l.managed
            .iter()
            .any(|a| a.target == path && a.state == AssetState::Managed)
    };
    let loaded: Vec<&'static str> = deploy::STOP_ORDER
        .iter()
        .copied()
        .filter(|n| {
            ours(n) && (n.contains('*') || unit(us, n).is_some_and(|u| u.load_state != "not-found"))
        })
        .collect();
    steps.push(step(
        "stop-nagiwrap",
        "stop the Nagiwrap units",
        Action::StopNagiwrap(loaded),
        None,
        None,
    ));
    steps.push(step(
        "ports-released",
        "Nagiwrap released ports 443/80",
        Action::PortsReleased,
        None,
        None,
    ));
    // Phase 4-2-EL7: the view root's mount units (only those whose unit
    // file is proven Nagiwrap's), deepest first, then nothing may remain
    // mounted below the view root: a mount that cannot be released stops
    // the operation (never a forced or lazy unmount)
    let el7_mounts: Vec<&'static str> = deploy::el7_mount_stop_order()
        .into_iter()
        .filter(|n| ours(n))
        .collect();
    if !el7_mounts.is_empty() || managed(Some(l), AssetType::Directory, deploy::EL7_ROOT).is_some()
    {
        // R1 (P42-EL7-B02): before any change, whatever is mounted below
        // the view root must be Nagiwrap's own mount units' (checked again
        // right before each stop)
        if !el7_mounts.is_empty() {
            sys.el7_own_mounts().map_err(|e| {
                format!(
                    "{e}: remove that mount (it is not Nagiwrap's), then run the operation again"
                )
            })?;
        }
        if !el7_mounts.is_empty() {
            steps.push(step(
                "stop-view-root",
                "stop the mount units of the EL7 view root",
                Action::StopViewRoot(el7_mounts),
                None,
                None,
            ));
        }
        steps.push(step(
            "view-root-unmounted",
            "nothing is mounted below the EL7 view root",
            Action::ViewRootUnmounted,
            None,
            None,
        ));
    }
    // Phase 4-2-EL7 (Owner decision): the mode of /etc/nagios goes back to
    // what it was before the introduction, only when it is still the one
    // apply set (owner and group unchanged); otherwise it is left as it is
    // and the administrator is told
    let d = deploy::NAGIOS_CONF_DIR;
    if let Some(base) = l.baseline.assets.iter().find(|a| a.path == d && a.exists) {
        let (bu, bg, bm) = (base.uid, base.gid, base.mode.unwrap_or(0));
        let set = crate::el7::hardened_mode(bm);
        match observe(host, d) {
            Observed::Present(s)
                if s.kind.as_deref() == Some("directory") && s.uid == bu && s.gid == bg && s.mode == Some(bm) => {}
            // R1 (NB02): and only the very directory apply changed (its
            // device and inode in the view root's record); one put in its
            // place with the same owner and mode is left as it is
            Observed::Present(s)
                if set != bm
                    && s.kind.as_deref() == Some("directory")
                    && s.uid == bu
                    && s.gid == bg
                    && s.mode == Some(set)
                    && sys.conf_restorable(d, bu.unwrap_or(0), bg.unwrap_or(0), set, bm) =>
            {
                steps.push(step(
                    "conf-mode-restore",
                    &format!("{d}: its mode before the introduction ({set:04o} -> {bm:04o})"),
                    Action::ConfMode {
                        uid: bu.unwrap_or(0),
                        gid: bg.unwrap_or(0),
                        from: set,
                        to: bm,
                        restore: true,
                    },
                    None,
                    None,
                ));
            }
            Observed::Unknown => return Err(format!("{d} cannot be confirmed")),
            _ => steps.push(step(
                "conf-mode-kept",
                &format!(
                    "{d}: changed by somebody else since the introduction; its mode is left as it is (before the introduction: {bm:04o})"
                ),
                Action::Note,
                None,
                None,
            )),
        }
    } else if let Some(st) = mode_restore_step(host, l, d, false)? {
        steps.push(st);
    }
    // Phase 4-3-R2 (P43R1-B02): EL8 to EL10 — the RPM CGI directory and
    // CGIs whose group write Nagiwrap removed, on the same terms
    for p in crate::el7::rpm_cgi_paths() {
        let file = p != crate::el7::CGI_SRC_DIR;
        if let Some(st) = mode_restore_step(host, l, &p, file)? {
            steps.push(st);
        }
    }
    // Phase 4-6 (AT-R1-NB01): cgi.cfg, on every OS, on the same terms
    if let Some(st) = mode_restore_step(host, l, crate::el7::CGI_CFG, true)? {
        steps.push(st);
    }
    // P42-R1-B01: a link is removed only when the record proves Nagiwrap
    // made that very link (its device, inode and change time); the link
    // target is never evidence. Anything else at a link name — a third
    // party's link (an administrator's Apache mask included), a link that
    // replaced Nagiwrap's, a file or directory, or a link an interrupted
    // apply may have made before its evidence was persisted — refuses the
    // whole restoration before anything changes: nothing is stopped,
    // unmasked or started around it.
    for link in deploy::links_for(l.mode) {
        let (got, id) = observe_link(host, &link.path);
        match got {
            Observed::Absent => {}
            Observed::Unknown => return Err(format!("{} cannot be confirmed", link.path)),
            Observed::Present(s) => {
                let proof = match ledger::link_evidence(l, &link.path) {
                    ledger::LinkEvidence::Proven(p @ ledger::Proof::Link { dev, ino, ctime_ns })
                        if s.kind.as_deref() == Some("symlink")
                            && s.uid == Some(0)
                            && s.link_target.as_deref() == Some(link.target.as_str())
                            && id == Some((dev, ino, ctime_ns)) =>
                    {
                        p
                    }
                    ledger::LinkEvidence::Proven(_) => {
                        return Err(format!(
                            "{} is no longer the link Nagiwrap made (it was replaced); left in place. Nothing was changed; check who made it before running the operation again",
                            link.path
                        ))
                    }
                    ledger::LinkEvidence::Unconfirmed if deploy::is_mask(&link) => {
                        return Err(mask_recovery_restore(&link.path))
                    }
                    ledger::LinkEvidence::Unconfirmed => {
                        return Err(format!(
                            "{}: may have been created by an interrupted operation, but Nagiwrap cannot confirm it is its own; left in place. Nothing was changed; check it (remove it yourself only if it is not in use), then run the operation again",
                            link.path
                        ))
                    }
                    // Phase 4-3-R1 (P43-A02): a mask the record has no
                    // step for (a record from before the template's mask
                    // existed) was never Nagiwrap's: left as it is
                    ledger::LinkEvidence::None
                        if deploy::is_mask(&link) && !ledger::has_link_step(l, &link.path) =>
                    {
                        steps.push(step(
                            &step_id("mask-kept", &link.path),
                            &format!(
                                "{}: not made by Nagiwrap (the record has no step for it); left as it is",
                                link.path
                            ),
                            Action::Note,
                            None,
                            None,
                        ));
                        continue;
                    }
                    ledger::LinkEvidence::None => {
                        return Err(format!(
                            "{} is not the link Nagiwrap made (it belongs to the administrator or another program); left in place. Nothing was changed; decide what to do with it, then run the operation again",
                            link.path
                        ))
                    }
                };
                let mut st = step(
                    &step_id("unlink", &link.path),
                    &format!("remove {}", link.path),
                    Action::Unlink(link.clone()),
                    Some((AssetType::Link, &link.path)),
                    Some(s),
                );
                st.rec.proof = Some(proof);
                steps.push(st);
            }
        }
    }
    steps.push(step(
        "daemon-reload-r",
        "systemctl daemon-reload",
        Action::DaemonReload,
        None,
        None,
    ));
    if !was_active.is_empty() {
        steps.push(step(
            "config-test",
            "httpd -t",
            Action::ConfigTest,
            None,
            None,
        ));
    }
    steps.push(step(
        "start-apache",
        "start the Apache units active before",
        Action::StartApache(was_active),
        None,
        None,
    ));
    steps.push(step(
        "auth-restored",
        "the authentication boundary answers as before",
        Action::AuthRestored,
        None,
        None,
    ));
    Ok(())
}

/// Phase 1 coexistence restoration: stop Nagiwrap, restore only the stock
/// Apache Nagios configuration from Nagiwrap's backup, gracefully reload
/// the running Apache and verify the old route answers as before. Apache
/// is never stopped, restarted, masked or unmasked.
fn plan_restore_coexist(
    host: &dyn Host,
    sys: &dyn Sys,
    l: &Ledger,
    us: &[UnitSnap],
    removing: bool,
    steps: &mut Vec<PlannedStep>,
) -> Result<(), String> {
    assets_as_recorded(host, l, removing)?;
    let rec = l
        .coexist
        .as_ref()
        .ok_or("the coexistence record is missing")?;
    apachecfg::reload_ready(host).map_err(|e| {
        format!(
            "{e}; coexistence rollback/uninstall leaves the running Apache untouched and changes nothing"
        )
    })?;
    let target = observe_id(host, deploy::NAGIOS_APACHE_CONF);
    let need_restore = match &target.0 {
        Observed::Present(s)
            if snap_matches(&rec.placeholder, &Observed::Present(s.clone())) == Some(true) =>
        {
            true
        }
        Observed::Present(s)
            if snap_matches(&rec.original, &Observed::Present(s.clone())) == Some(true) =>
        {
            false
        }
        Observed::Unknown => return Err("the Apache Nagios configuration cannot be confirmed".into()),
        _ => {
            return Err(
                "the Apache Nagios configuration is neither Nagiwrap's placeholder nor the recorded original; changed by somebody else, nothing was changed"
                    .into(),
            )
        }
    };
    let (backup_bytes, restore_mode) = if need_restore {
        let stock = apachecfg::signed_nagios_file(host).map_err(|e| {
            format!(
                "the installed nagios package cannot be verified ({e}); refusing to restore the old Apache Nagios configuration"
            )
        })?;
        let stock_mode = stock.mode & 0o7777;
        let orig_sha = rec.original.sha256.clone().unwrap_or_default();
        let orig_mode = rec.original.mode.unwrap_or(0) & 0o7777;
        if orig_sha == stock.digest && orig_mode == stock_mode {
            let bytes = read_backup_original(host, rec)?;
            (Some(bytes), rec.original.mode.unwrap_or(0o644) & 0o7777)
        } else {
            // A package update changed the stock nagios.conf after the
            // introduction: never put the old configuration back. Only a
            // verifiable `.rpmnew` holding the current signed stock digest
            // is accepted; otherwise refuse.
            let rpmnew = format!("{}.rpmnew", deploy::NAGIOS_APACHE_CONF);
            let (entry, text) = match (
                host.observe_entry(&rpmnew, 1024 * 1024),
                host.read_text_diag(&rpmnew, 1024 * 1024),
            ) {
                (Ok(Some(e)), Ok((t, crate::host::PathTrust::Verified))) => (e, t),
                _ => {
                    return Err(
                        "the installed nagios package's stock Apache Nagios configuration differs from the recorded original and no readable .rpmnew was found; refusing to restore an old configuration"
                            .into(),
                    )
                }
            };
            if entry.meta.kind != Kind::File
                || entry.meta.uid != 0
                || entry.meta.gid != 0
                || entry.meta.mode & 0o022 != 0
                || entry.nlink != 1
                || host.access_acl(&rpmnew) != Ok(false)
                || sha_hex(text.as_bytes()) != stock.digest
            {
                return Err(
                    "the .rpmnew of the Apache Nagios configuration is not the current signed stock configuration; refusing to restore it"
                        .into(),
                );
            }
            (Some(text.into_bytes()), stock_mode)
        }
    } else {
        (None, rec.original.mode.unwrap_or(0o644) & 0o7777)
    };
    let ours = |n: &str| {
        let path = format!("{}/{}", deploy::UNIT_DIR, n.replace("@*", "@"));
        l.managed
            .iter()
            .any(|a| a.target == path && a.state == AssetState::Managed)
    };
    let loaded: Vec<&'static str> = deploy::STOP_ORDER
        .iter()
        .copied()
        .filter(|n| {
            ours(n) && (n.contains('*') || unit(us, n).is_some_and(|u| u.load_state != "not-found"))
        })
        .collect();
    steps.push(step(
        "stop-nagiwrap",
        "stop the Nagiwrap units",
        Action::StopNagiwrap(loaded),
        None,
        None,
    ));
    steps.push(step(
        "ports-released",
        "Nagiwrap released its configured ports",
        Action::PortsReleased,
        None,
        None,
    ));
    // A proven temporary file left by an interrupted replacement or
    // restoration is removed only when its inode is the ledger's evidence
    // and its bytes are one of the known states.
    let temp_path = format!(
        "{}{}",
        deploy::NAGIOS_APACHE_CONF,
        ledger::UPDATE_TEMP_SUFFIX
    );
    let (tgot, tid) = observe_id(host, &temp_path);
    if let (Observed::Present(_), Some(id)) = (&tgot, tid) {
        let proven = l.steps.iter().any(|s| {
            (s.id.starts_with("apache-conf-") || s.id == "apache-config-test")
                && matches!(s.proof, Some(ledger::Proof::Inode { dev, ino }) if (dev, ino) == id)
        });
        if !proven {
            return Err(format!(
                "{temp_path} exists and is not proven to be Nagiwrap's temporary file; left in place, nothing was changed"
            ));
        }
        steps.push(step(
            "apache-conf-temp-cleanup",
            "remove the proven temporary Apache configuration file",
            Action::RemoveNagiosTemp {
                path: "/etc/httpd/conf.d/nagios.conf.nagiwrap-new",
                proof: id,
                original_sha: rec.original.sha256.clone().unwrap_or_default(),
            },
            None,
            None,
        ));
    } else if matches!(tgot, Observed::Unknown) {
        return Err(format!("{temp_path} cannot be confirmed"));
    } else if matches!(tgot, Observed::Present(_)) {
        return Err(format!(
            "{temp_path} exists and its identity cannot be confirmed; left in place, nothing was changed"
        ));
    }
    let el7_mounts: Vec<&'static str> = deploy::el7_mount_stop_order()
        .into_iter()
        .filter(|n| ours(n))
        .collect();
    if !el7_mounts.is_empty() || managed(Some(l), AssetType::Directory, deploy::EL7_ROOT).is_some()
    {
        if !el7_mounts.is_empty() {
            sys.el7_own_mounts().map_err(|e| {
                format!(
                    "{e}: remove that mount (it is not Nagiwrap's), then run the operation again"
                )
            })?;
            steps.push(step(
                "stop-view-root",
                "stop the mount units of the EL7 view root",
                Action::StopViewRoot(el7_mounts),
                None,
                None,
            ));
        }
        steps.push(step(
            "view-root-unmounted",
            "nothing is mounted below the EL7 view root",
            Action::ViewRootUnmounted,
            None,
            None,
        ));
    }
    let d = deploy::NAGIOS_CONF_DIR;
    if let Some(base) = l.baseline.assets.iter().find(|a| a.path == d && a.exists) {
        let (bu, bg, bm) = (base.uid, base.gid, base.mode.unwrap_or(0));
        let set = crate::el7::hardened_mode(bm);
        match observe(host, d) {
            Observed::Present(s)
                if s.kind.as_deref() == Some("directory") && s.uid == bu && s.gid == bg && s.mode == Some(bm) => {}
            Observed::Present(s)
                if set != bm
                    && s.kind.as_deref() == Some("directory")
                    && s.uid == bu
                    && s.gid == bg
                    && s.mode == Some(set)
                    && sys.conf_restorable(d, bu.unwrap_or(0), bg.unwrap_or(0), set, bm) =>
            {
                steps.push(step(
                    "conf-mode-restore",
                    &format!("{d}: its mode before the introduction ({set:04o} -> {bm:04o})"),
                    Action::ConfMode {
                        uid: bu.unwrap_or(0),
                        gid: bg.unwrap_or(0),
                        from: set,
                        to: bm,
                        restore: true,
                    },
                    None,
                    None,
                ));
            }
            Observed::Unknown => return Err(format!("{d} cannot be confirmed")),
            _ => steps.push(step(
                "conf-mode-kept",
                &format!(
                    "{d}: changed by somebody else since the introduction; its mode is left as it is (before the introduction: {bm:04o})"
                ),
                Action::Note,
                None,
                None,
            )),
        }
    } else if let Some(st) = mode_restore_step(host, l, d, false)? {
        steps.push(st);
    }
    for p in crate::el7::rpm_cgi_paths() {
        let file = p != crate::el7::CGI_SRC_DIR;
        if let Some(st) = mode_restore_step(host, l, &p, file)? {
            steps.push(st);
        }
    }
    if let Some(st) = mode_restore_step(host, l, crate::el7::CGI_CFG, true)? {
        steps.push(st);
    }
    for link in deploy::links_for(Mode::Coexist) {
        let (got, id) = observe_link(host, &link.path);
        match got {
            Observed::Absent => {}
            Observed::Unknown => return Err(format!("{} cannot be confirmed", link.path)),
            Observed::Present(s) => {
                let proof = match ledger::link_evidence(l, &link.path) {
                    ledger::LinkEvidence::Proven(p @ ledger::Proof::Link { dev, ino, ctime_ns })
                        if s.kind.as_deref() == Some("symlink")
                            && s.uid == Some(0)
                            && s.link_target.as_deref() == Some(link.target.as_str())
                            && id == Some((dev, ino, ctime_ns)) =>
                    {
                        p
                    }
                    ledger::LinkEvidence::Proven(_) => {
                        return Err(format!(
                            "{} is no longer the link Nagiwrap made (it was replaced); left in place. Nothing was changed",
                            link.path
                        ))
                    }
                    _ => {
                        return Err(format!(
                            "{} is not the link Nagiwrap made (or its evidence is unavailable); left in place. Nothing was changed",
                            link.path
                        ))
                    }
                };
                let mut st = step(
                    &step_id("unlink", &link.path),
                    &format!("remove {}", link.path),
                    Action::Unlink(link.clone()),
                    Some((AssetType::Link, &link.path)),
                    Some(s),
                );
                st.rec.proof = Some(proof);
                steps.push(st);
            }
        }
    }
    steps.push(step(
        "daemon-reload-r",
        "systemctl daemon-reload",
        Action::DaemonReload,
        None,
        None,
    ));
    if let Some(original) = backup_bytes {
        steps.push(step(
            "apache-conf-restore",
            "restore the stock Apache Nagios configuration from the recorded original or the verified newer .rpmnew",
            Action::RestoreNagiosConf {
                expected: rec.placeholder.clone(),
                original,
                mode: restore_mode,
            },
            None,
            Some(rec.placeholder.clone()),
        ));
    } else {
        steps.push(step(
            "apache-conf-already-restored",
            "the original stock Apache Nagios configuration is already in place",
            Action::Note,
            None,
            None,
        ));
    }
    steps.push(step(
        "apache-config-test",
        "httpd -t",
        Action::ConfigTest,
        None,
        None,
    ));
    steps.push(step(
        "apache-reload",
        "systemctl reload httpd (graceful, no stop)",
        Action::ReloadApache,
        None,
        None,
    ));
    steps.push(step(
        "auth-restored",
        "the authentication boundary answers as before",
        Action::AuthRestored,
        None,
        None,
    ));
    Ok(())
}

/// `httpd -t` passes.
fn config_test(sys: &dyn Sys) -> Result<(), String> {
    match sys.admin(&Admin::HttpdConfigTest) {
        Ok(o) if o.code == Some(0) => Ok(()),
        Ok(o) => Err(format!(
            "the Apache configuration does not pass `httpd -t` (exit {:?})",
            o.code
        )),
        Err(e) => Err(format!("`httpd -t` could not run: {e}")),
    }
}

/// Read Nagiwrap's recorded backup of the original stock `nagios.conf`
/// and confirm its identity and SHA-256 against the ledger record.
fn read_backup_original(host: &dyn Host, rec: &ledger::CoexistRecord) -> Result<Vec<u8>, String> {
    let (got, _) = observe_id(host, deploy::APACHE_CONF_BACKUP);
    match &got {
        Observed::Present(s)
            if snap_matches(&rec.backup, &Observed::Present(s.clone())) == Some(true) => {}
        Observed::Unknown => {
            return Err("the Apache Nagios configuration backup cannot be confirmed".into())
        }
        _ => return Err("the Apache Nagios configuration backup is not as recorded".into()),
    }
    let (text, trust) = host
        .read_text_diag(deploy::APACHE_CONF_BACKUP, 1024 * 1024)
        .map_err(|e| {
            format!(
                "the Apache Nagios configuration backup cannot be read: {}",
                e.code()
            )
        })?;
    if trust != crate::host::PathTrust::Verified
        || rec.original.sha256.as_deref() != Some(sha_hex(text.as_bytes()).as_str())
    {
        return Err("the Apache Nagios configuration backup is not the recorded original".into());
    }
    Ok(text.into_bytes())
}

/// Atomically replace `nagios.conf` with `bytes` (root:root, `mode`) after
/// confirming the current object is exactly `expected` and its identity,
/// creating the temporary file in the same directory, confirming the
/// SELinux type the directory's default gives it (when SELinux enforces),
/// and verifying the result. Never changes any other Apache file.
#[allow(clippy::too_many_arguments)]
fn swap_nagios_conf(
    host: &dyn Host,
    sys: &dyn Sys,
    txn: &mut ledger::Txn<'_>,
    step_id: &str,
    expected: &Snapshot,
    bytes: &[u8],
    mode: u32,
    now: i64,
) -> Result<(), String> {
    let (got, old_id) = observe_id(host, deploy::NAGIOS_APACHE_CONF);
    let old_id = match (got, old_id) {
        (Observed::Present(s), Some(id))
            if snap_matches(expected, &Observed::Present(s.clone())) == Some(true) =>
        {
            id
        }
        (Observed::Unknown, _) => {
            return Err("the Apache Nagios configuration cannot be confirmed".into())
        }
        _ => {
            return Err(
                "the Apache Nagios configuration is not the recorded state; left unchanged".into(),
            )
        }
    };
    if host.access_acl(deploy::NAGIOS_APACHE_CONF) != Ok(false) {
        return Err("the Apache Nagios configuration ACL cannot be confirmed".into());
    }
    let dir = deploy::NAGIOS_APACHE_CONF
        .rsplit_once('/')
        .map(|(d, _)| d)
        .ok_or("the Apache Nagios configuration directory is unknown")?;
    let dir_label = sys.selinux_context_type(dir)?;
    let temp = format!(
        "{}{}",
        deploy::NAGIOS_APACHE_CONF,
        ledger::UPDATE_TEMP_SUFFIX
    );
    match observe(host, &temp) {
        Observed::Absent => {}
        _ => {
            return Err(format!(
                "{temp} already exists or cannot be confirmed; left in place"
            ))
        }
    }
    let id = sys.new_file(&temp)?;
    txn.step_proof(step_id, id.0, id.1, now)
        .map_err(|e| e.detail().to_string())?;
    sys.finish_file(&temp, id, bytes, 0, 0, mode)?;
    match observe(host, &temp) {
        Observed::Present(s)
            if s.kind.as_deref() == Some("file")
                && s.uid == Some(0)
                && s.gid == Some(0)
                && s.mode == Some(mode)
                && s.sha256.as_deref() == Some(sha_hex(bytes).as_str()) => {}
        _ => return Err(format!("{temp}: the written file does not verify")),
    }
    if let Some(want) = dir_label {
        let got = sys.selinux_context_type(&temp)?.ok_or_else(|| {
            format!("{temp}: the SELinux label cannot be confirmed; not replacing Apache's configuration")
        })?;
        if got != want {
            return Err(format!(
                "{temp}: the SELinux type ({got}) does not follow the directory's default ({want}); not replacing Apache's configuration"
            ));
        }
    }
    sys.replace_file(&temp, id, deploy::NAGIOS_APACHE_CONF, old_id)?;
    match observe(host, deploy::NAGIOS_APACHE_CONF) {
        Observed::Present(s)
            if s.kind.as_deref() == Some("file")
                && s.uid == Some(0)
                && s.gid == Some(0)
                && s.mode == Some(mode)
                && s.sha256.as_deref() == Some(sha_hex(bytes).as_str()) =>
        {
            Ok(())
        }
        _ => Err("the replaced Apache Nagios configuration does not verify".into()),
    }
}

/// Phase 4-2-R3: the object observed is the one whose creation the ledger
/// recorded (its device/inode), when it recorded one.
fn same_object(m: &ledger::ManagedAsset, id: Option<(u64, u64)>) -> bool {
    match m.proof {
        Some(ledger::Proof::Inode { dev, ino }) => id == Some((dev, ino)),
        _ => true,
    }
}

/// The TLS store's entries (a lock file of the store is under it).
const TLS_PREFIX: &str = "/var/lib/nagiwrap/tls/";

/// Phase 4-2-R3 (P42-R2-B01): every entry of the view directory is a
/// registered lock file; every lock file present is registered; the TLS
/// store holds only what its record shows it made (and its lock files).
/// Read-only: refuses before any change.
fn plan_inner_assets(host: &dyn Host, sys: &dyn Sys, l: &Ledger) -> Result<(), String> {
    // registered: Nagiwrap's (managed), or recorded as possibly made by
    // an interrupted apply without its evidence (unconfirmed: kept and
    // reported by the unconfirmed steps, like every such object)
    let registered = |p: &str| {
        l.managed.iter().any(|a| {
            a.asset_type == AssetType::File
                && a.target == p
                && matches!(a.state, AssetState::Managed | AssetState::Unconfirmed)
        })
    };
    let guidance =
        "it is not shown to be Nagiwrap's, so it is left in place and nothing is removed; \
                    check it (and move it away if it is not needed), then run the operation again";
    for p in deploy::LOCK_FILES {
        match observe(host, p) {
            Observed::Absent => {}
            Observed::Unknown => return Err(format!("{p} cannot be confirmed")),
            Observed::Present(_) if registered(p) => {}
            Observed::Present(_) => {
                return Err(format!(
                    "{p} was not created by this Nagiwrap installation (not registered): {guidance}"
                ))
            }
        }
    }
    if managed(Some(l), AssetType::Directory, deploy::VIEW_DIR).is_some() {
        match host.list_dir(deploy::VIEW_DIR) {
            Ok(names) => {
                for n in names {
                    let p = format!("{}/{n}", deploy::VIEW_DIR);
                    if !(deploy::LOCK_FILES.contains(&p.as_str()) && registered(&p)) {
                        return Err(format!("{p}: {guidance}"));
                    }
                }
            }
            Err(Unavail::NotFound) => {}
            Err(_) => return Err(format!("{} cannot be listed", deploy::VIEW_DIR)),
        }
    }
    if managed(Some(l), AssetType::Directory, deploy::TLS_DIR).is_some() {
        sys.check_tls_store(deploy::TLS_DIR)
            .map_err(|e| format!("{e}: {guidance}"))?;
    }
    // Phase 4-2-EL7: the view root holds only its skeleton (and nothing is
    // mounted below it); the store only what its record shows
    if managed(Some(l), AssetType::Directory, deploy::EL7_ROOT).is_some() {
        sys.el7_root_check()
            .map_err(|e| format!("{e}: {guidance}"))?;
    }
    if managed(Some(l), AssetType::Directory, deploy::EL7_STORE).is_some() {
        sys.el7_store_check()
            .map_err(|e| format!("{e}: {guidance}"))?;
    }
    Ok(())
}

/// Phase 4-2-R3: the runtime directories are systemd's — the web's
/// `RuntimeDirectory=` is removed when the web stops, `/run/nagiwrap` by
/// the `ExecStopPost=` rmdir of the socket stopped last (Phase 4-2-R4;
/// Phase 4-3-R2: each socket has it, and they are stopped one after the
/// other; only when empty). Nagiwrap never removes either: one still present after
/// the units stopped holds or is something systemd did not remove.
fn runtime_gone(host: &dyn Host) -> Result<(), String> {
    for p in [deploy::RUN_DIR, deploy::RUN_WEB_DIR] {
        match observe(host, p) {
            Observed::Absent => {}
            Observed::Unknown => return Err(format!("{p} cannot be confirmed")),
            Observed::Present(_) => {
                return Err(format!(
                    "{p} is still present after the units stopped (systemd removes what it made; \
                     this one holds or is something else): left in place; check it (and move it \
                     away if it is not needed), then run the operation again"
                ))
            }
        }
    }
    Ok(())
}

/// Phase 4-3-R1 (P43-A03), generalized by Phase 4-3-R2 (P43R1-B02): EL8 to
/// EL10 — the mode of `path` (the configuration directory, the RPM CGI
/// directory, a CGI: `file`) goes back to what it was right before Nagiwrap
/// changed it, only on the very object the record proves (its device and
/// inode, checked again through the descriptor the change is made with) and
/// only while it still has the owner, group and mode Nagiwrap set. An RPM
/// update that set the mode again or replaced the file since then, or a
/// third party's change, is left as it is (never overwritten with the
/// recorded value). `None`: nothing recorded for it.
fn mode_restore_step(
    host: &dyn Host,
    l: &Ledger,
    path: &str,
    file: bool,
) -> Result<Option<PlannedStep>, String> {
    let Some((dev, ino, b)) = ledger::conf_record(l, path) else {
        return Ok(None);
    };
    let kind = if file { "file" } else { "directory" };
    let ty = if file {
        AssetType::File
    } else {
        AssetType::Directory
    };
    let (idr, idk) = if path == deploy::NAGIOS_CONF_DIR {
        (
            "conf-mode-restore".to_string(),
            "conf-mode-kept".to_string(),
        )
    } else if path == crate::el7::CGI_CFG {
        (
            "cgi-cfg-mode-restore".to_string(),
            "cgi-cfg-mode-kept".to_string(),
        )
    } else {
        (
            step_id("rpm-mode-restore", path),
            step_id("rpm-mode-kept", path),
        )
    };
    let bm = b.mode.unwrap_or(0);
    let set = crate::el7::hardened_mode(bm);
    let (got, id) = if path == deploy::NAGIOS_CONF_DIR {
        observe_id(host, path)
    } else {
        observe_rpm_id(host, path)
    };
    // Phase 4-4-A (P43R2-N02): a CGI goes back only while its content is
    // still the one recorded before Nagiwrap's change (the same object can
    // be rewritten in place); the content is compared again through the
    // descriptor the restoration is made with. No recorded content, content
    // that differs, or an access ACL added since: its mode is left as it is.
    if file {
        let kept = |why: &str| -> Result<Option<PlannedStep>, String> {
            Ok(Some(step(
                &idk,
                &format!(
                    "{path}: {why}; its mode is left as it is (before Nagiwrap's change: {bm:04o})"
                ),
                Action::Note,
                None,
                None,
            )))
        };
        if let Observed::Present(s) = &got {
            if set != bm && s.mode == Some(set) && id == Some((dev, ino)) {
                match &b.sha256 {
                    None => return kept("the record holds no content of it (the content cannot be confirmed)"),
                    Some(want) if s.sha256.as_ref() != Some(want) => {
                        return kept("its content changed since Nagiwrap changed its mode (the same file rewritten)")
                    }
                    Some(_) => {}
                }
                match host.access_acl(path) {
                    Ok(false) => {}
                    Ok(true) => {
                        return kept(
                            "an access ACL was added to it since Nagiwrap changed its mode",
                        )
                    }
                    Err(_) => return Err(format!("the ACL of {path} cannot be confirmed")),
                }
            }
        }
    }
    Ok(match got {
        Observed::Present(s)
            if s.kind.as_deref() == Some(kind)
                && s.uid == b.uid
                && s.gid == b.gid
                && s.mode == Some(bm) =>
        {
            None
        }
        Observed::Present(s)
            if set != bm
                && s.kind.as_deref() == Some(kind)
                && s.uid == b.uid
                && s.gid == b.gid
                && s.mode == Some(set)
                && id == Some((dev, ino)) =>
        {
            let mut st = step(
                &idr,
                &format!("{path}: its mode before Nagiwrap changed it ({set:04o} -> {bm:04o})"),
                Action::ConfModeLedger {
                    path: path.to_string(),
                    file,
                    digest: if file { b.sha256.clone() } else { None },
                    uid: b.uid.unwrap_or(0),
                    gid: b.gid.unwrap_or(0),
                    from: set,
                    to: bm,
                    restore: true,
                },
                Some((ty, path)),
                Some(b.clone()),
            );
            st.rec.proof = Some(ledger::Proof::Inode { dev, ino });
            Some(st)
        }
        Observed::Unknown => return Err(format!("{path} cannot be confirmed")),
        _ => Some(step(
            &idk,
            &format!(
                "{path}: changed by somebody else (or by an RPM update) since Nagiwrap changed its mode; left as it is (before Nagiwrap's change: {bm:04o})"
            ),
            Action::Note,
            None,
            None,
        )),
    })
}

/// Phase 4-4-A (P43R2-N03): an Apache mask an interrupted operation may
/// have made before its evidence was recorded. Nagiwrap neither takes it
/// over nor removes it; the administrator's repair keeps Apache masked all
/// along: a runtime mask (`systemctl mask --runtime`, a link in
/// /run/systemd/system, which systemd's standard command makes and removes)
/// holds while the unconfirmed link is replaced by one Nagiwrap records.
pub fn mask_recovery(path: &str, again: &str) -> String {
    let unit = path.rsplit('/').next().unwrap_or(path);
    format!(
        "{path}: may have been made by an interrupted operation, but Nagiwrap cannot confirm it is its own; left in place (Apache stays masked by it). Nothing was changed. \
         To repair it without unmasking Apache, as root, while no package update runs and without restarting the OS until the end (a runtime mask does not survive a restart): \
         1. `systemctl mask --runtime {unit}`, and check that /run/systemd/system/{unit} is a link to /dev/null; \
         2. check that {path} is a link to /dev/null and remove only it; \
         3. `systemctl daemon-reload`, and check that `systemctl is-enabled {unit}` prints masked-runtime (anything else: `systemctl mask {unit}` at once, and stop here); \
         4. run {again} again, and check that `systemctl is-enabled {unit}` prints masked and nagiwrap status shows Apache blocked; \
         5. `systemctl unmask --runtime {unit}`, and check that `systemctl is-enabled {unit}` still prints masked. \
         If a step fails, or you cannot be sure, stop and leave the links as they are (Apache stays masked)"
    )
}

/// Phase 4-4-B (P44A-N03, the real-OS check): the same unconfirmed mask
/// met by rollback or uninstall. Those operations restore the publication
/// path from before the introduction: they unmask Apache and start it at
/// their end, so a runtime mask would only make them fail (CentOS 7: the
/// repair of [`mask_recovery`] followed by rollback ended in failed at
/// "start httpd"). The repair removes the link and runs the same operation.
pub fn mask_recovery_restore(path: &str) -> String {
    format!(
        "{path}: may have been made by an interrupted operation, but Nagiwrap cannot confirm it is its own; left in place (Apache stays masked by it). Nothing was changed. \
         rollback and uninstall restore the publication path from before the introduction (they unmask Apache and start it at their end), so this repair does not keep Apache masked; as root, while no package update runs: \
         1. check that {path} is a link to /dev/null and remove only it; \
         2. `systemctl daemon-reload`; \
         3. run the same operation again (nagiwrap rollback or nagiwrap uninstall). \
         To keep Apache unpublished instead, do not run rollback or uninstall and leave the link as it is. If you cannot be sure, stop and leave the link as it is"
    )
}

/// The removal steps of uninstall, in reverse creation order.
fn plan_remove(
    host: &dyn Host,
    sys: &dyn Sys,
    l: &Ledger,
    steps: &mut Vec<PlannedStep>,
) -> Result<(), String> {
    // Phase 4-2-R3 (P42-R2-B01): before any change, everything inside the
    // directories Nagiwrap removes must be shown to be Nagiwrap's — the
    // registered lock files (by their ledger record) and what the TLS
    // store's own record shows it made. Anything else is left in place
    // and the uninstall does not start.
    plan_inner_assets(host, sys, l)?;
    let mut tls_cleared = false;
    let mut items: Vec<(AssetType, String)> = Vec::new();
    for p in deploy::path_items_for(l.mode).iter().rev() {
        items.push((p.asset_type, p.path.to_string()));
    }
    for d in deploy::WANTS_DIRS {
        items.push((AssetType::Directory, d.to_string()));
    }
    for (ty, path) in items {
        let Some(m) = managed(Some(l), ty, &path) else {
            continue;
        };
        let (got, id) = observe_id(host, &path);
        let snap = match got {
            Observed::Unknown => return Err(format!("{path} cannot be confirmed")),
            Observed::Absent => Snapshot::absent(&path),
            Observed::Present(s) => {
                if m.expected.as_ref() != Some(&s) || !same_object(m, id) {
                    return Err(format!("{path} is not as recorded; nothing is removed"));
                }
                s
            }
        };
        // the store's own content first, before its lock files and the
        // store directory
        if !tls_cleared && (path == deploy::TLS_DIR || path.starts_with(TLS_PREFIX)) {
            tls_cleared = true;
            steps.push(step(
                "clear-tls",
                "remove what the TLS store made",
                Action::ClearTls,
                None,
                None,
            ));
        }
        // Phase 4-2-EL7: the content of the view root and of the store,
        // proven Nagiwrap's (plan_inner_assets), before their directories
        if path == deploy::EL7_ROOT && ty == AssetType::Directory {
            steps.push(step(
                "clear-el7-root",
                "remove the skeleton of the EL7 view root",
                Action::ClearEl7Root,
                None,
                None,
            ));
        }
        if path == deploy::EL7_STORE && ty == AssetType::Directory {
            steps.push(step(
                "clear-el7-store",
                "remove what the store's record shows (the verified copies)",
                Action::ClearEl7Store,
                None,
                None,
            ));
        }
        steps.push(step(
            &step_id("remove", &path),
            &format!("remove {path}"),
            Action::Remove,
            Some((ty, &path)),
            Some(snap),
        ));
        if path.ends_with("nagiwrap-tls-stage.service") {
            // after the last unit file: systemd forgets the units
            steps.push(step(
                "daemon-reload-u",
                "systemctl daemon-reload",
                Action::DaemonReload,
                None,
                None,
            ));
        }
    }
    steps.push(step(
        "runtime",
        "confirm systemd removed the runtime directories",
        Action::RuntimeGone,
        None,
        None,
    ));
    // P42-B01: what an interrupted apply may have created but cannot be
    // shown to be Nagiwrap's is never removed; it is released once gone
    for a in l
        .managed
        .iter()
        .filter(|a| a.state == AssetState::Unconfirmed)
    {
        let (id, before) = if a.asset_type.is_account() {
            (
                format!("unconfirmed-{}-{}", a.asset_type.as_str(), a.target),
                None,
            )
        } else {
            let snap = match observe(host, &a.target) {
                Observed::Unknown => return Err(format!("{} cannot be confirmed", a.target)),
                Observed::Absent => Snapshot::absent(&a.target),
                Observed::Present(s) => s,
            };
            (step_id("unconfirmed", &a.target), Some(snap))
        };
        steps.push(step(
            &id,
            &format!("unconfirmed {} {}", a.asset_type.as_str(), a.target),
            Action::Unconfirmed,
            Some((a.asset_type, &a.target)),
            before,
        ));
    }
    for (name, _) in deploy::ACCOUNTS {
        if managed(Some(l), AssetType::User, name).is_some() {
            steps.push(step(
                &format!("userdel-{name}"),
                &format!("remove user {name}"),
                Action::UserDel(name),
                Some((AssetType::User, name)),
                None,
            ));
        }
    }
    for (name, _) in deploy::ACCOUNTS {
        if managed(Some(l), AssetType::Group, name).is_some() {
            steps.push(step(
                &format!("groupdel-{name}"),
                &format!("remove group {name}"),
                Action::GroupDel(name),
                Some((AssetType::Group, name)),
                None,
            ));
        }
    }
    Ok(())
}

fn cmd_ok(r: Result<crate::host::CmdOut, String>, what: &str) -> Result<(), String> {
    match r {
        Ok(o) if o.code == Some(0) => Ok(()),
        Ok(o) => Err(format!("{what}: exit {:?}", o.code)),
        Err(e) => Err(format!("{what}: {e}")),
    }
}

/// Run one formal operation. `inputs` only for apply.
pub fn run(env: &Env<'_>, op: Op, inputs: Option<&ApplyInputs>) -> Report {
    let mut report = Report {
        op,
        outcome: Outcome::Refused(Vec::new()),
        done: Vec::new(),
        notices: inputs.map(|i| i.notices.clone()).unwrap_or_default(),
        created_ledger_dir: false,
    };
    if op == Op::Apply && inputs.is_none() {
        report.outcome = Outcome::Refused(vec![msg(
            "apply の入力がありません",
            "apply needs its inputs",
        )]);
        return report;
    }
    let binary = if op == Op::Apply {
        match env.sys.self_binary() {
            Ok(b) => Some(b),
            Err(e) => {
                report.outcome = Outcome::Refused(vec![msg(
                    format!("実行中のバイナリを読めません: {e}"),
                    format!("the running binary cannot be read: {e}"),
                )]);
                return report;
            }
        }
    } else {
        None
    };
    let live = Live {
        host: env.host,
        sys: Some(env.sys),
    };
    let mut actions: Vec<Action> = Vec::new();
    // the preconditions are judged once the start table said `begin` (an
    // applied host is a confirmed no-op even though its ports are now
    // Nagiwrap's). P42-B02: this is the final diagnosis, made again under
    // the exclusive lock; the one before the lock only decided whether to
    // take it.
    let mut precondition_refusals: Option<Vec<(String, String)>> = None;
    let mut final_inputs: Option<ApplyInputs> = None;
    let mut plan = |old: Option<&Ledger>| -> Result<Planned, String> {
        let (steps, seed, us, mode, coexist) = match op {
            // Phase 4-3-R1 (P43-A01): an apply in the applied state, or the
            // one that resumes a refresh, is a refresh: its own plan (the
            // introduction's preconditions are those of a host Nagiwrap
            // has not taken over yet; a refresh checks what it changes)
            Op::Apply
                if old.is_some_and(|o| {
                    o.op == Op::Apply
                        && (o.phase == Phase::Applied
                            || (ledger::is_refresh(o)
                                && matches!(
                                    o.phase,
                                    Phase::Failed | Phase::Applying | Phase::Preparing
                                )))
                }) =>
            {
                let o = old.ok_or("nothing is recorded")?;
                plan_refresh(env.host, env.sys, o, binary.as_deref().unwrap_or(&[]))?
            }
            Op::Apply => {
                let i = match env.diagnose {
                    Some(d) => d(true),
                    None => inputs.cloned().ok_or("apply needs its inputs")?,
                };
                if !i.refusals.is_empty() {
                    precondition_refusals = Some(i.refusals.clone());
                    return Err("the preconditions are not met".into());
                }
                let p = plan_apply(env.host, env.sys, &i, binary.as_deref().unwrap_or(&[]), old)?;
                final_inputs = Some(i);
                p
            }
            Op::Rollback | Op::Uninstall => {
                let l = old.ok_or("nothing is recorded")?;
                let us = units(env.host).ok_or("the systemd unit states cannot be confirmed")?;
                // Nagiwrap's own units are stopped first by these
                // operations, so one of them restarting (for example after
                // a failed start) does not block the restoration; an
                // Apache unit in a transition does.
                if let Some(u) = us
                    .iter()
                    .find(|u| transient(u) && deploy::MASKED_UNITS.contains(&u.id.as_str()))
                {
                    return Err(format!("{} is in a transition; try again later", u.id));
                }
                let mut steps = Vec::new();
                // the restore part is needed unless a completed rollback
                // already did it
                if !(l.phase == Phase::RolledBack && l.op == Op::Rollback) {
                    plan_restore(env.host, env.sys, l, &us, op == Op::Uninstall, &mut steps)?;
                }
                if op == Op::Uninstall {
                    plan_remove(env.host, env.sys, l, &mut steps)?;
                }
                if steps.is_empty() {
                    steps.push(step(
                        "confirm",
                        "confirm the state",
                        Action::Reuse,
                        None,
                        None,
                    ));
                }
                (steps, None, us, None, None)
            }
        };
        actions = steps.iter().map(|s| s.action.clone()).collect();
        Ok(Planned {
            steps: steps.into_iter().map(|s| s.rec).collect(),
            units_before: us,
            seed,
            mode,
            coexist,
        })
    };
    let start = env.store.begin_planned(op, &live, (env.now)(), &mut plan);
    let mut txn = match start {
        Ok(ledger::Start::NoOp(s)) => {
            report.outcome = Outcome::NoOp(s);
            return report;
        }
        Ok(ledger::Start::Txn(t)) => *t,
        Err(e) => {
            let mut why = match precondition_refusals.take() {
                Some(r) => r,
                None => vec![msg(
                    format!("開始できません: {}", e.detail()),
                    format!("cannot start: {}", e.detail()),
                )],
            };
            // P42-R1-B02: when the dedicated accounts cannot be confirmed
            // because NSS absence is not trusted, say why (the state is
            // then unknown and the plan never ran)
            if accounts(env.host).is_none() {
                if let Some(r) = nss_absence(env.host).reason() {
                    why.push(msg(
                        format!("専用アカウントを確認できません（NSS: {r}）。Nagiwrap は SSSD の停止や nsswitch.conf の変更を行いません。何も変更していません。"),
                        format!("the dedicated accounts cannot be confirmed (NSS: {r}); Nagiwrap does not stop SSSD or change nsswitch.conf; nothing was changed"),
                    ));
                }
            }
            report.outcome = Outcome::Refused(why);
            return report;
        }
    };
    if let Err(e) = txn.mark_applying((env.now)()) {
        report.outcome = persistence_failure(&e);
        return report;
    }
    let steps: Vec<StepRecord> = txn.ledger().steps.clone();
    let mut web_conf: Option<String> = None;
    let inputs = final_inputs.as_ref().or(inputs);
    let desired_variant = inputs.and_then(|i| i.variant).unwrap_or(Variant::El9Plus);
    for (rec, action) in steps.iter().zip(actions.iter()) {
        // schema 5 (P42-B01): a step that creates something is recorded
        // as started before the change, so a recovery knows an object may
        // exist at its name; an intent alone ("planned") never makes an
        // object Nagiwrap's
        if matches!(
            action,
            Action::User(..)
                | Action::Mkdir(..)
                | Action::WantsDir(_)
                | Action::WriteFile(..)
                | Action::WriteFileRaw(..)
                | Action::ReplaceNagiosConf { .. }
                | Action::RestoreNagiosConf { .. }
                | Action::Link(_)
                | Action::ReplaceFile(..)
                | Action::ConfModeLedger { restore: false, .. }
        ) {
            if let Err(e) = txn.step_started(&rec.id, (env.now)()) {
                report.outcome = persistence_failure(&e);
                return report;
            }
        }
        let res = execute(
            env,
            &mut txn,
            rec,
            action,
            inputs,
            binary.as_deref(),
            &mut web_conf,
            desired_variant,
        );
        if txn.poisoned() {
            report.outcome = Outcome::Failed {
                kind: FailureKind::PersistenceUncertain,
                detail: format!(
                    "{}: the creation evidence could not be recorded: {}",
                    rec.id,
                    res.err().unwrap_or_default()
                ),
                recorded: false,
            };
            return report;
        }
        let now = (env.now)();
        match res {
            Ok(()) => {
                let after = rec
                    .asset
                    .as_ref()
                    .filter(|a| !a.asset_type.is_account())
                    .and_then(|a| match observe(env.host, &a.target) {
                        Observed::Present(s) => Some(s),
                        Observed::Absent => Some(Snapshot::absent(&a.target)),
                        Observed::Unknown => None,
                    });
                if let Err(e) = txn.step_done(&rec.id, after, now) {
                    report.outcome = persistence_failure(&e);
                    return report;
                }
                report.done.push(rec.id.clone());
                // register what this step created; release what it removed
                if let Some(a) = &rec.asset {
                    let r = match (op, action) {
                        (Op::Apply, Action::Reuse)
                        | (_, Action::Link(_))
                        | (_, Action::Unlink(_))
                        | (_, Action::KeepLink(_))
                        | (_, Action::KeepConf)
                        | (_, Action::RemoveUpdateTemp)
                        | (_, Action::ConfModeLedger { .. }) => Ok(()),
                        (Op::Apply, Action::ReplaceFile(..) | Action::AdoptReplaced) => {
                            txn.replace_asset(&a.target, &rec.id, &live, now)
                        }
                        (Op::Apply, _) => {
                            txn.record_asset(a.asset_type, &a.target, Some(&rec.id), &live, now)
                        }
                        (
                            Op::Uninstall,
                            Action::Remove
                            | Action::UserDel(_)
                            | Action::GroupDel(_)
                            | Action::Unconfirmed,
                        ) => txn.release_asset(a.asset_type, &a.target, &live, now),
                        _ => Ok(()),
                    };
                    if let Err(e) = r {
                        let detail = format!("{}: {}", rec.id, e.detail());
                        if txn.poisoned() {
                            report.outcome = persistence_failure(&e);
                            return report;
                        }
                        report.outcome = fail(txn, FailureKind::ExecutionFailed, detail, now);
                        return report;
                    }
                }
            }
            Err(detail) => {
                let after = rec
                    .asset
                    .as_ref()
                    .filter(|a| !a.asset_type.is_account())
                    .and_then(|a| match observe(env.host, &a.target) {
                        Observed::Present(s) => Some(s),
                        Observed::Absent => Some(Snapshot::absent(&a.target)),
                        Observed::Unknown => None,
                    });
                if let Err(e) = txn.step_failed(&rec.id, after, now) {
                    report.outcome = persistence_failure(&e);
                    return report;
                }
                let kind = FailureKind::ExecutionFailed;
                report.outcome = fail(txn, kind, format!("{}: {detail}", rec.id), now);
                return report;
            }
        }
    }
    // completion: the ledger verifies through reality itself
    let now = (env.now)();
    let Some(us) = units(env.host) else {
        report.outcome = fail(
            txn,
            FailureKind::VerificationUnknown,
            "the unit states cannot be confirmed".into(),
            now,
        );
        return report;
    };
    if op == Op::Apply {
        // the web starts on demand and loads its TLS generation first:
        // a bounded wait for the probe to pass; a probe that never passes
        // is a publication mismatch (never a success)
        let mut failures = publication_failures(env.host, env.sys, txn.ledger());
        for _ in 1..SETTLE_TRIES {
            if failures.is_empty() {
                break;
            }
            env.sys.pause(SETTLE_STEP);
            failures = publication_failures(env.host, env.sys, txn.ledger());
        }
        // R1 (P42-EL7-B04): published is not enough — the CGI pages and the
        // helpers must be usable (a few tries: the helpers start on demand)
        if failures.is_empty() {
            for i in 0..3 {
                if i > 0 {
                    env.sys.pause(std::time::Duration::from_secs(2));
                }
                failures = readiness_failures(env.host, env.sys);
                if failures.is_empty() {
                    break;
                }
            }
        }
        if !failures.is_empty() {
            report.outcome = fail(
                txn,
                FailureKind::PublicationMismatch,
                failures.join("; "),
                now,
            );
            return report;
        }
    }
    match txn.complete(us, &live, now) {
        Ok(l) => {
            let v = crate::ledger::derive_state(&ledger::StateInputs {
                ledger: Some(&l),
                ledger_unreadable: false,
                lock: ledger::LockState::NotHeld,
                reconcile: ReconcileStatus::Match,
                unrecorded: AssetPresence::Absent,
            });
            if matches!(op, Op::Rollback | Op::Uninstall)
                && l.steps.iter().any(|s| s.id == "auth-restored")
            {
                report.notices.push(restoration_scope(&l));
            }
            if l.steps.iter().any(|s| s.id == "conf-mode-kept") {
                report.notices.push(msg(
                    "/etc/nagios のパーミッションは導入後に変更されていたため、元に戻していません（そのまま残しました）。必要なら確認してください。",
                    "/etc/nagios was changed after the introduction, so its mode was not put back (left as it is); check it if needed.",
                ));
            }
            report.outcome = Outcome::Done(v);
        }
        Err(LedgerError::Unverified(kind)) => {
            let detail = reconcile_reasons(env.host, txn.ledger(), op);
            report.outcome = fail(txn, kind, detail, now);
        }
        Err(e) => {
            if txn.poisoned() {
                report.outcome = persistence_failure(&e);
            } else {
                let d = e.detail().to_string();
                let kind = if op == Op::Apply {
                    FailureKind::VerificationFailed
                } else {
                    FailureKind::RestoreIncomplete
                };
                report.outcome = fail(txn, kind, d, now);
            }
        }
    }
    report
}

fn reconcile_reasons(host: &dyn Host, l: &Ledger, op: Op) -> String {
    let mut c = l.clone();
    c.phase = Phase::done(op);
    let r = reconcile(host, &c);
    if r.reasons.is_empty() {
        "the final verification did not pass".into()
    } else {
        r.reasons.join(", ")
    }
}

fn persistence_failure(e: &LedgerError) -> Outcome {
    Outcome::Failed {
        kind: FailureKind::PersistenceUncertain,
        detail: e.detail().to_string(),
        recorded: false,
    }
}

fn fail(txn: ledger::Txn<'_>, kind: FailureKind, detail: String, now: i64) -> Outcome {
    let all_done = txn
        .ledger()
        .steps
        .iter()
        .all(|s| s.state == StepState::Done);
    let kind = match kind {
        k if all_done && matches!(k, FailureKind::ExecutionFailed | FailureKind::Aborted) => {
            if txn.ledger().op == Op::Apply {
                FailureKind::VerificationFailed
            } else {
                FailureKind::RestoreIncomplete
            }
        }
        k if !all_done
            && matches!(
                k,
                FailureKind::VerificationFailed
                    | FailureKind::VerificationUnknown
                    | FailureKind::PublicationMismatch
            ) =>
        {
            FailureKind::ExecutionFailed
        }
        k => k,
    };
    match txn.fail(kind, now) {
        Ok(_) => Outcome::Failed {
            kind,
            detail,
            recorded: true,
        },
        Err(e) => Outcome::Failed {
            kind: FailureKind::PersistenceUncertain,
            detail: format!(
                "{detail}; the failure could not be recorded: {}",
                e.detail()
            ),
            recorded: false,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn execute(
    env: &Env<'_>,
    txn: &mut ledger::Txn<'_>,
    rec: &StepRecord,
    action: &Action,
    inputs: Option<&ApplyInputs>,
    binary: Option<&[u8]>,
    web_conf: &mut Option<String>,
    variant: Variant,
) -> Result<(), String> {
    let sys = env.sys;
    let host = env.host;
    let run_mode = txn.ledger().mode;
    let run_spec = txn.ledger().coexist.as_ref().map(|c| c.spec);
    match action {
        Action::GroupOf(n) => {
            // the private group `useradd -U` made: the user's primary
            // group, with nobody else in it
            let a = accounts(host).ok_or("the accounts cannot be confirmed")?;
            match (a.users.get(*n), a.groups.get(*n)) {
                (Some(u), Some(g)) if u.gid == g.gid && g.members.is_empty() => Ok(()),
                _ => Err("the group is not the private group of the new user".into()),
            }
        }
        Action::User(n, supp) => {
            let Some(ledger::Proof::Token(token)) = rec.proof else {
                return Err("the account step carries no token".into());
            };
            cmd_ok(
                sys.admin(&Admin::UserAdd {
                    name: n,
                    supplementary: *supp,
                    token,
                }),
                "useradd",
            )?;
            let a = accounts(host).ok_or("the accounts cannot be confirmed")?;
            match a.users.get(*n) {
                Some(u) if u.tag == Some(token) => Ok(()),
                _ => Err("the new user does not carry this step's token".into()),
            }
        }
        Action::Reuse => {
            // registered earlier in the cycle: must still be as recorded
            let Some(a) = &rec.asset else { return Ok(()) };
            let Some(m) = managed(Some(txn.ledger()), a.asset_type, &a.target) else {
                return Err("not registered".into());
            };
            if a.asset_type.is_account() {
                let got = account_observed(&accounts(host), a.asset_type, &a.target);
                return match got {
                    AccountObserved::Present { uid, gid, tag }
                        if gid == m.gid
                            && (a.asset_type == AssetType::Group
                                || (uid == m.uid
                                    && token_of(m.proof).is_none_or(|t| tag == Some(t)))) =>
                    {
                        Ok(())
                    }
                    _ => Err("not as recorded".into()),
                };
            }
            match m
                .expected
                .as_ref()
                .map(|w| snap_matches(w, &observe(host, &a.target)))
            {
                Some(Some(true)) => {
                    if a.target == deploy::WEB_CONF {
                        // the web.conf this version would write
                        let want = make_web_conf(host, inputs)?;
                        if m.expected.as_ref().and_then(|w| w.sha256.clone())
                            != Some(sha_hex(want.as_bytes()))
                        {
                            return Err(
                                "web.conf differs from what apply would write now: an update that changes what Nagiwrap installs is not supported in place. Nothing was changed; the protection stays as it is (Apache stays masked). Keep the installed version; `uninstall` then `apply` would publish Apache in between and is not an update"
                                    .into(),
                            );
                        }
                    }
                    Ok(())
                }
                _ => Err("not as recorded".into()),
            }
        }
        Action::Mkdir(p, owner, mode) => {
            let gid =
                gid_of(&accounts(host), *owner).ok_or("the owning group cannot be confirmed")?;
            make_dir(env, txn, rec, p, gid, *mode)
        }
        Action::WantsDir(p) => make_dir(env, txn, rec, p, 0, 0o755),
        Action::WriteFile(p, content, owner, group, mode) => {
            // Phase 4-2-R3: the owning user (the view's lock files belong
            // to the view's account)
            let a = accounts(host);
            let uid = match owner {
                Owner::Root => Some(0),
                Owner::Account(n) => a.as_ref().and_then(|a| a.users.get(*n)).map(|u| u.uid),
            }
            .ok_or("the owning user cannot be confirmed")?;
            let gid = gid_of(&a, *group).ok_or("the owning group cannot be confirmed")?;
            let bytes = match content {
                Content::Unit(n) => deploy::unit_text(n, variant)
                    .ok_or("unit text missing")?
                    .as_bytes()
                    .to_vec(),
                Content::WebSocket => deploy::web_socket_text(run_mode, run_spec)
                    .ok_or("web socket text missing")?
                    .into_bytes(),
                Content::Binary => binary.ok_or("binary missing")?.to_vec(),
                Content::Lock => lock_content().ok_or("no random source for the lock file")?,
                Content::WebConf => {
                    let t = make_web_conf(host, inputs)?;
                    *web_conf = Some(t.clone());
                    t.into_bytes()
                }
                Content::ApacheConfBackup => {
                    return Err("the Apache backup is written by its dedicated step".into())
                }
            };
            // created empty at its final name (O_EXCL), its inode recorded,
            // then filled (P42-B01 / P42-B04: no temporary name)
            let id = sys.new_file(p)?;
            txn.step_proof(&rec.id, id.0, id.1, (env.now)())
                .map_err(|e| e.detail().to_string())?;
            sys.finish_file(p, id, &bytes, uid, gid, *mode)?;
            // the written object is exactly these bytes
            match observe(host, p) {
                Observed::Present(s) if s.sha256.as_deref() == Some(sha_hex(&bytes).as_str()) => {
                    Ok(())
                }
                _ => Err("the written file does not verify".into()),
            }
        }
        Action::WriteFileRaw(p, bytes, owner, group, mode) => {
            let a = accounts(host);
            let uid = match owner {
                Owner::Root => Some(0),
                Owner::Account(n) => a.as_ref().and_then(|a| a.users.get(*n)).map(|u| u.uid),
            }
            .ok_or("the owning user cannot be confirmed")?;
            let gid = gid_of(&a, *group).ok_or("the owning group cannot be confirmed")?;
            let id = sys.new_file(p)?;
            txn.step_proof(&rec.id, id.0, id.1, (env.now)())
                .map_err(|e| e.detail().to_string())?;
            sys.finish_file(p, id, bytes, uid, gid, *mode)?;
            match observe(host, p) {
                Observed::Present(s) if s.sha256.as_deref() == Some(sha_hex(bytes).as_str()) => {
                    Ok(())
                }
                _ => Err("the written file does not verify".into()),
            }
        }
        Action::Link(l) => {
            // created at its name (a new symlink, never replacing anything),
            // its identity recorded before anything else (P42-R1-B01)
            let (dev, ino, ctime_ns) = sys.new_link(&l.path, &l.target)?;
            txn.step_link_proof(&rec.id, dev, ino, ctime_ns, (env.now)())
                .map_err(|e| e.detail().to_string())?;
            match observe(host, &l.path) {
                Observed::Present(s) if s.link_target.as_deref() == Some(l.target.as_str()) => {
                    Ok(())
                }
                _ => Err("the link does not verify".into()),
            }
        }
        Action::DaemonReload => cmd_ok(sys.admin(&Admin::DaemonReload), "daemon-reload"),
        Action::StageTls => {
            cmd_ok(
                sys.admin(&Admin::Start(vec!["nagiwrap-tls-stage.service"])),
                "TLS stage",
            )?;
            sys.tls_fingerprint(deploy::TLS_DIR).map(|_| ())
        }
        Action::StopApache => {
            let us = units(host).ok_or("unit states cannot be confirmed")?;
            for n in deploy::MASKED_UNITS {
                let u = unit(&us, n).ok_or("unit state missing")?;
                if u.load_state != "masked" {
                    return Err(format!("{n} is not masked"));
                }
            }
            cmd_ok(
                sys.admin(&Admin::Stop(deploy::MASKED_UNITS.to_vec())),
                "stop httpd",
            )?;
            let us = units(host).ok_or("unit states cannot be confirmed")?;
            for n in deploy::MASKED_UNITS {
                if unit(&us, n)
                    .is_none_or(|u| u.active_state != "inactive" && u.active_state != "failed")
                {
                    return Err(format!("{n} did not stop"));
                }
            }
            Ok(())
        }
        Action::PortsFree => match listeners(host) {
            Some(l) if l.is_empty() => Ok(()),
            Some(l) => Err(format!(
                "ports still in use: {}",
                describe_listeners(&listen_snaps(&l).unwrap_or_default())
            )),
            None => Err("listeners cannot be confirmed".into()),
        },
        Action::Recheck => {
            let Some(d) = env.diagnose else {
                return Ok(());
            };
            let i = d(false);
            if i.refusals.is_empty() {
                Ok(())
            } else {
                Err(format!(
                    "the preconditions changed during the operation: {}",
                    i.refusals
                        .iter()
                        .map(|(_, en)| en.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                ))
            }
        }
        Action::ConfigTest => match config_test(sys) {
            Ok(()) => Ok(()),
            Err(e) => {
                // The revert below records the temporary file's inode
                // evidence on this step, which requires it to be started.
                if let Err(err) = txn.step_started(&rec.id, (env.now)()) {
                    return Err(format!(
                        "{e}; the step evidence cannot be recorded: {}",
                        err.detail()
                    ));
                }
                if txn.ledger().mode != Mode::Coexist {
                    return Err(e);
                }
                let Some(c) = txn.ledger().coexist.clone() else {
                    return Err(e);
                };
                let (got, _) = observe_id(host, deploy::NAGIOS_APACHE_CONF);
                let is_ph = matches!(
                    &got,
                    Observed::Present(s)
                        if snap_matches(&c.placeholder, &Observed::Present(s.clone())) == Some(true)
                );
                let is_orig = matches!(
                    &got,
                    Observed::Present(s)
                        if snap_matches(&c.original, &Observed::Present(s.clone())) == Some(true)
                );
                if is_ph {
                    let bytes = match read_backup_original(host, &c) {
                        Ok(b) => b,
                        Err(re) => {
                            return Err(format!(
                                "{e}; the original Apache Nagios configuration could not be put back: {re}"
                            ))
                        }
                    };
                    let mode = c.original.mode.unwrap_or(0o644) & 0o7777;
                    if let Err(re) = swap_nagios_conf(
                        host,
                        sys,
                        txn,
                        &rec.id,
                        &c.placeholder,
                        &bytes,
                        mode,
                        (env.now)(),
                    ) {
                        return Err(format!(
                            "{e}; restoring the original Apache Nagios configuration also failed: {re}"
                        ));
                    }
                    match observe_id(host, deploy::NAGIOS_APACHE_CONF) {
                        (
                            Observed::Present(s),
                            _,
                        ) if snap_matches(&c.original, &Observed::Present(s.clone())) == Some(true) => {
                            Err(format!(
                                "{e}; the original Apache Nagios configuration was put back before reload; Apache was not reloaded"
                            ))
                        }
                        _ => Err(format!(
                            "{e}; the original Apache Nagios configuration does not verify after restoration"
                        )),
                    }
                } else if is_orig {
                    let bytes = deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes();
                    if let Err(re) = swap_nagios_conf(
                        host,
                        sys,
                        txn,
                        &rec.id,
                        &c.original,
                        bytes,
                        0o644,
                        (env.now)(),
                    ) {
                        return Err(format!(
                            "{e}; putting Nagiwrap's placeholder back also failed: {re}"
                        ));
                    }
                    match observe_id(host, deploy::NAGIOS_APACHE_CONF) {
                        (
                            Observed::Present(s),
                            _,
                        ) if snap_matches(&c.placeholder, &Observed::Present(s.clone())) == Some(true) => {
                            Err(format!(
                                "{e}; Nagiwrap's placeholder was put back; Apache was not reloaded"
                            ))
                        }
                        _ => Err(format!(
                            "{e}; Nagiwrap's placeholder does not verify after restoration"
                        )),
                    }
                } else {
                    Err(format!(
                        "{e}; the Apache Nagios configuration is neither the placeholder nor the recorded original; left as it is"
                    ))
                }
            }
        },
        Action::ReplaceNagiosConf {
            expected,
            placeholder,
            mode,
        } => swap_nagios_conf(
            host,
            sys,
            txn,
            &rec.id,
            expected,
            placeholder,
            *mode,
            (env.now)(),
        ),
        Action::RestoreNagiosConf {
            expected,
            original,
            mode,
        } => swap_nagios_conf(
            host,
            sys,
            txn,
            &rec.id,
            expected,
            original,
            *mode,
            (env.now)(),
        ),
        Action::RemoveNagiosTemp {
            path,
            proof,
            original_sha,
        } => {
            let (got, id) = observe_id(host, path);
            match got {
                Observed::Absent => Ok(()),
                Observed::Present(s) if id == Some(*proof) => {
                    let ok_empty = s.sha256.as_deref() == Some(sha_hex(b"").as_str());
                    let ok_ph = s.sha256.as_deref()
                        == Some(sha_hex(deploy::NAGIOS_APACHE_PLACEHOLDER.as_bytes()).as_str());
                    let ok_orig = s.sha256.as_deref() == Some(original_sha.as_str());
                    if s.kind.as_deref() == Some("file")
                        && s.uid == Some(0)
                        && (ok_empty || ok_ph || ok_orig)
                    {
                        sys.remove(&s, Some(*proof))?;
                        match observe(host, path) {
                            Observed::Absent => Ok(()),
                            _ => Err(format!("{path}: the temporary file is still present")),
                        }
                    } else {
                        Err(format!("{path}: the temporary file changed; left in place"))
                    }
                }
                Observed::Unknown => Err(format!("{path} cannot be confirmed")),
                _ => Err(format!("{path} is not the recorded temporary file; left in place")),
            }
        }
        Action::ReloadApache => {
            let observe_apache = |host: &dyn Host| -> Result<(u32, Vec<ledger::ListenSnap>), String> {
                let o = host
                    .run(Cmd::HttpdCoexistState)
                    .map_err(|_| "Apache state cannot be confirmed before reload".to_string())?;
                if o.code != Some(0) {
                    return Err("Apache state cannot be confirmed before reload".into());
                }
                let mut pid = 0u32;
                let mut active = false;
                for line in o.stdout.lines() {
                    if let Some(v) = line.strip_prefix("MainPID=") {
                        pid = v.trim().parse::<u32>().unwrap_or(0);
                    } else if let Some(v) = line.strip_prefix("ActiveState=") {
                        active = v.trim() == "active";
                    }
                }
                if pid == 0 || !active {
                    return Err("Apache is not active with a MainPID before reload".into());
                }
                let ls = listeners_on(host, &[80, 443])
                    .ok_or("Apache listeners on 80/443 cannot be confirmed")?;
                let snaps = listen_snaps(&ls)
                    .ok_or("Apache listeners on 80/443 cannot be confirmed")?;
                if snaps.is_empty() {
                    return Err("Apache has no listener on 80/443".into());
                }
                Ok((pid, snaps))
            };
            let (pid_before, ls_before) = observe_apache(host)?;
            cmd_ok(sys.admin(&Admin::HttpdReload), "reload httpd")?;
            let mut last = String::new();
            for i in 0..SETTLE_TRIES {
                if i > 0 {
                    sys.pause(SETTLE_STEP);
                }
                match apachecfg::reload_ready(host) {
                    Ok(()) => {}
                    Err(e) => {
                        last = e;
                        continue;
                    }
                }
                let (pid_after, ls_after) = observe_apache(host)?;
                if pid_after != pid_before {
                    return Err(format!(
                        "Apache's MainPID changed across the graceful reload ({pid_before} -> {pid_after}); it was restarted, not reloaded"
                    ));
                }
                if ls_after != ls_before {
                    return Err(format!(
                        "Apache's listeners on 80/443 changed across the graceful reload (before: {}; after: {})",
                        describe_listeners(&ls_before),
                        describe_listeners(&ls_after)
                    ));
                }
                return Ok(());
            }
            Err(format!("Apache did not remain reloadable: {last}"))
        }
        Action::VerifyLegacyDisabled => {
            let Some(c) = &txn.ledger().coexist else {
                return Err("the coexistence record is missing".into());
            };
            match observe(host, deploy::NAGIOS_APACHE_CONF) {
                Observed::Present(s)
                    if snap_matches(&c.placeholder, &Observed::Present(s.clone())) == Some(true) => {}
                _ => return Err("the Apache Nagios configuration is not the recorded placeholder".into()),
            }
            let mut checked = 0usize;
            for port in [80u16, 443u16] {
                let fam = txn
                    .ledger()
                    .baseline
                    .listeners
                    .iter()
                    .filter(|x| x.port == port)
                    .filter_map(|x| probe_family(&x.addr))
                    .min();
                if let Some(v6) = fam {
                    sys.legacy_route_disabled(port, port == 443, v6)
                        .map_err(|e| format!("{e} (the Nagios Apache route is not confirmed disabled)"))?;
                    checked += 1;
                }
            }
            if checked == 0 {
                return Err("no Apache listener was recorded for the old Nagios route".into());
            }
            Ok(())
        }
        Action::AuthRestored => {
            // the listeners are those before, held by the same programs,
            // and the Nagios CGI answers as before without credentials
            match listeners_as_before(host, txn.ledger()) {
                Some(Ok(())) => {}
                Some(Err(e)) => return Err(e),
                None => return Err("listeners cannot be confirmed".into()),
            }
            auth_as_before(sys, txn.ledger())
        }
        Action::Unconfirmed => {
            let a = rec.asset.as_ref().ok_or("no asset")?;
            let present = if a.asset_type.is_account() {
                match account_observed(&accounts(host), a.asset_type, &a.target) {
                    AccountObserved::Absent => false,
                    AccountObserved::Unknown => {
                        return Err("the account cannot be confirmed".into())
                    }
                    AccountObserved::Present { .. } => true,
                }
            } else {
                match observe(host, &a.target) {
                    Observed::Absent => false,
                    Observed::Unknown => return Err("the object cannot be confirmed".into()),
                    Observed::Present(_) => true,
                }
            };
            let m = txn
                .ledger()
                .managed
                .iter()
                .find(|m| m.key() == a.key() && m.state == AssetState::Unconfirmed)
                .ok_or("not an unconfirmed entry")?;
            if present {
                Err(unconfirmed_reason(m))
            } else {
                Ok(())
            }
        }
        Action::StartNagiwrap => {
            cmd_ok(
                sys.admin(&Admin::Start(deploy::START_SOCKETS.to_vec())),
                "start the sockets",
            )?;
            cmd_ok(
                sys.admin(&Admin::Start(deploy::START_SERVICES.to_vec())),
                "start",
            )?;
            // Right after the start, a process systemd has forked but not
            // yet exec'd is not a settled state: wait a bounded time for
            // the listeners to settle; after that it is a failure.
            let mut last = String::new();
            for i in 0..SETTLE_TRIES {
                if i > 0 {
                    sys.pause(SETTLE_STEP);
                }
                match ports_are_nagiwrap_for(host, txn.ledger()) {
                    Some(Ok(())) => return Ok(()),
                    Some(Err(e)) => last = e,
                    None => last = "listeners cannot be confirmed".into(),
                }
            }
            Err(last)
        }
        Action::StopNagiwrap(names) => {
            // Phase 4-3-R2 (P43R1-N01): the web side (its socket, the web,
            // the sign-in, the TLS stage) is stopped first, in one call with
            // the socket named first; then the internal services; then the
            // view socket and the command socket, each in a call of its own.
            //
            // `systemctl stop a b` queues one job per unit, in order, each in
            // its own transaction, and returns once they are done; the web
            // socket's stop also stops the units that require it (the web,
            // the sign-in) and the TLS stage (part of the web), and systemd
            // takes no connection on a socket whose stop is pending. Once the
            // first call returns nothing listens on 443/80, so no connection
            // can start the web again (Phase 4-3-R1: with the internal units
            // stopped first, a connection that started an idle web pulled
            // the command socket back through the web's `Wants=` and the stop
            // failed); the internal units have nothing left to start them.
            //
            // Each socket's `ExecStopPost=` removes its own socket file and
            // then tries to rmdir /run/nagiwrap: stopped one after the other,
            // the last one (the command socket) finds it empty. Nagiwrap
            // itself never removes it.
            const WEB_SIDE: [&str; 4] = [
                "nagiwrap-web.socket",
                "nagiwrap-web.service",
                "nagiwrap-auth.service",
                "nagiwrap-tls-stage.service",
            ];
            const LAST: [&str; 2] = ["nagiwrap-view.socket", "nagiwrap-cmd.socket"];
            let web: Vec<&'static str> = WEB_SIDE
                .iter()
                .copied()
                .filter(|n| names.contains(n))
                .collect();
            let internal: Vec<&'static str> = names
                .iter()
                .copied()
                .filter(|n| !WEB_SIDE.contains(n) && !LAST.contains(n))
                .collect();
            let mut parts = vec![web, internal];
            for n in LAST {
                if names.contains(&n) {
                    parts.push(vec![n]);
                }
            }
            for part in parts {
                if !part.is_empty() {
                    cmd_ok(sys.admin(&Admin::Stop(part)), "stop")?;
                }
            }
            Ok(())
        }
        Action::PortsReleased => {
            if txn.ledger().mode == Mode::Coexist {
                let spec = txn
                    .ledger()
                    .coexist
                    .as_ref()
                    .map(|c| c.spec)
                    .ok_or("coexistence record missing")?;
                let ports = [Some(spec.https_port), spec.http_port];
                match host.run(Cmd::SsListen) {
                    Ok(o) if o.code == Some(0) => match crate::parse::ss_listen_detail(&o.stdout) {
                        Some(l) => {
                            if let Some(x) = l.iter().find(|x| {
                                ports.contains(&Some(x.port))
                                    && x.procs.iter().any(|(n, _)| n == "nagiwrap")
                            }) {
                                Err(format!("Nagiwrap still listens on port {}", x.port))
                            } else {
                                Ok(())
                            }
                        }
                        None => Err("listeners cannot be confirmed".into()),
                    },
                    _ => Err("listeners cannot be confirmed".into()),
                }
            } else {
                match listeners(host) {
                    Some(l) => {
                        if l.iter()
                            .flat_map(|x| x.procs.iter())
                            .any(|(n, p)| n == "nagiwrap" || (n == "systemd" && *p == 1))
                        {
                            Err("Nagiwrap still listens on 443/80".into())
                        } else {
                            Ok(())
                        }
                    }
                    None => Err("listeners cannot be confirmed".into()),
                }
            }
        }
        Action::Unlink(l) => {
            // only the very link the record proves Nagiwrap made
            // (P42-R1-B01; the plan carried its evidence over)
            let Some(ledger::Proof::Link { dev, ino, ctime_ns }) = rec.proof else {
                return Err(format!(
                    "{}: no evidence that Nagiwrap made it; left in place",
                    l.path
                ));
            };
            sys.remove_link(&l.path, &l.target, (dev, ino, ctime_ns))?;
            match observe(host, &l.path) {
                Observed::Absent => Ok(()),
                _ => Err("still present".into()),
            }
        }
        Action::Remove => {
            let before = rec.before.as_ref().ok_or("no recorded state")?;
            if !before.exists {
                return Ok(());
            }
            // the very object Nagiwrap created (its recorded inode)
            let id = rec.asset.as_ref().and_then(|a| {
                txn.ledger()
                    .managed
                    .iter()
                    .find(|m| m.key() == a.key() && m.state == AssetState::Managed)
                    .and_then(|m| match m.proof {
                        Some(ledger::Proof::Inode { dev, ino }) => Some((dev, ino)),
                        _ => None,
                    })
            });
            // Phase 4-2-R3: a lock file in use is never removed
            if deploy::LOCK_FILES.contains(&before.path.as_str())
                && sys.lock_in_use(&before.path)?
            {
                return Err(format!(
                    "{} is in use (a TLS reload or a view request holds it); left in place — run the operation again when it is released",
                    before.path
                ));
            }
            sys.remove(before, id)?;
            match observe(host, &before.path) {
                Observed::Absent => Ok(()),
                _ => Err("still present".into()),
            }
        }
        Action::StartApache(names) => {
            if names.is_empty() {
                return Ok(());
            }
            cmd_ok(sys.admin(&Admin::Start(names.clone())), "start httpd")?;
            // active, and listening as before (bounded settle): an
            // Apache that is active without its listeners is not restored
            let mut last = String::new();
            for i in 0..SETTLE_TRIES {
                if i > 0 {
                    sys.pause(SETTLE_STEP);
                }
                let us = units(host).ok_or("unit states cannot be confirmed")?;
                if let Some(n) = names
                    .iter()
                    .find(|n| unit(&us, n).is_none_or(|u| u.active_state != "active"))
                {
                    last = format!("{n} did not start");
                    continue;
                }
                match listeners_as_before(host, txn.ledger()) {
                    Some(Ok(())) => return Ok(()),
                    Some(Err(e)) => last = e,
                    None => last = "listeners cannot be confirmed".into(),
                }
            }
            Err(last)
        }
        Action::ClearTls => sys.clear_tls_store(deploy::TLS_DIR),
        Action::El7Root => sys.el7_root_build(),
        Action::El7Copies => {
            let pkg = crate::el7::authentic_package(host)?;
            let plan = crate::el7::plan_copies(&pkg)?;
            sys.el7_store_write(&plan)
        }
        Action::ConfMode {
            uid,
            gid,
            from,
            to,
            restore,
        } => sys.set_dir_mode(deploy::NAGIOS_CONF_DIR, *uid, *gid, *from, *to, *restore),
        // one unit at a time, deepest first: systemd 219 stopping them in
        // one job set runs the umounts in parallel, and umount(8) then
        // reports a mount already gone ("not mounted", status 32) and the
        // unit fails although it was unmounted (seen on CentOS 7). The exit
        // codes are therefore not the judgment: the next step reads the
        // mount table (a mount still there stops the operation; nothing is
        // forced). Only a stop that cannot be run at all fails here.
        // R1 (P42-EL7-B02): right before each stop, everything mounted
        // below the view root must still be Nagiwrap's own mount units'
        // (a mount stacked on one of them, or put in its place, would be the
        // one `umount` takes off): otherwise nothing more is stopped
        Action::StopViewRoot(names) => {
            for n in names {
                sys.el7_own_mounts()
                    .map_err(|e| format!("before stopping {n}: {e}"))?;
                sys.admin(&Admin::Stop(vec![n]))
                    .map_err(|e| format!("stop {n}: {e}"))?;
            }
            Ok(())
        }
        Action::ViewRootUnmounted => match sys.el7_mounts() {
            Ok(m) if m.is_empty() => Ok(()),
            Ok(m) => Err(format!(
                "{} is still mounted (it is in use); left in place: stop what uses it, then run the operation again (Nagiwrap never forces an unmount)",
                m[0]
            )),
            Err(e) => Err(e),
        },
        Action::ClearEl7Store => sys.el7_store_clear(),
        Action::ClearEl7Copies => sys.el7_copies_clear(),
        Action::El7Current => match crate::el7::store_currency(host)? {
            crate::el7::Currency::Current => Ok(()),
            _ => Err(
                "the nagios package changed during the apply (an RPM update?): the copies are not those of the package installed now and are refused; run `nagiwrap apply` again"
                    .into(),
            ),
        },
        Action::KeepLink(l) => {
            let (got, id) = observe_link(host, &l.path);
            match (got, rec.proof) {
                (Observed::Present(s), Some(ledger::Proof::Link { dev, ino, ctime_ns }))
                    if s.link_target.as_deref() == Some(l.target.as_str())
                        && id == Some((dev, ino, ctime_ns)) =>
                {
                    Ok(())
                }
                _ => Err(format!(
                    "{} is no longer the link Nagiwrap made (it was replaced or removed); left as it is",
                    l.path
                )),
            }
        }
        Action::KeepConf => Ok(()),
        Action::ConfModeLedger {
            path,
            file,
            digest,
            uid,
            gid,
            from,
            to,
            restore,
        } => {
            let expect = if *restore {
                match rec.proof {
                    Some(ledger::Proof::Inode { dev, ino }) => Some((dev, ino)),
                    _ => {
                        return Err(format!(
                            "{path}: no evidence of the object Nagiwrap changed; its mode is left as it is"
                        ))
                    }
                }
            } else {
                None
            };
            let now = (env.now)();
            let id = rec.id.clone();
            let restore = *restore;
            let mut record = |dev: u64, ino: u64| -> Result<(), String> {
                if restore {
                    return Ok(());
                }
                txn.step_proof(&id, dev, ino, now)
                    .map_err(|e| e.detail().to_string())
            };
            if *file {
                sys.set_file_mode(
                    path,
                    *uid,
                    *gid,
                    *from,
                    *to,
                    expect,
                    digest.as_deref(),
                    &mut record,
                )
            } else {
                sys.set_conf_mode(path, *uid, *gid, *from, *to, expect, &mut record)
            }
        }
        Action::ReplaceFile(p, content, owner, group, mode, variant) => {
            let a = accounts(host);
            let uid = match owner {
                Owner::Root => Some(0),
                Owner::Account(n) => a.as_ref().and_then(|a| a.users.get(*n)).map(|u| u.uid),
            }
            .ok_or("the owning user cannot be confirmed")?;
            let gid = gid_of(&a, *group).ok_or("the owning group cannot be confirmed")?;
            let bytes = match content {
                Content::Unit(n) => deploy::unit_text(n, *variant)
                    .ok_or("unit text missing")?
                    .as_bytes()
                    .to_vec(),
                Content::WebSocket => deploy::web_socket_text(run_mode, run_spec)
                    .ok_or("web socket text missing")?
                    .into_bytes(),
                Content::WebConf => make_web_conf(host, inputs)?.into_bytes(),
                Content::Binary => binary.ok_or("binary missing")?.to_vec(),
                _ => return Err("only the binary, unit, socket and web config files are replaced".into()),
            };
            // the object the register holds (the plan checked it is as
            // recorded; checked again right before the rename)
            let old = match txn
                .ledger()
                .managed
                .iter()
                .find(|m| m.target == *p && m.asset_type.is_file_like() && m.state == AssetState::Managed)
                .and_then(|m| m.proof)
            {
                Some(ledger::Proof::Inode { dev, ino }) => (dev, ino),
                _ => return Err(format!("{p}: no evidence of the file Nagiwrap made")),
            };
            let temp = format!("{p}{}", ledger::UPDATE_TEMP_SUFFIX);
            let id = sys.new_file(&temp)?;
            txn.step_proof(&rec.id, id.0, id.1, (env.now)())
                .map_err(|e| e.detail().to_string())?;
            sys.finish_file(&temp, id, &bytes, uid, gid, *mode)?;
            match observe(host, &temp) {
                Observed::Present(s) if s.sha256.as_deref() == Some(sha_hex(&bytes).as_str()) => {}
                _ => return Err(format!("{temp}: the written file does not verify")),
            }
            sys.replace_file(&temp, id, p, old)?;
            match observe_id(host, p) {
                (Observed::Present(s), Some(x))
                    if x == id && s.sha256.as_deref() == Some(sha_hex(&bytes).as_str()) =>
                {
                    Ok(())
                }
                _ => Err(format!("{p}: the replaced file does not verify")),
            }
        }
        // the register entry is replaced once the step is done (the ledger
        // observes the object and checks it against the carried evidence)
        Action::AdoptReplaced => Ok(()),
        Action::RemoveUpdateTemp => {
            let (Some(b), Some(ledger::Proof::Inode { dev, ino })) = (&rec.before, rec.proof) else {
                return Err("no evidence of the temporary file".into());
            };
            sys.remove(b, Some((dev, ino)))
        }
        Action::BinaryCurrent => {
            let (got, id) = observe_id(host, deploy::BINARY);
            let (Observed::Present(_), Some(now)) = (got, id) else {
                return Err(format!("{} cannot be confirmed", deploy::BINARY));
            };
            // Phase 4-4-A (P43R2-N01): the identity (device, inode) of the
            // file each process maps against the one installed now, whose
            // content the update step verified; a process that cannot be
            // confirmed fails the step (never "none left")
            let procs = sys
                .installed_binary_processes()
                .map_err(|e| format!("{e}; the update is not verified (run `nagiwrap apply` again; Apache stays masked)"))?;
            let pids = |deleted: bool| -> Vec<String> {
                procs
                    .iter()
                    .filter(|(_, d, i, del)| (*d, *i) != now && *del == deleted)
                    .map(|(p, _, _, _)| p.to_string())
                    .collect()
            };
            let (gone_file, other) = (pids(true), pids(false));
            if gone_file.is_empty() && other.is_empty() {
                Ok(())
            } else {
                let mut why = Vec::new();
                if !gone_file.is_empty() {
                    why.push(format!(
                        "pid {} still run the earlier binary replaced by the update (deleted)",
                        gone_file.join(", ")
                    ));
                }
                if !other.is_empty() {
                    why.push(format!(
                        "pid {} run another file than the one installed now",
                        other.join(", ")
                    ));
                }
                Err(format!(
                    "{}; they are not stopped by apply: see nagiwrap status",
                    why.join("; ")
                ))
            }
        }
        Action::ClearEl7Root => sys.el7_root_clear(),
        Action::Note => Ok(()),
        Action::RuntimeGone => runtime_gone(host),
        Action::UserDel(n) => {
            // an interrupted earlier attempt may already have removed it
            match account_observed(&accounts(host), AssetType::User, n) {
                AccountObserved::Absent => Ok(()),
                AccountObserved::Unknown => Err("the user cannot be confirmed".into()),
                AccountObserved::Present { uid, gid, tag } => {
                    let m = managed(Some(txn.ledger()), AssetType::User, n)
                        .ok_or("the user is not registered")?;
                    if uid != m.uid || gid != m.gid {
                        return Err("the user is not the one recorded; left in place".into());
                    }
                    // P42-NB03: still the account Nagiwrap made, as it made it
                    let a = accounts(host).ok_or("the accounts cannot be confirmed")?;
                    let u = a.users.get(*n).ok_or("the user cannot be confirmed")?;
                    if token_of(m.proof).is_some_and(|t| tag != Some(t))
                        || u.home != "/"
                        || u.shell != "/sbin/nologin"
                    {
                        return Err(
                            "the user was changed after Nagiwrap created it; left in place".into(),
                        );
                    }
                    if a.groups.get(*n).is_some_and(|g| !g.members.is_empty()) {
                        return Err("the user's group has members; left in place".into());
                    }
                    cmd_ok(sys.admin(&Admin::UserDel(n)), "userdel")?;
                    match account_observed(&accounts(host), AssetType::User, n) {
                        AccountObserved::Absent => Ok(()),
                        _ => Err("the user is still present".into()),
                    }
                }
            }
        }
        Action::GroupDel(n) => {
            // userdel may already have removed a same-named private group
            match account_observed(&accounts(host), AssetType::Group, n) {
                AccountObserved::Absent => Ok(()),
                AccountObserved::Unknown => Err("the group cannot be confirmed".into()),
                AccountObserved::Present { gid, .. } => {
                    let m = managed(Some(txn.ledger()), AssetType::Group, n)
                        .ok_or("the group is not registered")?;
                    if gid != m.gid {
                        return Err("the group is not the one recorded; left in place".into());
                    }
                    // P42-NB03: nobody uses it (a member, or a dedicated
                    // user whose primary group it is)
                    let a = accounts(host).ok_or("the accounts cannot be confirmed")?;
                    if a.groups.get(*n).is_some_and(|g| !g.members.is_empty())
                        || a.users.values().any(|u| Some(u.gid) == m.gid)
                    {
                        return Err("the group is in use; left in place".into());
                    }
                    cmd_ok(sys.admin(&Admin::GroupDel(n)), "groupdel")?;
                    match account_observed(&accounts(host), AssetType::Group, n) {
                        AccountObserved::Absent => Ok(()),
                        _ => Err("the group is still present".into()),
                    }
                }
            }
        }
    }
}

/// A directory created at its name, its inode recorded, then given its
/// group and mode (P42-B01).
fn make_dir(
    env: &Env<'_>,
    txn: &mut ledger::Txn<'_>,
    rec: &StepRecord,
    p: &str,
    gid: u32,
    mode: u32,
) -> Result<(), String> {
    let id = env.sys.new_dir(p)?;
    txn.step_proof(&rec.id, id.0, id.1, (env.now)())
        .map_err(|e| e.detail().to_string())?;
    env.sys.finish_dir(p, id, gid, mode)
}

/// web.conf for the accounts as they exist now (validated with the web's
/// own parser before it is written).
fn make_web_conf(host: &dyn Host, inputs: Option<&ApplyInputs>) -> Result<String, String> {
    let i = inputs.ok_or("apply inputs missing")?;
    let a = accounts(host).ok_or("the dedicated accounts cannot be confirmed")?;
    let web = a
        .users
        .get("nagiwrap-web")
        .ok_or("nagiwrap-web is missing")?;
    let wg = a
        .groups
        .get("nagiwrap-web")
        .ok_or("group nagiwrap-web is missing")?;
    let auth = a
        .users
        .get("nagiwrap-auth")
        .ok_or("nagiwrap-auth is missing")?;
    let v = i.variant.ok_or("the OS variant is not known")?;
    let text = deploy::web_conf_for(
        i.mode,
        i.coexist,
        &i.server_names,
        web.uid,
        wg.gid,
        auth.uid,
        &i.auth_passwd,
        v,
    );
    crate::web::config::parse(&text, true).map_err(|e| format!("generated web.conf: {e}"))?;
    Ok(text)
}

/// Whether a unit is as the ledger recorded it after a completed operation.
/// Phase 4-2-EL7 (found on CentOS 7, common code): one of Nagiwrap's own
/// units that is not running may be `failed` when the operation ends (the
/// auth service exits with an error when the web closes its connections)
/// and `inactive` after a reboot or a `reset-failed`; both mean "not
/// running", so the change between them is not drift. A running unit, a
/// different load state or unit-file state still is; other units (Apache)
/// are compared as before.
pub(crate) fn unit_state_matches(
    want: &crate::ledger::UnitSnap,
    got: &crate::ledger::UnitSnap,
) -> bool {
    let stopped = |a: &str| a == "inactive" || a == "failed";
    got.load_state == want.load_state
        && got.unit_file_state == want.unit_file_state
        && (want.id == "nagiwrap-tls-stage.service"
            || got.active_state == want.active_state
            || (want.id.starts_with("nagiwrap-")
                && stopped(&want.active_state)
                && stopped(&got.active_state)))
}

#[cfg(test)]
mod unit_state_tests {
    use super::unit_state_matches;
    use crate::ledger::UnitSnap;
    fn u(id: &str, load: &str, active: &str, file: &str) -> UnitSnap {
        UnitSnap {
            id: id.into(),
            load_state: load.into(),
            active_state: active.into(),
            unit_file_state: file.into(),
        }
    }
    #[test]
    fn a_stopped_unit_of_nagiwrap_may_be_failed_or_inactive() {
        let a = "nagiwrap-auth.service";
        // removed: failed when uninstall ended, inactive after a reboot
        assert!(unit_state_matches(
            &u(a, "not-found", "failed", ""),
            &u(a, "not-found", "inactive", "")
        ));
        assert!(unit_state_matches(
            &u(a, "not-found", "inactive", ""),
            &u(a, "not-found", "failed", "")
        ));
        // rolled back (files kept, disabled)
        assert!(unit_state_matches(
            &u(a, "loaded", "failed", "disabled"),
            &u(a, "loaded", "inactive", "disabled")
        ));
        // still drift: running, loaded again, enabled again
        assert!(!unit_state_matches(
            &u(a, "not-found", "failed", ""),
            &u(a, "not-found", "active", "")
        ));
        assert!(!unit_state_matches(
            &u(a, "loaded", "inactive", "disabled"),
            &u(a, "loaded", "active", "disabled")
        ));
        assert!(!unit_state_matches(
            &u(a, "not-found", "failed", ""),
            &u(a, "loaded", "inactive", "disabled")
        ));
        assert!(!unit_state_matches(
            &u(a, "loaded", "failed", "disabled"),
            &u(a, "loaded", "inactive", "enabled")
        ));
        // other units are compared exactly
        let h = "httpd.service";
        assert!(!unit_state_matches(
            &u(h, "loaded", "failed", "enabled"),
            &u(h, "loaded", "inactive", "enabled")
        ));
        assert!(unit_state_matches(
            &u(h, "loaded", "active", "enabled"),
            &u(h, "loaded", "active", "enabled")
        ));
    }
}

#[cfg(test)]
mod instance_tests {
    use super::loaded_instances;

    /// P43-A02: only an instance systemd has loaded, or one not inactive,
    /// counts; a referenced instance of the masked template does not; a line
    /// that cannot be read refuses.
    #[test]
    fn loaded_instances_are_told_from_references() {
        assert!(loaded_instances("").unwrap().is_empty());
        let out = "httpd@a.service loaded active running Apache\n\u{25cf} httpd@b.service loaded failed failed Apache\nhttpd@c.service masked inactive dead httpd@c.service\nhttpd@d.service not-found inactive dead httpd@d.service\nhttpd@e.service masked activating start x\nhttpd@.service loaded inactive dead x\n";
        assert_eq!(
            loaded_instances(out).unwrap(),
            ["httpd@a.service", "httpd@b.service", "httpd@e.service"]
        );
        assert!(loaded_instances("httpd@a.service\n").is_err());
    }
}
