//! Phase 4-2-EL7 (design `docs/phase4/19`): what the formal introduction
//! on EL7 (CentOS 7, systemd 219) needs besides the common layout.
//!
//! - The RPM authenticity of the CGIs and HTML files that are copied
//!   (Phase 4-2-EL7-R1, P42-EL7-B03): rpm's own verifier (rpm-python's
//!   `hdrCheck`, all checks enabled) must report the installed `nagios`
//!   header's RSA/SHA256 signature `OK` against the RPM keyring; the file
//!   list is read from the signed region only, the file digests are
//!   SHA-256, and every copied file is read once, hashed and compared with
//!   its signed digest before its bytes are written.
//! - The verified copies (`deploy::EL7_STORE`): the 13 CGIs of the table,
//!   the served HTML files, the CGI manifest the view checks on every
//!   request, and the store's own record, written first, which lists
//!   everything the store holds (the proof that its content is Nagiwrap's,
//!   as the TLS store's record is).
//! - The skeleton of the view root (`deploy::EL7_ROOT`): fixed directories
//!   and one file, checked and removed only when nothing is mounted below
//!   it.
//! - The Nagios configuration directory: EL7 ships `/etc/nagios` 0775
//!   root:root, so the strict path rule cannot verify cgi.cfg and the
//!   passwd file. Apply removes the group write of that one directory
//!   (Owner decision); [`AsIfHardened`] lets the diagnosis judge the rest of
//!   the preconditions as they will be after that change, and the
//!   preconditions are checked again for real after it (the recheck step).
//!
//! Nothing here changes an RPM file: the sources are only read.

use crate::host::{Cmd, CmdOut, Host, Kind, Meta, PathTrust, StoreFile, Unavail};
use std::collections::{BTreeMap, BTreeSet};

/// The package whose files are copied.
pub const PACKAGE: &str = "nagios";
pub const CGI_SRC_DIR: &str = "/usr/lib64/nagios/cgi-bin";
pub const HTML_SRC_DIR: &str = "/usr/share/nagios/html";
/// The store's own record (relative to the store).
pub const RECORD: &str = "record";
/// The CGI manifest the view reads (`nagios_cgi_manifest`).
pub const MANIFEST: &str = "cgi-manifest";
const RECORD_HEADER: &str = "nagiwrap-el7-store 1";
/// Largest file copied.
pub const MAX_COPY: u64 = 16 * 1024 * 1024;
/// Most entries the store may hold.
const MAX_ENTRIES: usize = 4096;
/// `RPMFILE_GHOST`: listed, not installed by the package.
const RPMFILE_GHOST: u32 = 1 << 6;
/// `PGPHASHALGO_SHA256` in `FILEDIGESTALGO`.
const DIGEST_SHA256: &str = "8";

// ------------------------------------------------- the configuration dir

/// `/etc/nagios` as apply would change it on EL7: a directory of root's,
/// group-writable and not world-writable (the only state the change is
/// made from). `None` otherwise.
pub fn conf_dir_to_harden(host: &dyn Host) -> Option<Meta> {
    match host.lstat(crate::deploy::NAGIOS_CONF_DIR) {
        Ok(m)
            if m.kind == Kind::Dir && m.uid == 0 && m.mode & 0o002 == 0 && m.mode & 0o020 != 0 =>
        {
            Some(m)
        }
        _ => None,
    }
}

/// Phase 4-6 (AT-R1-NB01, the Owner's limited mode change of Phase 4-2-EL7,
/// which names cgi.cfg): the CGI configuration in `/etc/nagios`. EPEL7 ships
/// it 0664 root:root; a diagnostic read is verified only when the file
/// itself can be changed by root alone, so apply removes its group write
/// (owner and group unchanged, this one file, the change in the ledger).
pub const CGI_CFG: &str = "/etc/nagios/cgi.cfg";

/// Phase 4-6: the CGI configuration when its group write is to be removed:
/// a regular file of root:root with one link, group-writable, not
/// world-writable (a world-writable one is refused, not changed). Observed
/// as the RPM CGIs are ([`source_entry`]: no symlink followed; the strict
/// path rule would refuse it below EPEL7's group-writable `/etc/nagios`).
pub fn conf_file_to_harden(host: &dyn Host) -> Option<Meta> {
    match source_entry(host, CGI_CFG) {
        Ok(Some(e))
            if e.meta.kind == Kind::File
                && e.nlink == 1
                && e.meta.uid == 0
                && e.meta.gid == 0
                && e.meta.mode & 0o002 == 0
                && e.meta.mode & 0o020 != 0 =>
        {
            Some(e.meta)
        }
        _ => None,
    }
}

/// Phase 4-6-R1 (P46-B01): why the runtime trust rule of `cgi.cfg` would
/// refuse it, checked from metadata (the same conditions as
/// `safefs::read_trusted_config`: regular file, root-owned, not writable
/// by group or others, one link, no access ACL, and a trusted path).
/// `None` means the file itself and its path pass that rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CgiCfgIssue {
    None,
    Missing,
    Unreadable,
    Symlink,
    NotRegular,
    Owner,
    Links,
    GroupWritable,
    OtherWritable,
    Acl,
    ParentGroupWritable,
    ParentOtherWritable,
    ParentOwner,
    ParentUntrusted,
}

impl CgiCfgIssue {
    pub fn code(self) -> &'static str {
        match self {
            CgiCfgIssue::None => "ok",
            CgiCfgIssue::Missing => "missing",
            CgiCfgIssue::Unreadable => "unreadable",
            CgiCfgIssue::Symlink => "symlink",
            CgiCfgIssue::NotRegular => "not_regular",
            CgiCfgIssue::Owner => "owner",
            CgiCfgIssue::Links => "multiple_links",
            CgiCfgIssue::GroupWritable => "group_writable",
            CgiCfgIssue::OtherWritable => "other_writable",
            CgiCfgIssue::Acl => "acl",
            CgiCfgIssue::ParentGroupWritable => "parent_group_writable",
            CgiCfgIssue::ParentOtherWritable => "parent_other_writable",
            CgiCfgIssue::ParentOwner => "parent_owner",
            CgiCfgIssue::ParentUntrusted => "parent_untrusted",
        }
    }

    pub fn is_ok(self) -> bool {
        self == CgiCfgIssue::None
    }

    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "ok" => CgiCfgIssue::None,
            "missing" => CgiCfgIssue::Missing,
            "unreadable" => CgiCfgIssue::Unreadable,
            "symlink" => CgiCfgIssue::Symlink,
            "not_regular" => CgiCfgIssue::NotRegular,
            "owner" => CgiCfgIssue::Owner,
            "multiple_links" => CgiCfgIssue::Links,
            "group_writable" => CgiCfgIssue::GroupWritable,
            "other_writable" => CgiCfgIssue::OtherWritable,
            "acl" => CgiCfgIssue::Acl,
            "parent_group_writable" => CgiCfgIssue::ParentGroupWritable,
            "parent_other_writable" => CgiCfgIssue::ParentOtherWritable,
            "parent_owner" => CgiCfgIssue::ParentOwner,
            "parent_untrusted" => CgiCfgIssue::ParentUntrusted,
            _ => return None,
        })
    }

    pub fn is_parent(self) -> bool {
        matches!(
            self,
            CgiCfgIssue::ParentGroupWritable
                | CgiCfgIssue::ParentOtherWritable
                | CgiCfgIssue::ParentOwner
                | CgiCfgIssue::ParentUntrusted
        )
    }
}

/// The metadata check behind [`CgiCfgIssue`] (read-only; the content is
/// checked by the runtime reader on the opened descriptor).
pub fn cgi_cfg_issue(host: &dyn Host) -> CgiCfgIssue {
    cgi_cfg_issue_at(host, CGI_CFG)
}

/// [`cgi_cfg_issue`] for the configured cgi.cfg path (a nagios.cfg in
/// another directory is followed by the facts collector).
pub fn cgi_cfg_issue_at(host: &dyn Host, path: &str) -> CgiCfgIssue {
    cgi_cfg_issue_impl(host, path)
}

/// A short reason (Japanese, English) for [`CgiCfgIssue`] in status, guide
/// and plan; no file content or size is included.
pub fn cgi_cfg_issue_words(issue: CgiCfgIssue) -> (String, String) {
    let (ja, en) = match issue {
        CgiCfgIssue::None => ("信頼条件を満たしています", "the trust rule holds"),
        CgiCfgIssue::Missing => ("cgi.cfg がありません", "cgi.cfg is missing"),
        CgiCfgIssue::Unreadable => ("cgi.cfg を確認できません", "cgi.cfg cannot be confirmed"),
        CgiCfgIssue::Symlink => ("cgi.cfg が symlink です", "cgi.cfg is a symlink"),
        CgiCfgIssue::NotRegular => (
            "cgi.cfg が通常のファイルではありません",
            "cgi.cfg is not a regular file",
        ),
        CgiCfgIssue::Owner => (
            "cgi.cfg の所有者が root ではありません",
            "cgi.cfg is not owned by root",
        ),
        CgiCfgIssue::Links => (
            "cgi.cfg に複数のリンクがあります（ハードリンク）",
            "cgi.cfg has more than one link (a hard link)",
        ),
        CgiCfgIssue::GroupWritable => (
            "cgi.cfg がグループ書込み可能です",
            "cgi.cfg is group-writable",
        ),
        CgiCfgIssue::OtherWritable => (
            "cgi.cfg がその他（全利用者）書込み可能です",
            "cgi.cfg is world-writable",
        ),
        CgiCfgIssue::Acl => (
            "cgi.cfg にアクセス ACL があります（または確認できません）",
            "cgi.cfg has an access ACL (or it cannot be confirmed)",
        ),
        CgiCfgIssue::ParentGroupWritable => (
            "cgi.cfg の親ディレクトリがグループ書込み可能です",
            "the directory holding cgi.cfg is group-writable",
        ),
        CgiCfgIssue::ParentOtherWritable => (
            "cgi.cfg の親ディレクトリがその他（全利用者）書込み可能です",
            "the directory holding cgi.cfg is world-writable",
        ),
        CgiCfgIssue::ParentOwner => (
            "cgi.cfg の親ディレクトリの所有者が root ではありません",
            "the directory holding cgi.cfg is not owned by root",
        ),
        CgiCfgIssue::ParentUntrusted => (
            "cgi.cfg の親ディレクトリの信頼を確認できません",
            "the trust of the directory holding cgi.cfg cannot be confirmed",
        ),
    };
    (ja.to_string(), en.to_string())
}

fn cgi_cfg_issue_impl(host: &dyn Host, path: &str) -> CgiCfgIssue {
    match host.source_entry(path) {
        Ok(None) => return CgiCfgIssue::Missing,
        Err(Unavail::NotFound) => return CgiCfgIssue::Missing,
        Err(Unavail::Symlink) => return CgiCfgIssue::Symlink,
        Err(Unavail::NotRegular) => return CgiCfgIssue::NotRegular,
        Err(_) => return CgiCfgIssue::Unreadable,
        Ok(Some(e)) => {
            if e.meta.kind == Kind::Symlink {
                return CgiCfgIssue::Symlink;
            }
            if e.meta.kind != Kind::File {
                return CgiCfgIssue::NotRegular;
            }
            if e.meta.uid != 0 {
                return CgiCfgIssue::Owner;
            }
            if e.nlink != 1 {
                return CgiCfgIssue::Links;
            }
            if e.meta.mode & 0o002 != 0 {
                return CgiCfgIssue::OtherWritable;
            }
            if e.meta.mode & 0o020 != 0 {
                return CgiCfgIssue::GroupWritable;
            }
            match host.access_acl(path) {
                Ok(false) => {}
                Ok(true) | Err(_) => return CgiCfgIssue::Acl,
            }
        }
    }
    // The path: strict read_text_diag reports a group-writable parent as
    // Unverified; fixture hosts without lstat_diag are checked through
    // their configuration directory.
    match host.lstat_diag(path) {
        Ok((_, crate::host::PathTrust::Verified)) => CgiCfgIssue::None,
        Ok((_, crate::host::PathTrust::Unverified)) => CgiCfgIssue::ParentGroupWritable,
        Err(Unavail::NotApplicable) => {
            let parent = parent_of(path).unwrap_or(crate::deploy::NAGIOS_CONF_DIR);
            match host.lstat(parent) {
                Ok(m) if m.kind == Kind::Dir => {
                    if m.uid != 0 {
                        CgiCfgIssue::ParentOwner
                    } else if m.mode & 0o002 != 0 {
                        CgiCfgIssue::ParentOtherWritable
                    } else if m.mode & 0o020 != 0 {
                        CgiCfgIssue::ParentGroupWritable
                    } else {
                        CgiCfgIssue::None
                    }
                }
                _ => CgiCfgIssue::ParentUntrusted,
            }
        }
        Err(_) => CgiCfgIssue::ParentUntrusted,
    }
}

/// EL8 to EL10: the RPM CGI directory and the allowed CGIs, which the view
/// runs in place (bound read-only), that root does not own or that are
/// group- or world-writable. The view refuses such a CGI (`cgi_open`), so
/// apply refuses before any change and the state names them (Phase 4-3-R1,
/// Rocky Linux 9: the signed build nagios-4.4.14-1.el9 ships its CGI
/// directory and CGIs 0775). Phase 4-3-R2 (P43R1-B02, the Owner's limited
/// mode change): apply removes the group write of those that are as the
/// signed header lists them ([`rpm_cgi_changes`]). `Err`: a path that
/// cannot be confirmed.
pub fn rpm_cgi_writable(host: &dyn Host) -> Result<Vec<String>, String> {
    let mut bad = Vec::new();
    let mut paths = vec![CGI_SRC_DIR.to_string()];
    paths.extend(
        crate::cgi::ALLOWED
            .iter()
            .map(|c| format!("{CGI_SRC_DIR}/{}", c.name)),
    );
    for p in paths {
        match host.lstat(&p) {
            // a writable directory: what is below it cannot be trusted
            // either (the privileged path rule refuses it), it alone is named
            Ok(m) if p == CGI_SRC_DIR && (m.uid != 0 || m.mode & 0o022 != 0) => {
                return Ok(vec![p]);
            }
            Ok(m) if m.uid != 0 || m.mode & 0o022 != 0 => bad.push(p),
            Ok(_) => {}
            // a missing CGI is not this check's concern: the view refuses
            // an incomplete directory itself and apply's readiness check
            // runs status.cgi
            Err(Unavail::NotFound) => {}
            Err(_) => return Err(p),
        }
    }
    Ok(bad)
}

/// The words for [`rpm_cgi_writable`]: (ja, en).
pub fn rpm_cgi_words(r: &Result<Vec<String>, String>) -> Option<(String, String)> {
    match r {
        Ok(b) if b.is_empty() => None,
        Ok(b) => Some((
            format!("インストールされている nagios パッケージの CGI ディレクトリまたは CGI がグループ書込み可能か root 以外の所有です（{}）。Nagiwrap はこの CGI を実行しません（Apache は停止したままです）。nagiwrap apply を実行すると、署名済みパッケージの記録どおりであることを確かめたうえで、グループ書込みだけを外します（内容は nagiwrap plan で確認できます。所有者・グループは変えず、元の mode は台帳に記録して rollback・uninstall で戻します）", b.join(", ")),
            format!("the CGI directory or a CGI of the installed nagios package is group-writable or not owned by root ({}); Nagiwrap does not run these CGIs (Apache stays stopped). nagiwrap apply removes only the group write once it has confirmed they are as the signed package lists them (see nagiwrap plan; owner and group unchanged; the modes before are recorded and put back by rollback and uninstall)", b.join(", ")),
        )),
        Err(p) => Some((
            format!("RPM の CGI {p} を確認できません"),
            format!("the RPM CGI {p} cannot be confirmed"),
        )),
    }
}

/// The mode apply sets: the group and world write removed, nothing else.
pub fn hardened_mode(mode: u32) -> u32 {
    mode & !0o022
}

/// Whether the host is EL7 by its `/etc/os-release` (major version 7).
pub fn is_el7(host: &dyn Host) -> bool {
    host.read_text("/etc/os-release", 64 * 1024)
        .map(|t| crate::parse::os_release(&t))
        .ok()
        .and_then(|m| m.get("VERSION_ID").cloned())
        .and_then(|v| v.split('.').next().map(str::to_string))
        .as_deref()
        == Some("7")
}

fn parent_of(path: &str) -> Option<&str> {
    path.rsplit_once('/')
        .map(|(p, _)| if p.is_empty() { "/" } else { p })
}

/// The host as the diagnosis of an EL7 apply sees it (Owner decision,
/// Phase 4-2-EL7): a diagnostic file directly in `/etc/nagios` whose path
/// was unverified only because that directory is group-writable (the strict
/// walk relaxes nothing but the file's own directory, and then requires the
/// file to be root's with one link) is reported verified, as it will be
/// once apply has removed the group write. Everything else is the host
/// itself. Used only to plan; the recheck after the change uses the host.
pub struct AsIfHardened<'a> {
    pub inner: &'a dyn Host,
}

impl AsIfHardened<'_> {
    fn lift(&self, path: &str, t: PathTrust) -> PathTrust {
        // Phase 4-6 (AT-R1-NB01): only what apply changes is lifted: the
        // directory's group write and the CGI configuration's group write
        // (`conf_file_to_harden`); otherwise the file itself must already be
        // one that only root can change (the relaxed read required one link
        // of root's), and the directory one that only root can change or
        // one apply hardens
        let dir_ok = || {
            conf_dir_to_harden(self.inner).is_some()
                || self
                    .inner
                    .lstat(crate::deploy::NAGIOS_CONF_DIR)
                    .is_ok_and(|m| m.kind == Kind::Dir && m.uid == 0 && m.mode & 0o022 == 0)
        };
        let file_ok = || {
            (path == CGI_CFG
                && conf_file_to_harden(self.inner).is_some()
                && self.inner.access_acl(CGI_CFG) == Ok(false))
                || self
                    .inner
                    .lstat_diag(path)
                    .is_ok_and(|(m, _)| m.uid == 0 && m.mode & 0o022 == 0)
        };
        if t == PathTrust::Unverified
            && parent_of(path) == Some(crate::deploy::NAGIOS_CONF_DIR)
            && (conf_dir_to_harden(self.inner).is_some()
                || (path == CGI_CFG && conf_file_to_harden(self.inner).is_some()))
            && dir_ok()
            && file_ok()
        {
            PathTrust::Verified
        } else {
            t
        }
    }
}

impl Host for AsIfHardened<'_> {
    fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
        self.inner.lstat(path)
    }
    fn read_text(&self, path: &str, max: u64) -> Result<String, Unavail> {
        self.inner.read_text(path, max)
    }
    fn read_text_diag(&self, path: &str, max: u64) -> Result<(String, PathTrust), Unavail> {
        self.inner
            .read_text_diag(path, max)
            .map(|(t, tr)| (t, self.lift(path, tr)))
    }
    fn lstat_diag(&self, path: &str) -> Result<(Meta, PathTrust), Unavail> {
        self.inner
            .lstat_diag(path)
            .map(|(m, tr)| (m, self.lift(path, tr)))
    }
    fn list_dir(&self, path: &str) -> Result<Vec<String>, Unavail> {
        self.inner.list_dir(path)
    }
    fn sssd_configured(&self) -> Result<bool, Unavail> {
        self.inner.sssd_configured()
    }
    fn read_db_store(&self, dir: &str) -> Result<StoreFile, Unavail> {
        self.inner.read_db_store(dir)
    }
    fn run(&self, cmd: Cmd) -> Result<CmdOut, Unavail> {
        self.inner.run(cmd)
    }
    fn check_passwords(&self, text: &str) -> crate::auth::Checks {
        self.inner.check_passwords(text)
    }
    fn now(&self) -> i64 {
        self.inner.now()
    }
    fn sha256_file(&self, path: &str, max: u64) -> Result<String, Unavail> {
        self.inner.sha256_file(path, max)
    }
    fn is_real_system(&self) -> bool {
        self.inner.is_real_system()
    }
    fn observe_entry(&self, path: &str, max: u64) -> Result<Option<crate::safefs::Entry>, Unavail> {
        self.inner.observe_entry(path, max)
    }
    fn source_entry(&self, path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
        let mut e = self.inner.source_entry(path)?;
        if path == CGI_CFG {
            if let (Some(m), Some(entry)) = (conf_file_to_harden(self.inner), e.as_mut()) {
                entry.meta.mode = hardened_mode(m.mode);
            }
        }
        Ok(e)
    }
    fn access_acl(&self, path: &str) -> Result<bool, Unavail> {
        self.inner.access_acl(path)
    }
}

/// How an EL7 introduction is made again after an RPM update of Nagios
/// (Phase 4-3, design 25 §6): the verified copies are only ever written by
/// a fresh introduction. Between the two commands Apache publishes Nagios
/// as before the introduction (uninstall puts it back), which the message
/// says rather than hides.
/// Phase 4-3 (P43-B01, kept): how an apply that is not a refresh (from
/// `rolled_back`, where Apache publishes Nagios already, or after a failure
/// of a first introduction) proceeds over copies of an older package.
pub const AGAIN_REINTRODUCE: &str = "re-introduce: `nagiwrap uninstall`, then `nagiwrap apply` (between the two commands Apache publishes Nagios again, as before the introduction)";

/// Phase 4-3-R1 (P43-A01): what an applied EL7 introduction does after an
/// RPM update of Nagios.
pub const AGAIN: &str = "run `nagiwrap apply`: it verifies the package installed now (signature and digests) and replaces the verified copies with Apache kept masked (the CGI pages answer 503 while the view is stopped; until then copies that do not match the installed files are refused with 502; Nagios is not restarted)";

/// Phase 4-3 (P43-B01): an apply over an existing store (a re-introduction
/// from `rolled_back`, or after a failure) needs the store to hold the
/// copies of the package installed now. After an RPM update of Nagios it
/// holds an older package's, and the store is never rewritten in place:
/// refuse while planning, before anything is changed (not part-way, at the
/// copy step). No store: nothing to compare (a fresh introduction).
pub fn check_store_current(host: &dyn Host) -> Result<(), String> {
    match store_currency(host)? {
        Currency::Current | Currency::Empty => Ok(()),
        Currency::Stale { held, now } => Err(format!(
            "{} holds the verified copies of {held} and the nagios package installed now is {now} (an RPM update since the introduction); the copies are not rewritten in place: {AGAIN_REINTRODUCE}",
            crate::deploy::EL7_STORE,
        )),
    }
}

/// Whether the store holds the verified copies of the package installed
/// now (Phase 4-3-R1, P43-A01).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Currency {
    /// No record (nothing copied yet).
    Empty,
    /// The record is the plan of the package installed now: the same
    /// signed header, files and digests (a rebuild under the same NEVRA has
    /// other digests and is not current).
    Current,
    /// The record holds another package's (or another build's) copies.
    Stale { held: String, now: String },
}

/// The store's record against the package installed now, verified with
/// its signature and digests (`authentic_package`, `plan_copies`): `Err`
/// when the record or the package cannot be confirmed (never "current").
pub fn store_currency(host: &dyn Host) -> Result<Currency, String> {
    let rec = format!("{}/{RECORD}", crate::deploy::EL7_STORE);
    let text = match host.read_text(&rec, MAX_JOURNAL) {
        Ok(t) => t,
        Err(crate::host::Unavail::NotFound) => return Ok(Currency::Empty),
        Err(e) => return Err(format!("{rec} cannot be read ({})", e.code())),
    };
    let j = parse_journal(&text).map_err(|x| format!("{rec}: {x}"))?;
    if j.kind != "store" {
        return Err(format!(
            "{rec}: not the record of the verified copies; left in place"
        ));
    }
    let pkg = authentic_package(host)?;
    let plan = plan_copies(&pkg)?;
    if j.plan.as_deref() == Some(sha_hex(plan.record.as_bytes()).as_str()) {
        if j.done {
            return Ok(Currency::Current);
        }
        // Phase 4-3-R1: copies of this very package an interrupted run left
        // incomplete are not current (they are made again)
        return Ok(Currency::Stale {
            held: format!("{} (incomplete)", pkg.nevra),
            now: pkg.nevra.clone(),
        });
    }
    Ok(Currency::Stale {
        held: j
            .package
            .clone()
            .unwrap_or_else(|| "another package".to_string()),
        now: pkg.nevra.clone(),
    })
}

/// Status reasons of an EL7 introduction (Phase 4-2-EL7, design 19 §8):
/// the configuration directory group-writable again, or CGI sources that
/// no longer match the verified copies' manifest (both what an RPM update
/// of Nagios does). Fail closed at run time either way (the authentication
/// re-checks the passwd path at every load; the view compares every CGI
/// with its source before running it); these only say why and what to do.
pub fn update_reasons(host: &dyn Host, l: &crate::ledger::Ledger) -> Vec<String> {
    let mut v = Vec::new();
    let el7 = l.managed.iter().any(|a| {
        a.target == crate::deploy::EL7_STORE && a.state == crate::ledger::AssetState::Managed
    });
    if !el7 || l.phase != crate::ledger::Phase::Applied {
        return v;
    }
    let again = AGAIN;
    if conf_dir_to_harden(host).is_some() {
        v.push(format!(
            "{} is group-writable again (an RPM update of Nagios can do this): Nagiwrap's sign-in refuses logins and CGI viewing and external commands are refused while it is; {again}",
            crate::deploy::NAGIOS_CONF_DIR
        ));
    }
    let manifest = format!("{}/{MANIFEST}", crate::deploy::EL7_STORE);
    match host.read_text(&manifest, 64 * 1024) {
        Ok(text) => {
            let changed: Vec<&str> = text
                .lines()
                .filter_map(|line| line.split_once("  "))
                .filter(|(sha, name)| {
                    let src = format!("{CGI_SRC_DIR}/{name}");
                    // the real host: the view's own rule for the sources
                    // (the RPM directory is group-writable on EL7, so the
                    // strict diagnostic read cannot hash them)
                    let got = if host.is_real_system() {
                        source_digest(&src)
                    } else {
                        host.sha256_file(&src, MAX_COPY).ok()
                    };
                    got.as_deref() != Some(*sha)
                })
                .map(|(_, name)| name)
                .collect();
            if !changed.is_empty() {
                v.push(format!(
                    "{} CGI(s) of Nagios no longer match the verified copies (an RPM update?), for example {}: they are refused until replaced; {again}",
                    changed.len(),
                    changed[0]
                ));
            }
        }
        Err(e) => v.push(format!(
            "{manifest} cannot be read ({}): the verified copies cannot be compared with their sources",
            e.code()
        )),
    }
    v
}

// ------------------------------------------------------------- the RPM

/// One file of the package header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkgFile {
    pub path: String,
    /// SHA-256, lower-case hex (empty for directories).
    pub digest: String,
    /// `st_mode` as rpm records it (type and permission bits).
    pub mode: u32,
    pub user: String,
    pub group: String,
    pub flags: u32,
}

/// The installed package as its (signed) header describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub nevra: String,
    /// The 16-hex key id of the header signature.
    pub key_id: String,
    pub files: Vec<PkgFile>,
}

/// Phase 4-2-EL7-R1 (P42-EL7-B03): the program of [`Cmd::RpmEl7Package`],
/// run by the unprivileged helper with `/usr/bin/python2.7 -E -s -B -c`
/// and the rpmdb directory as its argument. It uses rpm's own verifier
/// (rpm-python, which `yum` requires on every EL7): the one installed
/// `nagios` header is checked by `hdrCheck` with every check enabled
/// (`setVSFlags(0)`, whatever the rpm configuration says), which verifies
/// the RSA/SHA256 header signature against the keys of the RPM keyring
/// (looked up by the signature's full 64-bit key id: an unknown key is
/// `NOKEY`, a changed header `BAD`). The file list is then read from the
/// signed region only (`HEADERIMMUTABLE`): tags rpm added at installation
/// are outside the signature and are never read. Output: `C <headers>`,
/// then for exactly one header `V <rc> <message>`, and, when it verified,
/// `S <signature>` and the list (`N`, `F` lines, `E`), then `Z`.
pub const RPM_VERIFY_PY: &str = r#"import sys
import rpm
rpm.addMacro("_dbpath", sys.argv[1])
ts = rpm.TransactionSet()
ts.setVSFlags(0)
w = sys.stdout.write
hs = [h for h in ts.dbMatch("name", "nagios")]
w("C\t%d\n" % len(hs))
if len(hs) == 1:
    h = hs[0]
    rc, msg = rpm.TransactionSetCore.hdrCheck(ts, h.unload())
    w("V\t%d\t%s\n" % (rc, " ".join(str(msg).split())))
    if rc == rpm.RPMRC_OK:
        w(h.format("S\t%{RSAHEADER:pgpsig}\n"))
        w(rpm.hdr(h[rpm.RPMTAG_HEADERIMMUTABLE]).format("N\t%{NAME}\t%{EPOCH}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{FILEDIGESTALGO}\n[F\t%{FILEDIGESTS}\t%{FILEMODES:octal}\t%{FILEUSERNAME}\t%{FILEGROUPNAME}\t%{FILEFLAGS}\t%{FILENAMES}\n]E\n"))
w("Z\n")
"#;

fn hex_ok(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// The key id in an rpm `pgpsig` rendering (`RSA/SHA256, <date>, Key ID
/// <16 hex>`); only an RSA/SHA256 header signature is accepted.
fn key_id_of(sig: &str) -> Option<String> {
    if !sig.starts_with("RSA/SHA256,") {
        return None;
    }
    let id = sig.rsplit_once("Key ID ")?.1.trim().to_ascii_lowercase();
    hex_ok(&id, 16).then_some(id)
}

/// The short key id of rpm's verification message when it says the
/// RSA/SHA256 header signature verified (`Header V4 RSA/SHA256 Signature,
/// key ID 352c64e5: OK`); `None` for anything else (a digest-only check,
/// `NOKEY`, `NOTTRUSTED`, `BAD`, another algorithm). rpm 4.14 and later
/// (EL8 to EL10) add the verdicts of the header digests after it (`Header
/// SHA256 digest: OK Header SHA1 digest: OK`, Phase 4-3-R2 Rocky Linux 9
/// run): accepted only when each of them is a digest verdict `OK`.
fn verified_short_id(msg: &str) -> Option<&str> {
    let rest = msg
        .strip_prefix("Header V4 RSA/SHA256 Signature, key ID ")
        .or_else(|| msg.strip_prefix("Header V3 RSA/SHA256 Signature, key ID "))?;
    let (id, after) = rest.split_once(": OK")?;
    if !hex_ok(id, 8) {
        return None;
    }
    let mut more = after;
    while !more.is_empty() {
        let item = more.strip_prefix(" Header ")?;
        let (verdict, next) = match item.find(" Header ") {
            Some(i) => (&item[..i], &item[i..]),
            None => (item, ""),
        };
        let alg = verdict.strip_suffix(" digest: OK")?;
        if alg.is_empty() || !alg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        more = next;
    }
    Some(id)
}

/// Parse the output of [`Cmd::RpmEl7Package`] ([`RPM_VERIFY_PY`]): exactly
/// one `nagios` header, rpm's verification `OK` of its RSA/SHA256 header
/// signature (key id the signature's), SHA-256 file digests, every file
/// line well formed, and the list complete (its end marker, then `Z`).
/// Anything else: an error (fail closed).
pub fn parse_package(o: &CmdOut) -> Result<Package, String> {
    let mut lines = o.stdout.lines();
    match lines.next() {
        Some("C\t1") => {}
        Some("C\t0") => {
            return Err(
                "the nagios package is not installed (or rpm skipped its header: it failed rpm's verification)"
                    .into(),
            )
        }
        Some(c) if c.starts_with("C\t") => {
            return Err("more than one nagios package is installed".into())
        }
        _ => return Err("the rpm verification gave no result".into()),
    }
    let v = lines.next().and_then(|l| l.strip_prefix("V\t"));
    let Some((rc, msg)) = v.and_then(|v| v.split_once('\t')) else {
        return Err("the rpm verification gave no result".into());
    };
    let short = match (rc, verified_short_id(msg)) {
        ("0", Some(id)) => id.to_string(),
        ("4", _) => {
            return Err(format!(
                "the key that signed the nagios package is not in the RPM keyring ({msg}): its authenticity cannot be confirmed"
            ))
        }
        ("0", None) => {
            return Err(format!(
                "the nagios package has no RSA/SHA256 header signature that rpm verified ({msg}): its authenticity cannot be confirmed"
            ))
        }
        _ => {
            return Err(format!(
                "rpm did not verify the header of the nagios package ({msg}): its authenticity cannot be confirmed"
            ))
        }
    };
    let key_id = lines
        .next()
        .and_then(|l| l.strip_prefix("S\t"))
        .and_then(key_id_of)
        .filter(|k| k[8..] == short)
        .ok_or("the header signature does not name the key rpm verified it with")?;
    let mut pkg: Option<Package> = None;
    let mut ended = false;
    let mut complete = false;
    for line in lines.by_ref() {
        if let Some(rest) = line.strip_prefix("N\t") {
            if pkg.is_some() {
                return Err("more than one nagios package is installed".into());
            }
            let f: Vec<&str> = rest.split('\t').collect();
            let [name, epoch, version, release, arch, algo] = f.as_slice() else {
                return Err("the package header line is not as expected".into());
            };
            if *name != PACKAGE {
                return Err("the package header names another package".into());
            }
            if *algo != DIGEST_SHA256 {
                return Err(
                    "the package's file digests are not SHA-256 (they cannot verify the copies)"
                        .into(),
                );
            }
            let epoch = if *epoch == "(none)" { "0" } else { epoch };
            pkg = Some(Package {
                nevra: format!("{name}-{epoch}:{version}-{release}.{arch}"),
                key_id: key_id.clone(),
                files: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("F\t") {
            let p = pkg.as_mut().ok_or("a file line before the header")?;
            if ended {
                return Err("a file line after the end of the list".into());
            }
            let f: Vec<&str> = rest.splitn(6, '\t').collect();
            let [digest, mode, user, group, flags, path] = f.as_slice() else {
                return Err("a file line is not as expected".into());
            };
            let mode = u32::from_str_radix(mode, 8).map_err(|_| "a file mode is not valid")?;
            let flags: u32 = flags.parse().map_err(|_| "a file flag is not valid")?;
            if !(digest.is_empty() || hex_ok(digest, 64))
                || !path.starts_with('/')
                || path.contains('\t')
                || path.split('/').any(|c| c == "..")
            {
                return Err("a file line is not valid".into());
            }
            p.files.push(PkgFile {
                path: path.to_string(),
                digest: digest.to_string(),
                mode,
                user: user.to_string(),
                group: group.to_string(),
                flags,
            });
            if p.files.len() > 100_000 {
                return Err("the package lists too many files".into());
            }
        } else if line == "E" {
            if pkg.is_none() || ended {
                return Err("the package list is not as expected".into());
            }
            ended = true;
        } else if line == "Z" && ended {
            complete = true;
            break;
        } else {
            return Err("unexpected rpm output".into());
        }
    }
    if lines.next().is_some() || !complete {
        return Err("the rpm output is incomplete".into());
    }
    pkg.ok_or_else(|| "the nagios package is not installed".into())
}

/// The installed package, authenticated by rpm's own verifier
/// ([`RPM_VERIFY_PY`]): its RSA/SHA256 header signature verified against
/// the RPM keyring, its file list read from the signed region.
pub fn authentic_package(host: &dyn Host) -> Result<Package, String> {
    package_by(
        host,
        Cmd::RpmEl7Package,
        "rpm-python, /usr/bin/python2.7, is needed; yum requires it",
    )
}

/// Phase 4-3-R2 (P43R1-B02): the installed package authenticated the same
/// way on EL8 to EL10, by the interpreter whose rpm module dnf itself uses.
pub fn authentic_package_el8plus(host: &dyn Host) -> Result<Package, String> {
    let (cmd, needs) = match os_major(host).as_deref() {
        Some("8") => (
            Cmd::RpmEl8Package,
            "the rpm module of /usr/libexec/platform-python is needed; dnf requires it",
        ),
        _ => (
            Cmd::RpmEl9Package,
            "python3-rpm, /usr/bin/python3, is needed; dnf requires it",
        ),
    };
    package_by(host, cmd, needs)
}

fn package_by(host: &dyn Host, cmd: Cmd, needs: &str) -> Result<Package, String> {
    let o = host.run(cmd).map_err(|e| {
        format!(
            "the nagios package cannot be verified: {} ({needs})",
            e.code()
        )
    })?;
    parse_package(&o)
}

/// Phase 4-3-R2 (P43R1-B02): an RPM CGI directory or CGI as the view reads
/// it (no symlink anywhere on its path; a file's SHA-256 taken through its
/// descriptor; a directory has none). The strict diagnostic observation
/// refuses a file in a group-writable directory, which is what an RPM with
/// 0775 CGIs ships: this is the view's rule instead. Fixture hosts: their
/// own observation.
pub fn source_entry(host: &dyn Host, path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
    host.source_entry(path)
}

/// The major version of `/etc/os-release` (`VERSION_ID`).
pub fn os_major(host: &dyn Host) -> Option<String> {
    host.read_text("/etc/os-release", 64 * 1024)
        .map(|t| crate::parse::os_release(&t))
        .ok()
        .and_then(|m| m.get("VERSION_ID").cloned())
        .and_then(|v| v.split('.').next().map(str::to_string))
}

/// Phase 4-3-R2 (P43R1-B02): one mode change of an RPM's CGI directory or
/// CGI on EL8 to EL10 — the group write removed from what the signed header
/// of the installed nagios package lists with exactly the mode found (the
/// RPM's own state), owned by root:root, a regular file whose content is
/// the signed digest (a CGI) or the directory (`digest: None`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpmModeChange {
    pub path: String,
    pub from: u32,
    pub to: u32,
    pub digest: Option<String>,
}

/// Phase 4-3-R2 (P43R1-B02): the RPM CGI paths the view runs on EL8 to
/// EL10: the CGI directory and the 13 CGIs of the table.
pub fn rpm_cgi_paths() -> Vec<String> {
    let mut v = vec![CGI_SRC_DIR.to_string()];
    v.extend(
        crate::cgi::ALLOWED
            .iter()
            .map(|c| format!("{CGI_SRC_DIR}/{}", c.name)),
    );
    v
}

/// Phase 4-3-R2 (P43R1-B02): the group-writable RPM CGI paths (EL8 to
/// EL10) and what removing their group write needs, judged against the
/// authenticated package: refused (an error) when one is world-writable,
/// not root's, not as the signed header lists it (another mode, owner,
/// group or type: changed since the installation), or when the package
/// cannot be authenticated. The CGI digests are compared with the content
/// when the change is made (through the descriptor it is made with).
/// Nothing writable: empty, and the package is not read.
pub fn rpm_cgi_changes(host: &dyn Host) -> Result<Vec<RpmModeChange>, String> {
    let mut writable: Vec<(String, Meta)> = Vec::new();
    for p in rpm_cgi_paths() {
        // the view's rule (a CGI below a group-writable directory is not
        // refused by it: that directory is what is judged first)
        match source_entry(host, &p).and_then(|e| e.map(|e| e.meta).ok_or(Unavail::NotFound)) {
            Ok(m) if m.uid != 0 || m.mode & 0o002 != 0 => {
                return Err(format!(
                    "{p} is writable by everybody or not owned by root; Nagiwrap does not run or change it"
                ))
            }
            Ok(m) if m.mode & 0o020 != 0 => writable.push((p, m)),
            Ok(_) => {}
            Err(Unavail::NotFound) => {}
            Err(_) => return Err(format!("the RPM CGI {p} cannot be confirmed")),
        }
    }
    if writable.is_empty() {
        return Ok(Vec::new());
    }
    let pkg = authentic_package_el8plus(host)?;
    let by_path: BTreeMap<&str, &PkgFile> =
        pkg.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut out = Vec::new();
    for (p, m) in writable {
        let dir = p == CGI_SRC_DIR;
        let Some(f) = by_path.get(p.as_str()) else {
            return Err(format!(
                "{p} is not in the signed file list of {}; Nagiwrap does not change it",
                pkg.nevra
            ));
        };
        let kind_ok = if dir {
            m.kind == Kind::Dir && f.mode & 0o170000 == 0o040000
        } else {
            m.kind == Kind::File && regular(f)
        };
        if !kind_ok
            || f.user != "root"
            || f.group != "root"
            || m.gid != 0
            || f.mode & 0o7777 != m.mode & 0o7777
        {
            return Err(format!(
                "{p} is not as the signed header of {} lists it (mode {:04o}, {}:{}); Nagiwrap does not change it",
                pkg.nevra,
                f.mode & 0o7777,
                f.user,
                f.group
            ));
        }
        // one link, no access ACL: judged before any change (and again
        // through the descriptor the change is made with). Rocky Linux 9
        // run 2: an ACL found only when the change was made failed the apply
        // after other modes had changed
        let entry = source_entry(host, &p).ok().flatten();
        if !dir && entry.as_ref().is_none_or(|e| e.nlink != 1) {
            return Err(format!(
                "{p} has more than one link (or cannot be confirmed); Nagiwrap does not change it"
            ));
        }
        match host.access_acl(&p) {
            Ok(false) => {}
            Ok(true) => {
                return Err(format!(
                    "{p} has an access ACL; Nagiwrap does not change its mode (the group bits are the ACL mask there)"
                ))
            }
            Err(_) => return Err(format!("the ACL of {p} cannot be confirmed")),
        }
        // the content, judged before any change (and again through the
        // descriptor the change is made with)
        let got = entry.and_then(|e| e.sha256);
        if !dir && got.as_deref() != Some(f.digest.as_str()) {
            return Err(format!(
                "{p}: its content is not the signed digest of {}; Nagiwrap does not change it (the view does not run it)",
                pkg.nevra
            ));
        }
        out.push(RpmModeChange {
            from: m.mode & 0o7777,
            to: hardened_mode(m.mode & 0o7777),
            digest: (!dir).then(|| f.digest.clone()),
            path: p,
        });
    }
    Ok(out)
}

// ------------------------------------------------------------ the plan

/// One copied file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copy {
    /// The RPM file read.
    pub src: String,
    /// The path in the store (relative, `/`-separated).
    pub rel: String,
    /// The signed SHA-256.
    pub digest: String,
    /// The mode of the RPM file (permission bits).
    pub src_mode: u32,
    /// The mode of the copy.
    pub mode: u32,
}

/// What the store will hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopyPlan {
    pub nevra: String,
    pub key_id: String,
    /// Directories (relative), parents first.
    pub dirs: Vec<String>,
    pub copies: Vec<Copy>,
    /// The CGI manifest text.
    pub manifest: String,
    /// The store's record text.
    pub record: String,
    /// Reserved; always empty (Phase 4-6, G09: a file on disk that does
    /// not match its signed digest is never skipped: the whole copy step
    /// fails in `read_verified`, nothing is published).
    pub skipped: Vec<String>,
}

fn sha_hex(b: &[u8]) -> String {
    use sha2::Digest;
    let d = sha2::Sha256::digest(b);
    d.iter().map(|x| format!("{x:02x}")).collect()
}

fn regular(f: &PkgFile) -> bool {
    f.mode & 0o170000 == 0o100000 && f.flags & RPMFILE_GHOST == 0 && hex_ok(&f.digest, 64)
}

/// The copies from the authenticated package: the 13 CGIs of the table
/// (each must be in the package as a root-owned regular file) and the
/// HTML files the web serves (the same rules as the web's own list:
/// served types only, nothing denied, never the SSI directory).
pub fn plan_copies(pkg: &Package) -> Result<CopyPlan, String> {
    let by_path: BTreeMap<&str, &PkgFile> =
        pkg.files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut copies = Vec::new();
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    dirs.insert("cgi-bin".into());
    dirs.insert("html".into());
    let mut manifest_lines = Vec::new();
    for c in crate::cgi::ALLOWED {
        let src = format!("{CGI_SRC_DIR}/{}", c.name);
        let f = by_path
            .get(src.as_str())
            .filter(|f| regular(f) && f.user == "root" && f.group == "root")
            .ok_or_else(|| format!("{src} is not a root-owned regular file of {}", pkg.nevra))?;
        copies.push(Copy {
            src: src.clone(),
            rel: format!("cgi-bin/{}", c.name),
            digest: f.digest.clone(),
            src_mode: f.mode & 0o7777,
            mode: 0o755,
        });
        manifest_lines.push(format!("{}  {}", f.digest, c.name));
    }
    manifest_lines.sort();
    let prefix = format!("{HTML_SRC_DIR}/");
    for f in &pkg.files {
        let Some(rel) = f.path.strip_prefix(&prefix) else {
            continue;
        };
        if !regular(f) || f.user != "root" {
            continue;
        }
        let segs: Vec<String> = rel.split('/').map(str::to_string).collect();
        if segs.iter().any(|s| s.is_empty() || s == "." || s == "..")
            || crate::web::statics::denied(&segs)
            || crate::web::statics::content_type(segs.last().map(String::as_str).unwrap_or(""))
                .is_none()
        {
            continue;
        }
        for i in 1..segs.len() {
            dirs.insert(format!("html/{}", segs[..i].join("/")));
        }
        copies.push(Copy {
            src: f.path.clone(),
            rel: format!("html/{rel}"),
            digest: f.digest.clone(),
            src_mode: f.mode & 0o7777,
            mode: 0o644,
        });
    }
    if copies.len() + dirs.len() + 2 > MAX_ENTRIES {
        return Err("the package lists too many files to copy".into());
    }
    let mut dirs: Vec<String> = dirs.into_iter().collect();
    dirs.sort_by_key(|d| (d.matches('/').count(), d.clone()));
    let manifest = manifest_lines.join("\n") + "\n";
    let mut plan = CopyPlan {
        nevra: pkg.nevra.clone(),
        key_id: pkg.key_id.clone(),
        dirs,
        copies,
        manifest,
        record: String::new(),
        skipped: Vec::new(),
    };
    plan.record = record_text(&plan);
    Ok(plan)
}

/// The plan text (what the store will hold); its digest is the `plan` line
/// of the store's record, so a later apply knows whether the store holds
/// this very plan.
fn record_text(p: &CopyPlan) -> String {
    let mut s = format!("{RECORD_HEADER}\npackage {}\nkey {}\n", p.nevra, p.key_id);
    for d in &p.dirs {
        s.push_str(&format!("d 0755 {d}\n"));
    }
    for c in &p.copies {
        s.push_str(&format!("f {:04o} {} {}\n", c.mode, c.digest, c.rel));
    }
    s.push_str(&format!(
        "f 0644 {} {MANIFEST}\n",
        sha_hex(p.manifest.as_bytes())
    ));
    s
}

// ------------------------------------------------------- the records
//
// Phase 4-2-EL7-R1 (P42-EL7-B01): what the store and the view root hold is
// Nagiwrap's only when a record of Nagiwrap's shows it was made by
// Nagiwrap; a name, an owner, a mode, a link count or a content is never
// that evidence.
//
// A record (`record` for the store, `root-record` for the view root, both
// at the top of the store) names its own device/inode (`self`): it is made
// as an unnamed file (`O_TMPFILE`), complete, before it gets its name
// (`linkat`), so a record either exists complete or not at all, and a file
// that merely looks like one is not Nagiwrap's (it cannot name its own
// inode by chance). Entries are then appended (one `pwrite` of a whole
// line, synced) as the work goes:
//
// - `f <rel> <dev>:<ino> <mode> <sha256>`: a file, made unnamed and
//   complete, recorded **before** it gets its name; `c <rel> <ctime>`
//   after it got it (its change time: an inode number freed and reused for
//   another file later has a later one). A crash before the name leaves
//   nothing (the unnamed file goes with the process); a crash between the
//   name and `c` leaves a file whose identity is still recorded.
// - `i <rel>` before a directory is made, `d <rel> <dev>:<ino>` after: a
//   crash between them leaves a directory without evidence: it is kept and
//   named (the formal ledger's rule for the same window).
// - `x <dev>:<ino> <from> <to>` (view root record): the identity of the
//   Nagios configuration directory right before apply changes its mode
//   (Owner decision; NB02): the mode goes back only on that very directory.
// - `done` (store record): every planned copy and the manifest are there.
//
// Removal (uninstall): everything present must be shown by the record
// (files: identity, change time once recorded, owner, mode, one link, the
// recorded digest; directories: identity), or nothing is removed; then
// files, directories deepest first (only empty ones), and the record last.
// A removal stopped part-way completes on the next run (what is gone is
// not looked for). Linux cannot unlink "this inode": every removal checks
// the identity right before `unlinkat`; only root can change these
// directories.

/// Phase 4-2-EL7-R1: the hidden entry point that gives Nagiwrap's mounts
/// below the view root the flags their units name (`ExecStartPre=` of the
/// EL7 view socket, as root). systemd 219 mounts a bind with util-linux
/// 2.23, which applies `ro` to a bind mount but not `nosuid`, `nodev` and
/// `noexec` (found on CentOS 7: the RPM's CGI directory, bound for the
/// source comparison, stayed executable), and a mount below a shared mount
/// is shared unless made private.
pub const EL7_FLAGS_ARG: &str = "__el7-root-flags";

/// The view root's record (at the top of the store).
pub const ROOT_RECORD: &str = "root-record";
const JOURNAL_MAGIC: &str = "nagiwrap-el7-record 2";
/// Largest record read.
const MAX_JOURNAL: u64 = 1024 * 1024;

/// A file a record shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEnt {
    pub id: (u64, u64),
    pub mode: u32,
    pub digest: String,
    /// The change time once it got its name (`None`: a crash between the
    /// name and the `c` entry).
    pub ctime: Option<i64>,
}

/// A parsed record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Journal {
    pub self_id: (u64, u64),
    /// `kind store` / `kind root` and, for the store, `package`, `key`,
    /// `plan`.
    pub kind: String,
    pub package: Option<String>,
    pub plan: Option<String>,
    /// Directories: `None` while only the intent is recorded.
    pub dirs: BTreeMap<String, Option<(u64, u64)>>,
    /// R1: a directory's change time as Nagiwrap last left it (`t`);
    /// `None` right after it was made or while Nagiwrap changes what is in
    /// it (`p`). XFS gives a removed directory's inode number to the next
    /// one made: the change time tells a directory made again apart.
    pub dir_ctime: BTreeMap<String, i64>,
    pub files: BTreeMap<String, FileEnt>,
    /// The last `x` entry: (identity, mode before, mode set).
    pub conf: Option<((u64, u64), u32, u32)>,
    pub done: bool,
}

fn parse_dev_ino(s: &str) -> Option<(u64, u64)> {
    let (d, i) = s.split_once(':')?;
    let ok = |x: &str| !x.is_empty() && x.len() <= 20 && x.bytes().all(|b| b.is_ascii_digit());
    if !ok(d) || !ok(i) {
        return None;
    }
    Some((d.parse().ok()?, i.parse().ok()?))
}

fn rel_ok(r: &str) -> bool {
    !r.is_empty()
        && r.len() < 1024
        && !r.starts_with('/')
        && !r.contains(' ')
        && r.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && r != RECORD
        && r != ROOT_RECORD
}

impl Journal {
    /// Apply one entry line (no newline). Strict: anything unknown or out
    /// of order is an error (the record is then not Nagiwrap's).
    pub fn apply(&mut self, line: &str) -> Result<(), String> {
        let bad = || format!("the record entry is not valid: {:.80}", line);
        let f: Vec<&str> = line.split(' ').collect();
        match f.as_slice() {
            ["i", rel] if rel_ok(rel) => {
                self.dirs.insert(rel.to_string(), None);
            }
            ["d", rel, id] if rel_ok(rel) => {
                let id = parse_dev_ino(id).ok_or_else(bad)?;
                match self.dirs.get_mut(*rel) {
                    Some(slot @ None) => *slot = Some(id),
                    _ => return Err(bad()),
                }
            }
            ["t", rel, ct] if matches!(self.dirs.get(*rel), Some(Some(_))) => {
                let ct: i64 = ct.parse().map_err(|_| bad())?;
                self.dir_ctime.insert(rel.to_string(), ct);
            }
            ["p", rel] if matches!(self.dirs.get(*rel), Some(Some(_))) => {
                self.dir_ctime.remove(*rel);
            }
            ["f", rel, id, mode, digest] if rel_ok(rel) && hex_ok(digest, 64) => {
                let id = parse_dev_ino(id).ok_or_else(bad)?;
                let mode = match *mode {
                    "0755" => 0o755,
                    "0644" => 0o644,
                    _ => return Err(bad()),
                };
                self.files.insert(
                    rel.to_string(),
                    FileEnt {
                        id,
                        mode,
                        digest: digest.to_string(),
                        ctime: None,
                    },
                );
            }
            ["c", rel, ct] if rel_ok(rel) => {
                let ct: i64 = ct.parse().map_err(|_| bad())?;
                match self.files.get_mut(*rel) {
                    Some(fe) if fe.ctime.is_none() => fe.ctime = Some(ct),
                    _ => return Err(bad()),
                }
            }
            ["x", id, from, to] if self.kind == "root" => {
                let id = parse_dev_ino(id).ok_or_else(bad)?;
                let m = |s: &str| {
                    (s.len() == 4 && s.bytes().all(|b| (b'0'..=b'7').contains(&b)))
                        .then(|| u32::from_str_radix(s, 8).ok())
                        .flatten()
                };
                self.conf = Some((id, m(from).ok_or_else(bad)?, m(to).ok_or_else(bad)?));
            }
            ["done"] if self.kind == "store" && !self.done => self.done = true,
            _ => return Err(bad()),
        }
        if self.dirs.len() + self.files.len() > MAX_ENTRIES {
            return Err("the record lists too many entries".into());
        }
        Ok(())
    }
}

/// The header of a new record: `kind`, and for the store the package and
/// the plan's digest.
pub fn journal_head(kind: &str, plan: Option<&CopyPlan>) -> Vec<String> {
    let mut v = vec![format!("kind {kind}")];
    if let Some(p) = plan {
        v.push(format!("package {}", p.nevra));
        v.push(format!("plan {}", sha_hex(p.record.as_bytes())));
    }
    v
}

/// Parse a record. Every line must end with a newline (a record is made
/// complete before it is named, and every entry is one whole line).
pub fn parse_journal(text: &str) -> Result<Journal, String> {
    let bad = || "the record is not Nagiwrap's (or it is damaged)".to_string();
    if !text.ends_with('\n') {
        return Err(bad());
    }
    let mut l = text[..text.len() - 1].split('\n');
    if l.next() != Some(JOURNAL_MAGIC) {
        return Err(bad());
    }
    let self_id = l
        .next()
        .and_then(|x| x.strip_prefix("self "))
        .and_then(parse_dev_ino)
        .ok_or_else(bad)?;
    let kind = match l.next() {
        Some("kind store") => "store",
        Some("kind root") => "root",
        _ => return Err(bad()),
    };
    let mut j = Journal {
        self_id,
        kind: kind.into(),
        ..Default::default()
    };
    if kind == "store" {
        j.package = Some(
            l.next()
                .and_then(|x| x.strip_prefix("package "))
                .filter(|p| !p.is_empty() && !p.contains(' '))
                .ok_or_else(bad)?
                .to_string(),
        );
        j.plan = Some(
            l.next()
                .and_then(|x| x.strip_prefix("plan "))
                .filter(|h| hex_ok(h, 64))
                .ok_or_else(bad)?
                .to_string(),
        );
    }
    for line in l {
        j.apply(line)?;
    }
    // every entry lies in a directory the record shows (or at the top)
    for p in j.files.keys().chain(j.dirs.keys()) {
        if let Some((d, _)) = p.rsplit_once('/') {
            if !j.dirs.contains_key(d) {
                return Err(bad());
            }
        }
    }
    Ok(j)
}

/// One mount of `/proc/self/mountinfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountEnt {
    pub id: u64,
    pub parent: u64,
    pub dev: (u32, u32),
    pub root: String,
    pub point: String,
    pub opts: Vec<String>,
    pub optional: Vec<String>,
    pub fstype: String,
    pub super_opts: Vec<String>,
}

/// Parse a `mountinfo` text (`None` for a line that is not as the kernel
/// writes it: the caller then cannot judge and refuses).
pub fn parse_mountinfo(text: &str) -> Option<Vec<MountEnt>> {
    let mut v = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let sep = f.iter().position(|x| *x == "-")?;
        if sep < 6 || f.len() < sep + 4 {
            return None;
        }
        let (ma, mi) = f[2].split_once(':')?;
        v.push(MountEnt {
            id: f[0].parse().ok()?,
            parent: f[1].parse().ok()?,
            dev: (ma.parse().ok()?, mi.parse().ok()?),
            root: unescape(f[3]),
            point: unescape(f[4]),
            opts: f[5].split(',').map(str::to_string).collect(),
            optional: f[6..sep].iter().map(|s| s.to_string()).collect(),
            fstype: f[sep + 1].to_string(),
            super_opts: f[sep + 3].split(',').map(str::to_string).collect(),
        });
    }
    Some(v)
}

/// What one of Nagiwrap's mount units mounts (from its unit text).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitMount {
    pub what: String,
    pub point: String,
    /// `None`: a bind mount.
    pub fstype: Option<String>,
    pub options: Vec<String>,
}

pub fn unit_mount(text: &str) -> Option<UnitMount> {
    let g = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(str::to_string)
    };
    Some(UnitMount {
        what: g("What=")?,
        point: g("Where=")?,
        fstype: g("Type="),
        options: g("Options=")
            .unwrap_or_default()
            .split(',')
            .map(str::to_string)
            .collect(),
    })
}

/// What the caller reads for a mount: for a bind, the device of its source
/// (`major:minor`) and whether the mount point shows the source's
/// device/inode; for a tmpfs (R2, P42-EL7-R1-B01), the device seen at the
/// mount point and whether it is an empty directory of root's with mode
/// 0755, as Nagiwrap's masks always are (`None`: it cannot be read).
pub type MountIdent<'a> = dyn Fn(&UnitMount) -> Option<((u32, u32), bool)> + 'a;

/// P42-EL7-B02: judge the mounts at or below `root` (one mount table):
/// each must be exactly one of Nagiwrap's mount units, mounted once (no
/// mount stacked on it or under it that is not Nagiwrap's), on the parent
/// it is meant to be on (the deepest of Nagiwrap's mount points above it,
/// or a mount outside the view root), with no propagation toward other
/// mounts (private, or a peer group of its own), with the
/// unit's read-only, `nosuid`, `nodev` and `noexec` flags, and with the
/// unit's source: a bind shows the device of its source (`major:minor`)
/// and `ident` — the device/inode seen through the mount point compared
/// with the source's, read by the caller — must hold; a tmpfs is a 64k
/// tmpfs, proc is proc. Returns the mount points (Nagiwrap's); any other
/// mount, or one that cannot be judged: an error naming it (nothing is to
/// be stopped, unmounted or removed then).
pub fn judge_mounts(
    table: &[MountEnt],
    root: &str,
    units: &[UnitMount],
    ident: &MountIdent,
) -> Result<Vec<String>, String> {
    judge_mounts_opts(table, root, units, ident, true)
}

/// [`judge_mounts`]; `strict == false` leaves out the propagation and the
/// flags (the step that sets them: [`EL7_FLAGS_ARG`]).
pub fn judge_mounts_opts(
    table: &[MountEnt],
    root: &str,
    units: &[UnitMount],
    ident: &MountIdent,
    strict: bool,
) -> Result<Vec<String>, String> {
    let under = |p: &str| p == root || p.starts_with(&format!("{root}/"));
    let mut out = Vec::new();
    for m in table.iter().filter(|m| under(&m.point)) {
        let refuse = |why: &str| {
            Err(format!(
                "{} is mounted and is not Nagiwrap's mount ({why}); left in place (nothing is stopped or removed)",
                m.point
            ))
        };
        let Some(u) = units.iter().find(|u| u.point == m.point) else {
            return refuse("no Nagiwrap mount unit has this mount point");
        };
        if table.iter().filter(|x| x.point == m.point).count() != 1 {
            return refuse("more than one mount at the same mount point");
        }
        // propagation: none toward the host's paths. Each mount is in a
        // peer group of its own (`shared:N` that no other mount of this
        // namespace has) or private, never a slave: a mount made on top of
        // it never reaches the host path, and a copy of it in a namespace
        // made later (a service with PrivateTmp=, ProtectSystem=, which
        // systemd makes a slave) receives its unmount (P42-EL7-R1: with
        // private mounts the copies stayed, and on the 3.10 kernel the
        // directories could not be removed)
        if strict {
            for o in &m.optional {
                let own = o.strip_prefix("shared:").is_some_and(|g| {
                    !table.iter().any(|x| {
                        x.id != m.id
                            && x.optional.iter().any(|y| {
                                y.strip_prefix("shared:") == Some(g)
                                    || y.strip_prefix("master:") == Some(g)
                            })
                    })
                });
                if !own {
                    return refuse("its propagation is not its own (it receives or sends mount events of other mounts)");
                }
            }
        }
        for flag in ["ro", "nosuid", "nodev", "noexec"] {
            if strict && u.options.iter().any(|o| o == flag) != m.opts.iter().any(|o| o == flag) {
                return refuse("its mount flags are not the unit's");
            }
        }
        // the parent: the deepest of Nagiwrap's mount points above it
        let want_parent = units
            .iter()
            .filter(|x| m.point.starts_with(&format!("{}/", x.point)))
            .max_by_key(|x| x.point.len())
            .map(|x| x.point.as_str());
        let Some(parent) = table.iter().find(|x| x.id == m.parent) else {
            return refuse("its parent mount is not in the table");
        };
        match want_parent {
            Some(w) if parent.point != w => return refuse("not on the mount it belongs to"),
            None if under(&parent.point) => return refuse("not on the mount it belongs to"),
            _ => {}
        }
        match u.fstype.as_deref() {
            None => match ident(u) {
                Some((dev, same)) if dev == m.dev && same => {}
                Some(_) => return refuse("its source is not the unit's"),
                None => return refuse("its source cannot be confirmed"),
            },
            Some("tmpfs") => {
                if m.fstype != "tmpfs" || !m.super_opts.iter().any(|o| o == "size=64k") {
                    return refuse("not the unit's tmpfs");
                }
                // R2 (P42-EL7-R1-B01): a mask of Nagiwrap's never holds
                // anything; a tmpfs with the same attributes that holds
                // something is someone else's (its content would be lost
                // with the unmount). An empty one cannot be told apart from
                // Nagiwrap's (nothing in a mount names who made it), and
                // nothing is lost with it.
                match ident(u) {
                    Some((dev, true)) if dev == m.dev => {}
                    Some((dev, _)) if dev != m.dev => {
                        return refuse("the mount point does not show this mount")
                    }
                    Some(_) => {
                        return refuse("it is not empty or not root's 0755 directory (a mask of Nagiwrap's is always empty)")
                    }
                    None => return refuse("what it holds cannot be confirmed"),
                }
            }
            Some("proc") => {
                if m.fstype != "proc" {
                    return refuse("not the unit's proc");
                }
            }
            Some(_) => return refuse("an unknown kind"),
        }
        out.push(m.point.clone());
    }
    Ok(out)
}

// -------------------------------------------------------- file system

pub use real::*;

mod real {
    use super::*;
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{AtFlags, FileType, Mode, OFlags};

    fn e(x: rustix::io::Errno) -> String {
        std::io::Error::from(x).kind().to_string()
    }

    fn ft(st: &rustix::fs::Stat) -> FileType {
        FileType::from_raw_mode(st.st_mode as _)
    }

    #[allow(clippy::unnecessary_cast)] // st_mode is u16 on macOS, u32 on Linux
    fn perm(st: &rustix::fs::Stat) -> u32 {
        st.st_mode as u32 & 0o7777
    }

    #[allow(clippy::unnecessary_cast)]
    fn id_of(st: &rustix::fs::Stat) -> (u64, u64) {
        (st.st_dev as u64, st.st_ino as u64)
    }

    fn open_at_dir(dir: &impl AsFd, name: &str) -> Result<OwnedFd, rustix::io::Errno> {
        rustix::fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
    }

    /// Open a directory by its absolute path, no symlink anywhere.
    fn open_dir_nofollow(path: &str) -> Result<OwnedFd, String> {
        let mut cur = rustix::fs::open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(e)?;
        for c in path.split('/').filter(|c| !c.is_empty()) {
            if c == "." || c == ".." {
                return Err(format!("{path}: not a plain path"));
            }
            cur = open_at_dir(&cur, c).map_err(|x| format!("{path}: {}", e(x)))?;
        }
        Ok(cur)
    }

    /// A directory Nagiwrap made (owner `uid`, 0755) or an error.
    fn own_dir(path: &str, uid: u32) -> Result<OwnedFd, String> {
        let fd = open_dir_nofollow(path)?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if st.st_uid != uid || perm(&st) != 0o755 {
            return Err(format!("{path}: not the directory Nagiwrap made"));
        }
        Ok(fd)
    }

    fn entries(dir: &impl AsFd) -> Result<Vec<String>, String> {
        let d = rustix::fs::Dir::read_from(dir).map_err(e)?;
        let mut v = Vec::new();
        for ent in d {
            let ent = ent.map_err(e)?;
            let n = ent.file_name().to_string_lossy().into_owned();
            if n != "." && n != ".." {
                v.push(n);
            }
            if v.len() > MAX_ENTRIES {
                return Err("too many entries".into());
            }
        }
        v.sort();
        Ok(v)
    }

    /// Read a source file of the package: no symlink on the way or at the
    /// end, a regular file of root's with one link, the mode rpm records,
    /// unchanged while it was read, and the bytes hashing to the signed
    /// digest. Only these bytes are ever written to the copy.
    pub fn read_verified(c: &Copy) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let (dir, name) = c.src.rsplit_once('/').ok_or("not a path")?;
        let d = open_dir_nofollow(dir)?;
        let fd = rustix::fs::openat(
            &d,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|x| format!("{}: {}", c.src, e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if ft(&st) != FileType::RegularFile
            || st.st_uid != 0
            || st.st_nlink != 1
            || perm(&st) != c.src_mode
            || st.st_size < 0
            || st.st_size as u64 > MAX_COPY
        {
            return Err(format!("{}: not as the package records it", c.src));
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd.try_clone().map_err(|x| x.kind().to_string())?)
            .take(MAX_COPY + 1)
            .read_to_end(&mut buf)
            .map_err(|x| format!("{}: {}", c.src, x.kind()))?;
        let after = rustix::fs::fstat(&fd).map_err(e)?;
        if buf.len() as i64 != st.st_size
            || after.st_ino != st.st_ino
            || after.st_size != st.st_size
            || after.st_mtime != st.st_mtime
            || after.st_mtime_nsec != st.st_mtime_nsec
        {
            return Err(format!("{}: changed while it was read", c.src));
        }
        if sha_hex(&buf) != c.digest {
            return Err(format!(
                "{}: does not match its signed digest (modified or replaced)",
                c.src
            ));
        }
        Ok(buf)
    }

    // ---------------------------------------------- unnamed files

    /// A new unnamed file in `dir` (`O_TMPFILE`): it has no name, so
    /// nothing can be mistaken for it, and it goes with the process if the
    /// process ends before [`name_unnamed`].
    #[cfg(target_os = "linux")]
    fn new_unnamed(dir: &OwnedFd) -> Result<OwnedFd, String> {
        rustix::fs::openat(
            dir,
            ".",
            OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|x| format!("an unnamed file cannot be made: {}", e(x)))
    }

    #[cfg(not(target_os = "linux"))]
    fn new_unnamed(_dir: &OwnedFd) -> Result<OwnedFd, String> {
        Err("unnamed files are not supported on this platform".into())
    }

    /// Give the unnamed file its name; an existing name is never replaced
    /// (`EEXIST`: what is there is left in place).
    #[cfg(target_os = "linux")]
    fn name_unnamed(fd: &OwnedFd, dir: &OwnedFd, name: &str) -> Result<(), String> {
        match rustix::fs::linkat(fd, "", dir, name, AtFlags::EMPTY_PATH) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::EXIST) => Err(format!(
                "{name}: already exists and is not Nagiwrap's; left in place"
            )),
            Err(x) => Err(format!("{name}: {}", e(x))),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn name_unnamed(_fd: &OwnedFd, _dir: &OwnedFd, _name: &str) -> Result<(), String> {
        Err("unnamed files are not supported on this platform".into())
    }

    /// Fill an unnamed file: root's, the bytes, synced, then its mode.
    fn fill(fd: &OwnedFd, bytes: &[u8], mode: u32) -> Result<rustix::fs::Stat, String> {
        rustix::fs::fchown(
            fd,
            Some(rustix::process::Uid::ROOT),
            Some(rustix::process::Gid::ROOT),
        )
        .map_err(e)?;
        let mut off = 0usize;
        while off < bytes.len() {
            let n = rustix::io::pwrite(fd, &bytes[off..], off as u64).map_err(e)?;
            if n == 0 {
                return Err("a short write".into());
            }
            off += n;
        }
        rustix::fs::fsync(fd).map_err(e)?;
        rustix::fs::fchmod(fd, Mode::from_raw_mode(mode as _)).map_err(e)?;
        rustix::fs::fstat(fd).map_err(e)
    }

    // ---------------------------------------------------- records

    /// An open record: its descriptor (for the entries appended) and what
    /// it shows.
    pub struct Rec {
        fd: OwnedFd,
        pub j: Journal,
    }

    impl Rec {
        /// Append one entry: one write of the whole line at the end, synced
        /// before the change it announces is made.
        fn add(&mut self, line: &str) -> Result<(), String> {
            self.j.apply(line)?;
            let st = rustix::fs::fstat(&self.fd).map_err(e)?;
            let mut b = line.as_bytes().to_vec();
            b.push(b'\n');
            if st.st_size as u64 + b.len() as u64 > MAX_JOURNAL {
                return Err("the record is full".into());
            }
            let n = rustix::io::pwrite(&self.fd, &b, st.st_size as u64).map_err(e)?;
            if n != b.len() {
                return Err("the record could not be written".into());
            }
            rustix::fs::fsync(&self.fd).map_err(e)
        }
    }

    impl Rec {
        /// Before Nagiwrap changes what is in the directory `rel` (the top
        /// of the tree has no entry: it is the ledger's).
        fn pend(&mut self, rel: &str) -> Result<(), String> {
            if rel.is_empty() || !matches!(self.j.dirs.get(rel), Some(Some(_))) {
                return Ok(());
            }
            self.add(&format!("p {rel}"))
        }
        /// After the change: the directory's change time now.
        fn settle(&mut self, top: &OwnedFd, rel: &str) -> Result<(), String> {
            if rel.is_empty() || !matches!(self.j.dirs.get(rel), Some(Some(_))) {
                return Ok(());
            }
            let fd = sub(top, rel).map_err(|x| format!("{rel}: {}", e(x)))?;
            let st = rustix::fs::fstat(&fd).map_err(e)?;
            self.add(&format!("t {rel} {}", crate::safefs::ctime_ns(&st)))
        }
    }

    /// Read the record `name` of `dir`: `None` when there is none. A file
    /// there that is not a record of Nagiwrap's naming its own identity is
    /// an error (and is left in place).
    pub fn open_rec(dir: &OwnedFd, name: &str) -> Result<Option<Rec>, String> {
        use std::io::Read;
        match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(x) => return Err(format!("{name}: {}", e(x))),
            Ok(_) => {}
        }
        let fd = rustix::fs::openat(
            dir,
            name,
            OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|x| format!("{name}: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if ft(&st) != FileType::RegularFile
            || st.st_uid != 0
            || st.st_nlink != 1
            || perm(&st) != 0o644
            || st.st_size as u64 > MAX_JOURNAL
        {
            return Err(format!("{name}: not a record of Nagiwrap's; left in place"));
        }
        let mut b = Vec::new();
        std::fs::File::from(fd.try_clone().map_err(|x| x.kind().to_string())?)
            .take(MAX_JOURNAL + 1)
            .read_to_end(&mut b)
            .map_err(|x| x.kind().to_string())?;
        let j = String::from_utf8(b)
            .map_err(|_| ())
            .and_then(|t| parse_journal(&t).map_err(|_| ()))
            .ok()
            .filter(|j| j.self_id == id_of(&st))
            .ok_or_else(|| format!("{name}: not a record of Nagiwrap's; left in place"))?;
        Ok(Some(Rec { fd, j }))
    }

    /// Make the record `name` of `dir`, complete before it gets its name.
    fn new_rec(dir: &OwnedFd, name: &str, head: &[String]) -> Result<Rec, String> {
        let fd = new_unnamed(dir)?;
        let id = id_of(&rustix::fs::fstat(&fd).map_err(e)?);
        let mut text = format!("{JOURNAL_MAGIC}\nself {}:{}\n", id.0, id.1);
        for h in head {
            text.push_str(h);
            text.push('\n');
        }
        let j = parse_journal(&text)?;
        fill(&fd, text.as_bytes(), 0o644)?;
        name_unnamed(&fd, dir, name)?;
        rustix::fs::fsync(dir).map_err(e)?;
        Ok(Rec { fd, j })
    }

    /// Remove a record (last): it must still be the one read.
    fn remove_rec(dir: &OwnedFd, name: &str, r: &Rec) -> Result<(), String> {
        let st = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(e)?;
        if id_of(&st) != r.j.self_id || ft(&st) != FileType::RegularFile {
            return Err(format!("{name}: changed; left in place"));
        }
        rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(e)?;
        rustix::fs::fsync(dir).map_err(e)
    }

    // --------------------------------------------- what records show

    /// Open (relative, `/`-separated) a directory below `top` without
    /// following symlinks.
    fn sub(top: &OwnedFd, rel: &str) -> Result<OwnedFd, rustix::io::Errno> {
        let mut cur = top.try_clone().map_err(|_| rustix::io::Errno::BADF)?;
        for c in rel.split('/').filter(|c| !c.is_empty()) {
            cur = open_at_dir(&cur, c)?;
        }
        Ok(cur)
    }

    fn split(rel: &str) -> (&str, &str) {
        rel.rsplit_once('/').unwrap_or(("", rel))
    }

    /// Is the file `name` of `dir` the one the record shows (its identity,
    /// change time once recorded, owner, mode, one link, size, digest)?
    pub(super) fn file_is(
        dir: &OwnedFd,
        name: &str,
        fe: &FileEnt,
        uid: u32,
    ) -> Result<bool, String> {
        use std::io::Read;
        let fd = match rustix::fs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP) => return Ok(false),
            Err(x) => return Err(format!("{name}: {}", e(x))),
        };
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if ft(&st) != FileType::RegularFile
            || id_of(&st) != fe.id
            || fe.ctime.is_some_and(|c| c != crate::safefs::ctime_ns(&st))
            || st.st_uid != uid
            || st.st_nlink != 1
            || perm(&st) != fe.mode
            || st.st_size < 0
            || st.st_size as u64 > MAX_COPY
        {
            return Ok(false);
        }
        let mut buf = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_COPY + 1)
            .read_to_end(&mut buf)
            .map_err(|x| x.kind().to_string())?;
        Ok(sha_hex(&buf) == fe.digest)
    }

    /// Is the directory `name` of `dir` the one the record shows?
    fn dir_is(dir: &OwnedFd, name: &str, j: &Journal, rel: &str, uid: u32) -> Result<bool, String> {
        let Some(Some(id)) = j.dirs.get(rel) else {
            return Ok(false);
        };
        let fd = match open_at_dir(dir, name) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOTDIR | rustix::io::Errno::LOOP) => return Ok(false),
            Err(x) => return Err(format!("{rel}: {}", e(x))),
        };
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if id_of(&st) != *id || st.st_uid != uid || perm(&st) != 0o755 {
            return Ok(false);
        }
        match j.dir_ctime.get(rel) {
            None => Ok(true),
            Some(c) if *c == crate::safefs::ctime_ns(&st) => Ok(true),
            // Changed since Nagiwrap last left it (an entry added or removed
            // by someone else), or made again in its place with the same
            // inode number (XFS reuses it at once). It is the same directory
            // when it holds one of Nagiwrap's objects whose own change time
            // is the recorded one: moving or linking an object into another
            // directory changes the object's change time, so such an object
            // can only be where Nagiwrap left it.
            Some(_) => {
                for n in entries(&fd)? {
                    let child = if rel.is_empty() {
                        n.clone()
                    } else {
                        format!("{rel}/{n}")
                    };
                    if let Some(fe) = j.files.get(&child) {
                        if fe.ctime.is_some() && file_is(&fd, &n, fe, uid)? {
                            return Ok(true);
                        }
                    }
                    if let (Some(Some(cid)), Some(cc)) =
                        (j.dirs.get(&child), j.dir_ctime.get(&child))
                    {
                        if let Ok(cfd) = open_at_dir(&fd, &n) {
                            let cst = rustix::fs::fstat(&cfd).map_err(e)?;
                            if id_of(&cst) == *cid
                                && crate::safefs::ctime_ns(&cst) == *cc
                                && cst.st_uid == uid
                                && perm(&cst) == 0o755
                            {
                                return Ok(true);
                            }
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    /// Everything below `top`: (relative path, is directory), parents
    /// first; the relative paths of `prune` (mount points: what is mounted
    /// there is not the tree's) are not descended into.
    fn walk_pruned(top: &OwnedFd, prune: &BTreeSet<String>) -> Result<Vec<(String, bool)>, String> {
        let mut out = Vec::new();
        let mut stack = vec![String::new()];
        while let Some(d) = stack.pop() {
            let fd = sub(top, &d).map_err(|x| format!("{d}: {}", e(x)))?;
            for n in entries(&fd)? {
                let rel = if d.is_empty() {
                    n.clone()
                } else {
                    format!("{d}/{n}")
                };
                let st =
                    rustix::fs::statat(&fd, n.as_str(), AtFlags::SYMLINK_NOFOLLOW).map_err(e)?;
                let is_dir = ft(&st) == FileType::Directory;
                if is_dir && !prune.contains(&rel) {
                    stack.push(rel.clone());
                }
                out.push((rel, is_dir));
                if out.len() > MAX_ENTRIES {
                    return Err("too many entries".into());
                }
            }
        }
        out.sort_by_key(|(r, _)| (r.matches('/').count(), r.clone()));
        Ok(out)
    }

    /// Every entry of the tree `top` (minus `skip` at the top, minus what
    /// is mounted at `prune`) must be one the record shows. Returns the
    /// tree. A mount point in `prune` must be a directory the record shows
    /// (its own identity is hidden by the mount; the removal checks it again
    /// with nothing mounted).
    fn tree_is_own(
        path: &str,
        top: &OwnedFd,
        j: Option<&Journal>,
        prune: &BTreeSet<String>,
        skip: &[&str],
        uid: u32,
    ) -> Result<Vec<(String, bool)>, String> {
        let tree = walk_pruned(top, prune)?;
        for (rel, is_dir) in &tree {
            if skip.contains(&rel.as_str()) {
                continue;
            }
            let not_own = || {
                Err(format!(
                    "{path}/{rel}: not shown by Nagiwrap's record to be Nagiwrap's; left in place"
                ))
            };
            let Some(j) = j else {
                return not_own();
            };
            let (parent, name) = split(rel);
            let pd = sub(top, parent).map_err(e)?;
            if prune.contains(rel) {
                // a mount point: a directory or (the time zone) a file the
                // record shows
                if !matches!(j.dirs.get(rel), Some(Some(_))) && !j.files.contains_key(rel) {
                    return not_own();
                }
                continue;
            }
            let ok = if *is_dir {
                dir_is(&pd, name, j, rel, uid)?
            } else {
                match j.files.get(rel) {
                    Some(fe) => file_is(&pd, name, fe, uid)?,
                    None => false,
                }
            };
            if !ok {
                if *is_dir && matches!(j.dirs.get(rel), Some(None)) {
                    return Err(format!(
                        "{path}/{rel}: an interrupted apply was making this directory; its identity was not recorded, so it is left in place (remove it if it is empty and nothing else uses it, then run the operation again)"
                    ));
                }
                return not_own();
            }
        }
        Ok(tree)
    }

    /// Make the directory `rel` (intent, `mkdirat`, identity), or confirm
    /// the one the record shows.
    fn make_dir(rec: &mut Rec, top: &OwnedFd, rel: &str) -> Result<(), String> {
        let (parent, name) = split(rel);
        let pd = sub(top, parent).map_err(|x| format!("{rel}: {}", e(x)))?;
        match rustix::fs::statat(&pd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                return if dir_is(&pd, name, &rec.j, rel, 0)? {
                    Ok(())
                } else {
                    Err(format!("{rel}: not Nagiwrap's; left in place"))
                }
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(x) => return Err(format!("{rel}: {}", e(x))),
        }
        rec.add(&format!("i {rel}"))?;
        rec.pend(parent)?;
        rustix::fs::mkdirat(&pd, name, Mode::from_raw_mode(0o755))
            .map_err(|x| format!("{rel}: {}", e(x)))?;
        let fd = open_at_dir(&pd, name).map_err(|x| format!("{rel}: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if st.st_uid != 0 || st.st_nlink != 2 || !entries(&fd)?.is_empty() {
            return Err(format!("{rel}: not the directory just made; left in place"));
        }
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(0o755)).map_err(e)?;
        let id = id_of(&st);
        rec.add(&format!("d {rel} {}:{}", id.0, id.1))?;
        rustix::fs::fsync(&pd).map_err(e)?;
        rec.settle(top, rel)?;
        rec.settle(top, parent)
    }

    /// Make the file `rel`: unnamed and complete, its identity recorded,
    /// then its name, then its change time. An existing file must be the one
    /// the record shows (its change time is recorded if a crash left it
    /// out).
    fn make_file(
        rec: &mut Rec,
        top: &OwnedFd,
        rel: &str,
        mode: u32,
        digest: &str,
        bytes: &dyn Fn() -> Result<Vec<u8>, String>,
    ) -> Result<(), String> {
        let (parent, name) = split(rel);
        let pd = sub(top, parent).map_err(|x| format!("{rel}: {}", e(x)))?;
        match rustix::fs::statat(&pd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(_) => {
                let fe = rec.j.files.get(rel).cloned();
                return match fe {
                    Some(fe)
                        if fe.mode == mode
                            && fe.digest == digest
                            && file_is(&pd, name, &fe, 0)? =>
                    {
                        if fe.ctime.is_none() {
                            let st = rustix::fs::statat(&pd, name, AtFlags::SYMLINK_NOFOLLOW)
                                .map_err(e)?;
                            rec.add(&format!("c {rel} {}", crate::safefs::ctime_ns(&st)))?;
                        }
                        Ok(())
                    }
                    _ => Err(format!(
                        "{rel}: not the verified copy Nagiwrap made; left in place"
                    )),
                };
            }
            Err(rustix::io::Errno::NOENT) => {}
            Err(x) => return Err(format!("{rel}: {}", e(x))),
        }
        let b = bytes()?;
        if sha_hex(&b) != digest {
            return Err(format!("{rel}: the bytes do not match the planned digest"));
        }
        let fd = new_unnamed(&pd)?;
        let st = fill(&fd, &b, mode)?;
        let id = id_of(&st);
        rec.add(&format!("f {rel} {}:{} {:04o} {digest}", id.0, id.1, mode))?;
        rec.pend(parent)?;
        name_unnamed(&fd, &pd, name)?;
        rustix::fs::fsync(&pd).map_err(e)?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        rec.add(&format!("c {rel} {}", crate::safefs::ctime_ns(&st)))?;
        rec.settle(top, parent)
    }

    /// After a resumed or completed build: every directory the record
    /// shows (all checked) gets its change time if a stop left it out.
    fn settle_all(rec: &mut Rec, top: &OwnedFd) -> Result<(), String> {
        let open: Vec<String> = rec
            .j
            .dirs
            .iter()
            .filter(|(r, id)| id.is_some() && !rec.j.dir_ctime.contains_key(*r))
            .map(|(r, _)| r.clone())
            .collect();
        for r in open {
            rec.settle(top, &r)?;
        }
        Ok(())
    }

    /// Remove what a checked tree holds (files, then directories deepest
    /// first), each checked against the record right before its removal.
    fn remove_tree(
        path: &str,
        top: &OwnedFd,
        rec: &mut Rec,
        tree: &[(String, bool)],
        skip: &[&str],
        uid: u32,
    ) -> Result<(), String> {
        let mut t: Vec<&(String, bool)> = tree
            .iter()
            .filter(|(r, _)| !skip.contains(&r.as_str()))
            .collect();
        t.sort_by_key(|(r, d)| (*d, std::cmp::Reverse(r.matches('/').count()), r.clone()));
        for (rel, is_dir) in t {
            let (parent, name) = split(rel);
            let pd = sub(top, parent).map_err(e)?;
            let ok = if *is_dir {
                dir_is(&pd, name, &rec.j, rel, uid)?
            } else {
                rec.j
                    .files
                    .get(rel)
                    .map(|fe| file_is(&pd, name, fe, uid))
                    .transpose()?
                    .unwrap_or(false)
            };
            if !ok {
                return Err(format!("{path}/{rel}: changed; left in place"));
            }
            let flags = if *is_dir {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            };
            rec.pend(parent)?;
            rustix::fs::unlinkat(&pd, name, flags)
                .map_err(|x| format!("{path}/{rel}: {}", e(x)))?;
            rustix::fs::fsync(&pd).map_err(e)?;
            rec.settle(top, parent)?;
        }
        Ok(())
    }

    // ------------------------------------------------------ the store

    /// Fill the store from the plan (apply). A store that already has a
    /// record must hold this very plan, and is completed; anything in the
    /// store that its record does not show refuses before anything is
    /// written.
    pub fn write_store(path: &str, p: &CopyPlan) -> Result<(), String> {
        let top = own_dir(path, 0)?;
        let head = journal_head("store", Some(p));
        let mut rec = match open_rec(&top, RECORD)? {
            Some(r) => {
                if r.j.kind != "store" || r.j.plan.as_deref() != Some(&sha_hex(p.record.as_bytes()))
                {
                    return Err(format!(
                        "{path} holds the verified copies of another package ({}): nothing was changed and Apache stays masked; run `nagiwrap status` (after a package update it names the apply that makes the copies again; `uninstall` then `apply` would publish Apache in between)",
                        r.j.package.as_deref().unwrap_or("unknown")
                    ));
                }
                r
            }
            None => {
                if entries(&top)?.iter().any(|n| n != ROOT_RECORD) {
                    return Err(format!(
                        "{path} holds what no record of Nagiwrap's shows; left in place"
                    ));
                }
                new_rec(&top, RECORD, &head)?
            }
        };
        check_root_record(&top)?;
        tree_is_own(
            path,
            &top,
            Some(&rec.j),
            &BTreeSet::new(),
            &[RECORD, ROOT_RECORD],
            0,
        )?;
        for d in &p.dirs {
            make_dir(&mut rec, &top, d)?;
        }
        for c in &p.copies {
            make_file(&mut rec, &top, &c.rel, c.mode, &c.digest, &|| {
                read_verified(c)
            })?;
        }
        let m = p.manifest.as_bytes().to_vec();
        make_file(&mut rec, &top, MANIFEST, 0o644, &sha_hex(&m), &|| {
            Ok(m.clone())
        })?;
        settle_all(&mut rec, &top)?;
        if !rec.j.done {
            rec.add("done")?;
        }
        rustix::fs::fsync(&top).map_err(e)?;
        check_store(path, 0)
    }

    /// The view root's record at the top of the store, if any, must be a
    /// record of Nagiwrap's.
    fn check_root_record(top: &OwnedFd) -> Result<(), String> {
        match open_rec(top, ROOT_RECORD)? {
            Some(r) if r.j.kind == "root" => Ok(()),
            Some(_) => Err(format!(
                "{ROOT_RECORD}: not the view root's record; left in place"
            )),
            None => Ok(()),
        }
    }

    /// Whether the store holds only what its record shows Nagiwrap made.
    /// No record: the store holds nothing but the view root's record.
    /// `uid`: the owner (root in production).
    pub fn check_store(path: &str, uid: u32) -> Result<(), String> {
        let top = match open_dir_nofollow(path) {
            Ok(fd) => fd,
            Err(_) if matches!(rustix::fs::lstat(path), Err(rustix::io::Errno::NOENT)) => {
                return Ok(())
            }
            Err(x) => return Err(x),
        };
        let st = rustix::fs::fstat(&top).map_err(e)?;
        if st.st_uid != uid || perm(&st) != 0o755 {
            return Err(format!("{path}: not the directory Nagiwrap made"));
        }
        check_root_record(&top)?;
        let rec = open_rec(&top, RECORD)?;
        if rec.as_ref().is_some_and(|r| r.j.kind != "store") {
            return Err(format!(
                "{path}/{RECORD}: not the store's record; left in place"
            ));
        }
        tree_is_own(
            path,
            &top,
            rec.as_ref().map(|r| &r.j),
            &BTreeSet::new(),
            &[RECORD, ROOT_RECORD],
            uid,
        )?;
        Ok(())
    }

    /// Remove what the store's record shows (uninstall), after
    /// [`check_store`]: files, then directories deepest first, the record
    /// last. The view root's record must be gone first (the view root is
    /// removed before the store). The store directory itself is the
    /// ledger's to remove.
    pub fn clear_store(path: &str, uid: u32) -> Result<(), String> {
        check_store(path, uid)?;
        let top = match open_dir_nofollow(path) {
            Ok(fd) => fd,
            Err(_) => return Ok(()),
        };
        if open_rec(&top, ROOT_RECORD)?.is_some() {
            return Err(format!(
                "{path}/{ROOT_RECORD}: the view root is not removed yet; the store is left in place"
            ));
        }
        let Some(rec) = open_rec(&top, RECORD)? else {
            return Ok(());
        };
        let tree = tree_is_own(path, &top, Some(&rec.j), &BTreeSet::new(), &[RECORD], uid)?;
        let mut rec = rec;
        remove_tree(path, &top, &mut rec, &tree, &[RECORD], uid)?;
        remove_rec(&top, RECORD, &rec)
    }

    /// Phase 4-3-R1 (P43-A01): remove the verified copies the store's
    /// record shows, keeping the store itself and the view root's record
    /// (a refresh of an applied introduction; the view root's mounts are
    /// already down, which the caller has confirmed). The same rules as
    /// [`clear_store`]: only what the record shows, each object checked
    /// against it right before its removal; anything else stops the removal
    /// and is left in place. Resumable: an interrupted removal leaves the
    /// record with what remains.
    pub fn clear_copies(path: &str, uid: u32) -> Result<(), String> {
        check_store(path, uid)?;
        let top = open_dir_nofollow(path)?;
        let Some(rec) = open_rec(&top, RECORD)? else {
            return Ok(());
        };
        let tree = tree_is_own(
            path,
            &top,
            Some(&rec.j),
            &BTreeSet::new(),
            &[RECORD, ROOT_RECORD],
            uid,
        )?;
        let mut rec = rec;
        remove_tree(path, &top, &mut rec, &tree, &[RECORD, ROOT_RECORD], uid)?;
        remove_rec(&top, RECORD, &rec)
    }

    /// Phase 4-3-R1 (P43-A03): the mode change of the Nagios configuration
    /// directory on EL8 to EL10, recorded in the change ledger. The directory
    /// is opened without following a symlink anywhere on its path and must
    /// be a directory with owner `uid`, group `gid`, mode `from` and no
    /// access ACL; `expect` (a restoration) is the device and inode the
    /// record holds, and anything else is somebody else's directory. `record`
    /// persists the identity of the directory opened before its mode is
    /// changed through the same descriptor. Nothing recursive.
    pub fn set_conf_mode(
        path: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        expect: Option<(u64, u64)>,
        record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        let fd = open_dir_nofollow(path)?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        let changed = || {
            Err(format!(
                "{path} is not as Nagiwrap recorded it (changed by somebody else); its mode is left as it is"
            ))
        };
        if ft(&st) != FileType::Directory
            || st.st_uid != uid
            || st.st_gid != gid
            || perm(&st) != from
            || expect.is_some_and(|x| x != id_of(&st))
        {
            return changed();
        }
        if has_access_acl(&fd)? {
            return Err(format!(
                "{path} has an access ACL; Nagiwrap does not change its mode (the group bits are the ACL mask there)"
            ));
        }
        let (dev, ino) = id_of(&st);
        record(dev, ino)?;
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(to as _)).map_err(e)?;
        rustix::fs::fsync(&fd).map_err(e)?;
        Ok(())
    }

    /// Phase 4-3-R2 (P43R1-B02): the mode change of an RPM CGI on EL8 to
    /// EL10, recorded in the change ledger. The file is opened without
    /// following a symlink anywhere on its path and must be a regular file
    /// with one link, owner `uid`, group `gid`, mode `from` and no access
    /// ACL; when `digest` is given (apply), its content read through that
    /// descriptor must have that SHA-256 (the signed digest); `expect` (a
    /// restoration) is the device and inode the record holds. `record`
    /// persists the identity before the mode is changed through the same
    /// descriptor; the name must still lead to that file afterwards (an RPM
    /// update that replaced it meanwhile fails the change).
    #[allow(clippy::too_many_arguments)]
    pub fn set_file_mode(
        path: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        expect: Option<(u64, u64)>,
        digest: Option<&str>,
        record: &mut dyn FnMut(u64, u64) -> Result<(), String>,
    ) -> Result<(), String> {
        use std::io::Read;
        let (dir, name) = path
            .rsplit_once('/')
            .ok_or_else(|| format!("{path}: not a plain path"))?;
        let d = open_dir_nofollow(dir)?;
        let fd = rustix::fs::openat(
            &d,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|x| format!("{path}: {}", e(x)))?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        if ft(&st) != FileType::RegularFile
            || st.st_nlink != 1
            || st.st_uid != uid
            || st.st_gid != gid
            || perm(&st) != from
            || expect.is_some_and(|x| x != id_of(&st))
        {
            return Err(format!(
                "{path} is not as Nagiwrap recorded or found it (changed by somebody else, or by an RPM update); its mode is left as it is"
            ));
        }
        if let Some(want) = digest {
            let mut b = Vec::new();
            std::fs::File::from(
                fd.try_clone()
                    .map_err(|x| format!("{path}: {}", x.kind()))?,
            )
            .take(MAX_COPY + 1)
            .read_to_end(&mut b)
            .map_err(|x| format!("{path}: cannot be read: {}", x.kind()))?;
            if b.len() as u64 > MAX_COPY || sha_hex(&b) != want {
                return Err(format!(
                    "{path}: its content is not the one Nagiwrap checked (the signed digest of the installed nagios package, or for a restoration the content recorded before Nagiwrap's change); Nagiwrap does not change its mode"
                ));
            }
        }
        if has_access_acl(&fd)? {
            return Err(format!(
                "{path} has an access ACL; Nagiwrap does not change its mode"
            ));
        }
        let (dev, ino) = id_of(&st);
        record(dev, ino)?;
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(to as _)).map_err(e)?;
        rustix::fs::fsync(&fd).map_err(e)?;
        let now = rustix::fs::statat(&d, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW).map_err(e)?;
        if id_of(&now) != (dev, ino) {
            return Err(format!(
                "{path} was replaced while its mode was changed (an RPM update?); the new file is left as it is"
            ));
        }
        Ok(())
    }

    /// Whether a directory has a POSIX access ACL (Linux; elsewhere none
    /// can be read and the answer is "none").
    #[cfg(target_os = "linux")]
    fn has_access_acl(fd: &OwnedFd) -> Result<bool, String> {
        let mut buf = [0u8; 256];
        match rustix::fs::fgetxattr(fd, "system.posix_acl_access", &mut buf) {
            Ok(_) => Ok(true),
            Err(rustix::io::Errno::NODATA) | Err(rustix::io::Errno::NOTSUP) => Ok(false),
            Err(rustix::io::Errno::RANGE) => Ok(true),
            Err(x) => Err(format!("its ACL cannot be read: {}", e(x))),
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn has_access_acl(_fd: &OwnedFd) -> Result<bool, String> {
        Ok(false)
    }

    /// Phase 4-3-R2: [`crate::host::Host::access_acl`] on the real host.
    pub fn access_acl_real(path: &str) -> Result<bool, Unavail> {
        let fd = match path.rsplit_once('/') {
            Some((dir, name)) if !name.is_empty() && name != "." && name != ".." => {
                let d = open_dir_nofollow(dir).map_err(|_| Unavail::Untrusted)?;
                match rustix::fs::openat(
                    &d,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(x) if x == rustix::io::Errno::LOOP => return Err(Unavail::Symlink),
                    Err(x) => return Err(Unavail::Io(e(x))),
                }
            }
            _ => return Err(Unavail::Parse("not a plain path".into())),
        };
        let st = rustix::fs::fstat(&fd).map_err(|x| Unavail::Io(e(x)))?;
        if !matches!(ft(&st), FileType::RegularFile | FileType::Directory) {
            return Err(Unavail::NotRegular);
        }
        has_access_acl(&fd).map_err(Unavail::Io)
    }

    /// Phase 4-3-R2: [`super::source_entry`] on the real host.
    pub fn source_entry_real(path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
        use std::io::Read;
        let gone = |x: rustix::io::Errno| {
            if x == rustix::io::Errno::NOENT {
                Ok(None)
            } else {
                Err(Unavail::Io(e(x)))
            }
        };
        let (dir, name) = path
            .rsplit_once('/')
            .ok_or_else(|| Unavail::Parse("not a plain path".into()))?;
        if name.is_empty() || name == "." || name == ".." {
            return Err(Unavail::Parse("not a plain path".into()));
        }
        let d = match open_dir_nofollow(dir) {
            Ok(d) => d,
            Err(_) => return Err(Unavail::Untrusted),
        };
        let fd = match rustix::fs::openat(
            &d,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(x) if x == rustix::io::Errno::LOOP => return Err(Unavail::Symlink),
            Err(x) => return gone(x),
        };
        let st = rustix::fs::fstat(&fd).map_err(|x| Unavail::Io(e(x)))?;
        let kind = match ft(&st) {
            FileType::RegularFile => Kind::File,
            FileType::Directory => Kind::Dir,
            _ => return Err(Unavail::NotRegular),
        };
        let mut sha256 = None;
        if kind == Kind::File {
            let mut b = Vec::new();
            std::fs::File::from(
                fd.try_clone()
                    .map_err(|x| Unavail::Io(x.kind().to_string()))?,
            )
            .take(MAX_COPY + 1)
            .read_to_end(&mut b)
            .map_err(|x| Unavail::Io(x.kind().to_string()))?;
            if b.len() as u64 > MAX_COPY {
                return Err(Unavail::TooLarge);
            }
            sha256 = Some(sha_hex(&b));
            let after = rustix::fs::fstat(&fd).map_err(|x| Unavail::Io(e(x)))?;
            if id_of(&after) != id_of(&st)
                || after.st_size != st.st_size
                || after.st_mtime != st.st_mtime
            {
                return Err(Unavail::Io("changed while read".into()));
            }
        }
        #[allow(clippy::unnecessary_cast)]
        Ok(Some(crate::safefs::Entry {
            meta: Meta {
                kind,
                mode: perm(&st),
                uid: st.st_uid,
                gid: st.st_gid,
                size: st.st_size as u64,
            },
            dev: id_of(&st).0,
            ino: id_of(&st).1,
            nlink: st.st_nlink as u64,
            sha256,
            link_target: None,
            ctime_ns: 0,
        }))
    }

    /// The SHA-256 of an RPM source file for the status comparison (the
    /// view's rule: no symlink on the way, a regular file of root's with
    /// one link). `None`: it cannot be read under that rule.
    pub fn source_digest(path: &str) -> Option<String> {
        use std::io::Read;
        let (dir, name) = path.rsplit_once('/')?;
        let d = open_dir_nofollow(dir).ok()?;
        let fd = rustix::fs::openat(
            &d,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()?;
        let st = rustix::fs::fstat(&fd).ok()?;
        if ft(&st) != FileType::RegularFile || st.st_uid != 0 || st.st_nlink != 1 {
            return None;
        }
        let mut b = Vec::new();
        std::fs::File::from(fd)
            .take(MAX_COPY + 1)
            .read_to_end(&mut b)
            .ok()?;
        (b.len() as u64 <= MAX_COPY).then(|| sha_hex(&b))
    }

    // -------------------------------------------------------- mounts

    /// The mount points at or below `prefix` (`/proc/self/mountinfo`).
    pub fn mounts_under(prefix: &str) -> Result<Vec<String>, String> {
        let text = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|x| format!("the mount table cannot be read: {}", x.kind()))?;
        Ok(mounts_in(&text, prefix))
    }

    /// P42-EL7-B02: the mounts at or below the view root, each shown to be
    /// exactly one of Nagiwrap's mount units by its identity (one mount per
    /// point, the expected parent, the kind, a bind's source device and
    /// object; [`judge_mounts_opts`] without the flags): an error for any
    /// other (nothing is to be stopped, unmounted or removed then). Whether
    /// a mount is Nagiwrap's does not depend on its flags, so a rollback
    /// stays possible when setting them failed; serving needs them too
    /// ([`own_mounts_strict`], checked before the EL7 view socket starts).
    /// The caller must be in the host's mount namespace (that of PID 1).
    pub fn own_mounts(root: &str) -> Result<Vec<String>, String> {
        let (table, units) = mount_state()?;
        judge_mounts_opts(&table, root, &units, &bind_ident, false)
    }

    /// [`own_mounts`] and, for serving, also the unit's flags and private
    /// propagation ([`judge_mounts`]).
    pub fn own_mounts_strict(root: &str) -> Result<Vec<String>, String> {
        let (table, units) = mount_state()?;
        judge_mounts(&table, root, &units, &bind_ident)
    }

    fn mount_state() -> Result<(Vec<MountEnt>, Vec<UnitMount>), String> {
        let ns = |p: &str| std::fs::read_link(p).ok();
        match (ns("/proc/self/ns/mnt"), ns("/proc/1/ns/mnt")) {
            (Some(a), Some(b)) if a == b => {}
            _ => {
                return Err(
                    "not in the host's mount namespace: the view root's mounts cannot be judged"
                        .into(),
                )
            }
        }
        let text = std::fs::read_to_string("/proc/self/mountinfo")
            .map_err(|x| format!("the mount table cannot be read: {}", x.kind()))?;
        let table = parse_mountinfo(&text).ok_or("the mount table cannot be parsed")?;
        let units: Vec<UnitMount> = crate::deploy::EL7_MOUNTS
            .iter()
            .filter_map(|(_, _, t)| unit_mount(t))
            .collect();
        if units.len() != crate::deploy::EL7_MOUNTS.len() {
            return Err("a mount unit cannot be read".into());
        }
        Ok((table, units))
    }

    #[allow(clippy::unnecessary_cast)] // st_dev is i32 on macOS, u64 on Linux
    fn bind_ident(u: &UnitMount) -> Option<((u32, u32), bool)> {
        let dev_of = |st: &rustix::fs::Stat| {
            (
                rustix::fs::major(st.st_dev as _),
                rustix::fs::minor(st.st_dev as _),
            )
        };
        if u.fstype.as_deref() == Some("tmpfs") {
            let d = open_dir_nofollow(&u.point).ok()?;
            let st = rustix::fs::fstat(&d).ok()?;
            let plain = ft(&st) == FileType::Directory
                && st.st_uid == 0
                && st.st_gid == 0
                && perm(&st) == 0o755;
            let empty = entries(&d).ok()?.is_empty();
            return Some((dev_of(&st), plain && empty));
        }
        let w = rustix::fs::stat(u.point.as_str()).ok()?;
        let s = rustix::fs::stat(u.what.as_str()).ok()?;
        let dev = (
            rustix::fs::major(s.st_dev as _),
            rustix::fs::minor(s.st_dev as _),
        );
        Some((dev, id_of(&w) == id_of(&s)))
    }

    /// [`EL7_FLAGS_ARG`]: every mount below the view root must be one of
    /// Nagiwrap's (as [`own_mounts`] judges it, without the flags and the
    /// propagation); each bind is remounted with its unit's `ro`, `nosuid`,
    /// `nodev` and `noexec`, every one gets a peer group of its own, and then the strict
    /// judgement must pass. Anything else refuses (the socket then does not
    /// start: no CGI is served). Linux only.
    #[cfg(target_os = "linux")]
    pub fn set_root_flags(root: &str) -> Result<(), String> {
        use rustix::mount::{MountFlags, MountPropagationFlags};
        let (table, units) = mount_state()?;
        let mut points = judge_mounts_opts(&table, root, &units, &bind_ident, false)?;
        points.sort_by_key(|p| p.matches('/').count());
        for p in &points {
            let u = units
                .iter()
                .find(|u| &u.point == p)
                .ok_or("a mount point has no unit")?;
            if u.fstype.is_none() {
                let mut f = MountFlags::BIND;
                for (o, b) in [
                    ("ro", MountFlags::RDONLY),
                    ("nosuid", MountFlags::NOSUID),
                    ("nodev", MountFlags::NODEV),
                    ("noexec", MountFlags::NOEXEC),
                ] {
                    if u.options.iter().any(|x| x == o) {
                        f |= b;
                    }
                }
                rustix::mount::mount_remount(p.as_str(), f, "")
                    .map_err(|x| format!("{p}: the flags cannot be set: {}", e(x)))?;
            }
            // a peer group of its own: private first (out of any group it
            // joined), then shared (a new group with this mount alone)
            rustix::mount::mount_change(p.as_str(), MountPropagationFlags::PRIVATE)
                .map_err(|x| format!("{p}: cannot be made private: {}", e(x)))?;
            rustix::mount::mount_change(p.as_str(), MountPropagationFlags::SHARED)
                .map_err(|x| format!("{p}: cannot get a peer group of its own: {}", e(x)))?;
        }
        own_mounts_strict(root).map(|_| ())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn set_root_flags(_root: &str) -> Result<(), String> {
        Err("not supported on this platform".into())
    }

    /// `nagiwrap __el7-root-flags` (no argument; root only).
    pub fn root_flags_main(args: &[String]) -> i32 {
        if !args.is_empty() || !rustix::process::geteuid().is_root() {
            eprintln!("nagiwrap: {EL7_FLAGS_ARG}: internal entry point");
            return 2;
        }
        match set_root_flags(crate::deploy::EL7_ROOT) {
            Ok(()) => 0,
            Err(x) => {
                eprintln!("nagiwrap-el7-root: event=flags_refused reason={x}");
                1
            }
        }
    }

    // ------------------------------------------------- the view root

    /// Build the skeleton of the view root (apply): nothing may be mounted
    /// below it; everything in it must be shown by the view root's record
    /// (made at the top of the store, `store`, before the first entry).
    pub fn build_root(path: &str, store: &str) -> Result<(), String> {
        if !mounts_under(path)?.is_empty() {
            return Err(format!(
                "{path}: something is mounted below it; run `nagiwrap rollback` first"
            ));
        }
        let stop = own_dir(store, 0)?;
        let top = own_dir(path, 0)?;
        let mut rec = match open_rec(&stop, ROOT_RECORD)? {
            Some(r) if r.j.kind == "root" => r,
            Some(_) => {
                return Err(format!(
                    "{ROOT_RECORD}: not the view root's record; left in place"
                ))
            }
            None => {
                if !entries(&top)?.is_empty() {
                    return Err(format!("{path} is not empty and no record of Nagiwrap's shows what it holds; left in place"));
                }
                new_rec(&stop, ROOT_RECORD, &journal_head("root", None))?
            }
        };
        tree_is_own(path, &top, Some(&rec.j), &BTreeSet::new(), &[], 0)?;
        for d in crate::deploy::EL7_ROOT_DIRS {
            make_dir(&mut rec, &top, d)?;
        }
        let empty = sha_hex(b"");
        for f in crate::deploy::EL7_ROOT_FILES {
            make_file(&mut rec, &top, f, 0o644, &empty, &|| Ok(Vec::new()))?;
        }
        settle_all(&mut rec, &top)?;
        rustix::fs::fsync(&top).map_err(e)?;
        check_root(path, store, 0)
    }

    /// Whether the view root holds only what its record shows (missing
    /// entries are allowed: an interrupted apply), with nothing mounted
    /// below it.
    pub fn check_root(path: &str, store: &str, uid: u32) -> Result<(), String> {
        check_root_opts(path, store, uid, false).map(|_| ())
    }

    /// [`check_root`] for the plan of an uninstall that stops the view
    /// root's mount units first: the mounts present must be Nagiwrap's own
    /// ([`own_mounts`]: anything else refuses); what is mounted there is not
    /// walked, and everything else must be shown by the record. The removal
    /// itself checks again with nothing mounted ([`clear_root`]).
    pub fn check_root_mounted(path: &str, store: &str, uid: u32) -> Result<(), String> {
        check_root_opts(path, store, uid, true).map(|_| ())
    }

    /// The view root's directory, its record and its checked tree.
    type RootState = (OwnedFd, Rec, Vec<(String, bool)>);

    fn check_root_opts(
        path: &str,
        store: &str,
        uid: u32,
        ours_mounted: bool,
    ) -> Result<Option<RootState>, String> {
        let top = match open_dir_nofollow(path) {
            Ok(fd) => fd,
            Err(_) if matches!(rustix::fs::lstat(path), Err(rustix::io::Errno::NOENT)) => {
                return Ok(None)
            }
            Err(x) => return Err(x),
        };
        let mut prune = BTreeSet::new();
        if ours_mounted {
            for mp in own_mounts(path)? {
                match mp.strip_prefix(&format!("{path}/")) {
                    Some(rel) => {
                        prune.insert(rel.to_string());
                    }
                    None => {
                        return Err(format!("{path}: something is mounted on it; left in place"))
                    }
                }
            }
        } else if let Some(mp) = mounts_under(path)?.first() {
            return Err(format!(
                "{path}: {mp} is still mounted; left in place (stop the Nagiwrap units first: `nagiwrap rollback`)"
            ));
        }
        let st = rustix::fs::fstat(&top).map_err(e)?;
        if st.st_uid != uid || perm(&st) != 0o755 {
            return Err(format!("{path}: not the directory Nagiwrap made"));
        }
        let stop = match open_dir_nofollow(store) {
            Ok(fd) => Some(fd),
            Err(_) if matches!(rustix::fs::lstat(store), Err(rustix::io::Errno::NOENT)) => None,
            Err(x) => return Err(x),
        };
        let rec = match &stop {
            Some(s) => open_rec(s, ROOT_RECORD)?,
            None => None,
        };
        if rec.as_ref().is_some_and(|r| r.j.kind != "root") {
            return Err(format!(
                "{ROOT_RECORD}: not the view root's record; left in place"
            ));
        }
        let tree = tree_is_own(path, &top, rec.as_ref().map(|r| &r.j), &prune, &[], uid)?;
        Ok(rec.map(|r| (top, r, tree)))
    }

    /// Remove the skeleton (uninstall) after [`check_root`] (nothing
    /// mounted): files, directories deepest first (only empty ones), then
    /// the view root's record. The root directory itself is the ledger's
    /// to remove.
    pub fn clear_root(path: &str, store: &str, uid: u32) -> Result<(), String> {
        let Some((top, rec, tree)) = check_root_opts(path, store, uid, false)? else {
            return Ok(());
        };
        let mut rec = rec;
        remove_tree(path, &top, &mut rec, &tree, &[], uid)?;
        rustix::fs::fsync(&top).map_err(e)?;
        let stop = own_dir(store, uid)?;
        remove_rec(&stop, ROOT_RECORD, &rec)
    }

    // ------------------------------------- the configuration directory

    /// Remove the group write of the Nagios configuration directory
    /// (apply, `restore == false`) or put its mode back (rollback,
    /// uninstall). The directory must still have exactly (owner, group,
    /// `from`); apply first records its identity in the view root's record
    /// (NB02), and the mode goes back only on that very directory (the same
    /// device and inode: a directory put in its place is never changed).
    pub fn set_dir_mode(
        path: &str,
        store: &str,
        uid: u32,
        gid: u32,
        from: u32,
        to: u32,
        restore: bool,
    ) -> Result<(), String> {
        let fd = open_dir_nofollow(path)?;
        let st = rustix::fs::fstat(&fd).map_err(e)?;
        let changed = || {
            Err(format!(
                "{path} is not as Nagiwrap recorded it (changed by somebody else); its mode is left as it is"
            ))
        };
        if st.st_uid != uid || st.st_gid != gid || perm(&st) != from {
            return changed();
        }
        let stop = own_dir(store, 0)?;
        let mut rec = match open_rec(&stop, ROOT_RECORD)? {
            Some(r) if r.j.kind == "root" => r,
            _ => {
                return Err(format!(
                    "{path}: the view root's record is not there; its mode is left as it is"
                ))
            }
        };
        let id = id_of(&st);
        if restore {
            match rec.j.conf {
                Some((cid, f, t)) if cid == id && f == to && t == from => {}
                _ => return changed(),
            }
        } else {
            rec.add(&format!("x {}:{} {from:04o} {to:04o}", id.0, id.1))?;
        }
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(to as _)).map_err(e)?;
        rustix::fs::fsync(&fd).map_err(e)?;
        Ok(())
    }

    /// Whether [`set_dir_mode`] would put the mode back (for the plan): the
    /// directory is the one apply changed (its identity in the view root's
    /// record), with (owner, group, `now`) and the record saying it was
    /// `before` and set to `now`.
    pub fn conf_restorable(
        path: &str,
        store: &str,
        uid: u32,
        gid: u32,
        now: u32,
        before: u32,
    ) -> bool {
        let Ok(fd) = open_dir_nofollow(path) else {
            return false;
        };
        let Ok(st) = rustix::fs::fstat(&fd) else {
            return false;
        };
        if st.st_uid != uid || st.st_gid != gid || perm(&st) != now {
            return false;
        }
        let rec = own_dir(store, 0)
            .ok()
            .and_then(|s| open_rec(&s, ROOT_RECORD).ok().flatten());
        matches!(rec, Some(r) if r.j.kind == "root" && r.j.conf == Some((id_of(&st), before, now)))
    }
}

/// The mount points of a `mountinfo` text at or below `prefix` (octal
/// escapes decoded).
pub fn mounts_in(text: &str, prefix: &str) -> Vec<String> {
    let mut v = Vec::new();
    for line in text.lines() {
        let Some(mp) = line.split(' ').nth(4) else {
            continue;
        };
        let mp = unescape(mp);
        if mp == prefix || mp.starts_with(&format!("{prefix}/")) {
            v.push(mp);
        }
    }
    v
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(s: &str) -> CmdOut {
        CmdOut {
            code: Some(1),
            stdout: s.to_string(),
        }
    }

    const SIG: &str = "RSA/SHA256, Sun Mar 10 12:00:00 2024, Key ID 6a2faea2352c64e5";
    const OKV: &str = "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK";

    fn pkg_text(files: &str) -> String {
        format!("C\t1\n{OKV}\nS\t{SIG}\nN\tnagios\t(none)\t4.4.14\t1.el7\tx86_64\t8\n{files}E\nZ\n")
    }

    fn cgi_files() -> String {
        let mut s = String::new();
        for c in crate::cgi::ALLOWED {
            s.push_str(&format!(
                "F\t{}\t100775\troot\troot\t0\t{CGI_SRC_DIR}/{}\n",
                "a".repeat(64),
                c.name
            ));
        }
        s
    }

    /// Phase 4-6: a host of `/etc/nagios` and `cgi.cfg` (mode, gid, links)
    /// whose diagnostic reads are unverified, as the real host's are when
    /// the directory or the file itself is not one only root can change.
    struct Conf {
        dir: u32,
        cfg: (u32, u32, u64),
    }

    impl Host for Conf {
        fn lstat(&self, path: &str) -> Result<Meta, Unavail> {
            let (kind, mode, gid) = match path {
                crate::deploy::NAGIOS_CONF_DIR => (Kind::Dir, self.dir, 0),
                // cgi.cfg and any other file of the directory: these
                _ if parent_of(path) == Some(crate::deploy::NAGIOS_CONF_DIR) => {
                    (Kind::File, self.cfg.0, self.cfg.1)
                }
                _ => return Err(Unavail::NotFound),
            };
            Ok(Meta {
                kind,
                mode,
                uid: 0,
                gid,
                size: 1,
            })
        }
        fn read_text(&self, _: &str, _: u64) -> Result<String, Unavail> {
            Ok("x=1\n".into())
        }
        fn read_text_diag(&self, path: &str, max: u64) -> Result<(String, PathTrust), Unavail> {
            self.read_text(path, max)
                .map(|t| (t, PathTrust::Unverified))
        }
        fn lstat_diag(&self, path: &str) -> Result<(Meta, PathTrust), Unavail> {
            self.lstat(path).map(|m| (m, PathTrust::Unverified))
        }
        fn source_entry(&self, path: &str) -> Result<Option<crate::safefs::Entry>, Unavail> {
            Ok(Some(crate::safefs::Entry {
                meta: self.lstat(path)?,
                dev: 1,
                ino: 2,
                nlink: if path == CGI_CFG { self.cfg.2 } else { 1 },
                sha256: None,
                link_target: None,
                ctime_ns: 0,
            }))
        }
        fn list_dir(&self, _: &str) -> Result<Vec<String>, Unavail> {
            Err(Unavail::NotApplicable)
        }
        fn read_db_store(&self, _: &str) -> Result<StoreFile, Unavail> {
            Err(Unavail::NotApplicable)
        }
        fn run(&self, _: Cmd) -> Result<CmdOut, Unavail> {
            Err(Unavail::NotApplicable)
        }
        fn check_passwords(&self, text: &str) -> crate::auth::Checks {
            crate::auth::check_in_process(text)
        }
        fn now(&self) -> i64 {
            0
        }
    }

    /// Phase 4-6 (AT-R1-NB01): the plan's view lifts only what apply
    /// changes: the directory's group write and the group write of a
    /// root:root cgi.cfg with one link. A file of another group, one that
    /// is world-writable or has two links, or another file in the directory
    /// that is group-writable, stays unverified.
    #[test]
    fn the_plan_lifts_only_what_apply_changes() {
        let trust = |dir: u32, cfg: (u32, u32, u64), path: &str| {
            let h = Conf { dir, cfg };
            AsIfHardened { inner: &h }
                .read_text_diag(path, 64)
                .unwrap()
                .1
        };
        use PathTrust::{Unverified as U, Verified as V};
        let other = "/etc/nagios/nagios.cfg";
        for (dir, cfg, path, want) in [
            // EPEL7: 0775 directory, 0664 root:root cgi.cfg
            (0o775, (0o664, 0, 1), CGI_CFG, V),
            // EL8 to EL10 directory, EPEL7's cgi.cfg
            (0o755, (0o664, 0, 1), CGI_CFG, V),
            (0o775, (0o644, 0, 1), CGI_CFG, V),
            // a group of another user, world-writable, two links
            (0o755, (0o664, 48, 1), CGI_CFG, U),
            (0o775, (0o664, 48, 1), CGI_CFG, U),
            (0o755, (0o666, 0, 1), CGI_CFG, U),
            (0o755, (0o664, 0, 2), CGI_CFG, U),
            // a world-writable directory is never lifted
            (0o777, (0o664, 0, 1), CGI_CFG, U),
            // another file: only the directory's group write is lifted
            (0o775, (0o644, 0, 1), other, V),
            (0o775, (0o664, 0, 1), other, U),
            (0o755, (0o664, 0, 1), other, U),
        ] {
            assert_eq!(
                trust(dir, cfg, path),
                want,
                "dir {dir:04o} cfg {:04o} gid {} links {} {path}",
                cfg.0,
                cfg.1,
                cfg.2
            );
        }
    }

    #[test]
    fn package_parses_and_plans() {
        let html = format!(
            "F\t\t40775\troot\troot\t0\t{HTML_SRC_DIR}/images\nF\t{}\t100664\troot\troot\t0\t{HTML_SRC_DIR}/images/logo.png\nF\t{}\t100664\troot\troot\t0\t{HTML_SRC_DIR}/ssi/a.html\nF\t{}\t100664\troot\troot\t0\t{HTML_SRC_DIR}/index.php\nF\t{}\t100664\troot\troot\t64\t{HTML_SRC_DIR}/ghost.css\n",
            "b".repeat(64),
            "c".repeat(64),
            "d".repeat(64),
            "e".repeat(64)
        );
        let p = parse_package(&out(&pkg_text(&(cgi_files() + &html)))).unwrap();
        assert_eq!(p.nevra, "nagios-0:4.4.14-1.el7.x86_64");
        assert_eq!(p.key_id, "6a2faea2352c64e5");
        let plan = plan_copies(&p).unwrap();
        assert_eq!(plan.copies.len(), crate::cgi::ALLOWED.len() + 1);
        assert!(plan
            .copies
            .iter()
            .any(|c| c.rel == "html/images/logo.png" && c.mode == 0o644));
        assert!(!plan
            .copies
            .iter()
            .any(|c| c.rel.contains("ssi") || c.rel.ends_with(".php") || c.rel.contains("ghost")));
        assert!(plan.dirs.contains(&"html/images".to_string()));
        assert_eq!(plan.manifest.lines().count(), crate::cgi::ALLOWED.len());
        assert_eq!(
            plan.record.lines().filter(|l| l.starts_with("f ")).count(),
            plan.copies.len() + 1
        );
        assert!(plan.record.contains(&format!(" {MANIFEST}\n")));
        assert!(journal_head("store", Some(&plan))[2].starts_with("plan "));
    }

    #[test]
    fn package_refusals() {
        let good = pkg_text(&cgi_files());
        assert!(parse_package(&out(&good)).is_ok());
        let bad = |t: String| assert!(parse_package(&out(&t)).is_err(), "{t:.200}");
        // MD5 digests
        bad(good.replace("\tx86_64\t8\n", "\tx86_64\t1\n"));
        // rpm's verdicts other than a verified RSA/SHA256 signature
        bad(good.replace(
            OKV,
            "V\t4\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: NOKEY",
        ));
        bad(good.replace(
            OKV,
            "V\t2\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: BAD",
        ));
        bad(good.replace(
            OKV,
            "V\t3\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: NOTTRUSTED",
        ));
        bad(good.replace(
            OKV,
            "V\t0\tHeader SHA1 digest: OK (f3c9341b869b4fa0ac08a8ad53d057db3eaab3a8)",
        ));
        bad(good.replace(
            OKV,
            "V\t0\tHeader V4 RSA/SHA1 Signature, key ID 352c64e5: OK",
        ));
        bad(good.replace(
            OKV,
            "V\t0\tHeader V4 DSA/SHA1 Signature, key ID 352c64e5: OK",
        ));
        bad(good.replace(
            OKV,
            "V\t1\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK",
        ));
        // rpm 4.14 and later (EL8 to EL10): the header digests' verdicts
        // follow the signature's; all of them must be OK (Rocky Linux 9)
        let el9 = "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK Header SHA256 digest: OK Header SHA1 digest: OK";
        assert!(parse_package(&out(&good.replace(OKV, el9))).is_ok());
        for v in [
            "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK Header SHA256 digest: BAD Header SHA1 digest: OK",
            "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK Header SHA256 digest: OK Header V4 RSA/SHA256 Signature, key ID 00000001: NOKEY",
            "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK trailing",
            "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OK Header  digest: OK",
            "V\t0\tHeader V4 RSA/SHA256 Signature, key ID 352c64e5: OKAY",
        ] {
            bad(good.replace(OKV, v));
        }
        // the signature names another key than the one rpm verified with
        bad(good.replace("key ID 352c64e5", "key ID 00000001"));
        bad(good.replace(SIG, "(none)"));
        bad(good.replace("RSA/SHA256, Sun", "RSA/SHA1, Sun"));
        // no verification line, or the signature line missing
        bad(good.replace(&format!("{OKV}\n"), ""));
        bad(good.replace(&format!("S\t{SIG}\n"), ""));
        // header count
        bad(good.replace("C\t1\n", "C\t0\n"));
        bad(good.replace("C\t1\n", "C\t2\n"));
        bad(good.replace("C\t1\n", ""));
        // two package lines
        bad(good.replace(
            "E\nZ\n",
            "E\nN\tnagios\t(none)\t4.4.14\t1.el7\tx86_64\t8\nE\nZ\n",
        ));
        // truncated (no end marker), trailing output, an unknown line
        bad(good.replace("Z\n", ""));
        bad(good.replace("E\nZ\n", "Z\n"));
        bad(good.clone() + "x\n");
        bad(good.replace("E\nZ\n", "W\tsomething\nE\nZ\n"));
        // a CGI missing from the package
        let files: String = cgi_files()
            .lines()
            .skip(1)
            .map(|l| format!("{l}\n"))
            .collect();
        let p = parse_package(&out(&pkg_text(&files))).unwrap();
        assert!(plan_copies(&p).is_err());
        // a CGI not owned by root
        let files = cgi_files().replacen("\troot\troot\t", "\tnagios\troot\t", 1);
        let p = parse_package(&out(&pkg_text(&files))).unwrap();
        assert!(plan_copies(&p).is_err());
    }

    #[test]
    fn records_are_strict() {
        let st = format!(
            "{JOURNAL_MAGIC}\nself 1:2\nkind store\npackage p\nplan {}\n",
            "a".repeat(64)
        );
        let rt = format!("{JOURNAL_MAGIC}\nself 1:3\nkind root\n");
        let h = "b".repeat(64);
        let ok = |t: String| parse_journal(&t).unwrap();
        let bad = |t: String| assert!(parse_journal(&t).is_err(), "{t}");
        let j = ok(st.clone() + &format!("i a\nd a 5:6\nf a/b 5:7 0644 {h}\nc a/b 99\ndone\n"));
        assert_eq!(j.self_id, (1, 2));
        assert_eq!(j.dirs.get("a"), Some(&Some((5, 6))));
        assert_eq!(j.files.get("a/b").unwrap().ctime, Some(99));
        assert!(j.done);
        // an intent without its identity: recorded as such
        assert_eq!(ok(st.clone() + "i a\n").dirs.get("a"), Some(&None));
        // a file recorded before its name, no change time yet
        assert_eq!(
            ok(st.clone() + &format!("f m 5:7 0644 {h}\n"))
                .files
                .get("m")
                .unwrap()
                .ctime,
            None
        );
        // a later file entry for the same name replaces the earlier one
        let j = ok(st.clone() + &format!("f m 5:7 0644 {h}\nc m 1\nf m 5:8 0644 {h}\n"));
        assert_eq!(j.files.get("m").unwrap().id, (5, 8));
        // a directory's change time, pending while Nagiwrap changes it
        let j = ok(st.clone() + "i a\nd a 5:6\nt a 77\n");
        assert_eq!(j.dir_ctime.get("a"), Some(&77));
        let j = ok(st.clone() + "i a\nd a 5:6\nt a 77\np a\n");
        assert_eq!(j.dir_ctime.get("a"), None);
        bad(st.clone() + "i a\nt a 77\n"); // no identity yet
        bad(st.clone() + "p a\n");
        bad(st.clone() + "i a\nd a 5:6\nt a x\n");
        // the view root's record: the configuration directory
        let j = ok(rt.clone() + "i etc\nd etc 5:6\nx 9:10 0775 0755\n");
        assert_eq!(j.conf, Some(((9, 10), 0o775, 0o755)));
        bad(st.replace(JOURNAL_MAGIC, "nagiwrap-el7-store 1"));
        bad(st.replace("self 1:2", "self 1"));
        bad(st.replace("kind store", "kind other"));
        bad(st.replace("plan ", "plan x"));
        bad(st.trim_end().to_string());
        bad(st.clone() + "d a 5:6\n"); // identity without an intent
        bad(st.clone() + "i a\nd a 5:6\nd a 5:7\n");
        bad(st.clone() + "c a 1\n"); // change time without the file
        bad(st.clone() + &format!("f a 5:7 0644 {h}\nc a 1\nc a 2\n"));
        bad(st.clone() + &format!("f a 5:7 0777 {h}\n"));
        bad(st.clone() + &format!("f ../a 5:7 0644 {h}\n"));
        bad(st.clone() + &format!("f record 5:7 0644 {h}\n"));
        bad(st.clone() + &format!("f root-record 5:7 0644 {h}\n"));
        bad(st.clone() + &format!("f a/b 5:7 0644 {h}\n")); // not in a recorded directory
        bad(st.clone() + "x 9:10 0775 0755\n"); // only the view root's record
        bad(rt.clone() + "done\n"); // only the store's
        bad(st.clone() + "done\ndone\n");
        bad(st.clone() + "\n");
        bad(st.clone() + "i a\nxx\n");
        bad(st + "i a"); // cut
    }

    fn mnt(
        id: u64,
        parent: u64,
        dev: (u32, u32),
        point: &str,
        opts: &str,
        fstype: &str,
        sup: &str,
    ) -> MountEnt {
        MountEnt {
            id,
            parent,
            dev,
            root: "/".into(),
            point: point.into(),
            opts: opts.split(',').map(str::to_string).collect(),
            optional: vec![],
            fstype: fstype.into(),
            super_opts: sup.split(',').map(str::to_string).collect(),
        }
    }

    #[test]
    fn only_nagiwraps_mounts_are_accepted() {
        let r = "/v/rootfs";
        let unit = |what: &str, point: &str, ty: Option<&str>, o: &str| UnitMount {
            what: what.into(),
            point: point.into(),
            fstype: ty.map(str::to_string),
            options: o.split(',').map(str::to_string).collect(),
        };
        let units = vec![
            unit(
                "/usr/lib64",
                "/v/rootfs/usr/lib64",
                None,
                "bind,ro,private,nosuid,nodev",
            ),
            unit(
                "tmpfs",
                "/v/rootfs/usr/lib64/nagios",
                Some("tmpfs"),
                "mode=0755,size=64k,nosuid,nodev,noexec",
            ),
            unit(
                "proc",
                "/v/rootfs/proc",
                Some("proc"),
                "nosuid,nodev,noexec",
            ),
        ];
        let good = vec![
            mnt(1, 0, (8, 1), "/", "rw", "xfs", "rw"),
            mnt(
                10,
                1,
                (8, 1),
                "/v/rootfs/usr/lib64",
                "ro,nosuid,nodev,relatime",
                "xfs",
                "rw",
            ),
            mnt(
                11,
                10,
                (0, 50),
                "/v/rootfs/usr/lib64/nagios",
                "rw,nosuid,nodev,noexec",
                "tmpfs",
                "rw,size=64k,mode=755",
            ),
            mnt(
                12,
                1,
                (0, 4),
                "/v/rootfs/proc",
                "rw,nosuid,nodev,noexec",
                "proc",
                "rw",
            ),
            mnt(13, 1, (8, 1), "/v/rootfs2", "rw", "xfs", "rw"),
        ];
        let same = |u: &UnitMount| Some((if u.fstype.is_some() { (0, 50) } else { (8, 1) }, true));
        assert_eq!(judge_mounts(&good, r, &units, &same).unwrap().len(), 3);
        let refused =
            |t: Vec<MountEnt>, id: &MountIdent| assert!(judge_mounts(&t, r, &units, id).is_err());
        // R2 (P42-EL7-R1-B01): a tmpfs of the same attributes that holds
        // something, or whose directory cannot be read, is someone else's;
        // one whose mount point shows another device is not this mount
        let held = |u: &UnitMount| {
            Some(if u.fstype.is_some() {
                ((0, 50), false)
            } else {
                ((8, 1), true)
            })
        };
        refused(good.clone(), &held);
        let unread = |u: &UnitMount| u.fstype.is_none().then_some(((8, 1), true));
        refused(good.clone(), &unread);
        let other = |u: &UnitMount| Some((if u.fstype.is_some() { (0, 51) } else { (8, 1) }, true));
        refused(good.clone(), &other);
        // a mount stacked on one of Nagiwrap's
        let mut t = good.clone();
        t.push(mnt(
            20,
            10,
            (0, 60),
            "/v/rootfs/usr/lib64",
            "rw",
            "tmpfs",
            "rw",
        ));
        refused(t, &same);
        // a mount that is no unit's, below the view root or on it
        let mut t = good.clone();
        t.push(mnt(21, 1, (0, 61), "/v/rootfs/opt", "rw", "tmpfs", "rw"));
        refused(t, &same);
        let mut t = good.clone();
        t.push(mnt(22, 1, (0, 62), "/v/rootfs", "rw", "tmpfs", "rw"));
        refused(t, &same);
        // the tmpfs on the wrong parent (not on the /usr/lib64 bind)
        let mut t = good.clone();
        t[2].parent = 1;
        refused(t, &same);
        // propagation: a peer group of its own is accepted; one shared with
        // another mount (the host's /, a peer, a slave of it) or a slave is not
        let mut t = good.clone();
        t[1].optional = vec!["shared:5".into()];
        t[2].optional = vec!["shared:6".into()];
        assert_eq!(judge_mounts(&t, r, &units, &same).unwrap().len(), 3);
        t[0].optional = vec!["shared:5".into()];
        refused(t.clone(), &same);
        t[0].optional = vec!["master:6".into()];
        refused(t, &same);
        let mut t = good.clone();
        t[1].optional = vec!["master:1".into()];
        refused(t, &same);
        // flags
        let mut t = good.clone();
        t[1].opts = vec!["rw".into(), "nosuid".into(), "nodev".into()];
        refused(t, &same);
        // the bind's source: another device, another object, or unknown
        refused(good.clone(), &|_| Some(((8, 2), true)));
        refused(good.clone(), &|_| Some(((8, 1), false)));
        refused(good.clone(), &|_| None);
        // a tmpfs that is not the unit's, proc that is not proc
        let mut t = good.clone();
        t[2].super_opts = vec!["rw".into()];
        refused(t, &same);
        let mut t = good.clone();
        t[3].fstype = "tmpfs".into();
        refused(t, &same);
        // nothing mounted: nothing to judge
        assert!(judge_mounts(&good[..1], r, &units, &same)
            .unwrap()
            .is_empty());
        // ownership without the flags (a rollback after the flags could not
        // be set): flags and propagation do not matter, identity does
        let loose = |t: &[MountEnt], id: &MountIdent| judge_mounts_opts(t, r, &units, id, false);
        let mut t = good.clone();
        t[1].optional = vec!["shared:5".into()];
        t[1].opts = vec!["rw".into()];
        assert_eq!(loose(&t, &same).unwrap().len(), 3);
        t.push(mnt(
            20,
            10,
            (0, 60),
            "/v/rootfs/usr/lib64",
            "rw",
            "tmpfs",
            "rw",
        ));
        assert!(loose(&t, &same).is_err());
        assert!(loose(&good, &|_| Some(((8, 1), false))).is_err());
        let mut t = good.clone();
        t.push(mnt(21, 1, (0, 61), "/v/rootfs/opt", "rw", "tmpfs", "rw"));
        assert!(loose(&t, &same).is_err());
    }

    #[test]
    fn mountinfo_parses() {
        let t = "36 35 98:0 / /var/lib/nagiwrap/rootfs/usr/lib64 ro,nosuid shared:1 - xfs /dev/x rw\n38 35 0:3 / /var/lib/nagiwrap/rootfs/a\\040b rw - proc proc rw\n";
        let m = parse_mountinfo(t).unwrap();
        assert_eq!(m[0].dev, (98, 0));
        assert_eq!(m[0].optional, vec!["shared:1".to_string()]);
        assert_eq!(m[1].point, "/var/lib/nagiwrap/rootfs/a b");
        assert!(parse_mountinfo("36 35 98:0 / /x rw xfs /dev/x rw\n").is_none());
        for (_, _, text) in crate::deploy::EL7_MOUNTS {
            assert!(unit_mount(text).is_some());
        }
    }

    #[test]
    fn mountinfo() {
        let t = "36 35 98:0 / /var/lib/nagiwrap/rootfs/usr/lib64 rw - xfs /dev/x rw\n37 35 98:0 / /var/lib/nagiwrap/rootfs2 rw - xfs /dev/x rw\n38 35 0:3 / /var/lib/nagiwrap/rootfs/a\\040b rw - proc proc rw\n";
        let m = mounts_in(t, "/var/lib/nagiwrap/rootfs");
        assert_eq!(
            m,
            vec![
                "/var/lib/nagiwrap/rootfs/usr/lib64",
                "/var/lib/nagiwrap/rootfs/a b"
            ]
        );
    }

    #[test]
    fn hardened_mode_only_removes_write() {
        assert_eq!(hardened_mode(0o775), 0o755);
        assert_eq!(hardened_mode(0o2775), 0o2755);
        assert_eq!(hardened_mode(0o755), 0o755);
    }
}
