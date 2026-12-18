//! Vulnerability judgment. The same function ([`judge`]) is used by `scan`
//! (input collected on this host) and by `assess` (input read from an
//! exported diagnostics file), so the same input and the same DB give the
//! same result.
//!
//! The DB is a signed bundle (`dbsig`, `dbdoc`) installed by `db import`
//! (`dbstore`). `scan` and `assess` only read it, verify it again every
//! time and never change it. A build without a trust anchor (root public
//! key) finds every DB "unverifiable", and every DB-dependent judgment is
//! then `unverified`.

use crate::dbdoc::{DbDoc, RecStatus, Record, Support};
use crate::dbsig::{self, Bundle, TimeCheck, TrustAnchors, TrustState};
use crate::host::{Host, StoreTrust, Unavail};
use crate::parse::{self, Pkg};
use std::collections::{BTreeMap, BTreeSet};

/// Input to the judgment: exactly what the export schema carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VulnInput {
    pub collected_at: i64,
    pub os_id: Option<String>,
    pub os_version_id: Option<String>,
    pub arch: Option<String>,
    /// Package collection was complete for every name in `queried`.
    pub packages_ok: bool,
    /// Every installed instance of the queried names (never truncated).
    pub packages: Vec<Pkg>,
    /// Names that were queried. A name outside this list was not collected
    /// and is never judged "not installed" (P1a-NB03).
    pub queried: Vec<String>,
    /// A Nagios installed without RPM (for example from source under
    /// `/usr/local/nagios`) was found (`Some(true)`), not found, or could
    /// not be checked / is not in the input (`None`). Such an install is
    /// detected for reference only: its vulnerabilities are never judged
    /// (Owner ruling P2-2-O07).
    pub nagios_non_rpm: Option<bool>,
}

impl VulnInput {
    /// "el7" .. "el10" for the distributions the DB covers.
    pub fn os_tag(&self) -> Option<String> {
        let id = self.os_id.as_deref()?;
        let major: String = self
            .os_version_id
            .as_deref()?
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        match id {
            "centos" | "rhel" | "rocky" if !major.is_empty() => Some(format!("el{}", major)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Judgment {
    Affected,
    PossiblyAffected,
    Investigating,
    Fixed,
    NotAffected,
    Unverified,
}

impl Judgment {
    pub fn code(self) -> &'static str {
        match self {
            Judgment::Affected => "affected",
            Judgment::PossiblyAffected => "possibly_affected",
            Judgment::Investigating => "investigating",
            Judgment::Fixed => "fixed",
            Judgment::NotAffected => "not_affected",
            Judgment::Unverified => "unverified",
        }
    }
    pub fn is_risk(self) -> bool {
        matches!(
            self,
            Judgment::Affected | Judgment::PossiblyAffected | Judgment::Investigating
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbState {
    Valid,
    Expired,
    TimeAnomaly,
    Unverifiable,
    Missing,
    Partial,
}

impl DbState {
    pub fn code(self) -> &'static str {
        match self {
            DbState::Valid => "valid",
            DbState::Expired => "expired",
            DbState::TimeAnomaly => "time_anomaly",
            DbState::Unverifiable => "unverifiable",
            DbState::Missing => "missing",
            DbState::Partial => "partial",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbOrigin {
    SignedDb,
    EmbeddedSnapshot,
}

impl DbOrigin {
    pub fn code(self) -> &'static str {
        match self {
            DbOrigin::SignedDb => "signed_db",
            DbOrigin::EmbeddedSnapshot => "embedded_snapshot",
        }
    }
}

pub use crate::dbsig::NO_TRUST_ANCHOR;

pub const DEFAULT_DB_DIR: &str = "/var/lib/nagiwrap/db";
/// The store file: the verified bundle in use and its rollback protection
/// state in one file (`dbsig::encode_store`).
pub use crate::dbsig::STORE;

/// The local DB as loaded for a judgment. `doc` is present only when the
/// signature chain verified (it may still be unusable now: expired, time
/// anomaly).
#[derive(Clone, Debug)]
pub struct Db {
    pub state: DbState,
    pub dir: String,
    pub reason: Option<String>,
    /// Machine-readable reason (`dbsig::VerifyError::code` and others).
    pub reason_code: Option<&'static str>,
    pub serial: Option<u64>,
    pub generated_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub signing_epoch: Option<u64>,
    pub key_valid_until: Option<i64>,
    pub failed_sources: Vec<String>,
    pub doc: Option<DbDoc>,
    /// Who can change the store (present when its files passed the trust
    /// rule): a privileged process uses only `Root`.
    pub trust: Option<StoreTrust>,
    /// The rollback protection state of the store, when it was read from
    /// trusted files and is consistent (for `db status` and `db verify`).
    pub trust_state: Option<TrustState>,
    /// The store exists but could not be read, trusted or parsed.
    pub store_failed: bool,
    /// Whether this judgment input came from the embedded release snapshot
    /// or from the optional signed DB.
    pub origin: DbOrigin,
    /// Embedded snapshot freshness/availability; `None` for a signed DB.
    pub snapshot_state: Option<crate::snapshot::SnapshotState>,
    /// Embedded snapshot metadata and countermeasure mapping.
    pub snapshot: Option<crate::snapshot::Snapshot>,
}

fn db_fail(dir: &str, state: DbState, code: &'static str, reason: impl Into<String>) -> Db {
    Db {
        state,
        dir: dir.to_string(),
        reason: Some(reason.into()),
        reason_code: Some(code),
        serial: None,
        generated_at: None,
        expires_at: None,
        signing_epoch: None,
        key_valid_until: None,
        failed_sources: Vec::new(),
        doc: None,
        trust: None,
        trust_state: None,
        store_failed: false,
        origin: DbOrigin::SignedDb,
        snapshot_state: None,
        snapshot: None,
    }
}

fn store_fail(dir: &str, code: &'static str, reason: impl Into<String>) -> Db {
    Db {
        store_failed: true,
        ..db_fail(dir, DbState::Unverifiable, code, reason)
    }
}

pub fn db_path(dir: &str, name: &str) -> String {
    format!("{}/{}", dir.trim_end_matches('/'), name)
}

/// Load the local DB (`<dir>/db.store`): read once into memory through
/// pinned descriptors, check who can change it (P2-1-B01), check that its
/// rollback state is consistent and belongs to exactly this DB, verify
/// the signature chain against `anchors` and that state, then parse
/// exactly the verified bytes. Read-only: nothing is created or changed.
pub fn load_db(host: &dyn Host, dir: &str, anchors: &TrustAnchors, now: i64) -> Db {
    let sf = match host.read_db_store(dir) {
        Ok(f) => f,
        Err(Unavail::NotFound) => return db_fail(dir, DbState::Missing, "no_db", "no DB"),
        Err(e) => {
            return store_fail(
                dir,
                "store_unreadable",
                format!("cannot read the DB: {}", e.code()),
            )
        }
    };
    // Who can change the DB and its rollback state: a user who could
    // could put back an older signed DB or reset the state, which the
    // signature does not detect. Checked on the opened files.
    let trust = match crate::safefs::db_store_trust(&sf.dir, &sf.file, sf.nlink, sf.euid, sf.strict)
    {
        Ok(t) => t,
        Err(why) => return store_fail(dir, "db_files_not_trusted", why),
    };
    let (state, btext) = match dbsig::parse_store(&sf.text) {
        Ok(x) => x,
        Err(e) => {
            return store_fail(
                dir,
                "store_invalid",
                format!("the DB store is damaged: {}", e),
            )
        }
    };
    let fail = |code: &'static str, reason: String| Db {
        trust: Some(trust),
        trust_state: Some(state.clone()),
        origin: DbOrigin::SignedDb,
        snapshot_state: None,
        snapshot: None,
        ..db_fail(dir, DbState::Unverifiable, code, reason)
    };
    // A revocation-only state has no bundle; a DB state has one.
    if state.current.is_none() != btext.is_empty() {
        return store_fail(dir, "store_invalid", "the DB store is damaged");
    }
    if state.current.is_none() {
        // A revocation-only store (`01` §6.2): no DB, the revocation list
        // is in force for every later import.
        return Db {
            trust: Some(trust),
            trust_state: Some(state.clone()),
            origin: DbOrigin::SignedDb,
            snapshot_state: None,
            snapshot: None,
            ..db_fail(
                dir,
                DbState::Missing,
                "no_db",
                format!(
                    "no DB (only a revocation list is imported: seq {})",
                    state.revocation_seq.unwrap_or(0)
                ),
            )
        };
    }
    if anchors.is_empty() {
        return fail("no_trust_anchor", NO_TRUST_ANCHOR.to_string());
    }
    let bundle = match Bundle::parse(btext) {
        Ok(b) => b,
        // a damaged store (`db import` refuses it with the same rule)
        Err(e) => {
            return store_fail(
                dir,
                "store_invalid",
                format!("the DB store is damaged: DB bundle: {}", e),
            )
        }
    };
    // The state must be the one written together with this DB: checked
    // before the signature chain (a state of another DB is a damaged
    // store, refused by `db import` with the same rule, P2-1-R1-NB01).
    if dbsig::sha256(&bundle.db.data) != state.current.as_ref().map_or([0; 32], |c| c.sha256) {
        return store_fail(
            dir,
            "state_mismatch",
            "the DB store is damaged: the rollback state does not belong to the DB in use",
        );
    }
    let v = match dbsig::verify(&bundle, anchors, &state) {
        Ok(v) => v,
        Err(e) => return fail(e.code, e.detail),
    };
    if let Err(e) = dbsig::bound_to(
        &state,
        v.db_sha256,
        v.doc.serial,
        v.cert.epoch,
        v.doc.generated_at,
    ) {
        return store_fail(
            dir,
            e.code,
            format!("the DB store is damaged: {}", e.detail),
        );
    }
    let failed_sources = v.doc.failed_sources();
    let (db_state, code) = match dbsig::time_check(&v, state.last_import_at, now) {
        TimeCheck::Anomaly => (DbState::TimeAnomaly, Some("time_anomaly")),
        TimeCheck::KeyExpired => (DbState::Expired, Some("signing_key_expired")),
        TimeCheck::DbExpired => (DbState::Expired, Some("db_expired")),
        TimeCheck::Ok if !failed_sources.is_empty() => (DbState::Partial, None),
        TimeCheck::Ok => (DbState::Valid, None),
    };
    Db {
        state: db_state,
        dir: dir.to_string(),
        reason: None,
        reason_code: code,
        serial: Some(v.doc.serial),
        generated_at: Some(v.doc.generated_at),
        expires_at: Some(v.doc.expires_at),
        signing_epoch: Some(v.cert.epoch),
        key_valid_until: Some(v.cert.valid_until),
        failed_sources,
        doc: Some(v.doc),
        trust: Some(trust),
        trust_state: Some(state),
        store_failed: false,
        origin: DbOrigin::SignedDb,
        snapshot_state: None,
        snapshot: None,
    }
}

/// One judgment for one (CVE, package).
#[derive(Clone, Debug)]
pub struct Finding {
    pub id: String,
    pub package: String,
    pub installed: Option<String>,
    pub fixed: Option<String>,
    pub kev: bool,
    pub urgency: Option<String>,
    pub advisory: Option<String>,
    pub repository: Option<String>,
    pub rationale: Option<String>,
    /// Every source with a record for this (CVE, package).
    pub sources: Vec<String>,
    /// Records of different sources (or arches) disagree; the most severe
    /// judgment is used.
    pub conflict: bool,
    pub current: Judgment,
    pub current_reason: &'static str,
    /// Judgment from the DB contents when they cannot be used now (expired,
    /// time anomaly, failed source). Reference only: never used for exit
    /// codes, apply or rollback decisions.
    pub previous: Option<Judgment>,
}

pub struct Assessment {
    pub db_state: DbState,
    /// DB-dependent judgments are all `unverified` (no usable DB, no
    /// package information or an OS the DB does not cover).
    pub all_unverified: bool,
    pub all_unverified_reason: Option<String>,
    pub findings: Vec<Finding>,
    /// Installed packages the DB does not cover for this host, with the
    /// reason (P2-2-B01 / B02): absence of records for them means nothing
    /// (unverified). Reasons: `distribution_not_covered_by_db` (no coverage
    /// for this OS major release and distribution), `package_not_covered_by_db`,
    /// `rpm_origin_unknown` / `rpm_origin_differs` (the build is not of the
    /// coverage's RPM vendor), `module_stream_unknown` /
    /// `module_stream_not_covered_by_db` (a modular build: the coverage is
    /// only for builds that are not modular), `arch_not_covered_by_db` (a
    /// build of an architecture other than x86_64 / noarch).
    pub uncovered: Vec<(String, &'static str)>,
    /// Covered packages whose coverage sources did not all succeed.
    pub coverage_failed: Vec<String>,
    /// Support state of the OS in the DB when it is not plainly supported:
    /// `eol` or `unknown` (unverified: vendor fixes may be missing).
    pub os_support: Option<&'static str>,
    /// A non-RPM Nagios was found, or whether there is one is unknown: its
    /// vulnerabilities are not judged (reason code; P2-2-O07).
    pub nagios_non_rpm: Option<&'static str>,
}

/// The RPM vendor a record's statement is about (P2-2-O08): EPEL builds
/// come from the Fedora Project, OS packages from the distribution's own
/// vendor. `Ok(None)`: the record states no origin (it applies to any
/// build). `Err(())`: the record names an origin whose vendor is not
/// known here (never guessed).
fn record_vendor(r: &Record) -> Result<Option<&'static str>, ()> {
    match (r.repository.as_deref(), r.distribution.as_deref()) {
        (Some("epel"), _) => Ok(Some("Fedora Project")),
        (Some(_), _) => Err(()),
        (None, Some("rhel")) => Ok(Some("Red Hat, Inc.")),
        (None, Some("rocky")) => Ok(Some("Rocky Enterprise Software Foundation")),
        (None, Some("centos")) => Ok(Some("CentOS")),
        (None, Some(_)) => Err(()),
        (None, None) => Ok(None),
    }
}

/// The RPM vendor of the distribution's own Rocky Linux builds.
const ROCKY_VENDOR: &str = "Rocky Enterprise Software Foundation";

/// Is `got` (an installed build's RPM vendor) the vendor `want` of a
/// statement about OS release `os` (`el8` ...) and distribution `dist`, on
/// a host whose distribution is `host_dist`? Exact string equality, with
/// one exception (Owner ruling O01, Phase 3-1): the real Rocky Linux 8 RPMs
/// carry the vendor `Rocky` (Rocky 9 / 10: `Rocky Enterprise Software
/// Foundation`; `evidence/phase2-3/realdata/`), so on a Rocky Linux 8 host
/// a statement about Rocky Linux 8 accepts the exact string `Rocky` too.
/// Never a prefix, a substring, a case-insensitive or a fuzzy comparison,
/// and never another OS release or distribution. The vendor is not proof
/// that a build is genuine (P2-2-NB04): the EVR, arch and module stream are
/// still checked by the callers.
fn vendor_is(want: &str, os: &str, dist: &str, host_dist: Option<&str>, got: &str) -> bool {
    got == want
        || (want == ROCKY_VENDOR
            && os == "el8"
            && dist == "rocky"
            && host_dist == Some("rocky")
            && got == "Rocky")
}

/// Does every installed instance come from the record's origin? An
/// instance whose vendor is not known (not set, not collected) or differs
/// makes the record "cannot tell" for this host: its statement (a fix, a
/// vendor's "not affected") is about another build.
fn origin_fit(r: &Record, insts: &[&Pkg], host_dist: Option<&str>) -> Fit {
    if insts.is_empty() {
        return Fit::Yes;
    }
    match record_vendor(r) {
        Ok(None) => Fit::Yes,
        Ok(Some(want)) => {
            let dist = r.distribution.as_deref().unwrap_or("");
            if insts.iter().any(|p| p.vendor.is_none()) {
                Fit::Unknown("rpm_origin_unknown")
            } else if insts.iter().any(|p| {
                !p.vendor
                    .as_deref()
                    .is_some_and(|v| vendor_is(want, &r.os, dist, host_dist, v))
            }) {
                Fit::Unknown("rpm_origin_differs")
            } else {
                Fit::Yes
            }
        }
        Err(()) => Fit::Unknown("rpm_origin_unknown"),
    }
}

/// Is `got` the RPM vendor of the coverage entry `c` (see `vendor_is`)?
fn cov_vendor_is(c: &crate::dbdoc::Coverage, host_dist: Option<&str>, got: Option<&str>) -> bool {
    got.is_some_and(|v| vendor_is(&c.vendor, &c.os, &c.distribution, host_dist, v))
}

/// The module stream of an installed build as the judgment uses it: EL7
/// has no modules (every build is not modular); elsewhere the collected
/// value (`None`: not known).
fn module_of<'a>(p: &'a Pkg, tag: &str) -> Option<&'a str> {
    if tag == "el7" {
        Some("")
    } else {
        p.module.as_deref()
    }
}

/// Does a record's module stream condition hold for every installed
/// instance (P2-2-B02)? No condition: yes. A stream of the record and the
/// instance's stream not known: cannot tell. A different stream (or a
/// modular build for a record about non-modular builds, and the reverse):
/// the record is about another build.
fn stream_fit(r: &Record, insts: &[&Pkg], tag: &str) -> Fit {
    let Some(want) = r.stream.as_deref() else {
        return Fit::Yes;
    };
    let mut fit = Fit::Yes;
    for p in insts {
        match module_of(p, tag) {
            None => return Fit::Unknown("module_stream_unknown"),
            Some(m) if m == want => {}
            Some(_) => fit = Fit::No("module_stream_not_covered"),
        }
    }
    fit
}

fn evr_of(p: &Pkg) -> Evr {
    Evr {
        epoch: p.epoch.as_deref().and_then(|e| e.parse().ok()).unwrap_or(0),
        version: p.version.clone(),
        release: p.release.clone(),
    }
}

fn evr_text(p: &Pkg) -> String {
    match &p.epoch {
        Some(e) => format!("{}:{}-{}", e, p.version, p.release),
        None => format!("{}-{}", p.version, p.release),
    }
}

/// Severity order for combining judgments: affected first, then
/// unverified, then fixed, then not affected.
fn rank(j: Judgment) -> u8 {
    match j {
        Judgment::Affected | Judgment::PossiblyAffected | Judgment::Investigating => 0,
        Judgment::Unverified => 1,
        Judgment::Fixed => 2,
        Judgment::NotAffected => 3,
    }
}

fn worse(a: Option<Judgment>, b: Option<Judgment>) -> Option<Judgment> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if rank(y) < rank(x) { y } else { x }),
        (x, None) => x,
        (None, y) => y,
    }
}

/// The minor version of the input ("9.4" -> "4"), if any.
fn input_minor(input: &VulnInput) -> Option<String> {
    let v = input.os_version_id.as_deref()?;
    let (_, minor) = v.split_once('.')?;
    let m: String = minor.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!m.is_empty()).then_some(m)
}

/// Does a record apply to this host? The reason names the condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fit {
    Yes,
    No(&'static str),
    Unknown(&'static str),
}

/// One condition of a record against the host's value: not stated
/// applies; stated applies only when the host value is known and equal.
fn cond(record: Option<&str>, host: Option<&str>) -> Fit {
    match (record, host) {
        (None, _) => Fit::Yes,
        (Some(r), Some(h)) if r == h => Fit::Yes,
        (Some(_), Some(_)) => Fit::No(""),
        (Some(_), None) => Fit::Unknown(""),
    }
}

/// The record's own statement for one installed instance (or none).
fn base(r: &Record, inst: Option<&Pkg>) -> (Judgment, &'static str) {
    let Some(p) = inst else {
        return (Judgment::NotAffected, "not_installed");
    };
    match r.status {
        RecStatus::Fixed => match &r.fixed {
            Some(f) if rpmvercmp_evr(&evr_of(p), f) == std::cmp::Ordering::Less => {
                (Judgment::Affected, "older_than_fixed_version")
            }
            Some(_) => (Judgment::Fixed, "fixed_version_installed"),
            None => (Judgment::Unverified, "db_record_invalid"),
        },
        RecStatus::Affected => (Judgment::Affected, "vendor_affected_no_fix"),
        RecStatus::NotAffected => (Judgment::NotAffected, "vendor_not_affected"),
        RecStatus::Unknown => (Judgment::Unverified, "vendor_status_unknown"),
    }
}

/// Keep the most severe judgment (the first one of equal severity).
fn pick<'a>(
    cur: &mut Option<(Judgment, &'static str, &'a Record)>,
    why: &'static str,
    j: Judgment,
    rec: &'a Record,
) {
    if cur.is_none_or(|(c, _, _)| rank(j) < rank(c)) {
        *cur = Some((j, why, rec));
    }
}

/// The judgment shared by `scan` and `assess`.
pub fn judge(input: &VulnInput, db: &Db) -> Assessment {
    let tag = input.os_tag();
    let doc = db.doc.as_ref();
    let mut a = Assessment {
        db_state: db.state,
        all_unverified: false,
        all_unverified_reason: None,
        findings: Vec::new(),
        uncovered: Vec::new(),
        coverage_failed: Vec::new(),
        os_support: None,
        nagios_non_rpm: match input.nagios_non_rpm {
            Some(true) => Some("nagios_non_rpm_install_not_judged"),
            Some(false) => None,
            None => Some("nagios_non_rpm_install_unknown"),
        },
    };
    // The DB knows this OS major release at all (some coverage entry).
    let coverage = doc
        .zip(tag.as_ref())
        .and_then(|(d, t)| d.coverage.iter().find(|c| &c.os == t));
    a.all_unverified_reason = if !matches!(db.state, DbState::Valid | DbState::Partial) {
        Some(format!("db_{}", db.state.code()))
    } else if !input.packages_ok {
        Some("package_info_unavailable".into())
    } else if coverage.is_none() {
        Some("os_not_covered_by_db".into())
    } else {
        None
    };
    a.all_unverified = a.all_unverified_reason.is_some();
    let (Some(doc), Some(tag)) = (doc, tag) else {
        return a;
    };
    // OS support (EOL / ELS). No entry: unknown.
    let os_id = input.os_id.as_deref();
    let sup = doc
        .os_support
        .iter()
        .find(|s| s.os == tag && s.distribution.as_deref() == os_id && os_id.is_some())
        .or_else(|| {
            doc.os_support
                .iter()
                .find(|s| s.os == tag && s.distribution.is_none())
        });
    a.os_support = match sup.map(|s| s.status) {
        Some(Support::Supported | Support::Els) => None,
        Some(Support::Eol) => Some("eol"),
        Some(Support::Unknown) | None => Some("unknown"),
    };
    // Coverage of the installed packages (P2-2-B01): only an entry for
    // this OS major release and this distribution, listing the package,
    // whose RPM vendor is the vendor of every installed build, and only
    // for builds that are not modular (P2-2-B02). A source's statements
    // about one distribution never cover another.
    if let (Some(_), true) = (coverage, input.packages_ok) {
        let entries: Vec<&crate::dbdoc::Coverage> = doc
            .coverage
            .iter()
            .filter(|c| c.os == tag && os_id == Some(c.distribution.as_str()))
            .collect();
        let mut names: Vec<&str> = input
            .packages
            .iter()
            .filter(|p| input.queried.iter().any(|q| q == &p.name))
            .map(|p| p.name.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();
        for n in names {
            let insts: Vec<&Pkg> = input.packages.iter().filter(|p| p.name == n).collect();
            let with_pkg: Vec<&&crate::dbdoc::Coverage> =
                entries.iter().filter(|c| c.packages.contains(n)).collect();
            let why = if entries.is_empty() {
                Some("distribution_not_covered_by_db")
            } else if with_pkg.is_empty() {
                Some("package_not_covered_by_db")
            } else if insts
                .iter()
                .any(|p| !crate::dbdoc::DEFAULT_ARCHES.contains(&p.arch.as_str()))
            {
                Some("arch_not_covered_by_db")
            } else if insts.iter().any(|p| p.vendor.is_none()) {
                Some("rpm_origin_unknown")
            } else if insts.iter().any(|p| {
                !with_pkg
                    .iter()
                    .any(|c| cov_vendor_is(c, os_id, p.vendor.as_deref()))
            }) {
                Some("rpm_origin_differs")
            } else if insts.iter().any(|p| module_of(p, &tag).is_none()) {
                Some("module_stream_unknown")
            } else if insts.iter().any(|p| module_of(p, &tag) != Some("")) {
                Some("module_stream_not_covered_by_db")
            } else {
                None
            };
            if let Some(why) = why {
                a.uncovered.push((n.to_string(), why));
                continue;
            }
            // every entry that covers one of the installed builds
            let ok = with_pkg
                .iter()
                .filter(|c| {
                    insts
                        .iter()
                        .any(|p| cov_vendor_is(c, os_id, p.vendor.as_deref()))
                })
                .all(|c| c.sources.iter().all(|s| doc.source_ok(s)));
            if !ok {
                a.coverage_failed.push(n.to_string());
            }
        }
    }
    let minor = input_minor(input);
    // Records for this OS, grouped by (CVE, package). Each record's
    // distribution and minor release are compared with the host's
    // (P2-1-B05): a condition the record does not state applies; a stated
    // condition applies only when the host's value is known and equal; a
    // stated condition whose host value is unknown makes the record
    // "cannot tell" (never "applies"). All applicable records are judged
    // together (generic and specific alike) and the most severe judgment
    // wins (affected > unverified > fixed > not affected); a record that
    // cannot be told adds "unverified" for an installed package. A
    // (CVE, package) with records for this OS but none that applies or can
    // be told is not covered for this host: "unverified", never "no
    // finding".
    let fit = |r: &Record| -> Fit {
        let d = cond(r.distribution.as_deref(), os_id);
        let m = cond(r.minor.as_deref(), minor.as_deref());
        match (d, m) {
            (Fit::No(_), _) => Fit::No("distribution_not_covered"),
            (_, Fit::No(_)) => Fit::No("minor_not_covered"),
            (Fit::Unknown(_), _) => Fit::Unknown("distribution_unknown"),
            (_, Fit::Unknown(_)) => Fit::Unknown("minor_unknown"),
            _ => Fit::Yes,
        }
    };
    let mut groups: BTreeMap<(&str, &str), Vec<&Record>> = BTreeMap::new();
    for r in doc.records.iter().filter(|r| r.os == tag) {
        groups.entry((&r.cve, &r.package)).or_default().push(r);
    }
    for ((cve, package), all) in groups {
        let instances: Vec<&Pkg> = input
            .packages
            .iter()
            .filter(|p| p.name == package)
            .collect();
        // distribution and minor first; then the origin of the build and
        // its module stream
        let fit = |r: &Record| -> Fit {
            match fit(r) {
                Fit::Yes => match origin_fit(r, &instances, os_id) {
                    Fit::Yes => stream_fit(r, &instances, &tag),
                    other => other,
                },
                other => other,
            }
        };
        let fits: Vec<Fit> = all.iter().map(|r| fit(r)).collect();
        let recs: Vec<&Record> = all
            .iter()
            .zip(&fits)
            .filter(|(_, f)| **f == Fit::Yes)
            .map(|(r, _)| *r)
            .collect();
        let unknown = all.iter().zip(&fits).find_map(|(r, f)| match f {
            Fit::Unknown(why) => Some((*why, *r)),
            _ => None,
        });
        let not_covered = fits.iter().find_map(|f| match f {
            Fit::No(why) if recs.is_empty() && unknown.is_none() => Some(*why),
            _ => None,
        });
        let recs = if recs.is_empty() { all.clone() } else { recs };
        let only_unknown = recs.iter().all(|r| fit(r) != Fit::Yes);
        let oldest = instances
            .iter()
            .min_by(|x, y| rpmvercmp_evr(&evr_of(x), &evr_of(y)))
            .copied();
        let collected = input.queried.iter().any(|q| q == package);
        let mut current: Option<(Judgment, &'static str, &Record)> = None;
        let mut previous: Option<Judgment> = None;
        let mut conflict = false;
        if !input.packages_ok || !collected {
            let reason = if !input.packages_ok {
                "package_info_unavailable"
            } else {
                "package_not_collected"
            };
            pick(&mut current, reason, Judgment::Unverified, recs[0]);
        } else if instances.is_empty() && (not_covered.is_some() || only_unknown) {
            // Not installed: no record can make it affected.
            continue;
        } else if let Some(reason) = not_covered {
            pick(&mut current, reason, Judgment::Unverified, recs[0]);
        } else if only_unknown {
            let (why, r) = unknown.unwrap_or(("minor_unknown", recs[0]));
            pick(&mut current, why, Judgment::Unverified, r);
        } else {
            if let Some((why, r)) = unknown.filter(|_| !instances.is_empty()) {
                pick(&mut current, why, Judgment::Unverified, r);
            }
            // Each installed instance (multilib, duplicates) is judged by
            // the records for its arch; no instance: "not installed".
            let insts: Vec<Option<&Pkg>> = if instances.is_empty() {
                vec![None]
            } else {
                instances.iter().map(|p| Some(*p)).collect()
            };
            for inst in insts {
                let rs: Vec<&Record> = recs
                    .iter()
                    .copied()
                    .filter(|r| match (inst, r.arch.as_deref()) {
                        (Some(p), Some(arch)) => p.arch == arch,
                        _ => true,
                    })
                    .collect();
                if rs.is_empty() {
                    pick(
                        &mut current,
                        "arch_not_covered",
                        Judgment::Unverified,
                        recs[0],
                    );
                    continue;
                }
                let mut bases = BTreeSet::new();
                for r in rs {
                    let (j, why) = base(r, inst);
                    // A record without arch is about the x86_64 / noarch
                    // builds (Phase 2-3, A02): for a build of another
                    // arch (i686 ...) it may show a risk (older than the
                    // fix, affected), never fixed or not affected.
                    let other_arch = r.arch.is_none()
                        && inst.is_some_and(|p| {
                            !crate::dbdoc::DEFAULT_ARCHES.contains(&p.arch.as_str())
                        });
                    let (j, why) = if other_arch && j != Judgment::Affected {
                        (Judgment::Unverified, "arch_not_covered")
                    } else {
                        (j, why)
                    };
                    bases.insert(j);
                    // Wrap by the usability of the source and of the DB.
                    let (cur, why, prev) = if !doc.source_ok(&r.source) {
                        (Judgment::Unverified, "source_failed", Some(j))
                    } else {
                        match db.state {
                            DbState::Valid | DbState::Partial => (j, why, None),
                            DbState::Expired if db.reason_code == Some("signing_key_expired") => {
                                (Judgment::Unverified, "signing_key_expired", Some(j))
                            }
                            DbState::Expired => (Judgment::Unverified, "db_expired", Some(j)),
                            DbState::TimeAnomaly => (Judgment::Unverified, "time_anomaly", Some(j)),
                            _ => (Judgment::Unverified, "db_unusable", None),
                        }
                    };
                    pick(&mut current, why, cur, r);
                    previous = worse(previous, prev.filter(|p| *p != Judgment::Unverified));
                }
                conflict |= bases.len() > 1;
            }
        }
        let Some((cur, why, rec)) = current else {
            continue;
        };
        let mut sources: Vec<String> = recs.iter().map(|r| r.source.clone()).collect();
        sources.sort();
        sources.dedup();
        let vul = doc.vulns.get(cve);
        a.findings.push(Finding {
            id: parse::sanitize(cve),
            package: package.to_string(),
            installed: oldest.map(evr_text),
            fixed: rec
                .fixed_text
                .clone()
                .or_else(|| recs.iter().find_map(|r| r.fixed_text.clone())),
            kev: vul.is_some_and(|v| v.kev),
            urgency: vul.map(|v| v.urgency.clone()),
            advisory: rec.advisory.clone(),
            repository: rec.repository.clone(),
            rationale: rec.rationale.clone(),
            sources,
            conflict,
            current: cur,
            current_reason: why,
            previous: if cur == Judgment::Unverified {
                previous
            } else {
                None
            },
        });
    }
    a
}

// ------------------------------------------------------------- rpmvercmp

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evr {
    pub epoch: u64,
    pub version: String,
    pub release: String,
}

impl Evr {
    /// "[epoch:]version-release"
    pub fn parse(s: &str) -> Option<Evr> {
        if s.len() > 256 {
            return None;
        }
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) => (e.parse().ok()?, r),
            None => (0, s),
        };
        let (v, r) = rest.rsplit_once('-')?;
        let ok = |x: &str| {
            !x.is_empty()
                && x.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._+~^".contains(c))
        };
        if !ok(v) || !ok(r) {
            return None;
        }
        Some(Evr {
            epoch,
            version: v.to_string(),
            release: r.to_string(),
        })
    }
}

pub fn rpmvercmp_evr(a: &Evr, b: &Evr) -> std::cmp::Ordering {
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| rpmvercmp(&a.version, &b.version))
        .then_with(|| rpmvercmp(&a.release, &b.release))
}

/// RPM's version segment comparison (rpmio/rpmvercmp.c), including `~`
/// (sorts before anything) and `^` (sorts after the base, before more).
pub fn rpmvercmp(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    if a == b {
        return Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    let sep = |c: u8| !(c.is_ascii_alphanumeric() || c == b'~' || c == b'^');
    loop {
        while i < a.len() && sep(a[i]) {
            i += 1;
        }
        while j < b.len() && sep(b[j]) {
            j += 1;
        }
        // tilde
        let at = i < a.len() && a[i] == b'~';
        let bt = j < b.len() && b[j] == b'~';
        if at || bt {
            if !at {
                return Greater;
            }
            if !bt {
                return Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        // caret
        let ac = i < a.len() && a[i] == b'^';
        let bc = j < b.len() && b[j] == b'^';
        if ac || bc {
            if i >= a.len() {
                return Less;
            }
            if j >= b.len() {
                return Greater;
            }
            if !ac {
                return Greater;
            }
            if !bc {
                return Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if i >= a.len() || j >= b.len() {
            break;
        }
        let numeric = a[i].is_ascii_digit();
        let take = |s: &[u8], mut k: usize| {
            let start = k;
            while k < s.len()
                && (if numeric {
                    s[k].is_ascii_digit()
                } else {
                    s[k].is_ascii_alphabetic()
                })
            {
                k += 1;
            }
            (start, k)
        };
        let (s1, e1) = take(a, i);
        let (s2, e2) = take(b, j);
        if s2 == e2 {
            // different segment types: numeric is newer
            return if numeric { Greater } else { Less };
        }
        let (mut x, mut y) = (&a[s1..e1], &b[s2..e2]);
        if numeric {
            while x.first() == Some(&b'0') {
                x = &x[1..];
            }
            while y.first() == Some(&b'0') {
                y = &y[1..];
            }
            match x.len().cmp(&y.len()) {
                Equal => {}
                o => return o,
            }
        }
        match x.cmp(y) {
            Equal => {}
            o => return o,
        }
        i = e1;
        j = e2;
    }
    let ra = i < a.len();
    let rb = j < b.len();
    match (ra, rb) {
        (false, false) => Equal,
        (true, false) => Greater,
        _ => Less,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    // Phase 3-2 (design 06): the package judgment has no "mitigated" value.
    // What Nagiwrap mitigates is a separate dimension and never turns a
    // package judgment into a safe one.
    #[test]
    fn package_judgment_has_no_mitigated_value() {
        let all = [
            Judgment::Affected,
            Judgment::PossiblyAffected,
            Judgment::Investigating,
            Judgment::Fixed,
            Judgment::NotAffected,
            Judgment::Unverified,
        ];
        let codes: Vec<&str> = all.iter().map(|j| j.code()).collect();
        assert_eq!(
            codes,
            [
                "affected",
                "possibly_affected",
                "investigating",
                "fixed",
                "not_affected",
                "unverified"
            ]
        );
    }

    #[test]
    fn vercmp_cases() {
        // Cases from rpm's own test suite (rpmvercmp.at).
        let cases = [
            ("1.0", "1.0", Equal),
            ("1.0", "2.0", Less),
            ("2.0.1", "2.0", Greater),
            ("5.5p1", "5.5p2", Less),
            ("5.5p10", "5.5p1", Greater),
            ("10xyz", "10.1xyz", Less),
            ("xyz10", "xyz10.1", Less),
            ("a", "1", Less),
            ("1.0a", "1.0", Greater),
            ("1.0~rc1", "1.0", Less),
            ("1.0~rc1", "1.0~rc2", Less),
            ("1.0~rc1~git123", "1.0~rc1", Less),
            ("1.0^", "1.0", Greater),
            ("1.0^git1", "1.0^git2", Less),
            ("1.0^git1", "1.01", Less),
            ("1.0^20160101", "1.0.1", Less),
            ("1.0~rc1^git1", "1.0~rc1", Greater),
            ("1.0^git1~pre", "1.0^git1", Less),
            ("4.el9", "4.el9_8", Less),
            ("99.el7.centos.1", "99.el7", Greater),
            ("13.el9_8.9", "13.el9_8.10", Less),
            ("000001", "1", Equal),
        ];
        for (a, b, o) in cases {
            assert_eq!(rpmvercmp(a, b), o, "{} vs {}", a, b);
            assert_eq!(rpmvercmp(b, a), o.reverse(), "{} vs {} (rev)", b, a);
        }
    }

    #[test]
    fn evr_parse() {
        assert_eq!(Evr::parse("1:2.4.6-99.el7").unwrap().epoch, 1);
        assert!(Evr::parse("2.4.6").is_none());
        assert!(Evr::parse("x:2-1").is_none());
        assert!(Evr::parse("2;rm-1").is_none());
    }
}
