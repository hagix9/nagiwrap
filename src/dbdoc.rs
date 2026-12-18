//! The signed DB document (schema 2, Phase 2-1). Parsed only from the
//! exact bytes whose signature was verified (`dbsig::verify`). Every field
//! is checked; anything unexpected rejects the whole DB (a DB that cannot
//! be read completely is never used in part).
//!
//! A record says what a vendor or another source states for one
//! (CVE, OS, distribution, package, module stream): `affected` (no fix),
//! `fixed` (fixed in an EVR), `not_affected` or `unknown`. Absence of a
//! record is **not** evidence that a package is not affected: only a
//! package listed in a `coverage` entry for the host's OS major release
//! **and** distribution, built by that entry's RPM vendor, not modular,
//! with every source of the entry `ok` and of the `complete` kind, may be
//! judged without a record. Anything else is "unverified" (schema 3,
//! Phase 2-2-R1, P2-2-B01 / B02).
//!
//! The RPM vendor is the origin the RPM header states. It is a reference
//! for which build a statement is about, not a proof that the RPM is
//! genuine (RPM signatures are not verified by Nagiwrap).

use crate::parse;
use crate::sjson::{self, obj};
use crate::vuln::Evr;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub const FORMAT: &str = "nagiwrap-vulndb";
pub const SCHEMA: u64 = 3;
const MAX_DEPTH: usize = 4;
pub const MAX_RECORDS: usize = 100_000;
const MAX_VULNS: usize = 100_000;
const MAX_SOURCES: usize = 64;
const MAX_COVERAGE: usize = 64;
const MAX_COVERED_PACKAGES: usize = 2048;
const MAX_OS_SUPPORT: usize = 64;
const MAX_TEXT: usize = 512;
/// A DB may not be valid for longer than this (design `05` §8.1: 7 days).
const MAX_DB_VALIDITY: i64 = 31 * 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceStatus {
    Ok,
    Failed,
    /// Fetched earlier, not refreshed for this DB: treated like a failure.
    Stale,
    /// Fetched, but not every part could be processed.
    Partial,
}

impl SourceStatus {
    pub fn code(self) -> &'static str {
        match self {
            SourceStatus::Ok => "ok",
            SourceStatus::Failed => "failed",
            SourceStatus::Stale => "stale",
            SourceStatus::Partial => "partial",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub kind: String,
    pub url: Option<String>,
    pub fetched_at: Option<i64>,
    pub source_updated_at: Option<i64>,
    pub status: SourceStatus,
    /// What the source states (P2-2-B01): `complete` (every product of the
    /// vendor is stated: affected, fixed, not affected or under
    /// investigation; may support coverage), `fixes_only` (only fixes are
    /// published: absence says nothing) or `reference` (urgency, alerts).
    pub completeness: Completeness,
    /// OS tags this source covers.
    pub coverage: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    FixesOnly,
    Reference,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub os: String,
    /// The distribution the statements are about (`rhel`, `rocky`,
    /// `centos`): a statement of one distribution never covers another.
    pub distribution: String,
    /// The RPM vendor of the builds the entry is about: an installed build
    /// of another or an unknown vendor is not covered.
    pub vendor: String,
    pub packages: BTreeSet<String>,
    /// Sources that must all be `ok` for an absent record to mean "no
    /// known vulnerability".
    pub sources: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Support {
    Supported,
    Eol,
    Els,
    Unknown,
}

impl Support {
    pub fn code(self) -> &'static str {
        match self {
            Support::Supported => "supported",
            Support::Eol => "eol",
            Support::Els => "els",
            Support::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OsSupport {
    pub os: String,
    pub distribution: Option<String>,
    pub status: Support,
    pub eol_at: Option<i64>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vulnerability {
    pub kev: bool,
    pub urgency: String,
    pub summary: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecStatus {
    Affected,
    Fixed,
    NotAffected,
    Unknown,
}

impl RecStatus {
    pub fn code(self) -> &'static str {
        match self {
            RecStatus::Affected => "affected",
            RecStatus::Fixed => "fixed",
            RecStatus::NotAffected => "not_affected",
            RecStatus::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub cve: String,
    pub os: String,
    pub minor: Option<String>,
    pub distribution: Option<String>,
    pub package: String,
    /// Module stream condition (P2-2-B02): `None` no condition (any
    /// build), `Some("")` builds that are not modular, `Some("php:8.2")`
    /// builds of that module stream only.
    pub stream: Option<String>,
    pub repository: Option<String>,
    /// `None`: the builds of the supported host architecture,
    /// [`DEFAULT_ARCHES`] (x86_64 and noarch); never builds of other
    /// architectures such as i686 (Phase 2-3, audit A02).
    pub arch: Option<String>,
    pub status: RecStatus,
    pub fixed: Option<Evr>,
    pub fixed_text: Option<String>,
    pub advisory: Option<String>,
    pub source: String,
    pub rationale: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbDoc {
    pub serial: u64,
    pub generated_at: i64,
    pub not_before: i64,
    pub expires_at: i64,
    pub signing_epoch: u64,
    pub sources: Vec<Source>,
    pub coverage: Vec<Coverage>,
    pub os_support: Vec<OsSupport>,
    pub vulns: BTreeMap<String, Vulnerability>,
    pub records: Vec<Record>,
}

impl DbDoc {
    pub fn source(&self, name: &str) -> Option<&Source> {
        self.sources.iter().find(|s| s.name == name)
    }
    pub fn source_ok(&self, name: &str) -> bool {
        self.source(name)
            .is_some_and(|s| s.status == SourceStatus::Ok)
    }
    pub fn failed_sources(&self) -> Vec<String> {
        self.sources
            .iter()
            .filter(|s| s.status != SourceStatus::Ok)
            .map(|s| s.name.clone())
            .collect()
    }
}

/// The builds a record without `arch`, and a coverage entry, are about:
/// the supported host architecture (x86_64) and architecture-independent
/// packages. An installed build of another architecture (i686 on an
/// x86_64 host, for example) is not covered (Phase 2-3, audit A02).
pub const DEFAULT_ARCHES: &[&str] = &["x86_64", "noarch"];

// ------------------------------------------------------------ validators

/// Identifier charset for DB keys (package, source, repository, arch).
pub fn key_ok(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c))
}

fn os_ok(s: &str) -> bool {
    s.strip_prefix("el")
        .is_some_and(|m| !m.is_empty() && m.len() <= 2 && m.chars().all(|c| c.is_ascii_digit()))
}

fn cve_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

fn text_ok(s: &str) -> bool {
    s.len() <= MAX_TEXT && parse::sanitize(s) == s
}

fn s<'a>(v: &'a Value, what: &str) -> Result<&'a str, String> {
    v.as_str().ok_or(format!("{}: not a string", what))
}

fn key(v: &Value, what: &str, max: usize) -> Result<String, String> {
    let x = s(v, what)?;
    if key_ok(x, max) {
        Ok(x.to_string())
    } else {
        Err(format!("{}: invalid", what))
    }
}

fn opt<T>(v: &Value, f: impl FnOnce(&Value) -> Result<T, String>) -> Result<Option<T>, String> {
    match v {
        Value::Null => Ok(None),
        x => f(x).map(Some),
    }
}

fn utc(v: &Value, what: &str) -> Result<i64, String> {
    s(v, what)
        .ok()
        .and_then(parse::parse_utc)
        .ok_or(format!("{}: invalid time", what))
}

fn text(v: &Value, what: &str) -> Result<String, String> {
    let x = s(v, what)?;
    if text_ok(x) {
        Ok(x.to_string())
    } else {
        Err(format!("{}: invalid text", what))
    }
}

fn os(v: &Value, what: &str) -> Result<String, String> {
    let x = s(v, what)?;
    if os_ok(x) {
        Ok(x.to_string())
    } else {
        Err(format!("{}: invalid OS tag", what))
    }
}

fn arr<'a>(v: &'a Value, what: &str, max: usize) -> Result<&'a Vec<Value>, String> {
    match v.as_array() {
        Some(a) if a.len() <= max => Ok(a),
        Some(_) => Err(format!("{}: too many entries", what)),
        None => Err(format!("{}: not an array", what)),
    }
}

fn one_of(v: &Value, what: &str, allowed: &[&str]) -> Result<String, String> {
    let x = s(v, what)?;
    if allowed.contains(&x) {
        Ok(x.to_string())
    } else {
        Err(format!("{}: unsupported value", what))
    }
}

// ------------------------------------------------------------ parse

pub fn parse(text_in: &str) -> Result<DbDoc, String> {
    if text_in.len() > crate::dbsig::MAX_DB_DOC {
        return Err("DB document too large".into());
    }
    let v = sjson::parse(text_in, MAX_DEPTH)?;
    let m = obj(
        &v,
        "db",
        &[
            "format",
            "schema",
            "serial",
            "generated_at",
            "not_before",
            "expires_at",
            "signing_epoch",
            "sources",
            "coverage",
            "os_support",
            "vulnerabilities",
            "records",
        ],
    )?;
    if m["format"].as_str() != Some(FORMAT) {
        return Err("db format: unsupported".into());
    }
    if m["schema"].as_u64() != Some(SCHEMA) {
        return Err("db schema: unsupported".into());
    }
    let serial = m["serial"].as_u64().ok_or("db serial: invalid")?;
    let signing_epoch = m["signing_epoch"]
        .as_u64()
        .ok_or("db signing_epoch: invalid")?;
    let generated_at = utc(&m["generated_at"], "db generated_at")?;
    let not_before = utc(&m["not_before"], "db not_before")?;
    let expires_at = utc(&m["expires_at"], "db expires_at")?;
    if not_before > expires_at
        || generated_at > expires_at
        || expires_at - not_before.min(generated_at) > MAX_DB_VALIDITY
    {
        return Err("db: invalid validity period".into());
    }

    // sources
    let mut sources: Vec<Source> = Vec::new();
    let sa = arr(&m["sources"], "sources", MAX_SOURCES)?;
    if sa.is_empty() {
        return Err("sources: empty".into());
    }
    for x in sa {
        let e = obj(
            x,
            "source",
            &[
                "name",
                "kind",
                "url",
                "fetched_at",
                "source_updated_at",
                "status",
                "completeness",
                "coverage",
            ],
        )?;
        let name = key(&e["name"], "source name", 64)?;
        if sources.iter().any(|s| s.name == name) {
            return Err("sources: duplicate name".into());
        }
        let url = opt(&e["url"], |u| {
            let t = text(u, "source url")?;
            if t.starts_with("https://") || t.starts_with("http://") {
                Ok(t)
            } else {
                Err("source url: invalid".to_string())
            }
        })?;
        let status = match s(&e["status"], "source status")? {
            "ok" => SourceStatus::Ok,
            "failed" => SourceStatus::Failed,
            "stale" => SourceStatus::Stale,
            "partial" => SourceStatus::Partial,
            _ => return Err("source status: unsupported value".into()),
        };
        let mut cov = Vec::new();
        for c in arr(&e["coverage"], "source coverage", 16)? {
            let t = os(c, "source coverage")?;
            if cov.contains(&t) {
                return Err("source coverage: duplicate".into());
            }
            cov.push(t);
        }
        sources.push(Source {
            name,
            kind: one_of(
                &e["kind"],
                "source kind",
                &[
                    "vendor_advisory",
                    "vendor_oval",
                    "distribution",
                    "epel",
                    "nvd",
                    "cve_org",
                    "cisa_kev",
                    "nagios",
                    "other",
                ],
            )?,
            url,
            fetched_at: opt(&e["fetched_at"], |t| utc(t, "source fetched_at"))?,
            source_updated_at: opt(&e["source_updated_at"], |t| {
                utc(t, "source source_updated_at")
            })?,
            status,
            completeness: match s(&e["completeness"], "source completeness")? {
                "complete" => Completeness::Complete,
                "fixes_only" => Completeness::FixesOnly,
                "reference" => Completeness::Reference,
                _ => return Err("source completeness: unsupported value".into()),
            },
            coverage: cov,
        });
    }
    // An ok source must say when it was fetched.
    if sources
        .iter()
        .any(|s| s.status == SourceStatus::Ok && s.fetched_at.is_none())
    {
        return Err("source: ok without fetched_at".into());
    }
    let known = |n: &str| sources.iter().any(|s| s.name == n);

    // coverage
    let mut coverage: Vec<Coverage> = Vec::new();
    for x in arr(&m["coverage"], "coverage", MAX_COVERAGE)? {
        let e = obj(
            x,
            "coverage entry",
            &["os", "distribution", "vendor", "packages", "sources"],
        )?;
        let o = os(&e["os"], "coverage os")?;
        let distribution = one_of(
            &e["distribution"],
            "coverage distribution",
            &["centos", "rhel", "rocky"],
        )?;
        let vendor = s(&e["vendor"], "coverage vendor")?;
        if !parse::vendor_ok(vendor) {
            return Err("coverage vendor: invalid".into());
        }
        let vendor = vendor.to_string();
        if coverage
            .iter()
            .any(|c| c.os == o && c.distribution == distribution && c.vendor == vendor)
        {
            return Err("coverage: duplicate entry".into());
        }
        let mut packages = BTreeSet::new();
        for p in arr(&e["packages"], "coverage packages", MAX_COVERED_PACKAGES)? {
            if !packages.insert(key(p, "coverage package", 128)?) {
                return Err("coverage packages: duplicate".into());
            }
        }
        let mut srcs = Vec::new();
        let sa = arr(&e["sources"], "coverage sources", MAX_SOURCES)?;
        if sa.is_empty() {
            return Err("coverage sources: empty".into());
        }
        for n in sa {
            let n = key(n, "coverage source", 64)?;
            if !known(&n) || srcs.contains(&n) {
                return Err("coverage sources: unknown or duplicate source".into());
            }
            // Only a source that states every product can make an absent
            // record mean "no known vulnerability" (P2-2-B01).
            if sources
                .iter()
                .any(|x| x.name == n && x.completeness != Completeness::Complete)
            {
                return Err("coverage sources: not a complete source".into());
            }
            srcs.push(n);
        }
        coverage.push(Coverage {
            os: o,
            distribution,
            vendor,
            packages,
            sources: srcs,
        });
    }

    // os support (EOL / ELS)
    let mut os_support: Vec<OsSupport> = Vec::new();
    for x in arr(&m["os_support"], "os_support", MAX_OS_SUPPORT)? {
        let e = obj(
            x,
            "os_support entry",
            &["os", "distribution", "status", "eol_at", "note"],
        )?;
        let o = OsSupport {
            os: os(&e["os"], "os_support os")?,
            distribution: opt(&e["distribution"], |d| {
                one_of(d, "os_support distribution", &["centos", "rhel", "rocky"])
            })?,
            status: match s(&e["status"], "os_support status")? {
                "supported" => Support::Supported,
                "eol" => Support::Eol,
                "els" => Support::Els,
                "unknown" => Support::Unknown,
                _ => return Err("os_support status: unsupported value".into()),
            },
            eol_at: opt(&e["eol_at"], |t| utc(t, "os_support eol_at"))?,
            note: opt(&e["note"], |t| text(t, "os_support note"))?,
        };
        if os_support
            .iter()
            .any(|x| x.os == o.os && x.distribution == o.distribution)
        {
            return Err("os_support: duplicate entry".into());
        }
        os_support.push(o);
    }

    // vulnerabilities (KEV, urgency)
    let mut vulns = BTreeMap::new();
    for x in arr(&m["vulnerabilities"], "vulnerabilities", MAX_VULNS)? {
        let e = obj(x, "vulnerability", &["cve", "kev", "urgency", "summary"])?;
        let id = s(&e["cve"], "vulnerability cve")?;
        if !cve_ok(id) {
            return Err("vulnerability cve: invalid".into());
        }
        let vul = Vulnerability {
            kev: e["kev"].as_bool().ok_or("vulnerability kev: invalid")?,
            urgency: one_of(
                &e["urgency"],
                "vulnerability urgency",
                &["critical", "important", "moderate", "low", "unknown"],
            )?,
            summary: opt(&e["summary"], |t| text(t, "vulnerability summary"))?,
        };
        if vulns.insert(id.to_string(), vul).is_some() {
            return Err("vulnerabilities: duplicate cve".into());
        }
    }

    // records
    let ra = arr(&m["records"], "records", MAX_RECORDS)?;
    let mut records = Vec::with_capacity(ra.len());
    let mut seen = BTreeSet::new();
    for x in ra {
        let e = obj(
            x,
            "record",
            &[
                "cve",
                "os",
                "minor",
                "distribution",
                "package",
                "stream",
                "repository",
                "arch",
                "status",
                "fixed_evr",
                "advisory",
                "source",
                "rationale",
            ],
        )?;
        let cve = s(&e["cve"], "record cve")?;
        if !cve_ok(cve) {
            return Err("record cve: invalid".into());
        }
        let status = match s(&e["status"], "record status")? {
            "affected" => RecStatus::Affected,
            "fixed" => RecStatus::Fixed,
            "not_affected" => RecStatus::NotAffected,
            "unknown" => RecStatus::Unknown,
            _ => return Err("record status: unsupported value".into()),
        };
        let (fixed, fixed_text) = match (&e["fixed_evr"], status) {
            (Value::Null, RecStatus::Fixed) => return Err("record: fixed without fixed_evr".into()),
            (Value::Null, _) => (None, None),
            (v, RecStatus::Fixed) => {
                let t = s(v, "record fixed_evr")?;
                let evr = Evr::parse(t).ok_or("record fixed_evr: invalid")?;
                (Some(evr), Some(t.to_string()))
            }
            _ => return Err("record: fixed_evr only with status fixed".into()),
        };
        let source = key(&e["source"], "record source", 64)?;
        if !known(&source) {
            return Err("record source: not in sources".into());
        }
        let r = Record {
            cve: cve.to_string(),
            os: os(&e["os"], "record os")?,
            minor: opt(&e["minor"], |v| {
                let t = s(v, "record minor")?;
                if !t.is_empty() && t.len() <= 4 && t.chars().all(|c| c.is_ascii_digit()) {
                    Ok(t.to_string())
                } else {
                    Err("record minor: invalid".to_string())
                }
            })?,
            distribution: opt(&e["distribution"], |d| {
                one_of(d, "record distribution", &["centos", "rhel", "rocky"])
            })?,
            package: key(&e["package"], "record package", 128)?,
            stream: opt(&e["stream"], |v| {
                let t = s(v, "record stream")?;
                if t.is_empty() || parse::module_ok(t) {
                    Ok(t.to_string())
                } else {
                    Err("record stream: invalid".to_string())
                }
            })?,
            repository: opt(&e["repository"], |v| key(v, "record repository", 64))?,
            arch: opt(&e["arch"], |v| key(v, "record arch", 16))?,
            status,
            fixed,
            fixed_text,
            advisory: opt(&e["advisory"], |v| {
                let t = s(v, "record advisory")?;
                if cve_ok(t) {
                    Ok(t.to_string())
                } else {
                    Err("record advisory: invalid".to_string())
                }
            })?,
            source,
            rationale: opt(&e["rationale"], |t| text(t, "record rationale"))?,
        };
        // One statement per (CVE, OS, minor, distribution, package, stream,
        // arch, source): a source cannot say two things about the same
        // target.
        let k = (
            r.cve.clone(),
            r.os.clone(),
            r.minor.clone(),
            r.distribution.clone(),
            r.package.clone(),
            r.stream.clone(),
            r.arch.clone(),
            r.source.clone(),
        );
        if !seen.insert(k) {
            return Err("records: duplicate statement".into());
        }
        records.push(r);
    }
    Ok(DbDoc {
        serial,
        generated_at,
        not_before,
        expires_at,
        signing_epoch,
        sources,
        coverage,
        os_support,
        vulns,
        records,
    })
}
