//! Build a DB document (schema 3) from a raw directory. The output depends
//! only on the raw files, the manifest and the parameters: the same input
//! gives the same bytes (sorted keys and arrays, no clock, no randomness).
//! The document is checked with the product's own parser before it is
//! written.

use crate::model::{aggregate, clip, Record, Status, Stmt};
use crate::raw::{read_checked, read_manifest, SourceRaw};
use crate::sources;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const ALL_OS: &[&str] = &["el7", "el8", "el9", "el10"];
const MAX_ALERTS: usize = 256;

/// Sources approved for formal distribution (Phase 4-8-R1, O-19/O-20/O-22).
///
/// This is an allow list, not a deny list: any other source in a manifest or
/// in a signed document is refused by `build-release` and `verify-release`.
/// Development/research builds keep using `build` and are not formal
/// distribution artifacts. There is no command line option or environment
/// variable that extends this list.
pub const RELEASE_SOURCES: &[&str] = &["rhel-vex", "cisa-kev", "nagiwrap-alerts"];

/// Is `name` accepted in a formal distribution document?
pub fn release_source_ok(name: &str) -> bool {
    RELEASE_SOURCES.contains(&name)
}

pub struct Params {
    pub serial: u64,
    pub generated_at: i64,
    pub validity_days: i64,
    pub signing_epoch: u64,
}

pub struct Built {
    pub doc: String,
    /// SHA-256 of the content without serial, times and epoch (change
    /// detection: equal content needs no new serial).
    pub content_sha256: String,
    pub stats: BTreeMap<String, u64>,
    pub sources: Vec<SourceRaw>,
}

/// OS support. CentOS 7 is end of life (no vendor fixes). RHEL 7 is past
/// its maintenance phase: fixes exist only under an ELS contract, which the
/// product cannot see, so it is `unknown` (never presumed `els`).
fn os_support() -> Vec<Value> {
    let e = |os: &str, d: &str, st: &str, eol: Option<&str>, note: Option<&str>| json!({"os": os, "distribution": d, "status": st, "eol_at": eol, "note": note});
    vec![
        e(
            "el7",
            "centos",
            "eol",
            Some("2024-06-30T00:00:00Z"),
            Some("CentOS Linux 7 reached end of life; no vendor fixes"),
        ),
        e(
            "el7",
            "rhel",
            "unknown",
            Some("2024-06-30T00:00:00Z"),
            Some(
                "RHEL 7 maintenance ended; fixes only under an ELS contract, which is not presumed",
            ),
        ),
        e(
            "el8",
            "rhel",
            "supported",
            Some("2029-05-31T00:00:00Z"),
            None,
        ),
        e(
            "el8",
            "rocky",
            "supported",
            Some("2029-05-31T00:00:00Z"),
            None,
        ),
        e(
            "el9",
            "rhel",
            "supported",
            Some("2032-05-31T00:00:00Z"),
            None,
        ),
        e(
            "el9",
            "rocky",
            "supported",
            Some("2032-05-31T00:00:00Z"),
            None,
        ),
        e(
            "el10",
            "rhel",
            "supported",
            Some("2035-05-31T00:00:00Z"),
            None,
        ),
        e(
            "el10",
            "rocky",
            "supported",
            Some("2035-05-31T00:00:00Z"),
            None,
        ),
    ]
}

/// What a source states (DB `sources[].completeness`, P2-2-B01): only the
/// Red Hat VEX states every product (affected, fixed, not affected, under
/// investigation); Rocky and EPEL publish fixes only, so a missing record
/// there says nothing.
fn source_completeness(name: &str) -> &'static str {
    match name {
        "rhel-vex" => "complete",
        "rocky-apollo" | "epel-bodhi" => "fixes_only",
        _ => "reference",
    }
}

fn source_coverage(name: &str) -> Vec<&'static str> {
    match name {
        "rhel-vex" | "cisa-kev" | "epel-bodhi" | "nagiwrap-alerts" => ALL_OS.to_vec(),
        "rocky-apollo" => vec!["el8", "el9", "el10"],
        _ => vec![],
    }
}

/// Curated alerts (urgent information before vendor data exist). They only
/// ever produce `unknown` records: unconfirmed information never becomes a
/// confirmed judgment.
pub struct Alert {
    pub id: String,
    pub urgency: String,
    pub summary: String,
    pub os: Vec<String>,
    pub packages: Vec<String>,
    pub rationale: String,
}

pub fn parse_alerts(text: &str) -> Result<Vec<Alert>, String> {
    let v = nagiwrap::sjson::parse(text, 5)?;
    let m = nagiwrap::sjson::obj(&v, "alerts", &["format", "version", "alerts"])?;
    if m["format"].as_str() != Some("nagiwrap-dbgen-alerts") || m["version"].as_u64() != Some(1) {
        return Err("alerts: unsupported format".into());
    }
    let list = m["alerts"].as_array().ok_or("alerts: not an array")?;
    if list.len() > MAX_ALERTS {
        return Err("alerts: too many".into());
    }
    let pk: BTreeSet<&str> = nagiwrap::host::PACKAGES.iter().copied().collect();
    let mut out = Vec::new();
    for a in list {
        let e = nagiwrap::sjson::obj(
            a,
            "alert",
            &["id", "urgency", "summary", "os", "packages", "rationale"],
        )?;
        let id = e["id"].as_str().ok_or("alert id")?;
        if !id.starts_with("NAGIWRAP-ALERT-") || !crate::model::advisory_ok(id) {
            return Err("alert id: invalid".into());
        }
        let urgency = e["urgency"].as_str().ok_or("alert urgency")?;
        if !["critical", "important", "moderate", "low"].contains(&urgency) {
            return Err("alert urgency: invalid".into());
        }
        let strs = |k: &str| -> Result<Vec<String>, String> {
            e[k].as_array()
                .ok_or(format!("alert {}", k))?
                .iter()
                .map(|x| x.as_str().map(String::from).ok_or(format!("alert {}", k)))
                .collect()
        };
        let os = strs("os")?;
        let packages = strs("packages")?;
        if os.is_empty() || os.iter().any(|o| !ALL_OS.contains(&o.as_str())) {
            return Err("alert os: invalid".into());
        }
        if packages.is_empty() || packages.iter().any(|p| !pk.contains(p.as_str())) {
            return Err("alert packages: not product packages".into());
        }
        out.push(Alert {
            id: id.into(),
            urgency: urgency.into(),
            summary: clip(e["summary"].as_str().ok_or("alert summary")?),
            os,
            packages,
            rationale: clip(e["rationale"].as_str().ok_or("alert rationale")?),
        });
    }
    Ok(out)
}

fn time(t: Option<i64>) -> Value {
    t.map(|x| Value::String(nagiwrap::parse::fmt_utc(x)))
        .unwrap_or(Value::Null)
}

pub fn build(raw: &Path, p: &Params, alerts: &[Alert]) -> Result<Built, String> {
    let mut srcs = read_manifest(raw)?;
    // the manifest order never changes the output
    srcs.sort_by(|a, b| a.name.cmp(&b.name));
    if srcs.windows(2).any(|w| w[0].name == w[1].name) {
        return Err("manifest: duplicate source".into());
    }
    let mut stmts: Vec<Stmt> = Vec::new();
    let mut severity: BTreeMap<String, String> = BTreeMap::new();
    let mut titles: BTreeMap<String, String> = BTreeMap::new();
    let mut kev: BTreeSet<String> = BTreeSet::new();
    let mut stats: BTreeMap<String, u64> = BTreeMap::new();
    for s in srcs.iter_mut() {
        if s.status == "failed" {
            continue;
        }
        let mut parse_failed = false;
        for f in &s.files {
            let max = match s.name.as_str() {
                "rhel-vex" => sources::MAX_VEX_FILE,
                "cisa-kev" => sources::MAX_KEV,
                _ => sources::MAX_PAGE,
            };
            let text = read_checked(raw, f, max)?;
            let r: Result<usize, String> = match s.name.as_str() {
                "rhel-vex" => sources::parse_vex(&text).map(|i| {
                    for (why, n) in &i.gaps {
                        *stats.entry(format!("gaps.rhel-vex.{}", why)).or_default() += n;
                    }
                    if let Some(sv) = i.severity {
                        severity.insert(i.cve.clone(), sv);
                    }
                    if let Some(t) = i.title {
                        titles.insert(i.cve.clone(), t);
                    }
                    let n = i.stmts.len();
                    stmts.extend(i.stmts);
                    n
                }),
                "rocky-apollo" => sources::parse_rocky(&text).map(|pg| {
                    for (c, sv) in pg.severities {
                        severity.entry(c).or_insert(sv);
                    }
                    let n = pg.stmts.len();
                    stmts.extend(pg.stmts);
                    n
                }),
                "epel-bodhi" => sources::parse_bodhi(&text).map(|pg| {
                    let n = pg.stmts.len();
                    stmts.extend(pg.stmts);
                    n
                }),
                "cisa-kev" => sources::parse_kev(&text).map(|k| {
                    let n = k.len();
                    kev = k;
                    n
                }),
                other => Err(format!("unknown source {}", other)),
            };
            match r {
                Ok(n) => *stats.entry(format!("statements.{}", s.name)).or_default() += n as u64,
                Err(e) => {
                    parse_failed = true;
                    if s.errors.len() < 50 {
                        s.errors.push(format!("{}: {}", f.path, e));
                    }
                }
            }
        }
        if parse_failed && s.status == "ok" {
            s.status = "partial".into();
        }
    }
    // Refuse to build without the main vendor source.
    let main_ok = srcs
        .iter()
        .any(|s| s.name == "rhel-vex" && s.status != "failed");
    if !main_ok {
        return Err(
            "rhel-vex is missing or failed: no DB is built without the main vendor source".into(),
        );
    }
    let mut records: Vec<Record> = aggregate(&stmts);
    // alerts: unknown records of their own source
    let mut alert_vulns: BTreeMap<String, (String, String)> = BTreeMap::new();
    if !alerts.is_empty() {
        let mut a_stmts = Vec::new();
        for a in alerts {
            alert_vulns.insert(a.id.clone(), (a.urgency.clone(), a.summary.clone()));
            for os in &a.os {
                for pk in &a.packages {
                    a_stmts.push(Stmt {
                        cve: a.id.clone(),
                        os: os.clone(),
                        distribution: None,
                        package: pk.clone(),
                        stream: None,
                        status: Status::Unknown,
                        fixed: None,
                        advisory: None,
                        source: "nagiwrap-alerts",
                        repository: None,
                        rationale: Some(a.rationale.clone()),
                    });
                }
            }
        }
        records.extend(aggregate(&a_stmts));
        srcs.push(SourceRaw {
            name: "nagiwrap-alerts".into(),
            kind: "other".into(),
            url: String::new(),
            status: "ok".into(),
            fetched_at: Some(p.generated_at),
            source_updated_at: None,
            files: vec![],
            errors: vec![],
            pending: None,
        });
    }
    records.sort_by(|a, b| a.key.cmp(&b.key));
    let kev_ok = srcs
        .iter()
        .any(|s| s.name == "cisa-kev" && s.status == "ok");
    let cves: BTreeSet<&str> = records.iter().map(|r| r.key.cve.as_str()).collect();
    let vulns: Vec<Value> = cves
        .iter()
        .map(|c| {
            if let Some((u, s)) = alert_vulns.get(*c) {
                return json!({"cve": c, "kev": false, "urgency": u, "summary": s});
            }
            json!({
                "cve": c,
                "kev": kev_ok && kev.contains(*c),
                "urgency": severity.get(*c).map(String::as_str).unwrap_or("unknown"),
                "summary": titles.get(*c),
            })
        })
        .collect();
    let os_pk: Vec<&str> = sources::os_packages().into_iter().collect();
    // Coverage (P2-2-B01): the Red Hat VEX covers Red Hat's own builds on
    // RHEL only. Rocky Linux and CentOS have no complete source, so they
    // have no coverage: a missing record there is "unverified".
    let coverage: Vec<Value> = ALL_OS
        .iter()
        .map(|o| {
            json!({"os": o, "distribution": "rhel", "vendor": "Red Hat, Inc.",
                   "packages": os_pk, "sources": ["rhel-vex"]})
        })
        .collect();
    let doc_sources: Vec<Value> = srcs
        .iter()
        .map(|s| {
            json!({
                "name": s.name,
                "kind": s.kind,
                "url": if s.url.is_empty() { Value::Null } else { Value::String(s.url.clone()) },
                "fetched_at": time(s.fetched_at),
                "source_updated_at": time(s.source_updated_at),
                "status": s.status,
                "completeness": source_completeness(&s.name),
                "coverage": source_coverage(&s.name),
            })
        })
        .collect();
    let recs: Vec<Value> = records
        .iter()
        .map(|r| {
            json!({
                "cve": r.key.cve, "os": r.key.os, "minor": null,
                "distribution": r.key.distribution, "package": r.key.package,
                "stream": r.key.stream,
                "repository": r.repository, "arch": null, "status": r.status.code(),
                "fixed_evr": r.fixed, "advisory": r.advisory, "source": r.key.source,
                "rationale": r.rationale,
            })
        })
        .collect();
    for r in &records {
        *stats
            .entry(format!("records.{}", r.key.source))
            .or_default() += 1;
        *stats
            .entry(format!("records.status.{}", r.status.code()))
            .or_default() += 1;
    }
    stats.insert("records".into(), records.len() as u64);
    stats.insert("vulnerabilities".into(), vulns.len() as u64);
    stats.insert(
        "kev".into(),
        vulns
            .iter()
            .filter(|v| v["kev"] == Value::Bool(true))
            .count() as u64,
    );
    let body = |serial: u64, g: i64, nb: i64, ex: i64, epoch: u64| {
        json!({
            "format": "nagiwrap-vulndb", "schema": 3, "serial": serial,
            "generated_at": nagiwrap::parse::fmt_utc(g),
            "not_before": nagiwrap::parse::fmt_utc(nb),
            "expires_at": nagiwrap::parse::fmt_utc(ex),
            "signing_epoch": epoch,
            "sources": doc_sources, "coverage": coverage, "os_support": os_support(),
            "vulnerabilities": vulns, "records": recs,
        })
    };
    let expires = p.generated_at + p.validity_days * 86_400;
    let doc = body(
        p.serial,
        p.generated_at,
        p.generated_at,
        expires,
        p.signing_epoch,
    )
    .to_string();
    // the product's own parser decides whether the document is valid
    nagiwrap::dbdoc::parse(&doc)
        .map_err(|e| format!("generated DB rejected by the product parser: {}", e))?;
    let content_sha256 = content_sha256_of(&doc)?.2;
    Ok(Built {
        content_sha256,
        doc,
        stats,
        sources: srcs,
    })
}

/// Build a DB document for formal distribution. It performs the same build
/// as [`build`] and then refuses any source that is not in
/// [`RELEASE_SOURCES`]. Unapproved sources are checked after the manifest
/// was read once by `build`: the check uses the sources actually recorded
/// in the built DB (so a concurrent manifest change cannot bypass it).
pub fn build_release(raw: &Path, p: &Params, alerts: &[Alert]) -> Result<Built, String> {
    let b = build(raw, p, alerts)?;
    check_release_sources(&b.sources)?;
    Ok(b)
}

/// Refuse a built document that names an unapproved source. `rhel-vex` is
/// required by [`build`]; this also checks the source list itself.
pub fn check_release_sources(sources: &[SourceRaw]) -> Result<(), String> {
    for s in sources {
        if !release_source_ok(&s.name) {
            return Err(format!(
                "formal distribution refuses unapproved source {:?} (approved: {})",
                s.name,
                RELEASE_SOURCES.join(", ")
            ));
        }
    }
    if !sources.iter().any(|s| s.name == "rhel-vex") {
        return Err("formal distribution requires the rhel-vex source".into());
    }
    Ok(())
}

/// Content digest of an existing document (same rule as `Built`).
pub fn content_sha256_of(doc: &str) -> Result<(u64, i64, String), String> {
    let mut v = nagiwrap::sjson::parse(doc, 6)?;
    let serial = v["serial"].as_u64().ok_or("previous: no serial")?;
    let expires = v["expires_at"]
        .as_str()
        .and_then(nagiwrap::parse::parse_utc)
        .ok_or("previous: no expires_at")?;
    let o = v.as_object_mut().ok_or("previous: not an object")?;
    let z = nagiwrap::parse::fmt_utc(0);
    o.insert("serial".into(), json!(0));
    o.insert("signing_epoch".into(), json!(0));
    for k in ["generated_at", "not_before", "expires_at"] {
        o.insert(k.into(), json!(z));
    }
    // the alert source carries the generation time
    if let Some(a) = o.get_mut("sources").and_then(Value::as_array_mut) {
        for s in a {
            if s["name"] == "nagiwrap-alerts" {
                s["fetched_at"] = json!(z);
            }
        }
    }
    Ok((
        serial,
        expires,
        crate::raw::sha256_hex(v.to_string().as_bytes()),
    ))
}
