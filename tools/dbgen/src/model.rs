//! Statements from the sources and their aggregation into DB records.
//!
//! A statement is what one source says about one binary package of one
//! module stream on one OS major release. Statements are aggregated per
//! (CVE, OS, distribution, package, module stream, source) into exactly
//! one record (the DB refuses two statements of one source about one
//! target). The module stream is kept as the record's condition (Phase
//! 2-2-R1, P2-2-B02): a statement about one stream is never applied to
//! another stream, and a stream the source does not mention is not
//! covered by the statements about the others.
//!
//! - one kind of statement: that statement (several `fixed` statements:
//!   the lowest fixed EVR, i.e. the first fix);
//! - contradictory statements (for example `fixed` and `not_affected`):
//!   `unknown` (a contradiction is never resolved in the favourable
//!   direction).

use nagiwrap::vuln::{rpmvercmp_evr, Evr};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Affected,
    Fixed,
    NotAffected,
    Unknown,
}

impl Status {
    pub fn code(self) -> &'static str {
        match self {
            Status::Affected => "affected",
            Status::Fixed => "fixed",
            Status::NotAffected => "not_affected",
            Status::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stmt {
    pub cve: String,
    /// "el7" .. "el10"
    pub os: String,
    pub distribution: Option<&'static str>,
    pub package: String,
    /// Module stream condition: `Some("php:8.2")` that stream,
    /// `Some("")` the package that is not modular, `None` no condition
    /// (alerts only).
    pub stream: Option<String>,
    pub status: Status,
    /// "epoch:version-release" (status `fixed` only)
    pub fixed: Option<String>,
    pub advisory: Option<String>,
    pub source: &'static str,
    pub repository: Option<&'static str>,
    pub rationale: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key {
    pub cve: String,
    pub os: String,
    pub distribution: Option<&'static str>,
    pub package: String,
    pub stream: Option<String>,
    pub source: &'static str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub key: Key,
    pub status: Status,
    pub fixed: Option<String>,
    pub advisory: Option<String>,
    pub repository: Option<&'static str>,
    pub rationale: Option<String>,
}

fn cmp_evr(a: &str, b: &str) -> std::cmp::Ordering {
    match (Evr::parse(a), Evr::parse(b)) {
        (Some(x), Some(y)) => rpmvercmp_evr(&x, &y),
        // never reached for validated statements; keep a total order
        _ => a.cmp(b),
    }
}

/// Aggregate statements into records (deterministic order).
pub fn aggregate(stmts: &[Stmt]) -> Vec<Record> {
    let mut groups: BTreeMap<Key, Vec<&Stmt>> = BTreeMap::new();
    for s in stmts {
        groups
            .entry(Key {
                cve: s.cve.clone(),
                os: s.os.clone(),
                distribution: s.distribution,
                package: s.package.clone(),
                stream: s.stream.clone(),
                source: s.source,
            })
            .or_default()
            .push(s);
    }
    let mut out = Vec::with_capacity(groups.len());
    for (key, g) in groups {
        let repository = g.iter().find_map(|s| s.repository);
        let statuses: BTreeSet<Status> = g.iter().map(|s| s.status).collect();
        let rec = if statuses.len() > 1 {
            let names: Vec<&str> = statuses.iter().map(|s| s.code()).collect();
            Record {
                key,
                status: Status::Unknown,
                fixed: None,
                advisory: None,
                repository,
                rationale: Some(format!(
                    "contradictory statements of the source ({})",
                    names.join(", ")
                )),
            }
        } else {
            let status = *statuses.iter().next().expect("non-empty group");
            if status == Status::Fixed {
                // the first fix: lowest EVR (ties: the smallest advisory id)
                let first = g
                    .iter()
                    .filter(|s| s.fixed.is_some())
                    .min_by(|a, b| {
                        cmp_evr(
                            a.fixed.as_deref().unwrap_or(""),
                            b.fixed.as_deref().unwrap_or(""),
                        )
                        .then_with(|| a.advisory.cmp(&b.advisory))
                    })
                    .expect("fixed statements carry an EVR");
                Record {
                    key,
                    status,
                    fixed: first.fixed.clone(),
                    advisory: first.advisory.clone(),
                    repository,
                    rationale: None,
                }
            } else {
                let mut rationale: Vec<&str> =
                    g.iter().filter_map(|s| s.rationale.as_deref()).collect();
                rationale.sort_unstable();
                rationale.dedup();
                let mut adv: Vec<&str> = g.iter().filter_map(|s| s.advisory.as_deref()).collect();
                adv.sort_unstable();
                Record {
                    key,
                    status,
                    fixed: None,
                    advisory: adv.first().map(|s| s.to_string()),
                    repository,
                    rationale: if rationale.is_empty() {
                        None
                    } else {
                        Some(clip(&rationale.join("; ")))
                    },
                }
            }
        };
        out.push(rec);
    }
    out
}

/// Keep a text within the DB's limit (512 bytes), on a char boundary.
pub fn clip(s: &str) -> String {
    let clean = nagiwrap::parse::sanitize(s);
    if clean.len() <= 400 {
        return clean;
    }
    let mut end = 400;
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &clean[..end])
}

/// "name-[epoch:]version-release.arch" (an RPM file name without ".rpm",
/// or a CSAF product id component) -> (name, "epoch:version-release", arch).
pub fn split_nevra(s: &str) -> Option<(String, String, String)> {
    let (rest, arch) = s.rsplit_once('.')?;
    let (rest, release) = rest.rsplit_once('-')?;
    let (name, ver) = rest.rsplit_once('-')?;
    let (epoch, version) = match ver.split_once(':') {
        Some((e, v)) => (e, v),
        None => ("0", ver),
    };
    if name.is_empty() || !epoch.chars().all(|c| c.is_ascii_digit()) || epoch.is_empty() {
        return None;
    }
    let evr = format!("{}:{}-{}", epoch, version, release);
    Evr::parse(&evr)?;
    if !nagiwrap::dbdoc::key_ok(name, 128) || !nagiwrap::dbdoc::key_ok(arch, 16) {
        return None;
    }
    Some((name.to_string(), evr, arch.to_string()))
}

/// Advisory ids keep the DB's identifier rule.
pub fn advisory_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c))
}

pub fn cve_ok(s: &str) -> bool {
    let b = s.as_bytes();
    s.len() <= 32
        && s.starts_with("CVE-")
        && b.len() >= 13
        && b[4..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'-'
        && b[9..].iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn st(status: Status, stream: &str, fixed: Option<&str>) -> Stmt {
        Stmt {
            cve: "CVE-2024-0001".into(),
            os: "el9".into(),
            distribution: Some("rhel"),
            package: "php".into(),
            stream: Some(stream.into()),
            status,
            fixed: fixed.map(String::from),
            advisory: fixed.map(|_| "RHSA-2024:0001".to_string()),
            source: "rhel-vex",
            repository: None,
            rationale: None,
        }
    }

    #[test]
    fn first_fix_contradictions_and_streams() {
        let r = aggregate(&[
            st(Status::Fixed, "", Some("0:8.0.30-3.el9")),
            st(Status::Fixed, "", Some("0:8.0.30-1.el9")),
        ]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].fixed.as_deref(), Some("0:8.0.30-1.el9"));
        assert_eq!(r[0].key.stream.as_deref(), Some(""));
        let r = aggregate(&[
            st(Status::Fixed, "", Some("0:8.0.30-1.el9")),
            st(Status::NotAffected, "", None),
        ]);
        assert_eq!(r[0].status, Status::Unknown);
        // two streams: one record per stream, each keeps its condition
        let r = aggregate(&[
            st(Status::Fixed, "", Some("0:8.0.30-1.el9")),
            st(Status::Fixed, "php:8.2", Some("0:8.2.13-1.module+el9.3.0")),
        ]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].key.stream.as_deref(), Some(""));
        assert_eq!(r[1].key.stream.as_deref(), Some("php:8.2"));
        assert_eq!(r[1].fixed.as_deref(), Some("0:8.2.13-1.module+el9.3.0"));
        // a single stream keeps its condition (P2-2-B02: it never becomes
        // a statement about every build)
        let r = aggregate(&[st(
            Status::Fixed,
            "php:8.1",
            Some("0:8.1.27-1.module+el9.4.0"),
        )]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].key.stream.as_deref(), Some("php:8.1"));
        // contradictions inside one stream only
        let r = aggregate(&[
            st(Status::Fixed, "php:8.1", Some("0:8.1.27-1.module+el9.4.0")),
            st(Status::Affected, "php:8.2", None),
            st(Status::NotAffected, "php:8.2", None),
        ]);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].status, Status::Fixed);
        assert_eq!(r[1].status, Status::Unknown);
    }

    #[test]
    fn nevra_and_ids() {
        assert_eq!(
            split_nevra("httpd-core-0:2.4.57-11.el9_4.1.x86_64"),
            Some((
                "httpd-core".into(),
                "0:2.4.57-11.el9_4.1".into(),
                "x86_64".into()
            ))
        );
        assert_eq!(
            split_nevra("nagios-4.4.6-4.el8.x86_64"),
            Some(("nagios".into(), "0:4.4.6-4.el8".into(), "x86_64".into()))
        );
        assert!(split_nevra("x").is_none());
        assert!(split_nevra("a-b:c-d.e").is_none());
        assert!(cve_ok("CVE-2024-38476"));
        assert!(!cve_ok("CVE-24-1"));
        assert!(!cve_ok("CVE-2024-38476<script>"));
    }
}
