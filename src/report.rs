//! Report model. The JSON value is built first and is the single source of
//! truth: the text report is rendered from it, and the exit code is taken
//! from `summary.exit_code`, so text, JSON and exit code cannot disagree.
//!
//! The report never contains passwords, hashes, passwd lines or user names
//! taken from passwd: authentication results are counts only.

use crate::auth::Tri;
use crate::facts::{Facts, Names, Obs};
use crate::host::{Meta, Unavail};
use crate::parse::{self, Pkg};
use crate::snapshot::{
    self, MitigationAssessment, MitigationState, ProtectionState, SnapshotState,
};
use crate::vuln::{Assessment, Db, DbOrigin, DbState, Judgment, VulnInput};
use serde_json::{json, Map, Value};

pub const EXIT_OK: i32 = 0;
pub const EXIT_RISK: i32 = 1;
pub const EXIT_UNVERIFIED: i32 = 2;
pub const EXIT_INCOMPLETE: i32 = 3;
pub const EXIT_USAGE: i32 = 64;
pub const EXIT_EXPORT_FAILED: i32 = 70;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Lang {
    Ja,
    En,
}

fn nevra(p: &Pkg) -> String {
    match &p.epoch {
        Some(e) => format!("{}-{}:{}-{}.{}", p.name, e, p.version, p.release, p.arch),
        None => format!("{}-{}-{}.{}", p.name, p.version, p.release, p.arch),
    }
}

fn unavailable(e: &Unavail) -> Value {
    json!({"status": "unavailable", "reason": e.code()})
}

fn obs<T>(o: &Obs<T>, f: impl Fn(&T) -> Value) -> Value {
    match o {
        Ok(v) => json!({"status": "ok", "value": f(v)}),
        Err(e) => unavailable(e),
    }
}

fn meta(m: &Obs<Meta>, names: &Names) -> Value {
    match m {
        Ok(m) => json!({
            "status": "ok",
            "kind": m.kind.code(),
            "mode": format!("{:04o}", m.mode),
            "owner": names.user(m.uid),
            "group": names.group(m.gid),
        }),
        Err(e) => unavailable(e),
    }
}

/// Collects items that could not be checked.
struct Unv(Vec<Value>);

impl Unv {
    fn add(&mut self, item: &str, reason: &str) {
        self.0.push(json!({"item": item, "reason": reason}));
    }
    fn obs<T>(&mut self, item: &str, o: &Obs<T>) {
        if let Err(e) = o {
            if *e != Unavail::NotApplicable {
                self.add(item, e.code());
            }
        }
    }
}

fn finding(id: &str, kind: &str, target: &str, j: Judgment, reason: &str) -> Value {
    json!({
        "id": id,
        "kind": kind,
        "target": target,
        "current": {"judgment": j.code(), "reason": reason},
    })
}

fn unit(f: &Facts, id: &str) -> Value {
    match &f.units {
        Err(e) => unavailable(e),
        Ok(_) => match f.unit(id) {
            None => json!({"status": "unavailable", "reason": "not_listed"}),
            Some(u) => {
                let g = |k: &str| u.get(k).map(|s| parse::sanitize(s));
                json!({
                    "status": "ok",
                    "load": g("LoadState"),
                    "active": g("ActiveState"),
                    "sub": g("SubState"),
                    "unit_file": g("UnitFileState"),
                })
            }
        },
    }
}

fn db_json(db: &Db) -> Value {
    json!({
        "state": db.state.code(),
        "origin": db.origin.code(),
        "snapshot_state": db.snapshot_state.map(|s| s.code()),
        "dir": parse::sanitize(&db.dir),
        "reason": db.reason.as_deref().map(parse::sanitize),
        "reason_code": db.reason_code,
        "serial": db.serial,
        "generated_at": db.generated_at.map(parse::fmt_utc),
        "expires_at": db.expires_at.map(parse::fmt_utc),
        "signing_key_epoch": db.signing_epoch,
        "signing_key_valid_until": db.key_valid_until.map(parse::fmt_utc),
        "failed_sources": db.failed_sources,
        "trust": db.trust.map(|t| t.code()),
    })
}

/// Metadata of the embedded snapshot for JSON output. Signed DB input has
/// `snapshot: null` and is never presented as snapshot data.
fn snapshot_json(db: &Db) -> Value {
    if db.origin != DbOrigin::EmbeddedSnapshot {
        return Value::Null;
    }
    let Some(snap) = db.snapshot.as_ref() else {
        return json!({
            "origin": "embedded_snapshot",
            "available": false,
            "freshness": db.snapshot_state.unwrap_or(SnapshotState::Unavailable).code(),
            "reason_code": db.reason_code,
            "baseline_at": null,
        });
    };
    let freshness = db.snapshot_state.unwrap_or(SnapshotState::Unavailable);
    json!({
        "origin": "embedded_snapshot",
        "available": true,
        "format": snapshot::FORMAT,
        "schema_version": snapshot::SCHEMA_VERSION,
        "baseline_at": parse::fmt_utc(snap.baseline_at),
        "stale_after_days": snap.stale_after_days,
        "freshness": freshness.code(),
        "sha256": snap.sha256,
        "bytes": snap.bytes,
        "scope": {
            "description": parse::sanitize(&snap.scope.description),
            "os": snap.scope.os,
            "distributions": snap.scope.distributions,
            "packages": snap.scope.packages,
            "components": snap.scope.components,
            "complete": snap.scope.complete,
            "limitations": snap.scope.limitations.iter().map(|x| parse::sanitize(x)).collect::<Vec<_>>(),
        },
        "sources": snap.sources.iter().map(|s| json!({
            "name": parse::sanitize(&s.name),
            "kind": parse::sanitize(&s.kind),
            "url": s.url.as_deref().map(parse::sanitize),
            "license": parse::sanitize(&s.license),
            "notes": parse::sanitize(&s.notes),
        })).collect::<Vec<_>>(),
        "self_check": {
            "component": parse::sanitize(&snap.self_check.component),
            "version": parse::sanitize(&snap.self_check.version),
            "baseline_at": parse::fmt_utc(snap.self_check.baseline_at),
            "dependency_lockfile_sha256": parse::sanitize(&snap.self_check.dependency_lockfile_sha256),
            "runtime_dependency_count": snap.self_check.runtime_dependency_count,
            "runtime_dependencies": snap.self_check.runtime_dependencies.iter().map(|(n, v)| json!({"name": parse::sanitize(n), "version": parse::sanitize(v)})).collect::<Vec<_>>(),
            "checked_sources": snap.self_check.checked_sources.iter().map(|x| parse::sanitize(x)).collect::<Vec<_>>(),
            "known_advisories": snap.self_check.known_advisories.iter().map(|x| parse::sanitize(x)).collect::<Vec<_>>(),
            "note": parse::sanitize(&snap.self_check.note),
        },
        "attribution": parse::sanitize(&snap.attribution),
        "counts": {
            "vulnerabilities": snap.vulnerabilities.len(),
            "records": snap.doc.records.len(),
        },
    })
}

fn mitigation_json(m: &MitigationAssessment) -> Value {
    json!({
        "state": m.state.code(),
        "label_ja": m.state.ja(),
        "label_en": m.state.en(),
        "reason": m.reason,
        "rules": m.rules.iter().map(|r| json!({
            "surface": parse::sanitize(&r.surface),
            "condition": r.condition,
            "state": r.state.code(),
            "label_ja": r.state.ja(),
            "label_en": r.state.en(),
            "reason": r.reason,
            "description": parse::sanitize(&r.description),
            "residual": parse::sanitize(&r.residual),
            "verified_scope": parse::sanitize(&r.verified_scope),
        })).collect::<Vec<_>>(),
    })
}

/// Countermeasure axis is evaluated only for the embedded snapshot. A
/// signed DB has its own provenance; its CVEs are not mixed with embedded
/// countermeasure mapping and are reported as unverified on this axis.
fn signed_db_mitigation() -> MitigationAssessment {
    MitigationAssessment {
        state: MitigationState::Unverified,
        reason: "signed_db_countermeasure_mapping_not_available",
        rules: Vec::new(),
    }
}

/// Vulnerability totals. Unit is one (CVE, package) finding. `mitigation`
/// counts cover only current risk judgments (affected/possibly/investigating)
/// so that known vulnerabilities and their countermeasure states agree in
/// unit; unverified package judgments are reported separately.
pub fn vulnerability_summary(findings: &[Value], db: &Db) -> Value {
    let mut judgments = Map::new();
    let mut mitigations = Map::new();
    let mut known = 0u64;
    let mut unverified = 0u64;
    let mut total = 0u64;
    let mut unique_known = std::collections::BTreeSet::new();
    for f in findings {
        let kind = f["kind"].as_str().unwrap_or("");
        if kind != "snapshot" && kind != "db" {
            continue;
        }
        let id = f["id"].as_str().unwrap_or("");
        if id.starts_with("NW-") {
            continue;
        }
        total += 1;
        let j = f["current"]["judgment"].as_str().unwrap_or("unverified");
        *judgments.entry(j.to_string()).or_insert(json!(0)) =
            json!(judgments.get(j).and_then(Value::as_u64).unwrap_or(0) + 1);
        let is_risk = matches!(j, "affected" | "possibly_affected" | "investigating");
        if is_risk {
            known += 1;
            unique_known.insert(id.to_string());
            let m = f["mitigation"]["state"].as_str().unwrap_or("unverified");
            *mitigations.entry(m.to_string()).or_insert(json!(0)) =
                json!(mitigations.get(m).and_then(Value::as_u64).unwrap_or(0) + 1);
        } else if j == "unverified" {
            unverified += 1;
        }
    }
    for code in [
        "mitigated",
        "partially_mitigated",
        "not_mitigated",
        "unverified",
        "not_applicable",
    ] {
        mitigations.entry(code.to_string()).or_insert(json!(0));
    }
    json!({
        "unit": "cve_package_finding",
        "data_source": db.origin.code(),
        "freshness": db.snapshot_state.map(|s| s.code()),
        "findings_total": total,
        "known_vulnerabilities": known,
        "unique_known_cves": unique_known.len(),
        "judgments": judgments,
        "mitigation_scope": "known_vulnerability_findings",
        "mitigation": mitigations,
        "unverified_package_findings": unverified,
    })
}

fn no_trust_anchor(db: &Db) -> bool {
    db.reason_code == Some("no_trust_anchor")
}

/// DB/snapshot-dependent findings, shared by scan and assess. The package
/// judgment comes from `vuln::judge`; the countermeasure axis is evaluated
/// independently for the embedded snapshot (or marked unverified for a
/// signed DB, whose provenance is kept separate).
fn vuln_findings(
    a: &Assessment,
    db: &Db,
    input: &VulnInput,
    show_previous: bool,
    protection: &ProtectionState,
) -> Vec<Value> {
    let is_snap = db.origin == DbOrigin::EmbeddedSnapshot;
    let kind = if is_snap { "snapshot" } else { "db" };
    let meta_kind = if is_snap { "snapshot_scope" } else { "db" };
    let mut out = Vec::new();
    if is_snap {
        match db.snapshot_state.unwrap_or(SnapshotState::Unavailable) {
            SnapshotState::Unavailable => out.push(finding(
                "NW-SNAPSHOT-UNAVAILABLE",
                meta_kind,
                "embedded_snapshot",
                Judgment::Unverified,
                "snapshot_unavailable",
            )),
            SnapshotState::TimeAnomaly => out.push(finding(
                "NW-SNAPSHOT-TIME-ANOMALY",
                meta_kind,
                "embedded_snapshot",
                Judgment::Unverified,
                "snapshot_time_anomaly",
            )),
            SnapshotState::Stale => out.push(finding(
                "NW-SNAPSHOT-STALE",
                meta_kind,
                "embedded_snapshot",
                Judgment::Unverified,
                "snapshot_baseline_outdated",
            )),
            SnapshotState::Fresh => {}
        }
    }
    if let Some(reason) = a.nagios_non_rpm {
        out.push(finding(
            "NW-DB-NAGIOS-NON-RPM",
            meta_kind,
            "nagios",
            Judgment::Unverified,
            reason,
        ));
    }
    let skip_all_unverified = is_snap
        && matches!(
            db.snapshot_state.unwrap_or(SnapshotState::Fresh),
            SnapshotState::TimeAnomaly | SnapshotState::Unavailable
        );
    if let Some(reason) = &a.all_unverified_reason {
        if !skip_all_unverified {
            if is_snap {
                let why = match reason.as_str() {
                    "os_not_covered_by_db" => "snapshot_os_not_in_scope",
                    "package_info_unavailable" => "package_info_unavailable",
                    "db_unusable" | "db_unverifiable" => "snapshot_unavailable",
                    "db_time_anomaly" => "snapshot_time_anomaly",
                    _ => "snapshot_scope_unavailable",
                };
                out.push(finding(
                    "NW-SNAPSHOT-SCOPE",
                    meta_kind,
                    "host_scope",
                    Judgment::Unverified,
                    why,
                ));
            } else {
                out.push(finding(
                    "NW-DB-VULNERABILITIES",
                    "db",
                    "packages",
                    Judgment::Unverified,
                    reason,
                ));
            }
        }
    }
    if !is_snap && db.state == DbState::Partial {
        for src in &db.failed_sources {
            out.push(finding(
                "NW-DB-SOURCE-FAILED",
                "db",
                &parse::sanitize(src),
                Judgment::Unverified,
                "source_failed_records_may_be_missing",
            ));
        }
    }
    if !a.all_unverified {
        for (p, why) in &a.uncovered {
            if is_snap {
                let mapped = match *why {
                    "package_not_covered_by_db" => "snapshot_scope_incomplete_for_package",
                    "distribution_not_covered_by_db" => "distribution_not_covered_by_snapshot",
                    x => x,
                };
                out.push(finding(
                    "NW-SNAPSHOT-NOT-COVERED",
                    meta_kind,
                    p,
                    Judgment::Unverified,
                    mapped,
                ));
            } else {
                out.push(finding(
                    "NW-DB-NOT-COVERED",
                    "db",
                    p,
                    Judgment::Unverified,
                    why,
                ));
            }
        }
        for p in &a.coverage_failed {
            out.push(finding(
                if is_snap {
                    "NW-SNAPSHOT-COVERAGE-SOURCE-FAILED"
                } else {
                    "NW-DB-COVERAGE-SOURCE-FAILED"
                },
                meta_kind,
                p,
                Judgment::Unverified,
                if is_snap {
                    "snapshot_coverage_source_failed"
                } else {
                    "coverage_source_failed_records_may_be_missing"
                },
            ));
        }
        if let Some(sup) = a.os_support {
            out.push(finding(
                if is_snap {
                    "NW-SNAPSHOT-OS-SUPPORT"
                } else {
                    "NW-DB-OS-SUPPORT"
                },
                meta_kind,
                &input.os_tag().unwrap_or_default(),
                Judgment::Unverified,
                if sup == "eol" {
                    if is_snap {
                        "os_eol_in_snapshot"
                    } else {
                        "os_eol_vendor_fixes_may_be_missing"
                    }
                } else if is_snap {
                    "os_support_unknown_in_snapshot"
                } else {
                    "os_support_unknown_in_db"
                },
            ));
        }
    }
    for f in &a.findings {
        let current_reason =
            if is_snap && matches!(f.current_reason, "db_time_anomaly" | "time_anomaly") {
                "snapshot_time_anomaly"
            } else if is_snap && matches!(f.current_reason, "db_unusable" | "db_unverifiable") {
                "snapshot_unavailable"
            } else {
                f.current_reason
            };
        let mut v = json!({
            "id": f.id,
            "kind": kind,
            "target": f.package,
            "installed": f.installed,
            "fixed_evr": f.fixed,
            "kev": f.kev,
            "urgency": f.urgency,
            "advisory": f.advisory,
            "repository": f.repository,
            "rationale": f.rationale.as_deref().map(parse::sanitize),
            "sources": f.sources,
            "conflict": f.conflict,
            "current": {"judgment": f.current.code(), "reason": current_reason},
        });
        if is_snap {
            if let Some(snap) = db.snapshot.as_ref() {
                if let Some(d) = snap.vulnerabilities.get(&f.id) {
                    v["summary"] = json!(parse::sanitize(&d.summary));
                    v["impact"] = json!(parse::sanitize(&d.impact));
                    v["affected_condition"] = json!(parse::sanitize(&d.affected_condition));
                    v["fixed_condition"] = json!(parse::sanitize(&d.fixed_condition));
                    v["coverage_note"] = json!(parse::sanitize(&d.coverage_note));
                    v["references"] = json!(d
                        .references
                        .iter()
                        .map(|u| parse::sanitize(u))
                        .collect::<Vec<_>>());
                    v["mapping_sources"] = json!(d.sources);
                }
                let m =
                    snapshot::evaluate_mitigation(Some(snap), &f.id, f.current.code(), protection);
                v["mitigation"] = mitigation_json(&m);
            } else {
                v["mitigation"] = mitigation_json(&snapshot::evaluate_mitigation(
                    None,
                    &f.id,
                    f.current.code(),
                    protection,
                ));
            }
        } else {
            v["mitigation"] = mitigation_json(&signed_db_mitigation());
        }
        if let Some(p) = f.previous.filter(|p| show_previous || p.is_risk()) {
            v["previous"] = json!({
                "judgment": p.code(),
                "db_serial": db.serial,
                "db_generated_at": db.generated_at.map(parse::fmt_utc),
                "note": "reference_only_not_used_for_exit_code",
            });
        }
        out.push(v);
    }
    out
}

fn summarize(findings: &[Value], incomplete: &[Value]) -> Value {
    let mut counts = Map::new();
    let mut risk = false;
    let mut unverified = false;
    for f in findings {
        let j = f["current"]["judgment"].as_str().unwrap_or("unverified");
        *counts.entry(j.to_string()).or_insert(json!(0)) =
            json!(counts.get(j).and_then(Value::as_u64).unwrap_or(0) + 1);
        risk |= matches!(j, "affected" | "possibly_affected" | "investigating");
        unverified |= j == "unverified";
    }
    let exit = if risk {
        EXIT_RISK
    } else if !incomplete.is_empty() {
        EXIT_INCOMPLETE
    } else if unverified {
        EXIT_UNVERIFIED
    } else {
        EXIT_OK
    };
    json!({"exit_code": exit, "judgments": counts, "incomplete": incomplete})
}

/// `scan` report.
pub fn scan(
    f: &Facts,
    names: &Names,
    db: &Db,
    a: &Assessment,
    show_previous: bool,
    view: Option<&crate::LedgerView>,
) -> Value {
    let protection = match view {
        Some(v) => ProtectionState::from_current(v.current.kind.code(), &v.current.facets),
        None => ProtectionState::unavailable(),
    };
    scan_with_protection(f, names, db, a, show_previous, &protection)
}

/// Same as [`scan`] with an explicit protection/countermeasure state (used
/// by tests and callers that already derived the state read-only).
pub fn scan_with_protection(
    f: &Facts,
    names: &Names,
    db: &Db,
    a: &Assessment,
    show_previous: bool,
    protection: &ProtectionState,
) -> Value {
    let mut unv = Unv(Vec::new());
    let mut incomplete: Vec<Value> = Vec::new();
    let mut warnings: Vec<Value> = Vec::new();
    let mut findings: Vec<Value> = Vec::new();

    // ---- OS
    let os = &f.os;
    unv.obs("os.release", &os.release);
    unv.obs("os.arch", &os.arch);
    unv.obs("os.kernel", &os.kernel);
    unv.obs("os.systemd_version", &os.systemd);
    if os.release.is_err() {
        incomplete.push(json!("os_release_unreadable"));
    }
    let rel = |k: &str| {
        os.release
            .as_ref()
            .ok()
            .and_then(|m| m.get(k))
            .map(|s| parse::sanitize(s))
    };
    match os.support {
        crate::facts::Support::Unsupported => warnings.push(json!("os_unsupported")),
        crate::facts::Support::Planned => warnings.push(json!("os_planned_unverified")),
        crate::facts::Support::Unknown => warnings.push(json!("os_support_unknown")),
        crate::facts::Support::Supported => {}
    }
    if os.eol_passed == Some(true) {
        warnings.push(json!("os_eol_passed"));
        if os.els != Some(Tri::Yes) {
            warnings.push(json!("os_eol_without_confirmed_els"));
        }
    }
    let os_json = json!({
        "id": rel("ID"),
        "version_id": rel("VERSION_ID"),
        "pretty_name": rel("PRETTY_NAME"),
        "arch": obs(&os.arch, |s| json!(s)),
        "kernel": obs(&os.kernel, |s| json!(s)),
        "systemd_version": obs(&os.systemd, |v| json!(v)),
        "support": os.support.code(),
        "eol": os.eol,
        "eol_passed": os.eol_passed,
        "rhel7_els": os.els.map(Tri::code),
    });

    // ---- Packages
    unv.obs("packages", &f.packages);
    if f.packages.is_err() {
        incomplete.push(json!("package_query_failed"));
    }

    // ---- Nagios
    let n = &f.nagios;
    unv.obs("nagios.source_install", &n.source_install);
    let source = n.source_install.as_ref().ok().copied();
    let installed = if n.rpm.is_some() || source == Some(true) || n.cfg.is_ok() {
        Tri::Yes
    } else if f.packages.is_ok() && source == Some(false) {
        Tri::No
    } else {
        Tri::Unknown
    };
    let install_type = match (n.rpm.is_some(), source) {
        (true, Some(true)) => "rpm_and_non_rpm",
        (true, Some(false)) => "rpm",
        // an RPM install whose non-RPM part could not be checked
        (true, None) => "rpm_non_rpm_unknown",
        (false, Some(true)) => "non_rpm",
        (false, _) if n.cfg.is_ok() => "non_rpm",
        (false, _) => {
            if installed == Tri::Unknown {
                "unknown"
            } else {
                "not_installed"
            }
        }
    };
    if install_type == "rpm_and_non_rpm" || install_type == "non_rpm" {
        warnings.push(json!("nagios_non_rpm_install_not_supported"));
    }
    let nagios_json = if installed == Tri::No {
        json!({"installed": "no", "install_type": install_type})
    } else {
        unv.obs("nagios.cfg", &n.cfg);
        unv.obs("nagios.cgi_cfg", &n.cgi_cfg);
        // Read, but through a path others than root can change (AT-B01):
        // shown, never a basis for a safe judgment.
        if n.cfg.is_ok() && !n.cfg_trust.verified() {
            unv.add("nagios.cfg", "path_not_trusted");
        }
        if n.cgi_cfg.is_ok() && !n.cgi_cfg_trust.verified() {
            unv.add("nagios.cgi_cfg", "path_not_trusted");
        }
        unv.obs("nagios.rpm_verify", &n.rpm_verify);
        if installed == Tri::Yes {
            if n.cfg.is_err() {
                incomplete.push(json!("nagios_cfg_unreadable"));
            }
            if n.cgi_cfg.is_err() {
                incomplete.push(json!("cgi_cfg_unreadable"));
            }
        }
        let paths: Vec<Value> = n
            .paths
            .iter()
            .map(|p| {
                let mut v = meta(&p.meta, names);
                v["label"] = json!(p.label);
                if p.meta.is_ok() {
                    v["path_trusted"] = json!(p.trust.verified());
                }
                v["path"] = json!(parse::sanitize(&p.path));
                v
            })
            .collect();
        for p in &n.paths {
            if let Err(e) = &p.meta {
                if *e != Unavail::NotFound {
                    unv.add(&format!("nagios.path.{}", p.label), e.code());
                }
            }
        }
        json!({
            "installed": installed.code(),
            "install_type": install_type,
            "rpm": n.rpm.as_ref().map(nevra),
            "service": unit(f, "nagios.service"),
            "config_path": parse::sanitize(&n.cfg_path),
            "config_path_trusted": n.cfg.is_ok().then_some(n.cfg_trust.verified()),
            "cgi_config_path": parse::sanitize(&n.cgi_cfg_path),
            "cgi_config_path_trusted": n.cgi_cfg.is_ok().then_some(n.cgi_cfg_trust.verified()),
            "cgi_config_trust_reason": n.cgi_cfg_issue.code(),
            "cgi_dir": n.cgi_dir,
            "command_file": n.command_file.as_deref().map(parse::sanitize),
            "query_socket_configured": n.query_socket.as_deref().map(parse::sanitize),
            "query_socket_observed": n.query_socket_observed,
            "paths": paths,
            "rpm_verify": obs(&n.rpm_verify, |v| {
                json!(v.iter().take(200).map(|l| json!({
                    "path": parse::sanitize(&l.path),
                    "flags": parse::sanitize(&l.flags),
                    "config": l.config,
                    "unreadable": l.unreadable,
                })).collect::<Vec<_>>())
            }),
            "apache_in_nagios_group": n.apache_in_nagios_group,
        })
    };

    // ---- Apache / PHP
    let ap = &f.apache;
    unv.obs("apache.listen_ports", &ap.listen_ports);
    unv.obs("apache.port_owners", &ap.port_owners);
    for (file, e) in &ap.unreadable_conf {
        unv.add(
            &format!("apache.config {}", parse::sanitize(file)),
            e.code(),
        );
    }
    let php_mode = match (ap.mod_php, ap.php_fpm_rpm.is_some()) {
        (true, true) => "mod_php_and_php_fpm",
        (true, false) => "mod_php",
        (false, true) => "php_fpm",
        (false, false) if ap.php_rpm.is_some() => "unknown",
        (false, false) => "none",
    };
    let apache_json = json!({
        "httpd_rpm": ap.httpd_rpm.as_ref().map(nevra),
        "php_rpm": ap.php_rpm.as_ref().map(nevra),
        "php_fpm_rpm": ap.php_fpm_rpm.as_ref().map(nevra),
        "php_mode": php_mode,
        "httpd_service": unit(f, "httpd.service"),
        "httpd_socket": unit(f, "httpd.socket"),
        "php_fpm_service": unit(f, "php-fpm.service"),
        "listen_ports": obs(&ap.listen_ports, |v| json!(v)),
        "port_owners": obs(&ap.port_owners, |m| {
            json!(m.iter().map(|(k, v)| (k.to_string(), json!(v.iter().map(|s| parse::sanitize(s)).collect::<Vec<_>>()))).collect::<Map<_, _>>())
        }),
        "nagios_conf_present": ap.nagios_conf_present,
        "auth_user_file": ap.auth_user_files.iter().map(|s| parse::sanitize(s)).collect::<Vec<_>>(),
        "external_auth": ap.custom_auth,
        "dedicated_host": ap.dedicated.code(),
        "dedicated_host_reasons": ap.dedicated_reasons,
        "coexistence": {
            "status": ap.coexist.status.code(),
            "reasons": ap.coexist.reasons.iter().map(|s| parse::sanitize(s)).collect::<Vec<_>>(),
            "notices": ap.coexist.notices.iter().map(|s| parse::sanitize(s)).collect::<Vec<_>>(),
            "listen_ports": ap.coexist.listen_ports,
            "other_configs": ap.coexist.other_configs,
            "placeholder_present": ap.coexist.placeholder_present,
            "supported_scope": "ports_80_443_trusted_include_tree_stock_nagios_conf_no_htaccess_overrides",
        },
    });
    if ap.dedicated == Tri::Unknown && ap.httpd_rpm.is_some() {
        unv.add("apache.dedicated_host", "cannot_be_asserted");
    }

    // ---- Authentication (counts only)
    let au = &f.auth;
    let mut auth_json = json!({"checked": false});
    if installed != Tri::No {
        let passwd_exists = !matches!(au.entries, Err(Unavail::NotFound));
        if passwd_exists {
            unv.obs("auth.passwd", &au.entries);
            if au.entries.is_ok() && !au.passwd_trust.verified() {
                unv.add("auth.passwd", "path_not_trusted");
            }
            if au.entries.is_err() && installed == Tri::Yes {
                incomplete.push(json!("passwd_unreadable"));
            }
        }
        let count = |pred: &dyn Fn(&crate::auth::Entry) -> bool| -> Value {
            match &au.entries {
                Ok(es) => json!(es.iter().filter(|e| pred(e)).count()),
                Err(_) => Value::Null,
            }
        };
        let mut formats = Map::new();
        if let Ok(es) = &au.entries {
            for e in es {
                let c = formats
                    .get(e.format.code())
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                formats.insert(e.format.code().to_string(), json!(c + 1));
            }
        }
        auth_json = json!({
            "checked": true,
            "use_authentication": au.use_authentication.as_deref().map(parse::sanitize),
            "default_user_name_set": au.default_user_name.as_ref().map(|s| !s.is_empty()),
            "passwd": {
                "path": parse::sanitize(&au.passwd_path),
                "path_trusted": au.entries.is_ok().then_some(au.passwd_trust.verified()),
                "meta": meta(&au.passwd_meta, names),
                "entries": count(&|_| true),
                "formats": formats,
                "default_password": count(&|e| e.default_password == Tri::Yes),
                "username_as_password": count(&|e| e.username_password == Tri::Yes),
                "weak_format": count(&|e| !e.format.accepted()),
                "not_verifiable": count(&|e| e.default_password == Tri::Unknown || e.username_password == Tri::Unknown),
            },
            "external_auth": ap.custom_auth,
            "usable_admin": au.admin_available.code(),
            "usable_admin_count": au.admins.len(),
        });

        // Local (DB-independent) findings: current judgments.
        let agg = |sel: &dyn Fn(&crate::auth::Entry) -> Tri| -> (Judgment, &'static str) {
            match (&au.entries, passwd_exists) {
                (_, false) => (Judgment::NotAffected, "passwd_not_found"),
                (Err(_), true) => (Judgment::Unverified, "passwd_unreadable"),
                (Ok(es), true) => {
                    let ts: Vec<Tri> = es.iter().map(sel).collect();
                    if ts.contains(&Tri::Yes) {
                        (Judgment::Affected, "matching_entry_found")
                    } else if ts.contains(&Tri::Unknown) {
                        (Judgment::Unverified, "hash_not_verifiable")
                    } else if !au.passwd_trust.verified() {
                        // never "not affected" from a file read through a
                        // path others than root can change (AT-B01)
                        (Judgment::Unverified, "path_not_trusted")
                    } else {
                        (Judgment::NotAffected, "no_matching_entry")
                    }
                }
            }
        };
        let (j, r) = agg(&|e| e.default_password);
        findings.push(finding("NW-AUTH-DEFAULT-PASSWORD", "local", "passwd", j, r));
        let (j, r) = agg(&|e| e.username_password);
        findings.push(finding(
            "NW-AUTH-USERNAME-PASSWORD",
            "local",
            "passwd",
            j,
            r,
        ));
        let (j, r) = agg(&|e| {
            if e.format.accepted() {
                Tri::No
            } else {
                Tri::Yes
            }
        });
        findings.push(finding(
            "NW-AUTH-WEAK-FORMAT",
            "local",
            "passwd",
            j,
            if j == Judgment::Affected {
                "weak_hash_format"
            } else {
                r
            },
        ));
        let (j, r) = match &n.cgi_cfg {
            Err(_) => (Judgment::Unverified, "cgi_cfg_unreadable"),
            Ok(_) => {
                if au.use_authentication.as_deref() == Some("0") {
                    (Judgment::Affected, "use_authentication_disabled")
                } else if au.default_user_name.as_ref().is_some_and(|s| !s.is_empty()) {
                    (Judgment::Affected, "default_user_name_set")
                } else if !n.cgi_cfg_trust.verified() {
                    // authentication looks required, but cgi.cfg was read
                    // through a path others than root can change (AT-B01)
                    (Judgment::Unverified, "path_not_trusted")
                } else {
                    (Judgment::NotAffected, "authentication_required")
                }
            }
        };
        findings.push(finding(
            "NW-CGI-USE-AUTHENTICATION",
            "local",
            "cgi.cfg",
            j,
            r,
        ));
    }

    // ---- Isolation (reference; never "established")
    let iso = &f.isolation;
    unv.obs("isolation.selinux", &iso.selinux_mode);
    unv.obs("isolation.seccomp", &iso.seccomp);
    unv.obs("isolation.user_namespaces", &iso.user_ns_max);
    unv.obs("isolation.mount_namespace", &iso.mnt_ns);
    unv.obs("isolation.network_namespace", &iso.net_ns);
    let isolation_json = json!({
        "selinux": {
            "mode": obs(&iso.selinux_mode, |s| json!(s)),
            "config": obs(&iso.selinux_config, |s| json!(s)),
            "semodule_present": iso.semodule_present.code(),
            "note": "additional_layer_not_required",
        },
        "auditd": {
            "installed": iso.auditd_installed.code(),
            // unit states unavailable: unknown, never "none" (P1B-F06)
            "state": match &f.units {
                Err(e) => unavailable(e),
                Ok(_) => json!(iso.auditd_state.as_deref().map(parse::sanitize)),
            },
            "note": "reference_only_not_required",
        },
        "seccomp": obs(&iso.seccomp, |s| json!(s)),
        "namespaces": {
            "mnt": obs(&iso.mnt_ns, |v| json!(v)),
            "net": obs(&iso.net_ns, |v| json!(v)),
            "max_user_namespaces": obs(&iso.user_ns_max, |v| json!(v)),
        },
        "systemd_directives_by_design": iso.directives,
        "systemd_directives_verified": false,
        "isolation_established": false,
    });

    // ---- Apply prerequisites (reference only: `nagiwrap plan` and apply
    // itself judge them; Phase 4-2-R1 NB06)
    let prereq = json!({
        "note": "reference_only_see_plan",
        "os_supported": os.support.code(),
        "dedicated_host": ap.dedicated.code(),
        "usable_admin": au.admin_available.code(),
        "nagios_rpm": n.rpm.is_some(),
    });

    // ---- DB / embedded snapshot judgments and countermeasure axis
    findings.extend(vuln_findings(
        a,
        db,
        &f.vuln_input(),
        show_previous,
        protection,
    ));
    if no_trust_anchor(db) {
        warnings.push(json!("db_trust_anchor_not_configured"));
    }
    if f.running_as_root == Some(false) {
        warnings.push(json!("not_running_as_root_some_checks_limited"));
    }
    let untrusted_read = (installed != Tri::No)
        && ((n.cfg.is_ok() && !n.cfg_trust.verified())
            || (n.cgi_cfg.is_ok() && !n.cgi_cfg_trust.verified())
            || (au.entries.is_ok() && !au.passwd_trust.verified()));
    if untrusted_read {
        warnings.push(json!("nagios_files_read_through_untrusted_path"));
    }

    let summary = summarize(&findings, &incomplete);
    let vuln_summary = vulnerability_summary(&findings, db);
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "scan",
        "collected_at": parse::fmt_utc(f.collected_at),
        "running_as_root": f.running_as_root,
        "warnings": warnings,
        "os": os_json,
        "nagios": nagios_json,
        "apache": apache_json,
        "auth": auth_json,
        "isolation": isolation_json,
        "apply_prerequisites": prereq,
        "db": db_json(db),
        "snapshot": snapshot_json(db),
        "findings": findings,
        "vulnerability_summary": vuln_summary,
        "unverified": unv.0,
        "summary": summary,
    })
}

/// One `assess` result for one export file (at most 1000 per run, so the
/// size difference of the variants does not matter).
#[allow(clippy::large_enum_variant)]
pub enum AssessItem {
    Rejected {
        file: String,
        reason: String,
    },
    Judged {
        file: String,
        input: VulnInput,
        assessment: Assessment,
    },
}

pub fn assess(items: &[AssessItem], db: &Db, now: i64, show_previous: bool) -> Value {
    let mut results = Vec::new();
    let mut worst = EXIT_OK;
    let rank = |c: i32| match c {
        EXIT_RISK => 3,
        EXIT_INCOMPLETE => 2,
        EXIT_UNVERIFIED => 1,
        _ => 0,
    };
    for it in items {
        let v = match it {
            AssessItem::Rejected { file, reason } => {
                let summary = json!({"exit_code": EXIT_INCOMPLETE, "judgments": {}, "incomplete": ["export_file_rejected"]});
                json!({"file": parse::sanitize(file), "status": "rejected", "reason": reason, "summary": summary})
            }
            AssessItem::Judged {
                file,
                input,
                assessment,
            } => {
                let mut findings = vec![finding(
                    "NW-HOST-CONFIG",
                    "local",
                    "host_configuration",
                    Judgment::Unverified,
                    "not_included_in_export",
                )];
                let protection = ProtectionState::unavailable();
                findings.extend(vuln_findings(
                    assessment,
                    db,
                    input,
                    show_previous,
                    &protection,
                ));
                let summary = summarize(&findings, &[]);
                let vuln_summary = vulnerability_summary(&findings, db);
                json!({
                    "file": parse::sanitize(file),
                    "status": "judged",
                    "collected_at": parse::fmt_utc(input.collected_at),
                    "age_days": (now - input.collected_at).max(0) / 86_400,
                    "note": "result_describes_state_at_collection_time_not_current_server_state",
                    "input_authenticity": "not_verified",
                    "os": {"id": input.os_id, "version_id": input.os_version_id, "arch": input.arch},
                    "packages": if input.packages_ok {
                        json!(input.packages.iter().map(nevra).collect::<Vec<_>>())
                    } else { json!({"status": "unavailable"}) },
                    "findings": findings,
                    "vulnerability_summary": vuln_summary,
                    "summary": summary,
                })
            }
        };
        let c = v["summary"]["exit_code"]
            .as_i64()
            .unwrap_or(EXIT_INCOMPLETE as i64) as i32;
        if rank(c) > rank(worst) {
            worst = c;
        }
        results.push(v);
    }
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "assess",
        "assessed_at": parse::fmt_utc(now),
        "db": db_json(db),
        "snapshot": snapshot_json(db),
        "warnings": if no_trust_anchor(db) { json!(["db_trust_anchor_not_configured"]) } else { json!([]) },
        "results": results,
        "summary": {"exit_code": worst},
    })
}

pub fn exit_code(v: &Value) -> i32 {
    v["summary"]["exit_code"]
        .as_i64()
        .map(|c| c as i32)
        .unwrap_or(EXIT_INCOMPLETE)
}

// ------------------------------------------------------------------ text

fn tr(code: &str, l: Lang) -> String {
    let (ja, en) = match code {
        "affected" => ("影響あり", "affected"),
        "possibly_affected" => ("影響の可能性あり", "possibly affected"),
        "investigating" => ("調査中", "investigating"),
        "fixed" => ("修正済み", "fixed"),
        "not_affected" => ("影響なし", "not affected"),
        "unverified" => ("未確認", "unverified"),
        "yes" => ("あり", "yes"),
        "no" => ("なし", "no"),
        "unknown" => ("不明", "unknown"),
        "supported" => ("正式対応", "supported"),
        "planned_unverified" => ("対応予定・実機未確認", "planned (not verified on a real host)"),
        "unsupported" => ("非対応", "unsupported"),
        "valid" => ("有効", "valid"),
        "expired" => ("期限切れ", "expired"),
        "time_anomaly" => ("時刻異常", "time anomaly"),
        "unverifiable" => ("検証できない", "unverifiable"),
        "missing" => ("存在しない", "missing"),
        "partial" => ("一部の情報源が失敗", "partial"),
        "rpm" => ("RPM", "RPM"),
        "non_rpm" => ("RPM 以外", "non-RPM"),
        "rpm_and_non_rpm" => ("RPM と RPM 以外が混在", "RPM and non-RPM"),
        "rpm_non_rpm_unknown" => ("RPM（RPM 以外の導入の有無は未確認）", "RPM (whether a non-RPM install also exists is unverified)"),
        "untrusted_path" => ("信頼できないパス（root 以外が変更できる）のため読まない", "not read: untrusted path (changeable by non-root)"),
        "path_not_trusted" => ("読めたが、経路を root 以外が変更できるため、内容は参考情報（安全の判定には使わない）", "read, but the path can be changed by others than root: the content is information only (never used for a safe judgment)"),
        "nagios_files_read_through_untrusted_path" => (
            "Nagios の設定・認証ファイルの一部は、root 以外も変更できるディレクトリから読みました。内容は表示しますが、「影響なし」や使える管理者の判定には使いません（設定は変更していません）",
            "Some Nagios configuration or authentication files were read from a directory that others than root can change. Their content is shown but never used for \"not affected\" or a usable administrator (nothing was changed)",
        ),
        "privilege_drop_failed" => ("権限を落とした実行ができないため実行しない", "not run: could not drop privileges"),
        "not_installed" => ("未導入", "not installed"),
        "os_unsupported" => ("この OS は対応対象外です", "This OS is not supported"),
        "os_planned_unverified" => ("この OS は対応予定ですが実機では未確認です", "This OS is planned but not verified on a real host"),
        "os_support_unknown" => ("OS の対応状況を判定できません", "OS support status cannot be determined"),
        "os_eol_passed" => ("OS のサポート期限（EOL）を過ぎています。OS 全体が安全とは言えません", "The OS is past its end of life. The OS as a whole cannot be considered safe"),
        "os_eol_without_confirmed_els" => ("延長サポート（ELS）の契約を確認できません", "No confirmed extended support (ELS)"),
        "nagios_non_rpm_install_not_supported" => ("RPM 以外で導入された Nagios があります（対応対象外）", "A non-RPM Nagios installation exists (not supported)"),
        "db_trust_anchor_not_configured" => (
            "このビルドには脆弱性 DB の信頼の起点（ルート公開鍵）がありません。DB に依存する判定はすべて未確認です",
            "This build has no trust anchor (root public key) for the vulnerability DB. All DB-dependent judgments are unverified",
        ),
        "not_running_as_root_some_checks_limited" => ("root で実行していないため、一部の項目を確認できません", "Not running as root: some items cannot be checked"),
        _ => return code.to_string(),
    };
    match l {
        Lang::Ja => ja.to_string(),
        Lang::En => en.to_string(),
    }
}

fn t<'a>(l: Lang, ja: &'a str, en: &'a str) -> &'a str {
    match l {
        Lang::Ja => ja,
        Lang::En => en,
    }
}

/// Plain value of a JSON leaf, or of an `{status, value|reason}` object.
fn val(v: &Value, l: Lang) -> String {
    match v {
        Value::Null => t(l, "なし", "none").to_string(),
        Value::Bool(b) => t(
            l,
            if *b { "はい" } else { "いいえ" },
            if *b { "yes" } else { "no" },
        )
        .to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => tr(s, l),
        Value::Array(a) => {
            if a.is_empty() {
                t(l, "なし", "none").to_string()
            } else {
                a.iter().map(|x| val(x, l)).collect::<Vec<_>>().join(", ")
            }
        }
        Value::Object(m) => match m.get("status").and_then(Value::as_str) {
            Some("ok") if m.contains_key("value") => val(&m["value"], l),
            Some("ok") => {
                let mut s = format!(
                    "{} {} {}:{}",
                    m.get("kind").and_then(Value::as_str).unwrap_or(""),
                    m.get("mode").and_then(Value::as_str).unwrap_or(""),
                    m.get("owner").and_then(Value::as_str).unwrap_or(""),
                    m.get("group").and_then(Value::as_str).unwrap_or("")
                );
                if let Some(a) = m.get("active").and_then(Value::as_str) {
                    s = format!(
                        "{} ({}), {}",
                        a,
                        m.get("sub").and_then(Value::as_str).unwrap_or(""),
                        m.get("unit_file").and_then(Value::as_str).unwrap_or("")
                    );
                }
                s
            }
            Some(_) if m.get("reason").and_then(Value::as_str) == Some("not_found") => {
                t(l, "存在しない", "not found").to_string()
            }
            Some(_) => format!(
                "{}（{}）",
                t(l, "未確認", "unverified"),
                m.get("reason").and_then(Value::as_str).unwrap_or("")
            ),
            None => serde_json::to_string(v).unwrap_or_default(),
        },
    }
}

fn line(out: &mut String, label: &str, v: &Value, l: Lang) {
    out.push_str(&format!("  {}: {}\n", label, val(v, l)));
}

fn tr_vuln_reason(reason: &str, l: Lang) -> String {
    let (ja, en) = match reason {
        "snapshot_baseline_outdated" => (
            "基準日から鮮度の目安を過ぎています（既知の影響は保持し、最新の安全確認としては扱いません）",
            "the baseline is older than the freshness window (known findings are kept; not a current safety confirmation)",
        ),
        "snapshot_time_anomaly" => (
            "ホストの時刻がスナップショットの基準日より前です（未確認）",
            "the host clock is earlier than the snapshot baseline (unverified)",
        ),
        "snapshot_unavailable" => (
            "同梱スナップショットを利用できません（未確認）",
            "the embedded snapshot is unavailable (unverified)",
        ),
        "snapshot_os_not_in_scope" => (
            "この OS は同梱スナップショットの対象外です（未確認）",
            "this OS is outside the embedded snapshot's scope (unverified)",
        ),
        "snapshot_scope_incomplete_for_package" => (
            "同梱スナップショットはこのパッケージを網羅していません（レコードが無いことを安全の根拠にしません）",
            "the embedded snapshot does not completely cover this package (absence of a record is not safety)",
        ),
        "distribution_not_covered_by_snapshot" => (
            "このディストリビューションは同梱スナップショットの対象外です（未確認）",
            "this distribution is outside the embedded snapshot's scope (unverified)",
        ),
        "os_eol_in_snapshot" => (
            "OS が EOL です。ベンダー修正が無い可能性があります（未確認）",
            "the OS is past end of life; vendor fixes may be missing (unverified)",
        ),
        "os_support_unknown_in_snapshot" => (
            "スナップショットで OS のサポート状況を確認できません（未確認）",
            "OS support is unknown in the snapshot (unverified)",
        ),
        "signed_db_countermeasure_mapping_not_available" => (
            "署名済み DB の判定です。同梱の対策対応表とは出所を分けるため、対策状態は未確認です",
            "judged from a signed DB; its provenance is separate from the embedded countermeasure map, so countermeasure state is unverified",
        ),
        _ => return tr_static_owned(reason, l),
    };
    t(l, ja, en).to_string()
}

fn tr_static_owned(reason: &str, l: Lang) -> String {
    // Keep unknown machine reasons visible; never guess a safety meaning.
    let _ = l;
    parse::sanitize(reason)
}

fn mitigation_label(state: &str, l: Lang) -> String {
    match (state, l) {
        ("mitigated", Lang::Ja) => "対策確認済み".into(),
        ("mitigated", Lang::En) => "mitigated".into(),
        ("partially_mitigated", Lang::Ja) => "一部対策確認済み".into(),
        ("partially_mitigated", Lang::En) => "partially mitigated".into(),
        ("not_mitigated", Lang::Ja) => "未対策".into(),
        ("not_mitigated", Lang::En) => "not mitigated".into(),
        ("unverified", Lang::Ja) => "判定不能".into(),
        ("unverified", Lang::En) => "unverified".into(),
        ("not_applicable", Lang::Ja) => "対策対象外".into(),
        ("not_applicable", Lang::En) => "not applicable".into(),
        (x, _) => parse::sanitize(x),
    }
}

fn vulnerability_source_text(o: &mut String, v: &Value, l: Lang) {
    let snap = &v["snapshot"];
    if snap.get("origin").and_then(Value::as_str) != Some("embedded_snapshot") {
        db_text(o, &v["db"], l);
        return;
    }
    o.push_str(&format!(
        "
{}
",
        t(
            l,
            "[脆弱性情報（同梱スナップショット）]",
            "[Vulnerability information (embedded snapshot)]"
        )
    ));
    line(o, t(l, "鮮度", "freshness"), &snap["freshness"], l);
    if snap["available"] == json!(true) {
        line(o, t(l, "基準日", "baseline"), &snap["baseline_at"], l);
        line(
            o,
            t(l, "対象範囲", "scope"),
            &json!(format!(
                "OS: {} / ディストリビューション: {} / パッケージ: {}件",
                val(&snap["scope"]["os"], l),
                val(&snap["scope"]["distributions"], l),
                snap["scope"]["packages"].as_array().map_or(0, Vec::len)
            )),
            l,
        );
        line(o, t(l, "網羅性", "coverage"), &json!(
            t(l,
              "限定的（網羅していないパッケージ・CVE は未確認。レコードが無いことを安全の根拠にしません）",
              "curated and incomplete (packages/CVEs not covered are unverified; absence of a record is not safety)")
        ), l);
        let names: Vec<String> = snap["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x["name"].as_str().map(str::to_string))
            .collect();
        line(o, t(l, "情報源", "sources"), &json!(names), l);
        line(
            o,
            t(
                l,
                "Nagiwrap 自身・実行時依存",
                "Nagiwrap and runtime dependencies",
            ),
            &json!(format!(
                "{} {} / {} {} / {}",
                snap["self_check"]["runtime_dependency_count"]
                    .as_u64()
                    .unwrap_or(0),
                t(
                    l,
                    "依存を基準日時点で確認",
                    "runtime dependencies checked at baseline"
                ),
                snap["self_check"]["known_advisories"]
                    .as_array()
                    .map_or(0, Vec::len),
                t(l, "件の既知の勧告", "known advisories"),
                snap["self_check"]["note"].as_str().unwrap_or("")
            )),
            l,
        );
        line(o, t(l, "完全性の確認", "integrity"), &json!(
            t(l, "製品バイナリに埋め込み（配布物の署名・SHA256SUMS・再現ビルドで確認）",
              "compiled into the product binary (authenticated by the distribution signature, SHA256SUMS and reproducible build)")
        ), l);
    } else {
        line(o, t(l, "理由", "reason"), &snap["reason_code"], l);
    }
}

pub fn render_vulnerability_summary(v: &Value, l: Lang) -> String {
    let mut o = String::new();
    let snap = &v["snapshot"];
    let vs = &v["vulnerability_summary"];
    let is_snap = snap.get("origin").and_then(Value::as_str) == Some("embedded_snapshot");
    if is_snap {
        let freshness = match snap["freshness"].as_str().unwrap_or("unavailable") {
            "fresh" => t(
                l,
                "基準日時点（鮮度の目安内）",
                "at baseline (within freshness window)",
            ),
            "stale" => t(
                l,
                "古い（基準日から時間が経過。最新の安全確認ではありません）",
                "stale (past the freshness window; not a current safety confirmation)",
            ),
            "time_anomaly" => t(l, "時刻異常のため判定不能", "time anomaly: unverified"),
            _ => t(l, "利用不能", "unavailable"),
        };
        let baseline = snap["baseline_at"].as_str().unwrap_or("?");
        o.push_str(&format!(
            "  {}: {} / {}: {} / {}: {}
",
            t(l, "脆弱性情報", "vulnerability data"),
            t(l, "同梱スナップショット", "embedded snapshot"),
            t(l, "基準日", "baseline"),
            baseline,
            t(l, "鮮度", "freshness"),
            freshness
        ));
    } else {
        o.push_str(&format!(
            "  {}: {} / {}: {}
",
            t(l, "脆弱性情報", "vulnerability data"),
            t(l, "署名済み DB", "signed DB"),
            t(l, "状態", "state"),
            val(&v["db"]["state"], l)
        ));
    }
    let m = &vs["mitigation"];
    let g = |k: &str| m[k].as_u64().unwrap_or(0);
    o.push_str(&format!(
        "  {}: {} {} / {}: {} / {}: {} / {}: {} / {}: {} / {}: {}
",
        t(l, "既知の脆弱性", "known vulnerabilities"),
        vs["known_vulnerabilities"].as_u64().unwrap_or(0),
        t(l, "件（CVE・パッケージ単位）", "(CVE/package findings)"),
        t(l, "対策確認済み", "mitigated"),
        g("mitigated"),
        t(l, "一部対策", "partially mitigated"),
        g("partially_mitigated"),
        t(l, "未対策", "not mitigated"),
        g("not_mitigated"),
        t(l, "判定不能", "unverified"),
        g("unverified"),
        t(l, "対策対象外", "not applicable"),
        g("not_applicable")
    ));
    o.push_str(&format!(
        "  {}: {} {}
",
        t(l, "パッケージ状態が未確認", "unverified package findings"),
        vs["unverified_package_findings"].as_u64().unwrap_or(0),
        t(
            l,
            "件（対象範囲外・情報不足）",
            "(outside scope / insufficient information)"
        )
    ));
    if is_snap && snap["scope"]["complete"] == json!(false) {
        o.push_str(&format!(
            "  {}
",
            t(
                l,
                "対象範囲は限定的です。無いこと（記録なし）を安全の根拠にしていません。",
                "The scope is curated and incomplete; absence of a record is never a safety claim."
            )
        ));
    }
    o
}

pub fn status_vulnerability_json(scan: &Value) -> Value {
    let vs = &scan["vulnerability_summary"];
    json!({
        "schema": 1,
        "data_source": scan["db"]["origin"],
        "snapshot": scan["snapshot"],
        "known_vulnerabilities": vs["known_vulnerabilities"],
        "unique_known_cves": vs["unique_known_cves"],
        "unit": vs["unit"],
        "judgments": vs["judgments"],
        "mitigation_scope": vs["mitigation_scope"],
        "mitigation": vs["mitigation"],
        "unverified_package_findings": vs["unverified_package_findings"],
        "findings_total": vs["findings_total"],
        "note": "counts are (CVE, package) findings; mitigation counts cover known risk findings only; details are in `nagiwrap scan`",
    })
}

fn findings_text(out: &mut String, fs: &Value, l: Lang) {
    for f in fs.as_array().into_iter().flatten() {
        let j = f["current"]["judgment"].as_str().unwrap_or("unverified");
        let raw_reason = f["current"]["reason"].as_str().unwrap_or("");
        let shown_reason =
            if raw_reason.starts_with("snapshot_") || raw_reason.starts_with("signed_db_") {
                tr_vuln_reason(raw_reason, l)
            } else {
                tr(raw_reason, l)
            };
        out.push_str(&format!(
            "  [{}] {} ({}) — {}\n",
            tr(j, l),
            f["id"].as_str().unwrap_or(""),
            f["target"].as_str().unwrap_or(""),
            shown_reason
        ));
        if let Some(i) = f.get("installed").and_then(Value::as_str) {
            out.push_str(&format!(
                "      {}: {}  {}: {}\n",
                t(l, "導入済み", "installed"),
                i,
                t(l, "修正版", "fixed in"),
                f["fixed_evr"].as_str().unwrap_or(t(
                    l,
                    "なし（修正版の公開なし）",
                    "none (no fix published)"
                ))
            ));
        }
        if f.get("sources").is_some() {
            let mut extra = Vec::new();
            if f["kev"] == json!(true) {
                extra.push(
                    t(l, "KEV 掲載（悪用が確認済み）", "in KEV (known exploited)").to_string(),
                );
            }
            if let Some(u) = f["urgency"].as_str() {
                extra.push(format!("{}: {}", t(l, "緊急度", "urgency"), u));
            }
            if let Some(a) = f["advisory"].as_str() {
                extra.push(format!("{}: {}", t(l, "勧告", "advisory"), a));
            }
            extra.push(format!(
                "{}: {}",
                t(l, "情報源", "sources"),
                val(&f["sources"], l)
            ));
            if f["conflict"] == json!(true) {
                extra.push(
                    t(
                        l,
                        "情報源の間で判定が食い違うため、最も厳しい判定を採用",
                        "sources disagree: the most severe judgment is used",
                    )
                    .to_string(),
                );
            }
            out.push_str(&format!("      {}\n", extra.join("  ")));
            if let Some(r) = f["rationale"].as_str() {
                out.push_str(&format!("      {}: {}\n", t(l, "根拠", "rationale"), r));
            }
        }
        for (key, ja, en) in [
            ("summary", "概要", "summary"),
            ("impact", "影響", "impact"),
            (
                "affected_condition",
                "影響を受ける条件",
                "affected condition",
            ),
            ("fixed_condition", "修正済みの条件", "fixed condition"),
        ] {
            if let Some(x) = f.get(key).and_then(Value::as_str) {
                out.push_str(&format!("      {}: {}\n", t(l, ja, en), parse::sanitize(x)));
            }
        }
        if f.get("mitigation").is_some() {
            let m = &f["mitigation"];
            let ms = m["state"].as_str().unwrap_or("unverified");
            out.push_str(&format!(
                "      {}: [{}] — {}\n",
                t(l, "Nagiwrap の対策", "Nagiwrap countermeasure"),
                mitigation_label(ms, l),
                tr_vuln_reason(m["reason"].as_str().unwrap_or(""), l)
            ));
            for r in m["rules"].as_array().into_iter().flatten() {
                out.push_str(&format!(
                    "        - {}: {} / {}: {} / {}: {} / {}: {} / {}: {}\n",
                    t(l, "経路", "surface"),
                    r["surface"].as_str().unwrap_or(""),
                    t(l, "結果", "result"),
                    mitigation_label(r["state"].as_str().unwrap_or("unverified"), l),
                    t(l, "内容", "description"),
                    r["description"].as_str().unwrap_or(""),
                    t(l, "残余", "residual"),
                    r["residual"].as_str().unwrap_or(""),
                    t(l, "確認範囲", "verified scope"),
                    r["verified_scope"].as_str().unwrap_or("")
                ));
            }
        }
        if let Some(m) = f.get("mitigation") {
            if let Some(u) = f.get("coverage_note").and_then(Value::as_str) {
                out.push_str(&format!(
                    "      {}: {}\n",
                    t(l, "確認範囲の注記", "coverage note"),
                    parse::sanitize(u)
                ));
            }
            let _ = m;
        }
        if let Some(refs) = f.get("references").and_then(Value::as_array) {
            out.push_str(&format!(
                "      {}: {}\n",
                t(l, "参照", "references"),
                val(&json!(refs), l)
            ));
        }
        if let Some(p) = f.get("previous") {
            out.push_str(&format!(
                "      {}: {} (serial {}, {}){}\n",
                t(l, "参考", "reference"),
                tr(p["judgment"].as_str().unwrap_or(""), l),
                val(&p["db_serial"], l),
                val(&p["db_generated_at"], l),
                t(
                    l,
                    "。現在の判定には使っていません",
                    "; not used for the current judgment"
                )
            ));
        }
    }
}

fn summary_text(out: &mut String, s: &Value, l: Lang) {
    let code = s["exit_code"].as_i64().unwrap_or(3);
    let meaning = match code as i32 {
        EXIT_OK => t(l, "問題は見つかりませんでした", "no issues found"),
        EXIT_RISK => t(l, "影響ありの項目があります", "affected items found"),
        EXIT_UNVERIFIED => t(l, "未確認の項目があります", "unverified items remain"),
        _ => t(
            l,
            "診断を完了できませんでした（安全とはみなしません）",
            "diagnosis incomplete (not considered safe)",
        ),
    };
    out.push_str(&format!(
        "  {}: {} ({})\n",
        t(l, "終了コード", "exit code"),
        code,
        meaning
    ));
    if let Some(inc) = s.get("incomplete").and_then(Value::as_array) {
        if !inc.is_empty() {
            line(
                out,
                t(l, "完了できなかった理由", "incomplete because"),
                &json!(inc),
                l,
            );
        }
    }
}

pub fn render_scan(v: &Value, l: Lang) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "Nagiwrap {} scan — {} {}\n",
        v["nagiwrap_version"].as_str().unwrap_or(""),
        t(l, "収集時刻", "collected at"),
        v["collected_at"].as_str().unwrap_or("")
    ));
    o.push_str(t(
        l,
        "読み取り専用の診断です。システムは変更していません。\n",
        "Read-only diagnostics. Nothing on the system was changed.\n",
    ));
    let warns = v["warnings"].as_array().cloned().unwrap_or_default();
    if !warns.is_empty() {
        o.push_str(&format!("\n{}\n", t(l, "[警告]", "[Warnings]")));
        for w in &warns {
            o.push_str(&format!("  ! {}\n", val(w, l)));
        }
    }
    let os = &v["os"];
    o.push_str(&format!("\n{}\n", t(l, "[OS]", "[OS]")));
    line(&mut o, t(l, "名前", "name"), &os["pretty_name"], l);
    line(
        &mut o,
        "ID / VERSION_ID",
        &json!(format!(
            "{} / {}",
            val(&os["id"], l),
            val(&os["version_id"], l)
        )),
        l,
    );
    line(
        &mut o,
        t(l, "アーキテクチャ", "architecture"),
        &os["arch"],
        l,
    );
    line(&mut o, t(l, "カーネル", "kernel"), &os["kernel"], l);
    line(&mut o, "systemd", &os["systemd_version"], l);
    line(&mut o, t(l, "対応状況", "support"), &os["support"], l);
    line(&mut o, "EOL", &os["eol"], l);
    if !os["rhel7_els"].is_null() {
        line(&mut o, "RHEL 7 ELS", &os["rhel7_els"], l);
    }

    let n = &v["nagios"];
    o.push_str(&format!("\n{}\n", "[Nagios]"));
    line(&mut o, t(l, "導入", "installed"), &n["installed"], l);
    line(
        &mut o,
        t(l, "導入形態", "install type"),
        &n["install_type"],
        l,
    );
    if n.get("rpm").is_some() {
        line(&mut o, "RPM", &n["rpm"], l);
        line(&mut o, t(l, "サービス", "service"), &n["service"], l);
        line(&mut o, "nagios.cfg", &n["config_path"], l);
        line(&mut o, "cgi.cfg", &n["cgi_config_path"], l);
        // AT-B01: shown only when the file was read
        for (k, ja, en) in [
            (
                "config_path_trusted",
                "nagios.cfg の経路を root だけが変更できる",
                "nagios.cfg path changeable only by root",
            ),
            (
                "cgi_config_path_trusted",
                "cgi.cfg の経路を root だけが変更できる",
                "cgi.cfg path changeable only by root",
            ),
        ] {
            if !n[k].is_null() {
                line(&mut o, t(l, ja, en), &n[k], l);
            }
        }
        line(&mut o, "command_file", &n["command_file"], l);
        line(
            &mut o,
            t(l, "query handler（設定）", "query handler (configured)"),
            &n["query_socket_configured"],
            l,
        );
        line(
            &mut o,
            t(l, "query handler（観測）", "query handler (observed)"),
            &n["query_socket_observed"],
            l,
        );
        line(
            &mut o,
            t(
                l,
                "apache が nagios グループに所属",
                "apache in nagios group",
            ),
            &n["apache_in_nagios_group"],
            l,
        );
        o.push_str(&format!(
            "  {}:\n",
            t(l, "重要なファイルの権限", "permissions of important files")
        ));
        for p in n["paths"].as_array().into_iter().flatten() {
            o.push_str(&format!(
                "    {} {}: {}\n",
                p["label"].as_str().unwrap_or(""),
                p["path"].as_str().unwrap_or(""),
                val(p, l)
            ));
        }
        match n["rpm_verify"].get("value").and_then(Value::as_array) {
            Some(a) => {
                // Lines rpm could not check (normal user) are not changes
                // (P1B-F05).
                for (unreadable, ja, en) in [
                    (false, "RPM 管理ファイルの変更", "changed RPM-managed files"),
                    (
                        true,
                        "RPM 管理ファイル（読めないため確認できない）",
                        "RPM-managed files not checkable (unreadable)",
                    ),
                ] {
                    let sel: Vec<&Value> = a
                        .iter()
                        .filter(|x| x["unreadable"].as_bool().unwrap_or(false) == unreadable)
                        .collect();
                    if unreadable && sel.is_empty() {
                        continue;
                    }
                    o.push_str(&format!("  {}: {}\n", t(l, ja, en), sel.len()));
                    for x in sel {
                        o.push_str(&format!(
                            "    {} {}\n",
                            x["flags"].as_str().unwrap_or(""),
                            x["path"].as_str().unwrap_or("")
                        ));
                    }
                }
            }
            None => line(
                &mut o,
                t(l, "RPM 管理ファイルの変更", "changed RPM-managed files"),
                &n["rpm_verify"],
                l,
            ),
        }
    }

    let a = &v["apache"];
    o.push_str(&format!("\n{}\n", "[Apache / PHP]"));
    line(&mut o, "httpd", &a["httpd_rpm"], l);
    line(&mut o, "php", &a["php_rpm"], l);
    line(&mut o, t(l, "PHP の方式", "PHP mode"), &a["php_mode"], l);
    line(&mut o, "httpd.service", &a["httpd_service"], l);
    line(&mut o, "php-fpm.service", &a["php_fpm_service"], l);
    line(
        &mut o,
        t(l, "待ち受けポート", "listening ports"),
        &a["listen_ports"],
        l,
    );
    line(
        &mut o,
        t(
            l,
            "Nagios の Web 設定（nagios.conf）",
            "Nagios web config (nagios.conf)",
        ),
        &a["nagios_conf_present"],
        l,
    );
    line(&mut o, "AuthUserFile", &a["auth_user_file"], l);
    line(
        &mut o,
        t(l, "専用ホスト", "dedicated host"),
        &a["dedicated_host"],
        l,
    );
    line(
        &mut o,
        t(l, "専用ホストの判定理由", "dedicated-host reasons"),
        &a["dedicated_host_reasons"],
        l,
    );
    let co = &a["coexistence"];
    line(
        &mut o,
        t(l, "共存モードの構成判定", "coexistence configuration"),
        &co["status"],
        l,
    );
    line(
        &mut o,
        t(l, "共存モードの判定理由", "coexistence reasons"),
        &co["reasons"],
        l,
    );
    line(
        &mut o,
        t(
            l,
            "共存モードの待受ポート（設定）",
            "coexistence configured ports",
        ),
        &co["listen_ports"],
        l,
    );
    line(
        &mut o,
        t(l, "共存モードの注意", "coexistence notices"),
        &co["notices"],
        l,
    );

    let au = &v["auth"];
    o.push_str(&format!("\n{}\n", t(l, "[認証]", "[Authentication]")));
    if au["checked"] == json!(true) {
        line(&mut o, "use_authentication", &au["use_authentication"], l);
        line(&mut o, "default_user_name", &au["default_user_name_set"], l);
        line(&mut o, "passwd", &au["passwd"]["path"], l);
        if !au["passwd"]["path_trusted"].is_null() {
            line(
                &mut o,
                t(
                    l,
                    "passwd の経路を root だけが変更できる",
                    "passwd path changeable only by root",
                ),
                &au["passwd"]["path_trusted"],
                l,
            );
        }
        line(
            &mut o,
            t(l, "passwd の権限", "passwd permissions"),
            &au["passwd"]["meta"],
            l,
        );
        // Counts exist only when passwd was read. Otherwise they are not
        // known, never "none" (P1B-F06: a normal user cannot read passwd).
        let unread = if au["passwd"]["entries"].is_null() {
            Some(if au["passwd"]["meta"]["reason"] == json!("not_found") {
                val(&au["passwd"]["meta"], l)
            } else {
                t(
                    l,
                    "未確認（passwd を読めない）",
                    "unverified (passwd not readable)",
                )
                .to_string()
            })
        } else {
            None
        };
        let formats = json!(serde_json::to_string(&au["passwd"]["formats"]).unwrap_or_default());
        for (ja, en, v) in [
            ("エントリ数", "entries", &au["passwd"]["entries"]),
            ("ハッシュ形式", "hash formats", &formats),
            (
                "既定パスワード",
                "default password",
                &au["passwd"]["default_password"],
            ),
            (
                "ユーザー名と同じパスワード",
                "password equals user name",
                &au["passwd"]["username_as_password"],
            ),
            ("弱い形式", "weak format", &au["passwd"]["weak_format"]),
            (
                "検証できないエントリ",
                "entries not verifiable",
                &au["passwd"]["not_verifiable"],
            ),
        ] {
            match &unread {
                Some(u) => o.push_str(&format!("  {}: {}\n", t(l, ja, en), u)),
                None => line(&mut o, t(l, ja, en), v, l),
            }
        }
        line(
            &mut o,
            t(
                l,
                "外部認証（LDAP/Kerberos）",
                "external auth (LDAP/Kerberos)",
            ),
            &au["external_auth"],
            l,
        );
        line(
            &mut o,
            t(l, "利用できる管理者アカウント", "usable admin account"),
            &au["usable_admin"],
            l,
        );
        o.push_str(t(
            l,
            "  （パスワード、ハッシュ、passwd の内容、ユーザー名は出力しません）\n",
            "  (passwords, hashes, passwd contents and user names are never printed)\n",
        ));
    } else {
        o.push_str(t(
            l,
            "  Nagios が無いため対象外\n",
            "  not applicable (no Nagios)\n",
        ));
    }

    let i = &v["isolation"];
    o.push_str(&format!(
        "\n{}\n",
        t(
            l,
            "[隔離の前提（参考）]",
            "[Isolation prerequisites (reference)]"
        )
    ));
    line(&mut o, "SELinux", &i["selinux"]["mode"], l);
    line(
        &mut o,
        t(l, "SELinux（設定ファイル）", "SELinux (config file)"),
        &i["selinux"]["config"],
        l,
    );
    line(&mut o, "semodule", &i["selinux"]["semodule_present"], l);
    line(
        &mut o,
        t(l, "auditd 導入", "auditd installed"),
        &i["auditd"]["installed"],
        l,
    );
    line(
        &mut o,
        t(l, "auditd 状態", "auditd state"),
        &i["auditd"]["state"],
        l,
    );
    line(&mut o, "seccomp", &i["seccomp"], l);
    line(&mut o, "mount namespace", &i["namespaces"]["mnt"], l);
    line(&mut o, "network namespace", &i["namespaces"]["net"], l);
    line(
        &mut o,
        "user.max_user_namespaces",
        &i["namespaces"]["max_user_namespaces"],
        l,
    );
    line(
        &mut o,
        t(
            l,
            "systemd の機能（設計上利用可能・未検証）",
            "systemd directives (by design, not verified)",
        ),
        &i["systemd_directives_by_design"],
        l,
    );
    o.push_str(t(
        l,
        "  SELinux と auditd は必須ではありません（無くてもエラーではありません）。隔離はまだ確立していません。\n",
        "  SELinux and auditd are not required (their absence is not an error). Isolation is not established.\n",
    ));

    let p = &v["apply_prerequisites"];
    o.push_str(&format!(
        "\n{}\n",
        t(
            l,
            "[apply の前提条件（参考・詳細は nagiwrap plan）]",
            "[apply prerequisites (reference; see nagiwrap plan for the details)]"
        )
    ));
    line(&mut o, t(l, "OS", "OS"), &p["os_supported"], l);
    line(
        &mut o,
        t(l, "専用ホスト", "dedicated host"),
        &p["dedicated_host"],
        l,
    );
    line(
        &mut o,
        t(l, "利用できる管理者", "usable admin"),
        &p["usable_admin"],
        l,
    );
    line(
        &mut o,
        t(l, "Nagios（RPM）", "Nagios (RPM)"),
        &p["nagios_rpm"],
        l,
    );

    vulnerability_source_text(&mut o, v, l);
    o.push_str(&format!(
        "\n{}\n",
        t(l, "[脆弱性の要約]", "[Vulnerability summary]")
    ));
    o.push_str(&render_vulnerability_summary(v, l));
    o.push_str(&format!("\n{}\n", t(l, "[判定]", "[Findings]")));
    findings_text(&mut o, &v["findings"], l);
    let unv = v["unverified"].as_array().cloned().unwrap_or_default();
    o.push_str(&format!(
        "\n{} ({})\n",
        t(l, "[確認できなかった項目]", "[Items not checked]"),
        unv.len()
    ));
    for u in &unv {
        o.push_str(&format!(
            "  - {}: {}\n",
            u["item"].as_str().unwrap_or(""),
            u["reason"].as_str().unwrap_or("")
        ));
    }
    o.push_str(&format!("\n{}\n", t(l, "[結果]", "[Result]")));
    summary_text(&mut o, &v["summary"], l);
    o
}

/// What the user should do next for a DB reason code (text output only;
/// the JSON carries the code). Never asks to edit or delete internal files.
pub(crate) fn next_action(code: &str, l: Lang) -> Option<&'static str> {
    let (ja, en) = match code {
        "no_trust_anchor" => (
            "このビルドには DB を検証する鍵がありません。正式版の Nagiwrap を使ってください。",
            "This build has no key to verify a DB. Use an official Nagiwrap build.",
        ),
        "no_db" => (
            "署名済み DB を入手し、nagiwrap db import FILE で取り込んでください。",
            "Get a signed DB and import it with nagiwrap db import FILE.",
        ),
        "db_expired" | "signing_key_expired" => (
            "新しい署名済み DB を入手し、nagiwrap db import FILE で取り込んでください。",
            "Get a newer signed DB and import it with nagiwrap db import FILE.",
        ),
        "time_anomaly" => (
            "ホストの時刻を確認して正しい時刻にしてから、もう一度実行してください（Nagiwrap は時刻を変更しません）。正しい時刻でも続く場合は、過去の取り込みのときに時刻が進んでいた可能性があります。内部ファイルは編集・削除せず、nagiwrap db status --json の結果を添えて管理者に連絡してください。",
            "Check and correct the host clock, then run again (Nagiwrap never changes the clock). If it persists with the correct time, the clock may have been ahead at an earlier import: do not edit or delete internal files; contact the administrator with the output of nagiwrap db status --json.",
        ),
        "key_revoked" | "key_rollback" | "revocation_rollback" => (
            "この DB の署名鍵は失効しているか古いものです。最新の署名済み DB を入手して取り込んでください。",
            "The DB's signing key is revoked or outdated. Get the latest signed DB and import it.",
        ),
        "serial_rollback" | "serial_reused" => (
            "使用中の DB より古いか、内容の食い違う DB です。最新の署名済み DB を入手して取り込んでください。",
            "This DB is older than the one in use or conflicts with it. Get the latest signed DB and import it.",
        ),
        "file_unreadable" => (
            "ファイルの場所、種類（通常のファイル）、大きさ、読み取り権限を確認してください。",
            "Check the file's path, type (a regular file), size and read permission.",
        ),
        "ca_unavailable" | "ca_untrusted" | "ca_invalid" => (
            "サーバー証明書を検証する CA 証明書を使えません。OS の CA 証明書（ca-certificates パッケージ）を更新するか、管理者が信頼する CA ファイルを --ca-file で指定してください（root で実行する場合、CA ファイルとその経路は root 所有で、他者が書き込めないこと）。ネットワークを使えない場合は、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。証明書の検証を無効にする方法はありません。",
            "The CA certificates to verify the server cannot be used. Update the OS CA certificates (the ca-certificates package), or have the administrator name a trusted CA file with --ca-file (when run as root, the file and its path must be root-owned and not writable by others). Without network access, get a signed bundle and import it with nagiwrap db import FILE. Certificate checks cannot be turned off.",
        ),
        "tls_failed" => (
            "サーバー証明書を検証できませんでした（CA、ホスト名、有効期限、または途中の装置による TLS の書き換え）。OS の CA 証明書を更新するか、管理者が信頼する CA ファイルを --ca-file で指定してください。使えない場合は、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。証明書の検証を無効にする方法はありません。",
            "The server certificate could not be verified (CA, host name, validity, or TLS interception on the way). Update the OS CA certificates or have the administrator name a trusted CA file with --ca-file. Otherwise get a signed bundle and import it with nagiwrap db import FILE. Certificate checks cannot be turned off.",
        ),
        "connect_failed" | "host_not_found" | "timeout" | "proxy_failed" | "proxy_invalid" => (
            "ネットワークまたはプロキシの設定（HTTPS_PROXY / HTTP_PROXY / NO_PROXY）を確認して、もう一度実行してください。ネットワークを使えない場合は、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。",
            "Check the network and the proxy settings (HTTPS_PROXY / HTTP_PROXY / NO_PROXY), then run again. Without network access, get a signed bundle and import it with nagiwrap db import FILE.",
        ),
        "http_status" | "too_many_redirects" | "not_https" | "too_large" | "download_incomplete"
        | "download_failed" | "not_utf8" | "url_invalid" => (
            "取得元の URL と配布元の状態を確認して、もう一度実行してください。使えない場合は、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。",
            "Check the source URL and the distributor, then run again. Otherwise get a signed bundle and import it with nagiwrap db import FILE.",
        ),
        "fetch_isolation_failed" => (
            "取得を、権限を下げた子プロセスで実行できませんでした（root のままでは取得しません）。もう一度実行してください。続く場合は、署名済みバンドルを入手して nagiwrap db import FILE で取り込んでください。DB は変更していません。",
            "The fetch could not run in the child process without privileges (Nagiwrap never fetches as root). Run again. If it persists, get a signed bundle and import it with nagiwrap db import FILE. The DB was not changed.",
        ),
        "write_failed" => (
            "空き容量と権限を確認し、同じコマンドをもう一度実行してください。",
            "Check free space and permissions, then run the same command again.",
        ),
        "db_files_not_trusted" => (
            "DB の場所を root 以外が変更できる状態です。DB のディレクトリと db.store を root 所有にし、他者が書き込めない権限に戻してください（中身の編集・削除は不要です）。",
            "Others than root can change the DB area. Make the DB directory and db.store root-owned and not writable by others (do not edit or delete them).",
        ),
        "store_invalid" | "store_unreadable" | "state_mismatch" | "state_invalid"
        | "state_full" => (
            "DB の内部状態が壊れているか一致しないため、安全のため使いません。内部ファイルは編集・削除しないでください。nagiwrap db status --json の結果を添えて管理者に連絡してください。",
            "The DB's internal state is damaged or inconsistent, so it is not used. Do not edit or delete internal files. Contact your administrator with the output of nagiwrap db status --json.",
        ),
        c if c.starts_with("invalid_")
            || matches!(
                c,
                "bad_signature" | "malformed_bundle" | "unknown_key" | "db_malformed"
            ) =>
        {
            (
                "ファイルが壊れているか、正規の署名済み DB ではありません。配布元から入手し直してください。",
                "The file is damaged or not a genuine signed DB. Get it again from the distributor.",
            )
        }
        _ => return None,
    };
    Some(t(l, ja, en))
}

fn db_text(o: &mut String, d: &Value, l: Lang) {
    o.push_str(&format!(
        "\n{}\n",
        t(l, "[脆弱性 DB]", "[Vulnerability DB]")
    ));
    line(o, t(l, "状態", "state"), &d["state"], l);
    line(o, t(l, "場所", "location"), &d["dir"], l);
    if !d["reason"].is_null() {
        line(o, t(l, "理由", "reason"), &d["reason"], l);
    }
    if let Some(a) = d["reason_code"].as_str().and_then(|c| next_action(c, l)) {
        line(o, t(l, "次の操作", "next step"), &json!(a), l);
    }
    if !d["generated_at"].is_null() {
        line(
            o,
            t(l, "DB の基準時刻", "DB generated at"),
            &d["generated_at"],
            l,
        );
        line(o, t(l, "DB の期限", "DB expires at"), &d["expires_at"], l);
        line(o, "serial", &d["serial"], l);
    }
}

pub fn render_assess(v: &Value, l: Lang) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "Nagiwrap {} assess — {} {}\n",
        v["nagiwrap_version"].as_str().unwrap_or(""),
        t(l, "判定時刻", "assessed at"),
        v["assessed_at"].as_str().unwrap_or("")
    ));
    for w in v["warnings"].as_array().into_iter().flatten() {
        o.push_str(&format!("  ! {}\n", val(w, l)));
    }
    vulnerability_source_text(&mut o, v, l);
    for r in v["results"].as_array().into_iter().flatten() {
        o.push_str(&format!("\n[{}]\n", r["file"].as_str().unwrap_or("")));
        if r["status"] == json!("rejected") {
            o.push_str(&format!(
                "  {}: {}\n",
                t(
                    l,
                    "拒否（不正または未対応の搬出ファイル）",
                    "rejected (invalid or unsupported export file)"
                ),
                r["reason"].as_str().unwrap_or("")
            ));
        } else {
            line(
                &mut o,
                t(l, "収集時刻", "collected at"),
                &r["collected_at"],
                l,
            );
            line(
                &mut o,
                t(l, "収集からの日数", "days since collection"),
                &r["age_days"],
                l,
            );
            o.push_str(t(
                l,
                "  この結果は収集時点の状態についての判定です。現在のサーバーの状態ではありません。\n",
                "  This result describes the state at collection time, not the current server state.\n",
            ));
            o.push_str(t(
                l,
                "  搬出ファイルの真正性（誰がいつ作ったか、改変の有無）は検証していません。この結果だけを apply などの変更の許可に使わないでください。\n",
                "  The authenticity of the export file (who made it, whether it was changed) is not verified. Do not use this result alone to allow apply or any other change.\n",
            ));
            line(
                &mut o,
                "OS",
                &json!(format!(
                    "{} {} {}",
                    val(&r["os"]["id"], l),
                    val(&r["os"]["version_id"], l),
                    val(&r["os"]["arch"], l)
                )),
                l,
            );
            line(&mut o, t(l, "パッケージ", "packages"), &r["packages"], l);
            let mut wrap = json!({
                "snapshot": v["snapshot"],
                "db": v["db"],
                "vulnerability_summary": r["vulnerability_summary"],
            });
            wrap["snapshot"] = v["snapshot"].clone();
            o.push_str(&format!(
                "  {}\n",
                render_vulnerability_summary(&wrap, l).trim_end()
            ));
            findings_text(&mut o, &r["findings"], l);
        }
        summary_text(&mut o, &r["summary"], l);
    }
    o.push_str(&format!("\n{}\n", t(l, "[結果]", "[Result]")));
    summary_text(&mut o, &v["summary"], l);
    o
}

// ------------------------------------------------------------------ db

fn anchors_json(anchors: &crate::dbsig::TrustAnchors) -> Value {
    json!({"count": anchors.ids().len(), "key_ids": anchors.ids()})
}

/// `db status`.
pub fn db_status(db: &Db, anchors: &crate::dbsig::TrustAnchors, now: i64) -> Value {
    let state_json = match &db.trust_state {
        None if db.store_failed => {
            json!({"status": "unreadable", "reason": db.reason.as_deref().map(parse::sanitize)})
        }
        None => json!({"status": "missing"}),
        Some(st) => json!({
            "status": "ok",
            "trust": db.trust.map(|t| t.code()),
            "accepted_serials": st.accepted.iter().map(|a| a.serial).collect::<Vec<_>>(),
            "max_signing_key_epoch": st.max_epoch,
            "revocation_seq": st.revocation_seq,
            "revoked_epochs": st.revoked_epochs.iter().collect::<Vec<_>>(),
            "min_valid_epoch": st.min_valid_epoch,
            "last_import_at": st.last_import_at.map(parse::fmt_utc),
        }),
    };
    let contents = db.doc.as_ref().map(|d| {
        json!({
            "sources": d.sources.iter().map(|s| json!({
                "name": s.name,
                "kind": s.kind,
                "status": s.status.code(),
                "fetched_at": s.fetched_at.map(parse::fmt_utc),
                "source_updated_at": s.source_updated_at.map(parse::fmt_utc),
            })).collect::<Vec<_>>(),
            "coverage": d.coverage.iter().map(|c| json!({
                "os": c.os, "packages": c.packages.len(), "sources": c.sources,
            })).collect::<Vec<_>>(),
            "os_support": d.os_support.iter().map(|o| json!({
                "os": o.os, "distribution": o.distribution, "status": o.status.code(),
                "eol_at": o.eol_at.map(parse::fmt_utc),
            })).collect::<Vec<_>>(),
            "records": d.records.len(),
            "vulnerabilities": d.vulns.len(),
            "note": if db.state == DbState::Valid || db.state == DbState::Partial {
                "contents_verified"
            } else {
                "reference_only_db_not_usable_now"
            },
        })
    });
    let mut warnings = Vec::new();
    if anchors.is_empty() {
        warnings.push(json!("db_trust_anchor_not_configured"));
    }
    let exit = if db.state == DbState::Valid {
        EXIT_OK
    } else {
        EXIT_UNVERIFIED
    };
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "db status",
        "checked_at": parse::fmt_utc(now),
        "trust_anchors": anchors_json(anchors),
        "warnings": warnings,
        "db": db_json(db),
        "contents": contents,
        "state": state_json,
        "summary": {"exit_code": exit},
    })
}

fn verified_json(v: &crate::dbsig::Verified) -> Value {
    json!({
        "serial": v.doc.serial,
        "generated_at": parse::fmt_utc(v.doc.generated_at),
        "expires_at": parse::fmt_utc(v.doc.expires_at),
        "signing_key_epoch": v.cert.epoch,
        "signing_key_id": v.cert.key.id_hex(),
        "signing_key_valid_until": parse::fmt_utc(v.cert.valid_until),
        "revocation_seq": v.revocations.seq,
        "records": v.doc.records.len(),
        "failed_sources": v.doc.failed_sources(),
    })
}

/// `db verify FILE`: what `db import` would decide. Writes nothing.
pub fn db_verify(
    file: &str,
    dir: &str,
    r: Result<crate::dbsig::Verified, crate::dbsig::VerifyError>,
    now: i64,
) -> Value {
    let (result, detail, exit) = match &r {
        Ok(v) => ("accepted", verified_json(v), EXIT_OK),
        Err(e) => (
            "rejected",
            json!({"reason_code": e.code, "reason": parse::sanitize(&e.detail)}),
            EXIT_UNVERIFIED,
        ),
    };
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "db verify",
        "checked_at": parse::fmt_utc(now),
        "file": parse::sanitize(file),
        "dir": parse::sanitize(dir),
        "result": result,
        "detail": detail,
        "note": "nothing_was_written",
        "summary": {"exit_code": exit},
    })
}

/// What a revocation-only bundle contains / changed (`db verify`,
/// `db import`).
fn revocations_json(
    seq: u64,
    revoked: &[u64],
    min_valid: u64,
    previous: Option<u64>,
    has_db: Option<bool>,
    current_revoked: Option<bool>,
) -> Value {
    json!({
        "kind": "revocation_list",
        "revocation_seq": seq,
        "previous_revocation_seq": previous,
        "revoked_epochs": revoked,
        "min_valid_epoch": min_valid,
        "db_present": has_db,
        "db_in_use_revoked": current_revoked,
    })
}

/// `db verify FILE` for a revocation-only bundle.
pub fn db_verify_revocations(
    file: &str,
    dir: &str,
    r: Result<crate::dbsig::RevocationsVerified, crate::dbsig::VerifyError>,
    previous: Option<u64>,
    now: i64,
) -> Value {
    let (result, detail, exit) = match &r {
        Ok(v) => (
            if v.already { "unchanged" } else { "accepted" },
            revocations_json(
                v.revocations.seq,
                &v.revoked_epochs.iter().copied().collect::<Vec<_>>(),
                v.min_valid_epoch,
                previous,
                None,
                None,
            ),
            EXIT_OK,
        ),
        Err(e) => (
            "rejected",
            json!({"reason_code": e.code, "reason": parse::sanitize(&e.detail)}),
            EXIT_UNVERIFIED,
        ),
    };
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "db verify",
        "checked_at": parse::fmt_utc(now),
        "file": parse::sanitize(file),
        "dir": parse::sanitize(dir),
        "result": result,
        "detail": detail,
        "note": "nothing_was_written",
        "summary": {"exit_code": exit},
    })
}

/// `db import FILE` for either kind of bundle.
pub fn db_import_any(
    file: &str,
    dir: &str,
    r: Result<crate::dbstore::Outcome, crate::dbstore::ImportError>,
    now: i64,
) -> Value {
    use crate::dbstore::Outcome;
    match r {
        Ok(Outcome::Db(i)) => db_import(file, dir, Ok(i), now),
        Err(e) => db_import(file, dir, Err(e), now),
        Ok(Outcome::Revocations(i)) => json!({
            "nagiwrap_version": env!("CARGO_PKG_VERSION"),
            "command": "db import",
            "imported_at": parse::fmt_utc(now),
            "file": parse::sanitize(file),
            "dir": parse::sanitize(dir),
            "result": if i.unchanged { "unchanged" } else { "imported" },
            "detail": revocations_json(i.seq, &i.revoked_epochs, i.min_valid_epoch, i.previous_seq, Some(i.has_db), Some(i.current_db_revoked)),
            "summary": {"exit_code": if i.current_db_revoked || !i.has_db { EXIT_UNVERIFIED } else { EXIT_OK }},
        }),
    }
}

/// `db import FILE`.
pub fn db_import(
    file: &str,
    dir: &str,
    r: Result<crate::dbstore::Imported, crate::dbstore::ImportError>,
    now: i64,
) -> Value {
    use crate::dbstore::ImportError;
    let (result, detail, exit) = match &r {
        Ok(i) => (
            if i.unchanged { "unchanged" } else { "imported" },
            json!({
                "serial": i.serial,
                "previous_serial": i.previous_serial,
                "expires_at": parse::fmt_utc(i.expires_at),
                "signing_key_epoch": i.signing_epoch,
                "failed_sources": i.failed_sources,
            }),
            EXIT_OK,
        ),
        Err(ImportError::Rejected(e)) => (
            "rejected",
            json!({"reason_code": e.code, "reason": parse::sanitize(&e.detail), "db_in_use_unchanged": true}),
            EXIT_UNVERIFIED,
        ),
        Err(ImportError::Io { detail, kept }) => (
            "failed",
            json!({"reason_code": "write_failed", "reason": parse::sanitize(detail), "db_in_use_unchanged": kept}),
            EXIT_EXPORT_FAILED,
        ),
    };
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": "db import",
        "imported_at": parse::fmt_utc(now),
        "file": parse::sanitize(file),
        "dir": parse::sanitize(dir),
        "result": result,
        "detail": detail,
        "summary": {"exit_code": exit},
    })
}

/// `db update`: the import result for the fetched bundle (the same as
/// `db import`), or the failure before verification (`Err((code,
/// detail))`: nothing was written). `url` and `proxy` are display forms
/// without user information or query.
pub fn db_update(
    url: &str,
    proxy: Option<&str>,
    dir: &str,
    r: Result<Result<crate::dbstore::Outcome, crate::dbstore::ImportError>, (String, String)>,
    now: i64,
) -> Value {
    let mut v = match r {
        Ok(ir) => db_import_any(url, dir, ir, now),
        Err((code, detail)) => json!({
            "nagiwrap_version": env!("CARGO_PKG_VERSION"),
            "imported_at": parse::fmt_utc(now),
            "file": parse::sanitize(url),
            "dir": parse::sanitize(dir),
            "result": "failed",
            "detail": {"reason_code": code, "reason": parse::sanitize(&detail), "db_in_use_unchanged": true},
            "summary": {"exit_code": EXIT_UNVERIFIED},
        }),
    };
    v["command"] = json!("db update");
    v["source"] = json!({"url": parse::sanitize(url), "proxy": proxy.map(parse::sanitize)});
    v
}

/// `db verify` / `db import` when FILE cannot be read.
pub fn db_file_error(sub: &str, file: &str, code: &str, now: i64) -> Value {
    json!({
        "nagiwrap_version": env!("CARGO_PKG_VERSION"),
        "command": format!("db {}", sub),
        "checked_at": parse::fmt_utc(now),
        "file": parse::sanitize(file),
        "result": "rejected",
        "detail": {"reason_code": "file_unreadable", "reason": code, "db_in_use_unchanged": true},
        "summary": {"exit_code": EXIT_UNVERIFIED},
    })
}

pub fn render_db(v: &Value, l: Lang) -> String {
    let mut o = String::new();
    o.push_str(&format!(
        "Nagiwrap {} {}\n",
        v["nagiwrap_version"].as_str().unwrap_or(""),
        v["command"].as_str().unwrap_or("")
    ));
    for w in v["warnings"].as_array().into_iter().flatten() {
        o.push_str(&format!("  ! {}\n", val(w, l)));
    }
    if v["command"] == json!("db status") {
        db_text(&mut o, &v["db"], l);
        if let Some(e) = v["db"]["signing_key_epoch"].as_u64() {
            line(
                &mut o,
                t(l, "署名鍵 epoch", "signing key epoch"),
                &json!(e),
                l,
            );
            line(
                &mut o,
                t(l, "署名鍵の期限", "signing key valid until"),
                &v["db"]["signing_key_valid_until"],
                l,
            );
        }
        let c = &v["contents"];
        if c.is_object() {
            if c["note"] == json!("reference_only_db_not_usable_now") {
                o.push_str(t(
                    l,
                    "  以下は参考情報です。この DB は現在の安全の判定に使えません。\n",
                    "  The following is reference only: this DB cannot be used for a current judgment.\n",
                ));
            }
            o.push_str(&format!("\n{}\n", t(l, "[情報源]", "[Sources]")));
            for s in c["sources"].as_array().into_iter().flatten() {
                o.push_str(&format!(
                    "  - {} ({}): {}  {}: {}\n",
                    s["name"].as_str().unwrap_or(""),
                    s["kind"].as_str().unwrap_or(""),
                    s["status"].as_str().unwrap_or(""),
                    t(l, "取得", "fetched"),
                    val(&s["fetched_at"], l)
                ));
            }
            o.push_str(&format!("\n{}\n", t(l, "[対象範囲]", "[Coverage]")));
            for cv in c["coverage"].as_array().into_iter().flatten() {
                o.push_str(&format!(
                    "  - {}: {} {}\n",
                    cv["os"].as_str().unwrap_or(""),
                    cv["packages"],
                    t(l, "パッケージ", "packages")
                ));
            }
            line(&mut o, t(l, "レコード数", "records"), &c["records"], l);
        }
        let st = &v["state"];
        o.push_str(&format!(
            "\n{}\n",
            t(l, "[ロールバック防止状態]", "[Rollback protection state]")
        ));
        line(&mut o, t(l, "状態", "state"), &st["status"], l);
        if st["status"] == json!("ok") {
            line(
                &mut o,
                t(l, "受け入れた serial", "accepted serials"),
                &st["accepted_serials"],
                l,
            );
            line(
                &mut o,
                t(l, "失効リスト seq", "revocation seq"),
                &st["revocation_seq"],
                l,
            );
            line(
                &mut o,
                t(l, "失効した epoch", "revoked epochs"),
                &st["revoked_epochs"],
                l,
            );
            line(
                &mut o,
                t(l, "最終 import", "last import"),
                &st["last_import_at"],
                l,
            );
        } else if let Some(r) = st["reason"].as_str() {
            line(&mut o, t(l, "理由", "reason"), &json!(r), l);
        }
        line(
            &mut o,
            t(l, "信頼の起点（ルート鍵）", "trust anchors (root keys)"),
            &v["trust_anchors"]["count"],
            l,
        );
    } else {
        if v["command"] == json!("db update") {
            line(&mut o, t(l, "取得元", "source"), &v["source"]["url"], l);
            line(
                &mut o,
                t(l, "プロキシ", "proxy"),
                &match v["source"]["proxy"].as_str() {
                    Some(p) => json!(p),
                    None => json!(t(l, "なし（直接接続）", "none (direct)")),
                },
                l,
            );
        } else {
            line(&mut o, t(l, "ファイル", "file"), &v["file"], l);
        }
        if !v["dir"].is_null() {
            line(&mut o, t(l, "DB の場所", "DB location"), &v["dir"], l);
        }
        let r = v["result"].as_str().unwrap_or("");
        let label = match r {
            "accepted" => t(
                l,
                "検証成功（db import で受け入れ可能）",
                "verified (db import would accept it)",
            ),
            "imported" => t(l, "取り込みました", "imported"),
            "unchanged" => t(
                l,
                "同じ DB がすでに使用中です（変更なし）",
                "the same DB is already in use (nothing changed)",
            ),
            "rejected" => t(l, "拒否しました", "rejected"),
            _ => t(l, "失敗しました", "failed"),
        };
        line(&mut o, t(l, "結果", "result"), &json!(label), l);
        let d = &v["detail"];
        if let Some(code) = d["reason_code"].as_str() {
            line(
                &mut o,
                t(l, "理由", "reason"),
                &json!(format!("{} ({})", d["reason"].as_str().unwrap_or(""), code)),
                l,
            );
            if d["db_in_use_unchanged"] == json!(true) {
                o.push_str(t(
                    l,
                    "  使用中の DB は変更していません。\n",
                    "  The DB in use was not changed.\n",
                ));
            } else if d["db_in_use_unchanged"] == json!(false) && v["command"] == json!("db update")
            {
                o.push_str(t(
                    l,
                    "  結果が確定していません（新しい DB が使われている可能性があります）。nagiwrap db status で確認し、同じ URL でもう一度 db update を実行してください。\n",
                    "  The result is not certain (the new DB may be in use). Check with nagiwrap db status and run db update again with the same URL.\n",
                ));
            } else if d["db_in_use_unchanged"] == json!(false) {
                o.push_str(t(
                    l,
                    "  結果が確定していません（新しい DB が使われている可能性があります）。nagiwrap db status で確認し、同じファイルでもう一度 db import を実行してください。\n",
                    "  The result is not certain (the new DB may be in use). Check with nagiwrap db status and run db import again with the same file.\n",
                ));
            }
            if d["db_in_use_unchanged"] != json!(false) {
                if let Some(a) = next_action(code, l) {
                    line(&mut o, t(l, "次の操作", "next step"), &json!(a), l);
                }
            }
        } else if d["kind"] == json!("revocation_list") {
            line(
                &mut o,
                t(l, "種類", "kind"),
                &json!(t(
                    l,
                    "失効リストだけ（DB を含まない）",
                    "revocation list only (no DB)"
                )),
                l,
            );
            line(
                &mut o,
                t(l, "失効リスト seq", "revocation seq"),
                &d["revocation_seq"],
                l,
            );
            if !d["previous_revocation_seq"].is_null() {
                line(
                    &mut o,
                    t(l, "以前の seq", "previous seq"),
                    &d["previous_revocation_seq"],
                    l,
                );
            }
            line(
                &mut o,
                t(l, "失効した epoch", "revoked epochs"),
                &d["revoked_epochs"],
                l,
            );
            line(
                &mut o,
                t(l, "最小の有効な epoch", "minimum valid epoch"),
                &d["min_valid_epoch"],
                l,
            );
            if d["db_in_use_revoked"] == json!(true) {
                o.push_str(t(
                    l,
                    "  使用中の DB の署名鍵は失効しました。この DB は判定に使いません（未確認）。新しい正規の DB を db import してください。\n",
                    "  The signing key of the DB in use is revoked: that DB is no longer used (unverified). Import a new legitimate DB with db import.\n",
                ));
            } else if d["db_present"] == json!(false) {
                o.push_str(t(
                    l,
                    "  DB はまだありません。失効リストは以後の db import に適用されます。脆弱性の判定には DB の db import が必要です。\n",
                    "  There is no DB yet. The revocation list applies to every later db import. A DB must be imported for vulnerability judgments.\n",
                ));
            }
        } else {
            line(&mut o, "serial", &d["serial"], l);
            if !d["previous_serial"].is_null() {
                line(
                    &mut o,
                    t(l, "以前の serial", "previous serial"),
                    &d["previous_serial"],
                    l,
                );
            }
            line(
                &mut o,
                t(l, "DB の期限", "DB expires at"),
                &d["expires_at"],
                l,
            );
            line(
                &mut o,
                t(l, "署名鍵 epoch", "signing key epoch"),
                &d["signing_key_epoch"],
                l,
            );
            if d["failed_sources"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
            {
                line(
                    &mut o,
                    t(l, "失敗した情報源", "failed sources"),
                    &d["failed_sources"],
                    l,
                );
                o.push_str(t(
                    l,
                    "  失敗した情報源の脆弱性は DB に含まれていない可能性があります（該当する判定は未確認になります）。\n",
                    "  Vulnerabilities from failed sources may be missing (affected judgments become unverified).\n",
                ));
            }
        }
        if v["note"] == json!("nothing_was_written") {
            o.push_str(t(
                l,
                "  何も書き込んでいません。\n",
                "  Nothing was written.\n",
            ));
        }
    }
    o.push_str(&format!("\n{}\n", t(l, "[結果]", "[Result]")));
    let code = v["summary"]["exit_code"].as_i64().unwrap_or(2);
    o.push_str(&format!(
        "  {}: {}\n",
        t(l, "終了コード", "exit code"),
        code
    ));
    o
}
