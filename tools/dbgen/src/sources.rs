//! Parsers of the source documents. Every input is untrusted: sizes and
//! nesting are bounded before parsing (`nagiwrap::sjson`: duplicate keys
//! refused), nothing is executed or rendered, and only the fields listed
//! here are read. A malformed document is an error for that file (the
//! source becomes `partial`), never a statement.

use crate::model::{advisory_ok, clip, cve_ok, split_nevra, Status, Stmt};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Largest VEX file that is scanned at all (bigger: a failure).
pub const MAX_VEX_SCAN: usize = 256 * 1024 * 1024;
/// Largest VEX file that is parsed. Equal to [`MAX_VEX_SCAN`] (Phase 3-1,
/// audit P2-3-A01): every document the pre-filter cannot rule out is
/// decided by [`parse_vex`], never dropped or failed because of its size
/// alone. Until Phase 2-3 this was 64 MiB, and a bigger document was a
/// failure when the pre-filter kept it; the real archive of 2026-11-29 has
/// 4 documents of 72–159 MiB that the corrected pre-filter keeps (they
/// define Red Hat Enterprise Linux streams) and that `parse_vex` reads
/// within the tree-size and depth limits.
pub const MAX_VEX_FILE: usize = MAX_VEX_SCAN;
pub const MAX_PAGE: usize = 16 * 1024 * 1024;
pub const MAX_KEV: usize = 16 * 1024 * 1024;
const MAX_DEPTH: usize = 40;
const MAX_TREE_NODES: usize = 200_000;

/// Packages of the operating system vendors (Red Hat, Rocky): the product's
/// package list without the EPEL packages.
pub fn os_packages() -> BTreeSet<&'static str> {
    nagiwrap::host::PACKAGES
        .iter()
        .copied()
        .filter(|p| !p.starts_with("nagios"))
        .collect()
}

/// EPEL source package -> binary packages of the product list built from it
/// (they share the source's EVR).
pub fn epel_binaries(src: &str) -> &'static [&'static str] {
    match src {
        "nagios" => &["nagios", "nagios-common", "nagios-selinux"],
        _ => &[],
    }
}

fn parse(text: &str) -> Result<Value, String> {
    nagiwrap::sjson::parse(text, MAX_DEPTH)
}

/// The OS tags of the supported major releases.
const ALL_TAGS: &[&str] = &["el7", "el8", "el9", "el10"];

fn arch_ok(a: &str) -> bool {
    a == "x86_64" || a == "noarch"
}

// ---------------------------------------------------------------- Red Hat

/// One Red Hat CSAF VEX document reduced to what the DB needs.
#[derive(Debug, Default)]
pub struct VexInfo {
    pub cve: String,
    pub severity: Option<String>,
    pub title: Option<String>,
    /// includes the "unknown" statements made for gaps
    pub stmts: Vec<Stmt>,
    /// gap reason -> number of product ids
    pub gaps: BTreeMap<&'static str, u64>,
}

/// CPE of a Red Hat product stream -> OS tag, for the streams whose
/// statements apply to every host of that major release:
/// `enterprise_linux:<major>` (the main stream) and `rhel_els:7` (RHEL 7
/// extended life). EUS / AUS / E4S / TUS streams need a contract that the
/// product never presumes, so they are not used. Only the general product
/// lines are kept (no variant, `baseos`, `appstream`, `crb`, and the EL7
/// `server` / `workstation` / `client` / `computenode` variants): a
/// statement about another product line (SAP, real time, NFV, minor-release
/// streams such as `enterprise_linux:10.1`) is not applied to every host of
/// the major release (Phase 2-2-R1).
pub fn rh_stream_os(cpe: &str) -> Option<String> {
    let rest = cpe
        .strip_prefix("cpe:/o:redhat:")
        .or_else(|| cpe.strip_prefix("cpe:/a:redhat:"))?;
    let mut it = rest.split(':');
    let product = it.next()?;
    let version = it.next()?;
    let update = it.next().unwrap_or("");
    let variant = it.next().unwrap_or("");
    if !update.is_empty() || it.next().is_some() {
        return None;
    }
    if !matches!(
        variant,
        "" | "baseos" | "appstream" | "crb" | "server" | "workstation" | "client" | "computenode"
    ) {
        return None;
    }
    let major = match product {
        "enterprise_linux" => version,
        "rhel_els" if version == "7" => version,
        _ => return None,
    };
    if !major.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    match major {
        "7" | "8" | "9" | "10" => Some(format!("el{}", major)),
        _ => None,
    }
}

/// What a product of the VEX product tree is for this DB (Phase 2-3,
/// audit A02).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// a main stream of a supported major release (its OS tag)
    In(String),
    /// clearly another product, product line, release or vendor
    Out,
    /// the scope cannot be told (no CPE, a CPE that cannot be read, a
    /// release that is not stated or not understood)
    Unknown,
}

fn cpe_part_ok(x: &str) -> bool {
    x.len() <= 128
        && x.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._~%-+".contains(c))
}

/// The scope of a product CPE. Only a well-formed CPE 2.2 URI is read;
/// a Red Hat Enterprise Linux CPE without a plain release (no version,
/// `*`, other forms) is `Unknown`, a minor-release or update stream, an
/// unsupported major release, another product line or another product is
/// `Out`.
pub fn cpe_scope(cpe: &str) -> Scope {
    if let Some(os) = rh_stream_os(cpe) {
        return Scope::In(os);
    }
    let Some(rest) = cpe.strip_prefix("cpe:/") else {
        return Scope::Unknown;
    };
    let f: Vec<&str> = rest.split(':').collect();
    if f.len() < 3
        || f.len() > 7
        || !matches!(f[0], "a" | "o" | "h")
        || f[1].is_empty()
        || f[2].is_empty()
        || !f.iter().all(|x| cpe_part_ok(x))
    {
        return Scope::Unknown;
    }
    if f[1] == "redhat" && matches!(f[2], "enterprise_linux" | "rhel_els") {
        let v = f.get(3).copied().unwrap_or("");
        let num = |x: &str| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit());
        let plain = num(v);
        let minor = v.split_once('.').is_some_and(|(a, b)| num(a) && num(b));
        if !plain && !minor {
            return Scope::Unknown;
        }
    }
    Scope::Out
}

fn collect_streams(
    v: &Value,
    out: &mut BTreeMap<String, Scope>,
    nodes: &mut usize,
) -> Result<(), String> {
    *nodes += 1;
    if *nodes > MAX_TREE_NODES {
        return Err("product tree too large".into());
    }
    if let Some(p) = v.get("product") {
        if let Some(id) = p.get("product_id").and_then(Value::as_str) {
            if !id.contains(':') {
                let scope = match p
                    .get("product_identification_helper")
                    .and_then(|h| h.get("cpe"))
                {
                    Some(c) => c.as_str().map(cpe_scope).unwrap_or(Scope::Unknown),
                    None => Scope::Unknown,
                };
                // an id defined twice keeps the least certain scope
                let e = out.entry(id.to_string()).or_insert(scope.clone());
                if *e != scope {
                    *e = Scope::Unknown;
                }
            }
        }
    }
    if let Some(b) = v.get("branches").and_then(Value::as_array) {
        for x in b {
            collect_streams(x, out, nodes)?;
        }
    }
    Ok(())
}

/// The product package a component of a product id names: the package
/// itself (`httpd`) or a package followed by `-<digit>` (a NEVRA such as
/// `httpd-0:2.4.62-1.el9.x86_64`); the longest package name wins
/// (`httpd-tools-...` is `httpd-tools`, not `httpd`).
pub fn target_of<'a>(comp: &str, pkgs: &BTreeSet<&'a str>) -> Option<&'a str> {
    pkgs.iter()
        .copied()
        .filter(|p| {
            comp == *p
                || comp
                    .strip_prefix(p)
                    .and_then(|r| r.strip_prefix('-'))
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        })
        .max_by_key(|p| p.len())
}

/// Why a statement about a product package could not be used (Phase 2-3,
/// audit A02). Such a statement is never skipped: it becomes an
/// "unknown" record, so the package is unverified for that CVE instead of
/// looking unaffected.
pub const GAP_PRODUCT_UNKNOWN: &str = "product_scope_unknown";
pub const GAP_MODULE_INVALID: &str = "module_invalid";
pub const GAP_NEVRA_INVALID: &str = "nevra_invalid";
pub const GAP_STATUS_UNSUPPORTED: &str = "status_unsupported";
pub const GAP_OTHER_ARCH_ONLY: &str = "fixed_for_other_arch_only";
pub const GAP_PRODUCT_WIDE: &str = "product_wide_statement";

/// product_status keys of CSAF 2.0; the last four are not used for
/// judgments (a product package listed there is a gap).
const STATES: &[(&str, Option<Status>)] = &[
    ("fixed", Some(Status::Fixed)),
    ("known_affected", Some(Status::Affected)),
    ("known_not_affected", Some(Status::NotAffected)),
    ("under_investigation", Some(Status::Unknown)),
    ("first_affected", None),
    ("last_affected", None),
    ("first_fixed", None),
    ("recommended", None),
];

fn severity_word(s: &str) -> Option<String> {
    let w = s.to_ascii_lowercase();
    ["critical", "important", "moderate", "low"]
        .contains(&w.as_str())
        .then_some(w)
}

/// Parse one VEX document. Only statements about the product's OS
/// packages, for the x86_64 / noarch builds of the main streams, are kept.
pub fn parse_vex(text: &str) -> Result<VexInfo, String> {
    if text.len() > MAX_VEX_FILE {
        return Err("VEX document too large".into());
    }
    let v = parse(text)?;
    let doc = v.get("document").ok_or("VEX: no document")?;
    let severity = doc
        .get("aggregate_severity")
        .and_then(|s| s.get("text"))
        .and_then(Value::as_str)
        .and_then(severity_word);
    let title = doc
        .get("title")
        .and_then(Value::as_str)
        .map(clip)
        .filter(|t| !t.is_empty());
    let mut streams = BTreeMap::new();
    let mut nodes = 0usize;
    collect_streams(
        v.get("product_tree").ok_or("VEX: no product tree")?,
        &mut streams,
        &mut nodes,
    )?;
    let vulns = v
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or("VEX: no vulnerabilities")?;
    if vulns.len() != 1 {
        return Err("VEX: expected exactly one vulnerability".into());
    }
    let vu = &vulns[0];
    let cve = vu.get("cve").and_then(Value::as_str).ok_or("VEX: no cve")?;
    if !cve_ok(cve) {
        return Err("VEX: invalid cve".into());
    }
    let pkgs = os_packages();
    // product id -> advisory / remediation notes
    let mut advisory: BTreeMap<&str, String> = BTreeMap::new();
    let mut notes: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for r in vu
        .get("remediations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let cat = r.get("category").and_then(Value::as_str).unwrap_or("");
        let ids = r.get("product_ids").and_then(Value::as_array);
        let adv = r
            .get("url")
            .and_then(Value::as_str)
            .and_then(|u| u.strip_prefix("https://access.redhat.com/errata/"))
            .filter(|a| advisory_ok(a));
        let note = match cat {
            "no_fix_planned" => Some(format!(
                "no fix planned by the vendor ({})",
                r.get("details").and_then(Value::as_str).unwrap_or("")
            )),
            "none_available" => Some(format!(
                "fix not yet available ({})",
                r.get("details").and_then(Value::as_str).unwrap_or("")
            )),
            _ => None,
        };
        for id in ids.into_iter().flatten().filter_map(Value::as_str) {
            if cat == "vendor_fix" {
                if let Some(a) = adv {
                    advisory.insert(id, a.to_string());
                }
            }
            if let Some(n) = &note {
                notes.entry(id).or_default().push(clip(n));
            }
        }
    }
    let mut justification: BTreeMap<&str, String> = BTreeMap::new();
    for f in vu
        .get("flags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(l) = f.get("label").and_then(Value::as_str) {
            for id in f
                .get("product_ids")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                justification.insert(id, clip(l));
            }
        }
    }
    let ps = vu
        .get("product_status")
        .and_then(Value::as_object)
        .ok_or("VEX: no product_status")?;
    let mut stmts = Vec::new();
    let mut gaps: BTreeMap<&'static str, u64> = BTreeMap::new();
    // (os, package, stream) with a fix for another arch only / with a
    // usable fix
    let mut other_arch: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut kept_fix: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut gap = |stmts: &mut Vec<Stmt>,
                   os: &str,
                   package: &str,
                   stream: Option<String>,
                   why: &'static str| {
        *gaps.entry(why).or_default() += 1;
        stmts.push(Stmt {
            cve: cve.to_string(),
            os: os.to_string(),
            distribution: Some("rhel"),
            package: package.to_string(),
            stream,
            status: Status::Unknown,
            fixed: None,
            advisory: None,
            source: "rhel-vex",
            repository: None,
            rationale: Some(format!(
                "the vendor statement could not be interpreted ({})",
                why
            )),
        });
    };
    for (state, list) in ps {
        let Some(&(_, status)) = STATES.iter().find(|(k, _)| k == state) else {
            return Err(format!("VEX: unknown product_status {}", clip(state)));
        };
        let list = list
            .as_array()
            .ok_or("VEX: product_status entry is not a list")?;
        for id in list {
            let id = id.as_str().ok_or("VEX: product id is not a string")?;
            let Some((stream_id, comp)) = id.split_once(':') else {
                // a bare id: a whole product, or a component alone
                match streams.get(id) {
                    Some(Scope::In(os)) if status != Some(Status::NotAffected) => {
                        for p in &pkgs {
                            gap(&mut stmts, os, p, None, GAP_PRODUCT_WIDE);
                        }
                    }
                    Some(Scope::In(_)) | Some(Scope::Out) => {}
                    Some(Scope::Unknown) | None => {
                        if let Some(p) = target_of(id, &pkgs) {
                            for os in ALL_TAGS {
                                gap(&mut stmts, os, p, None, GAP_PRODUCT_UNKNOWN);
                            }
                        }
                    }
                }
                continue;
            };
            // `::` with an empty or unreadable module is not "not modular"
            let (comp, module, module_valid) = match comp.split_once("::") {
                Some((c, m)) => (c, m, nagiwrap::parse::module_ok(m)),
                None => (comp, "", true),
            };
            let Some(target) = target_of(comp, &pkgs) else {
                continue; // not a product package
            };
            let stream = module_valid.then(|| module.to_string());
            let os = match streams.get(stream_id) {
                Some(Scope::In(os)) => os.clone(),
                Some(Scope::Out) => continue,
                Some(Scope::Unknown) | None => {
                    for os in ALL_TAGS {
                        gap(&mut stmts, os, target, stream.clone(), GAP_PRODUCT_UNKNOWN);
                    }
                    continue;
                }
            };
            // a module stream that cannot be represented exactly is never
            // widened to "any build": the statement becomes a gap for
            // every build of the package
            if !module_valid {
                gap(&mut stmts, &os, target, None, GAP_MODULE_INVALID);
                continue;
            }
            let Some(status) = status else {
                gap(&mut stmts, &os, target, stream, GAP_STATUS_UNSUPPORTED);
                continue;
            };
            let key = (os.clone(), target.to_string(), module.to_string());
            let (name, fixed) = if status == Status::Fixed {
                let Some((name, evr, arch)) = split_nevra(comp).filter(|(n, _, _)| n == target)
                else {
                    gap(&mut stmts, &os, target, stream, GAP_NEVRA_INVALID);
                    continue;
                };
                // fixes of other architectures (i686, aarch64, src ...)
                // do not apply to the x86_64 / noarch builds
                if !arch_ok(&arch) {
                    other_arch.insert(key);
                    continue;
                }
                kept_fix.insert(key);
                (name, Some(evr))
            } else {
                if comp != target {
                    // a version where only a package name belongs
                    gap(&mut stmts, &os, target, stream, GAP_NEVRA_INVALID);
                    continue;
                }
                (comp.to_string(), None)
            };
            let rationale = match status {
                Status::Affected => notes.get(id).map(|n| n.join("; ")),
                Status::NotAffected => justification.get(id).cloned(),
                Status::Unknown => Some("under investigation by the vendor".to_string()),
                Status::Fixed => None,
            };
            stmts.push(Stmt {
                cve: cve.to_string(),
                os,
                distribution: Some("rhel"),
                package: name,
                stream,
                status,
                fixed,
                advisory: advisory.get(id).cloned(),
                source: "rhel-vex",
                repository: None,
                rationale,
            });
        }
    }
    // a package whose only fixes are for other architectures: not known
    // for x86_64 / noarch (never "no statement")
    for (os, package, module) in other_arch.difference(&kept_fix) {
        gap(
            &mut stmts,
            os,
            package,
            Some(module.clone()),
            GAP_OTHER_ARCH_ONLY,
        );
    }
    Ok(VexInfo {
        cve: cve.to_string(),
        severity,
        title,
        stmts,
        gaps,
    })
}

/// Pre-filter on the raw bytes of a VEX file: can it contain a product
/// id that [`parse_vex`] would keep? Such an id is a JSON string
/// `"<stream>:<package>..."`: the stream has no `:`, `"`, `\\` or
/// whitespace, and the package name (one of the product's OS packages) is
/// followed by `-<digit>` (a NEVRA), `"` or `::` (a module). A document
/// with a `\\u` escape is always a candidate (the bytes may not show the
/// name). A document that may define a main stream of Red Hat Enterprise
/// Linux (a CPE that [`rh_stream_os`] could read) is always a candidate:
/// a bare product id of that stream is a product-wide statement, which
/// [`parse_vex`] turns into gaps for every product package although no
/// package name appears in the bytes (Phase 3-1, audit P2-3-A01). One
/// pass; `parse_vex` decides exactly. The filter only ever drops a
/// document when it can tell that `parse_vex` would keep nothing from it:
/// anything it cannot tell is a candidate.
pub fn vex_may_mention(bytes: &[u8]) -> bool {
    if bytes.windows(2).any(|w| w == b"\\u") {
        return true;
    }
    // every CPE that `rh_stream_os` reads contains one of these literally
    // (a JSON escape other than `\\u` cannot occur inside them)
    for m in [&b"redhat:enterprise_linux:"[..], &b"redhat:rhel_els:"[..]] {
        if bytes.windows(m.len()).any(|w| w == m) {
            return true;
        }
    }
    let pkgs: Vec<&[u8]> = os_packages().into_iter().map(str::as_bytes).collect();
    // a bare product id that is a package name (Phase 2-3, A02: a gap)
    for p in &pkgs {
        let mut q = Vec::with_capacity(p.len() + 2);
        q.push(b'"');
        q.extend_from_slice(p);
        q.push(b'"');
        if bytes.windows(q.len()).any(|w| w == q.as_slice()) {
            return true;
        }
    }
    let mut i = 0;
    while let Some(off) = bytes[i..].iter().position(|&b| b == b':') {
        let colon = i + off;
        let at = colon + 1;
        i = at;
        // the component must start like one of the product packages
        if !pkgs.iter().any(|p| p.first() == bytes.get(at)) {
            continue;
        }
        // the stream: back to the opening quote, at least one character
        let mut k = colon;
        let mut stream_ok = false;
        while k > 0 {
            k -= 1;
            match bytes[k] {
                b'"' => {
                    stream_ok = k + 1 < colon;
                    break;
                }
                // an earlier ':' in the same string: the id's first ':'
                // is there, and this text is not its component
                b':' => break,
                // escapes, whitespace and long ids are kept as candidates
                // (Phase 2-3, A02): `parse_vex` decides, and an id it
                // cannot place becomes a gap, never a skip
                b'\\' => {
                    stream_ok = true;
                    break;
                }
                _ => {}
            }
            if colon - k > 4096 {
                stream_ok = true;
                break;
            }
        }
        if !stream_ok {
            continue;
        }
        for p in &pkgs {
            if !bytes[at..].starts_with(p) {
                continue;
            }
            let rest = &bytes[at + p.len()..];
            let hit = match rest {
                [b'-', d, ..] if d.is_ascii_digit() => true,
                [b'"', ..] => true,
                [b':', b':', ..] => true,
                _ => false,
            };
            if hit {
                return true;
            }
        }
    }
    false
}

// ------------------------------------------------------------------ Rocky

/// One page of the Rocky Linux errata API (Apollo v3).
pub struct RockyPage {
    pub total: u64,
    pub stmts: Vec<Stmt>,
    pub severities: BTreeMap<String, String>,
    pub advisories: usize,
}

pub fn parse_rocky(text: &str) -> Result<RockyPage, String> {
    if text.len() > MAX_PAGE {
        return Err("Rocky page too large".into());
    }
    let v = parse(text)?;
    let list = v
        .get("advisories")
        .and_then(Value::as_array)
        .ok_or("Rocky: no advisories")?;
    let total = v
        .get("total")
        .and_then(Value::as_u64)
        .ok_or("Rocky: no total")?;
    let pkgs = os_packages();
    let mut stmts = Vec::new();
    let mut severities = BTreeMap::new();
    for a in list {
        if a.get("kind").and_then(Value::as_str) != Some("Security") {
            continue;
        }
        let Some(name) = a
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| advisory_ok(n))
        else {
            continue;
        };
        let cves: Vec<&str> = a
            .get("cves")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|c| c.get("cve").and_then(Value::as_str))
            .filter(|c| cve_ok(c))
            .collect();
        let sev = a
            .get("severity")
            .and_then(Value::as_str)
            .and_then(severity_word);
        for p in a
            .get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(file) = p.get("nevra").and_then(Value::as_str) else {
                continue;
            };
            let Some((pname, evr, arch)) = split_nevra(file.strip_suffix(".rpm").unwrap_or(file))
            else {
                continue;
            };
            if !arch_ok(&arch) || !pkgs.contains(pname.as_str()) {
                continue;
            }
            // "Rocky Linux 9 x86_64" -> el9
            let Some(os) = p
                .get("product_name")
                .and_then(Value::as_str)
                .and_then(|n| n.strip_prefix("Rocky Linux "))
                .and_then(|n| n.split(' ').next())
                .filter(|m| matches!(*m, "8" | "9" | "10"))
                .map(|m| format!("el{}", m))
            else {
                continue;
            };
            let stream = match (
                p.get("module_name").and_then(Value::as_str),
                p.get("module_stream").and_then(Value::as_str),
            ) {
                (Some(n), Some(s)) if !n.is_empty() => format!("{}:{}", n, s),
                (Some(n), _) if !n.is_empty() => continue,
                _ => String::new(),
            };
            if !stream.is_empty() && !nagiwrap::parse::module_ok(&stream) {
                continue;
            }
            for c in &cves {
                if let Some(s) = &sev {
                    severities.insert(c.to_string(), s.clone());
                }
                stmts.push(Stmt {
                    cve: c.to_string(),
                    os: os.clone(),
                    distribution: Some("rocky"),
                    package: pname.clone(),
                    stream: Some(stream.clone()),
                    status: Status::Fixed,
                    fixed: Some(evr.clone()),
                    advisory: Some(name.to_string()),
                    source: "rocky-apollo",
                    repository: None,
                    rationale: None,
                });
            }
        }
    }
    Ok(RockyPage {
        total,
        stmts,
        severities,
        advisories: list.len(),
    })
}

// ------------------------------------------------------------------- EPEL

pub struct BodhiPage {
    pub pages: u64,
    pub stmts: Vec<Stmt>,
}

/// CVE ids in a text (bug titles), at most 64.
fn cves_in(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 4 <= b.len() && out.len() < 64 {
        if &b[i..i + 4] == b"CVE-" {
            let mut j = i + 4;
            while j < b.len() && (b[j].is_ascii_digit() || b[j] == b'-') && j - i < 32 {
                j += 1;
            }
            let c = &text[i..j];
            if cve_ok(c) && !out.iter().any(|x| x == c) {
                out.push(c.to_string());
            }
            i = j;
        } else {
            i += 1;
        }
    }
    out
}

/// One page of Bodhi updates. Only pushed `stable` security updates of an
/// EPEL release count as fixes.
pub fn parse_bodhi(text: &str) -> Result<BodhiPage, String> {
    if text.len() > MAX_PAGE {
        return Err("Bodhi page too large".into());
    }
    let v = parse(text)?;
    let list = v
        .get("updates")
        .and_then(Value::as_array)
        .ok_or("Bodhi: no updates")?;
    let pages = v
        .get("pages")
        .and_then(Value::as_u64)
        .ok_or("Bodhi: no pages")?;
    let mut stmts = Vec::new();
    for u in list {
        if u.get("type").and_then(Value::as_str) != Some("security")
            || u.get("status").and_then(Value::as_str) != Some("stable")
            || u.get("pushed").and_then(Value::as_bool) != Some(true)
        {
            continue;
        }
        let Some(rel) = u
            .get("release")
            .and_then(|r| r.get("name"))
            .and_then(Value::as_str)
            .and_then(|n| n.strip_prefix("EPEL-"))
        else {
            continue;
        };
        let major = rel.split('.').next().unwrap_or("");
        if !matches!(major, "7" | "8" | "9" | "10") {
            continue;
        }
        let os = format!("el{}", major);
        let alias = u
            .get("alias")
            .and_then(Value::as_str)
            .filter(|a| advisory_ok(a))
            .map(String::from);
        let mut cves = Vec::new();
        for b in u
            .get("bugs")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if b.get("security").and_then(Value::as_bool) == Some(true) {
                for c in cves_in(b.get("title").and_then(Value::as_str).unwrap_or("")) {
                    if !cves.contains(&c) {
                        cves.push(c);
                    }
                }
            }
        }
        for build in u
            .get("builds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(nvr) = build.get("nvr").and_then(Value::as_str) else {
                continue;
            };
            let epoch = build.get("epoch").and_then(Value::as_u64).unwrap_or(0);
            // "nagios-4.4.6-4.el8" -> name, version, release
            let Some((rest, release)) = nvr.rsplit_once('-') else {
                continue;
            };
            let Some((src, version)) = rest.rsplit_once('-') else {
                continue;
            };
            let evr = format!("{}:{}-{}", epoch, version, release);
            if nagiwrap::vuln::Evr::parse(&evr).is_none() {
                continue;
            }
            for bin in epel_binaries(src) {
                for c in &cves {
                    stmts.push(Stmt {
                        cve: c.clone(),
                        os: os.clone(),
                        distribution: None,
                        package: bin.to_string(),
                        stream: Some(String::new()),
                        status: Status::Fixed,
                        fixed: Some(evr.clone()),
                        advisory: alias.clone(),
                        source: "epel-bodhi",
                        repository: Some("epel"),
                        rationale: None,
                    });
                }
            }
        }
    }
    Ok(BodhiPage { pages, stmts })
}

// -------------------------------------------------------------------- KEV

/// CVE ids in the CISA KEV catalog.
pub fn parse_kev(text: &str) -> Result<BTreeSet<String>, String> {
    if text.len() > MAX_KEV {
        return Err("KEV too large".into());
    }
    let v = parse(text)?;
    let list = v
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or("KEV: no vulnerabilities")?;
    let mut out = BTreeSet::new();
    for x in list {
        if let Some(c) = x.get("cveID").and_then(Value::as_str).filter(|c| cve_ok(c)) {
            out.insert(c.to_string());
        }
    }
    if out.is_empty() {
        return Err("KEV: empty catalog".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_cpes() {
        assert_eq!(
            rh_stream_os("cpe:/a:redhat:enterprise_linux:9::appstream").as_deref(),
            Some("el9")
        );
        assert_eq!(
            rh_stream_os("cpe:/o:redhat:enterprise_linux:10").as_deref(),
            Some("el10")
        );
        assert_eq!(
            rh_stream_os("cpe:/o:redhat:rhel_els:7").as_deref(),
            Some("el7")
        );
        assert_eq!(rh_stream_os("cpe:/a:redhat:rhel_eus:9.4::appstream"), None);
        assert_eq!(
            rh_stream_os("cpe:/o:redhat:enterprise_linux:7::server").as_deref(),
            Some("el7")
        );
        // other product lines and minor-release streams are not used
        assert_eq!(rh_stream_os("cpe:/a:redhat:enterprise_linux:8::sap"), None);
        assert_eq!(
            rh_stream_os("cpe:/a:redhat:enterprise_linux:9::realtime"),
            None
        );
        assert_eq!(rh_stream_os("cpe:/o:redhat:enterprise_linux:10.1"), None);
        assert_eq!(
            rh_stream_os("cpe:/o:redhat:enterprise_linux:9:x:appstream"),
            None
        );
        assert_eq!(rh_stream_os("cpe:/o:redhat:rhel_els:6"), None);
        assert_eq!(
            rh_stream_os("cpe:/a:redhat:jboss_core_services:1::el8"),
            None
        );
    }

    #[test]
    fn prefilter() {
        assert!(vex_may_mention(
            br#""AppStream-9.4.0.Z.MAIN:httpd-0:2.4.57-11.el9_4.1.x86_64""#
        ));
        assert!(vex_may_mention(br#""red_hat_enterprise_linux_9:httpd""#));
        assert!(vex_may_mention(
            br#""red_hat_enterprise_linux_8:php-fpm::php:8.2""#
        ));
        assert!(vex_may_mention(
            br#""red_hat_enterprise_linux_8:php::php:7.4""#
        ));
        assert!(!vex_may_mention(
            br#""red_hat_enterprise_linux_9:httpdx", "x:phpz""#
        ));
        assert!(!vex_may_mention(b"::::"));
        // prose and other components never match
        assert!(!vex_may_mention(
            br#""text": "affects httpd: and php-fpm in prose""#
        ));
        assert!(!vex_may_mention(br#""9Base-RHOSE-4.14:apr-docs-1.0""#));
        assert!(!vex_may_mention(br#""golang:x/net/http2""#));
        assert!(!vex_may_mention(br#"":httpd""#), "empty stream");
        // an escape may hide a name: always a candidate
        assert!(vex_may_mention(br#""x:\u0068ttpd""#));
    }

    #[test]
    fn cve_scan() {
        assert_eq!(
            cves_in("CVE-2020-13977 nagios: x, CVE-2020-13977 and CVE-2021-1"),
            vec!["CVE-2020-13977".to_string()]
        );
    }
}
