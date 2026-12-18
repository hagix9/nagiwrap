//! Diagnostics export (`scan --export FILE`) and its strict reader
//! (`assess FILE`).
//!
//! The export carries only the vulnerability-judgment input ([`VulnInput`]):
//! OS id/version/arch, the NEVRA and RPM vendor of a fixed package
//! allowlist and its module stream, whether a non-RPM Nagios was found,
//! the collection time and the generator version (schema 3, Phase 2-2-R1;
//! schema 2 files are still read with the module stream unknown, schema 1
//! files also with the vendor and the non-RPM Nagios unknown). No host name, address, user, path,
//! configuration text or log text is ever written. It is not `scan --json`.
//!
//! The file is untrusted input when read back: size, nesting depth, field
//! set, array length, string length and character set are all checked, and
//! anything unexpected is rejected. Nothing in the file is executed or used
//! as a path or command. There is no checksum: a checksum would not prove
//! where the file came from, and the export is not an authenticity proof.
//!
//! This module writes the export file; `dbstore` writes the local DB
//! (`db import` only). No other module writes a file.

use crate::host::{MAX_PACKAGE_INSTANCES, PACKAGES};
use crate::parse::{self, Pkg};
use crate::vuln::VulnInput;
use serde_json::{json, Value};

pub const SCHEMA: &str = "nagiwrap-diagnostics";
pub const SCHEMA_VERSION: u64 = 3;
pub const MAX_FILE: u64 = 256 * 1024;
const MAX_DEPTH: usize = 6;
const MAX_PACKAGES: usize = MAX_PACKAGE_INSTANCES;
const MAX_STR: usize = 128;

fn epoch_ok(e: &str) -> bool {
    !e.is_empty() && e.len() <= 10 && e.chars().all(|c| c.is_ascii_digit())
}

fn pkg_ok(p: &Pkg) -> bool {
    PACKAGES.contains(&p.name.as_str())
        && p.epoch.as_deref().is_none_or(epoch_ok)
        && rpm_ok(&p.version)
        && rpm_ok(&p.release)
        && rpm_ok(&p.arch)
        && p.vendor.as_deref().is_none_or(parse::vendor_ok)
        && p.module
            .as_deref()
            .is_none_or(|m| m.is_empty() || parse::module_ok(m))
}

/// The input exactly as the export schema can represent it. `scan` judges
/// this same normalized input, so `scan` and `assess` of its export see
/// identical data (P1a-B01).
///
/// Nothing is dropped silently: OS fields with characters the schema does
/// not allow become absent (and `collection.os` "unavailable"), and a
/// package list the schema cannot carry completely (more than the bound,
/// an invalid field, a name outside the queried list) makes the whole
/// package collection "unavailable" instead of being truncated.
pub fn normalize(input: &VulnInput) -> VulnInput {
    let ok_id = |v: &Option<String>| v.as_deref().filter(|s| ident_ok(s)).map(str::to_string);
    let queried_ok = input.queried.len() <= PACKAGES.len()
        && input.queried.iter().all(|q| PACKAGES.contains(&q.as_str()))
        && input
            .queried
            .iter()
            .enumerate()
            .all(|(i, q)| !input.queried[..i].contains(q));
    let pkgs_ok = input.packages_ok
        && queried_ok
        && !input.queried.is_empty()
        && input.packages.len() <= MAX_PACKAGES
        && input
            .packages
            .iter()
            .all(|p| pkg_ok(p) && input.queried.contains(&p.name));
    VulnInput {
        collected_at: input.collected_at,
        os_id: ok_id(&input.os_id),
        os_version_id: ok_id(&input.os_version_id),
        arch: ok_id(&input.arch),
        packages_ok: pkgs_ok,
        packages: if pkgs_ok {
            input.packages.clone()
        } else {
            Vec::new()
        },
        queried: if queried_ok {
            input.queried.clone()
        } else {
            Vec::new()
        },
        nagios_non_rpm: input.nagios_non_rpm,
    }
}

/// The export document for `input` (normalized first).
pub fn to_json(input: &VulnInput) -> Value {
    let n = normalize(input);
    let pkgs: Vec<Value> = n
        .packages
        .iter()
        .map(|p| {
            json!({
                "name": p.name,
                "epoch": p.epoch,
                "version": p.version,
                "release": p.release,
                "arch": p.arch,
                "vendor": p.vendor,
                "module": p.module,
            })
        })
        .collect();
    let os_ok = n.os_id.is_some() && n.os_version_id.is_some();
    json!({
        "schema": SCHEMA,
        "schema_version": SCHEMA_VERSION,
        "generator": {"name": "nagiwrap", "version": env!("CARGO_PKG_VERSION")},
        "collected_at": parse::fmt_utc(n.collected_at),
        "os": {
            "id": n.os_id,
            "version_id": n.os_version_id,
            "arch": n.arch,
        },
        "collection": {
            "os": if os_ok { "ok" } else { "unavailable" },
            "packages": if n.packages_ok { "ok" } else { "unavailable" },
            "packages_queried": n.queried,
        },
        "packages": pkgs,
        "nagios_non_rpm": n.nagios_non_rpm,
    })
}

/// Serialized export text, checked before anything is written: the text
/// must parse back (with the same strict reader `assess` uses) into
/// exactly the normalized input. Otherwise nothing is exported.
pub fn render(input: &VulnInput) -> Result<String, String> {
    let text = serde_json::to_string_pretty(&to_json(input))
        .map_err(|_| "internal error: cannot serialize".to_string())?
        + "\n";
    match parse(&text) {
        Ok(back) if back == normalize(input) => Ok(text),
        _ => Err(
            "internal error: the export would not read back identically (nothing written)".into(),
        ),
    }
}

fn ident_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}

fn rpm_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_STR
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._+~^".contains(c))
}

use crate::sjson::obj;

fn opt_ident(v: &Value, what: &str) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if ident_ok(s) => Ok(Some(s.clone())),
        _ => Err(format!("{}: invalid", what)),
    }
}

fn status(v: &Value, what: &str) -> Result<bool, String> {
    match v.as_str() {
        Some("ok") => Ok(true),
        Some("unavailable") => Ok(false),
        _ => Err(format!("{}: invalid", what)),
    }
}

/// Validate and convert an export file. Any deviation is an error; the
/// error message never quotes the file contents.
pub fn parse(text: &str) -> Result<VulnInput, String> {
    if text.len() as u64 > MAX_FILE {
        return Err("file too large".into());
    }
    let v: Value = crate::sjson::parse(text, MAX_DEPTH)?;
    // schema 1 (Phase 1a-2-1): no vendor, no nagios_non_rpm (unknown);
    // schema 2 (Phase 2-2): no module stream (unknown)
    let version = v.get("schema_version").and_then(Value::as_u64);
    let v3 = version == Some(SCHEMA_VERSION);
    let v2 = v3 || version == Some(2);
    let mut keys = vec![
        "schema",
        "schema_version",
        "generator",
        "collected_at",
        "os",
        "collection",
        "packages",
    ];
    if v2 {
        keys.push("nagios_non_rpm");
    }
    let top = obj(&v, "top", &keys)?;
    if top["schema"].as_str() != Some(SCHEMA) {
        return Err("not a nagiwrap diagnostics file".into());
    }
    if version != Some(1) && !v2 {
        return Err("unsupported schema_version".into());
    }
    let nagios_non_rpm = match top.get("nagios_non_rpm") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        Some(_) => return Err("nagios_non_rpm: invalid".into()),
    };
    let g = obj(&top["generator"], "generator", &["name", "version"])?;
    if g["name"].as_str() != Some("nagiwrap") || !g["version"].as_str().is_some_and(ident_ok) {
        return Err("generator: invalid".into());
    }
    let collected_at = top["collected_at"]
        .as_str()
        .and_then(parse::parse_utc)
        .ok_or("collected_at: invalid")?;
    let os = obj(&top["os"], "os", &["id", "version_id", "arch"])?;
    let os_id = opt_ident(&os["id"], "os.id")?;
    let os_version_id = opt_ident(&os["version_id"], "os.version_id")?;
    let arch = opt_ident(&os["arch"], "os.arch")?;
    let col = obj(
        &top["collection"],
        "collection",
        &["os", "packages", "packages_queried"],
    )?;
    let os_ok = status(&col["os"], "collection.os")?;
    let packages_ok = status(&col["packages"], "collection.packages")?;
    if os_ok != (os_id.is_some() && os_version_id.is_some()) {
        return Err("collection.os is inconsistent with os".into());
    }
    let qarr = col["packages_queried"]
        .as_array()
        .ok_or("collection.packages_queried: not an array")?;
    if qarr.len() > PACKAGES.len() {
        return Err("collection.packages_queried: too many entries".into());
    }
    let mut queried: Vec<String> = Vec::new();
    for q in qarr {
        match q.as_str() {
            Some(n) if PACKAGES.contains(&n) && !queried.iter().any(|x| x == n) => {
                queried.push(n.to_string())
            }
            _ => return Err("collection.packages_queried: invalid entry".into()),
        }
    }
    if packages_ok && queried.is_empty() {
        return Err("collection.packages_queried is empty although packages is ok".into());
    }
    let arr = top["packages"].as_array().ok_or("packages: not an array")?;
    if arr.len() > MAX_PACKAGES {
        return Err("packages: too many entries".into());
    }
    if !packages_ok && !arr.is_empty() {
        return Err("packages present although collection.packages is unavailable".into());
    }
    let mut packages = Vec::new();
    for p in arr {
        let m = obj(
            p,
            "package",
            if v3 {
                &[
                    "name", "epoch", "version", "release", "arch", "vendor", "module",
                ]
            } else if v2 {
                &["name", "epoch", "version", "release", "arch", "vendor"]
            } else {
                &["name", "epoch", "version", "release", "arch"]
            },
        )?;
        let vendor = match m.get("vendor") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if parse::vendor_ok(s) => Some(s.clone()),
            Some(_) => return Err("package.vendor: invalid".into()),
        };
        let module = match m.get("module") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.is_empty() || parse::module_ok(s) => Some(s.clone()),
            Some(_) => return Err("package.module: invalid".into()),
        };
        let name = m["name"].as_str().ok_or("package.name: invalid")?;
        if !PACKAGES.contains(&name) {
            return Err("package.name: not in the allowlist".into());
        }
        if !queried.iter().any(|q| q == name) {
            return Err("package.name: not in collection.packages_queried".into());
        }
        let epoch = match &m["epoch"] {
            Value::Null => None,
            Value::String(e)
                if !e.is_empty() && e.len() <= 10 && e.chars().all(|c| c.is_ascii_digit()) =>
            {
                Some(e.clone())
            }
            _ => return Err("package.epoch: invalid".into()),
        };
        let field = |k: &str| -> Result<String, String> {
            match m[k].as_str() {
                Some(s) if rpm_ok(s) => Ok(s.to_string()),
                _ => Err(format!("package.{}: invalid", k)),
            }
        };
        packages.push(Pkg {
            name: name.to_string(),
            epoch,
            version: field("version")?,
            release: field("release")?,
            arch: field("arch")?,
            vendor,
            module,
        });
    }
    Ok(VulnInput {
        collected_at,
        os_id,
        os_version_id,
        arch,
        packages_ok,
        packages,
        queried,
        nagios_non_rpm,
    })
}

/// Create `path` and write `bytes` (via the safe creator in `safefs`): never
/// overwrites, follows no symlink in any path component, mode 0600, and a
/// failed write never removes a file that is not ours.
pub fn write_new(path: &str, bytes: &[u8]) -> Result<(), String> {
    crate::safefs::create_new(path, bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> VulnInput {
        VulnInput {
            collected_at: parse::parse_utc("2026-12-01T00:00:00Z").unwrap(),
            os_id: Some("rocky".into()),
            os_version_id: Some("9.6".into()),
            arch: Some("x86_64".into()),
            packages_ok: true,
            packages: vec![Pkg {
                name: "nagios".into(),
                epoch: None,
                version: "4.5.9".into(),
                release: "1.el9".into(),
                arch: "x86_64".into(),
                vendor: Some("Rocky Enterprise Software Foundation".into()),
                module: Some("".into()),
            }],
            queried: PACKAGES.iter().map(|s| s.to_string()).collect(),
            nagios_non_rpm: Some(false),
        }
    }

    #[test]
    fn roundtrip() {
        let s = serde_json::to_string(&to_json(&sample())).unwrap();
        assert_eq!(parse(&s).unwrap(), sample());
    }

    #[test]
    fn rejects() {
        let good = to_json(&sample());
        let mut cases: Vec<Value> = Vec::new();
        let mut v = good.clone();
        v["schema_version"] = json!(4);
        cases.push(v);
        // a schema 2 file with the schema 3 module field
        let mut v = good.clone();
        v["schema_version"] = json!(2);
        cases.push(v);
        let mut v = good.clone();
        v["packages"][0]["module"] = json!("php");
        cases.push(v);
        let mut v = good.clone();
        v["packages"][0]["module"] = json!("php:8.2;x");
        cases.push(v);
        let mut v = good.clone();
        v["packages"][0]["vendor"] = json!("Evil\u{0007}Corp");
        cases.push(v);
        let mut v = good.clone();
        v["nagios_non_rpm"] = json!("no");
        cases.push(v);
        // a schema 1 file with schema 2 fields
        let mut v = good.clone();
        v["schema_version"] = json!(1);
        cases.push(v);
        let mut v = good.clone();
        v["hostname"] = json!("x");
        cases.push(v);
        let mut v = good.clone();
        v["packages"][0]["name"] = json!("openssh");
        cases.push(v);
        let mut v = good.clone();
        v["packages"][0]["version"] = json!("1;rm -rf /");
        cases.push(v);
        let mut v = good.clone();
        v["collected_at"] = json!("yesterday");
        cases.push(v);
        let mut v = good.clone();
        v["os"]["id"] = json!("x".repeat(100));
        cases.push(v);
        let mut v = good.clone();
        v["packages"] = Value::Array(vec![good["packages"][0].clone(); 65]);
        cases.push(v);
        let mut v = good.clone();
        v["collection"]["packages"] = json!("unavailable");
        cases.push(v);
        for c in cases {
            assert!(parse(&serde_json::to_string(&c).unwrap()).is_err(), "{}", c);
        }
        // schema 2 (no module) is still read: the module stream is unknown
        let mut v2 = good.clone();
        v2["schema_version"] = json!(2);
        v2["packages"][0].as_object_mut().unwrap().remove("module");
        let p = parse(&serde_json::to_string(&v2).unwrap()).unwrap();
        assert_eq!(p.packages[0].module, None);
        // schema 1 (no vendor, no nagios_non_rpm) is still read: both unknown
        let mut v1 = good.clone();
        v1["schema_version"] = json!(1);
        v1.as_object_mut().unwrap().remove("nagios_non_rpm");
        v1["packages"][0].as_object_mut().unwrap().remove("vendor");
        v1["packages"][0].as_object_mut().unwrap().remove("module");
        let p = parse(&serde_json::to_string(&v1).unwrap()).unwrap();
        assert_eq!(
            (p.packages[0].vendor.clone(), p.nagios_non_rpm),
            (None, None)
        );
        assert!(parse(&"[".repeat(100)).is_err());
        assert!(parse(&" ".repeat(MAX_FILE as usize + 1)).is_err());
        assert!(parse("not json").is_err());
    }
}
