//! The raw data directory: the source files exactly as fetched, and a
//! manifest that records, per source, its status, when it was fetched and
//! the SHA-256 of every file. `build` reads only files listed in the
//! manifest and refuses a file whose digest changed (a raw directory is
//! the reproducible input of one DB).
//!
//! A source that could not be fetched completely is `failed` or
//! `partial`; data of an earlier run is never relabelled as new (a
//! source whose files are older than this run is `stale`).

use crate::fetch::{display_url, Fetcher};
use crate::sources;
use serde_json::{json, Value};
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "manifest.json";
const MAX_MANIFEST: usize = 64 * 1024 * 1024;
pub const MAX_FILES: usize = 50_000;
pub const VEX_BASE: &str = "https://security.access.redhat.com/data/csaf/v2/vex/";
pub const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const BODHI_BASE: &str = "https://bodhi.fedoraproject.org/updates/";
pub const APOLLO_BASE: &str = "https://apollo.build.resf.org/api/v3/advisories/";
/// Rocky keyword queries (the source packages of the product's OS packages).
pub const ROCKY_KEYWORDS: &[&str] = &["httpd", "mod_http2", "php", "apr", "apr-util", "audit"];
pub const ROCKY_MAJORS: &[u32] = &[8, 9, 10];
const MAX_PAGES: u64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileRef {
    pub path: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRaw {
    pub name: String,
    pub kind: String,
    pub url: String,
    /// ok / failed / partial / stale
    pub status: String,
    pub fetched_at: Option<i64>,
    pub source_updated_at: Option<i64>,
    pub files: Vec<FileRef>,
    pub errors: Vec<String>,
    /// rhel-vex only: changed or failed documents ("2026/cve-2026-1.json")
    /// that still have to be processed. `None` in a manifest written by an
    /// older dbgen: the delta then refuses to continue (select again).
    pub pending: Option<Vec<String>>,
}

impl SourceRaw {
    pub fn new(name: &str, kind: &str, url: &str) -> SourceRaw {
        SourceRaw {
            name: name.into(),
            kind: kind.into(),
            url: url.into(),
            status: "failed".into(),
            fetched_at: None,
            source_updated_at: None,
            files: Vec::new(),
            errors: Vec::new(),
            pending: None,
        }
    }
    fn fail(&mut self, e: String) {
        if self.errors.len() < 50 {
            self.errors.push(nagiwrap::parse::sanitize(&e));
        }
    }
}

pub fn sha256_hex(b: &[u8]) -> String {
    nagiwrap::dbsig::hex(sha2::Sha256::digest(b).as_slice())
}

/// A relative path inside the raw directory: no absolute paths, no `..`,
/// a fixed character set.
pub fn rel_ok(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 200
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
        && p.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

fn opt_time(t: Option<i64>) -> Value {
    t.map(|x| Value::String(nagiwrap::parse::fmt_utc(x)))
        .unwrap_or(Value::Null)
}

pub fn manifest_json(sources: &[SourceRaw]) -> String {
    let v = json!({
        "format": "nagiwrap-dbgen-raw",
        "version": 1,
        "sources": sources.iter().map(|s| {
            let mut o = json!({
                "name": s.name, "kind": s.kind, "url": s.url, "status": s.status,
                "fetched_at": opt_time(s.fetched_at),
                "source_updated_at": opt_time(s.source_updated_at),
                "files": s.files.iter().map(|f| json!({"path": f.path, "sha256": f.sha256})).collect::<Vec<_>>(),
                "errors": s.errors,
            });
            if let Some(p) = &s.pending {
                o["pending"] = json!(p);
            }
            o
        }).collect::<Vec<_>>(),
    });
    let mut t = serde_json::to_string_pretty(&v).expect("json");
    t.push('\n');
    t
}

pub fn read_manifest(dir: &Path) -> Result<Vec<SourceRaw>, String> {
    let text = read_limited(&dir.join(MANIFEST), MAX_MANIFEST)?;
    let v = nagiwrap::sjson::parse(&text, 6)?;
    if v.get("format").and_then(Value::as_str) != Some("nagiwrap-dbgen-raw")
        || v.get("version").and_then(Value::as_u64) != Some(1)
    {
        return Err("manifest: unsupported format".into());
    }
    let mut out = Vec::new();
    for s in v
        .get("sources")
        .and_then(Value::as_array)
        .ok_or("manifest: no sources")?
    {
        let st = |k: &str| s.get(k).and_then(Value::as_str).map(String::from);
        let t = |k: &str| -> Result<Option<i64>, String> {
            match s.get(k) {
                Some(Value::String(x)) => nagiwrap::parse::parse_utc(x)
                    .map(Some)
                    .ok_or(format!("manifest: invalid {}", k)),
                _ => Ok(None),
            }
        };
        let mut files = Vec::new();
        for f in s
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let path = f.get("path").and_then(Value::as_str).unwrap_or("");
            let sha = f.get("sha256").and_then(Value::as_str).unwrap_or("");
            if !rel_ok(path) || sha.len() != 64 {
                return Err("manifest: invalid file entry".into());
            }
            files.push(FileRef {
                path: path.into(),
                sha256: sha.into(),
            });
        }
        if files.len() > MAX_FILES {
            return Err("manifest: too many files".into());
        }
        let status = st("status").unwrap_or_default();
        if !["ok", "failed", "partial", "stale"].contains(&status.as_str()) {
            return Err("manifest: invalid status".into());
        }
        let pending = match s.get("pending") {
            None | Some(Value::Null) => None,
            Some(Value::Array(a)) => {
                if a.len() > MAX_FILES {
                    return Err("manifest: too many pending documents".into());
                }
                let mut p = Vec::new();
                for x in a {
                    match x.as_str() {
                        Some(d) if doc_ok(d) => p.push(d.to_string()),
                        _ => return Err("manifest: invalid pending entry".into()),
                    }
                }
                Some(p)
            }
            Some(_) => return Err("manifest: invalid pending".into()),
        };
        // documents still to be processed never belong to a complete source
        if status == "ok" && pending.as_ref().is_some_and(|p| !p.is_empty()) {
            return Err("manifest: status ok with pending documents".into());
        }
        out.push(SourceRaw {
            name: st("name").ok_or("manifest: no name")?,
            kind: st("kind").ok_or("manifest: no kind")?,
            url: st("url").ok_or("manifest: no url")?,
            status,
            fetched_at: t("fetched_at")?,
            source_updated_at: t("source_updated_at")?,
            files,
            errors: s
                .get("errors")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect(),
            pending,
        });
    }
    Ok(out)
}

/// Read a regular file (not a symlink, FIFO or device) of at most `max`
/// bytes as UTF-8.
pub fn read_limited(p: &Path, max: usize) -> Result<String, String> {
    let m = fs::symlink_metadata(p).map_err(|e| format!("{}: {}", p.display(), e.kind()))?;
    if !m.file_type().is_file() {
        return Err(format!("{}: not a regular file", p.display()));
    }
    if m.len() > max as u64 {
        return Err(format!("{}: too large", p.display()));
    }
    let b = fs::read(p).map_err(|e| format!("{}: {}", p.display(), e.kind()))?;
    if b.len() > max {
        return Err(format!("{}: too large", p.display()));
    }
    String::from_utf8(b).map_err(|_| format!("{}: not UTF-8", p.display()))
}

/// Read a manifest file and check its digest.
pub fn read_checked(dir: &Path, f: &FileRef, max: usize) -> Result<String, String> {
    if !rel_ok(&f.path) {
        return Err(format!("invalid raw path {}", f.path));
    }
    let text = read_limited(&dir.join(&f.path), max)?;
    if sha256_hex(text.as_bytes()) != f.sha256 {
        return Err(format!("{}: digest does not match the manifest", f.path));
    }
    Ok(text)
}

fn write_file(dir: &Path, rel: &str, bytes: &[u8]) -> Result<FileRef, String> {
    if !rel_ok(rel) {
        return Err(format!("invalid raw path {}", rel));
    }
    let p: PathBuf = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("{}: {}", rel, e.kind()))?;
    }
    fs::write(&p, bytes).map_err(|e| format!("{}: {}", rel, e.kind()))?;
    Ok(FileRef {
        path: rel.into(),
        sha256: sha256_hex(bytes),
    })
}

// ------------------------------------------------------------- collection

pub fn fetch_kev(f: &Fetcher, dir: &Path, now: i64) -> SourceRaw {
    let mut s = SourceRaw::new("cisa-kev", "cisa_kev", KEV_URL);
    match f.get(KEV_URL, sources::MAX_KEV).and_then(|b| {
        let t = String::from_utf8(b).map_err(|_| "KEV: not UTF-8".to_string())?;
        sources::parse_kev(&t)?;
        write_file(
            dir,
            "kev/known_exploited_vulnerabilities.json",
            t.as_bytes(),
        )
    }) {
        Ok(fr) => {
            s.files.push(fr);
            s.status = "ok".into();
            s.fetched_at = Some(now);
        }
        Err(e) => s.fail(e),
    }
    s
}

pub fn fetch_bodhi(f: &Fetcher, dir: &Path, now: i64) -> SourceRaw {
    let mut s = SourceRaw::new(
        "epel-bodhi",
        "epel",
        "https://bodhi.fedoraproject.org/updates/?packages=nagios&type=security",
    );
    let mut page = 1u64;
    loop {
        let url = format!(
            "{}?packages=nagios&type=security&rows_per_page=100&page={}",
            BODHI_BASE, page
        );
        let r = f.get(&url, sources::MAX_PAGE).and_then(|b| {
            let t = String::from_utf8(b).map_err(|_| "Bodhi: not UTF-8".to_string())?;
            let p = sources::parse_bodhi(&t)?;
            Ok((
                write_file(dir, &format!("bodhi/nagios-{:03}.json", page), t.as_bytes())?,
                p.pages,
            ))
        });
        match r {
            Ok((fr, pages)) => {
                s.files.push(fr);
                if page >= pages || page >= MAX_PAGES {
                    s.status = if page >= pages { "ok" } else { "partial" }.into();
                    break;
                }
                page += 1;
            }
            Err(e) => {
                s.fail(e);
                s.status = if s.files.is_empty() {
                    "failed"
                } else {
                    "partial"
                }
                .into();
                break;
            }
        }
    }
    if !s.files.is_empty() {
        s.fetched_at = Some(now);
    }
    s
}

pub fn fetch_rocky(f: &Fetcher, dir: &Path, now: i64) -> SourceRaw {
    let mut s = SourceRaw::new("rocky-apollo", "distribution", APOLLO_BASE);
    let mut complete = true;
    for major in ROCKY_MAJORS {
        for kw in ROCKY_KEYWORDS {
            let mut page = 1u64;
            loop {
                let url = format!(
                    "{}?product=Rocky%20Linux%20{}&keyword={}&size=100&page={}",
                    APOLLO_BASE, major, kw, page
                );
                let r = f.get(&url, sources::MAX_PAGE).and_then(|b| {
                    let t = String::from_utf8(b).map_err(|_| "Rocky: not UTF-8".to_string())?;
                    let p = sources::parse_rocky(&t)?;
                    let fr = write_file(
                        dir,
                        &format!("rocky/el{}-{}-{:03}.json", major, kw, page),
                        t.as_bytes(),
                    )?;
                    Ok((fr, p.total, p.advisories))
                });
                match r {
                    Ok((fr, total, n)) => {
                        s.files.push(fr);
                        if n == 0 || page * 100 >= total {
                            break;
                        }
                        if page >= MAX_PAGES {
                            complete = false;
                            s.fail(format!("{}: page limit reached", display_url(&url)));
                            break;
                        }
                        page += 1;
                    }
                    Err(e) => {
                        complete = false;
                        s.fail(e);
                        break;
                    }
                }
            }
        }
    }
    s.status = if s.files.is_empty() {
        "failed"
    } else if complete {
        "ok"
    } else {
        "partial"
    }
    .into();
    if !s.files.is_empty() {
        s.fetched_at = Some(now);
    }
    s
}

/// Select the VEX documents that can concern the product's OS packages
/// from an extracted Red Hat VEX archive (`csaf_vex_<date>.tar.zst`,
/// unpacked by the caller). Every candidate is parsed; a document that
/// cannot be parsed makes the source `partial`. `archive_time` is the
/// archive's date (its data are as of then).
/// A VEX document path as `changes.csv` names it: `YYYY/name.json`.
pub fn doc_ok(p: &str) -> bool {
    let Some((y, n)) = p.split_once('/') else {
        return false;
    };
    y.len() == 4
        && y.chars().all(|c| c.is_ascii_digit())
        && n.len() > 5
        && n.ends_with(".json")
        && !n.contains('/')
        && rel_ok(p)
}

/// The document a stored VEX file belongs to: `vex/2024/cve-2024-1.<16
/// hex>.json` (content-addressed) or `vex/2024/cve-2024-1.json` ->
/// `2024/cve-2024-1.json`.
pub fn doc_of(file: &str) -> Option<String> {
    let rel = file.strip_prefix("vex/")?;
    let stem = rel.strip_suffix(".json")?;
    let stem = match stem.rsplit_once('.') {
        Some((a, h)) if h.len() == 16 && h.bytes().all(|b| b.is_ascii_hexdigit()) => a,
        _ => stem,
    };
    let d = format!("{}.json", stem);
    doc_ok(&d).then_some(d)
}

/// Store a VEX document under a content-addressed name, so that a file of
/// the current manifest is never overwritten (a run that stops before the
/// manifest is saved leaves the old manifest and its files consistent).
fn write_doc(dir: &Path, doc: &str, bytes: &[u8]) -> Result<FileRef, String> {
    let stem = doc.strip_suffix(".json").unwrap_or(doc);
    let h = sha256_hex(bytes);
    write_file(dir, &format!("vex/{}.{}.json", stem, &h[..16]), bytes)
}

/// What a VEX document means for the selection.
enum Doc {
    /// concerns the product: keep this text
    Keep(String),
    /// cannot concern the product (no product package, or no statement)
    Drop,
}

fn evaluate_doc(doc: &str, bytes: Vec<u8>) -> Result<Doc, String> {
    if bytes.len() > sources::MAX_VEX_SCAN {
        return Err(format!("{}: too large", doc));
    }
    if !sources::vex_may_mention(&bytes) {
        return Ok(Doc::Drop);
    }
    if bytes.len() > sources::MAX_VEX_FILE {
        return Err(format!("{}: too large", doc));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{}: not UTF-8", doc))?;
    match sources::parse_vex(&text) {
        Ok(info) if info.stmts.is_empty() => Ok(Doc::Drop),
        Ok(_) => Ok(Doc::Keep(text)),
        Err(e) => Err(format!("{}: {}", doc, e)),
    }
}

/// Select the documents of a local copy of the VEX archive that concern
/// the product. A document that cannot be read or parsed is not skipped:
/// it is recorded as pending, so the source stays `partial` until a later
/// `vex-delta` processes it.
pub fn select_vex(archive: &Path, dir: &Path, archive_time: i64) -> Result<SourceRaw, String> {
    select_vex_with(archive, dir, archive_time, &list_dir)
}

/// The entries of a directory, sorted. Every error is returned (P2-2-R1
/// audit A01): a directory that cannot be listed completely, an entry
/// that cannot be read, or a name that is not UTF-8 makes the whole
/// selection fail, so an incomplete selection is never recorded as
/// complete (the previous manifest stays as it was).
pub fn list_dir(p: &Path) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    for e in fs::read_dir(p).map_err(|e| format!("{}: {}", p.display(), e.kind()))? {
        let e = e.map_err(|e| format!("{}: listing failed: {}", p.display(), e.kind()))?;
        out.push(e.path());
    }
    out.sort();
    Ok(out)
}

/// The file name of a listed entry; a name that is not UTF-8 is an error
/// (never skipped).
fn entry_name(p: &Path) -> Result<String, String> {
    p.file_name()
        .and_then(|n| n.to_str())
        .map(String::from)
        .ok_or_else(|| format!("{}: file name is not UTF-8", p.display()))
}

/// [`select_vex`] with the directory listing given (tests inject listing
/// failures).
pub fn select_vex_with(
    archive: &Path,
    dir: &Path,
    archive_time: i64,
    list: &dyn Fn(&Path) -> Result<Vec<PathBuf>, String>,
) -> Result<SourceRaw, String> {
    let mut s = SourceRaw::new("rhel-vex", "vendor_advisory", VEX_BASE);
    let mut pending = Vec::new();
    let years = list(archive)?;
    for y in years {
        let yname = entry_name(&y)?;
        if yname.len() != 4 || !yname.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let files = list(&y)?;
        for p in files {
            let name = entry_name(&p)?;
            if !name.ends_with(".json") {
                continue;
            }
            let doc = format!("{}/{}", yname, name);
            if !doc_ok(&doc) {
                return Err(format!("unexpected archive file name in {}", yname));
            }
            let r = match fs::symlink_metadata(&p) {
                Ok(m) if !m.file_type().is_file() => Err(format!("{}: not a regular file", doc)),
                Ok(m) if m.len() > sources::MAX_VEX_SCAN as u64 => {
                    Err(format!("{}: too large", doc))
                }
                Ok(_) => fs::read(&p)
                    .map_err(|e| format!("{}: {}", doc, e.kind()))
                    .and_then(|b| evaluate_doc(&doc, b)),
                Err(e) => Err(format!("{}: {}", doc, e.kind())),
            };
            match r {
                Ok(Doc::Drop) => {}
                Ok(Doc::Keep(text)) => {
                    if s.files.len() >= MAX_FILES {
                        return Err("too many VEX documents".into());
                    }
                    s.files.push(write_doc(dir, &doc, text.as_bytes())?);
                }
                Err(e) => {
                    if pending.len() >= MAX_FILES {
                        return Err("too many unreadable VEX documents".into());
                    }
                    s.fail(e);
                    pending.push(doc);
                }
            }
        }
    }
    s.status = if pending.is_empty() { "ok" } else { "partial" }.into();
    s.pending = Some(pending);
    s.fetched_at = Some(archive_time);
    s.source_updated_at = Some(archive_time);
    Ok(s)
}

/// Retrieval for `vex_delta` (the HTTPS fetcher, or a local fixture).
pub trait Get {
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String>;
}

impl Get for Fetcher {
    fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String> {
        Fetcher::get(self, url, max)
    }
}

pub const MAX_CSV: usize = 64 * 1024 * 1024;
const MAX_CSV_LINES: usize = 4_000_000;
/// A change listed later than this after the run's own time is not
/// believed: it would move the baseline into the future and hide every
/// later change.
pub const MAX_CSV_FUTURE: i64 = 86_400;

/// Parse `changes.csv` strictly: every line is `"YYYY/name.json","<UTC
/// time>+00:00"`. One malformed line (for example a body cut off in
/// transfer) rejects the whole file; an empty file is rejected as well.
pub fn parse_changes(csv: &str) -> Result<Vec<(String, i64)>, String> {
    let mut out = Vec::new();
    for (i, line) in csv.split('\n').enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            // only a final newline may leave an empty line
            if i + 1 == csv.split('\n').count() {
                continue;
            }
            return Err(format!("changes.csv line {}: empty", i + 1));
        }
        if out.len() >= MAX_CSV_LINES {
            return Err("changes.csv: too many lines".into());
        }
        let bad = || format!("changes.csv line {}: malformed", i + 1);
        let inner = line
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .ok_or_else(bad)?;
        let (path, time) = inner.split_once("\",\"").ok_or_else(bad)?;
        if !doc_ok(path) || path.contains('"') || time.contains('"') {
            return Err(bad());
        }
        let t = parse_iso_offset(time).ok_or_else(bad)?;
        out.push((path.to_string(), t));
    }
    if out.is_empty() {
        return Err("changes.csv: empty".into());
    }
    Ok(out)
}

/// Bring a selection up to date with `changes.csv`.
///
/// * Every document changed at or after the last baseline (`>=`, so several
///   updates within one second are never missed) is fetched and evaluated
///   again, whether or not it was selected before: a document that now
///   concerns the product enters the selection, one that no longer does
///   leaves it.
/// * Documents that could not be processed (fetch, size, parse or write
///   failure) and the documents beyond `max_files` are kept as `pending`
///   and processed first on the next run; the source is `partial` while
///   anything is pending.
/// * The baseline advances only when `changes.csv` was read completely;
///   when it cannot be read or is malformed nothing changes and the source
///   is `stale`.
/// * New files are content-addressed and the manifest is replaced
///   atomically, so an interrupted run leaves the previous state usable
///   and a rerun continues from it.
pub fn vex_delta(
    f: &dyn Get,
    dir: &Path,
    prev: &SourceRaw,
    now: i64,
    max_files: usize,
) -> SourceRaw {
    let mut s = prev.clone();
    s.errors.clear();
    let Some(prev_pending) = prev.pending.clone() else {
        s.fail("the selection was made by an older dbgen; run select-vex again".into());
        s.status = "stale".into();
        return s;
    };
    let since = prev.source_updated_at.unwrap_or(0);
    let stale = |mut s: SourceRaw, e: String| {
        s.fail(e);
        s.status = "stale".into();
        s
    };
    let changes = match f
        .get(&format!("{}changes.csv", VEX_BASE), MAX_CSV)
        .and_then(|b| String::from_utf8(b).map_err(|_| "changes.csv: not UTF-8".to_string()))
        .and_then(|t| parse_changes(&t))
    {
        Ok(c) => c,
        Err(e) => return stale(s, e),
    };
    if let Some((p, _)) = changes.iter().find(|(_, t)| *t > now + MAX_CSV_FUTURE) {
        let e = format!("changes.csv: {} has a time in the future", p);
        return stale(s, e);
    }
    // newest change per document; duplicates and order do not matter
    let mut latest: BTreeMap<String, i64> = BTreeMap::new();
    let mut newest = since;
    for (p, t) in changes {
        newest = newest.max(t);
        if t >= since {
            let e = latest.entry(p).or_insert(t);
            *e = (*e).max(t);
        }
    }
    // pending documents first (oldest work), then by time and path
    let mut todo: Vec<(i64, String)> = Vec::new();
    let mut seen = BTreeSet::new();
    for p in &prev_pending {
        if seen.insert(p.clone()) {
            todo.push((i64::MIN, p.clone()));
        }
    }
    let mut changed: Vec<(i64, String)> = latest
        .into_iter()
        .filter(|(p, _)| !seen.contains(p))
        .map(|(p, t)| (t, p))
        .collect();
    changed.sort();
    todo.extend(changed);
    let mut files: BTreeMap<String, FileRef> = BTreeMap::new();
    for fr in &prev.files {
        match doc_of(&fr.path) {
            Some(d) => {
                files.insert(d, fr.clone());
            }
            None => return stale(s, format!("{}: not a VEX document path", fr.path)),
        }
    }
    let mut pending = Vec::new();
    if todo.len() > max_files {
        s.fail(format!(
            "{} documents to process; limit {} (the rest stays pending)",
            todo.len(),
            max_files
        ));
    }
    for (i, (_, doc)) in todo.into_iter().enumerate() {
        if i >= max_files {
            pending.push(doc);
            continue;
        }
        let url = format!("{}{}", VEX_BASE, doc);
        let r = f
            .get(&url, sources::MAX_VEX_SCAN)
            .and_then(|b| evaluate_doc(&doc, b));
        match r {
            Ok(Doc::Drop) => {
                files.remove(&doc);
            }
            Ok(Doc::Keep(text)) => match write_doc(dir, &doc, text.as_bytes()) {
                Ok(fr) => {
                    files.insert(doc, fr);
                }
                Err(e) => {
                    s.fail(e);
                    pending.push(doc);
                }
            },
            Err(e) => {
                // the earlier copy, if any, stays until the document is read.
                // HTTP 404 is not taken as "removed": it may be temporary,
                // and a removal is only believed from a complete archive
                // (a new select-vex), never from one missing answer.
                let e = if e.ends_with("HTTP 404") {
                    format!(
                        "{} (kept pending; if it persists, run select-vex with the latest archive)",
                        e
                    )
                } else {
                    e
                };
                s.fail(e);
                pending.push(doc);
            }
        }
    }
    if pending.len() > MAX_FILES || files.len() > MAX_FILES {
        // cannot record the remaining work: keep the old baseline, so the
        // next run sees every change again
        let mut keep: Vec<String> = prev_pending;
        keep.truncate(MAX_FILES);
        s.pending = Some(keep);
        return stale(s, "too many documents to record".into());
    }
    s.files = files.into_values().collect();
    s.files.sort_by(|a, b| a.path.cmp(&b.path));
    s.status = if pending.is_empty() { "ok" } else { "partial" }.into();
    s.pending = Some(pending);
    s.fetched_at = Some(now);
    s.source_updated_at = Some(newest);
    s
}

/// "2026-12-06T11:53:25+00:00" (changes.csv) -> epoch seconds.
pub fn parse_iso_offset(s: &str) -> Option<i64> {
    let z = s.strip_suffix("+00:00").map(|x| format!("{}Z", x))?;
    nagiwrap::parse::parse_utc(&z)
}

/// Why a manifest could not be saved (P2-2-R1 audit A03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Failed before the rename: the previous manifest is unchanged.
    NotWritten(String),
    /// The new manifest was renamed into place, but the directory could
    /// not be synced: after a crash either manifest may be found. The
    /// files of both must be kept (no pruning); a rerun saves it again.
    NotDurable(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ManifestError::NotWritten(e) => {
                write!(
                    f,
                    "manifest not saved ({}); the previous manifest is unchanged",
                    e
                )
            }
            ManifestError::NotDurable(e) => write!(
                f,
                "manifest replaced, but saving it durably could not be confirmed ({}); \
                 no file was removed, run the command again",
                e
            ),
        }
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// Replace the manifest atomically (temporary file, fsync, rename,
/// directory fsync).
pub fn write_manifest(dir: &Path, sources: &[SourceRaw]) -> Result<(), ManifestError> {
    write_manifest_with(dir, sources, &sync_dir)
}

/// [`write_manifest`] with the directory sync given (tests inject
/// failures).
pub fn write_manifest_with(
    dir: &Path,
    sources: &[SourceRaw],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<(), ManifestError> {
    use std::io::Write as _;
    let nw = |e: String| ManifestError::NotWritten(e);
    fs::create_dir_all(dir).map_err(|e| nw(format!("{}: {}", dir.display(), e.kind())))?;
    let tmp = dir.join(format!("{}.tmp", MANIFEST));
    // a leftover temporary file (or anything else at that name that is
    // not a directory) is replaced; never written through a symlink
    match fs::symlink_metadata(&tmp) {
        Ok(m) if m.is_dir() => return Err(nw("temporary manifest path is a directory".into())),
        Ok(_) => {
            fs::remove_file(&tmp).map_err(|e| nw(format!("temporary manifest: {}", e.kind())))?
        }
        Err(_) => {}
    }
    let before = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(manifest_json(sources).as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, dir.join(MANIFEST))
    })();
    if let Err(e) = before {
        let _ = fs::remove_file(&tmp);
        return Err(nw(e.kind().to_string()));
    }
    sync(dir).map_err(|e| ManifestError::NotDurable(format!("directory sync: {}", e.kind())))
}

/// Save the manifest; remove unlisted VEX files only when the save is
/// confirmed durable (A03). Returns the number of files removed.
pub fn commit_manifest(dir: &Path, sources: &[SourceRaw]) -> Result<usize, ManifestError> {
    commit_manifest_with(dir, sources, &sync_dir)
}

pub fn commit_manifest_with(
    dir: &Path,
    sources: &[SourceRaw],
    sync: &dyn Fn(&Path) -> std::io::Result<()>,
) -> Result<usize, ManifestError> {
    write_manifest_with(dir, sources, sync)?;
    Ok(prune_vex(dir, sources))
}

/// The manifest of a raw directory, or none when there is no manifest
/// yet. Any other failure (unreadable, damaged) is an error: a damaged
/// manifest is never treated as empty, which would drop the other
/// sources' records when the manifest is saved again.
pub fn read_manifest_or_new(dir: &Path) -> Result<Vec<SourceRaw>, String> {
    match fs::symlink_metadata(dir.join(MANIFEST)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        _ => read_manifest(dir),
    }
}

/// Remove VEX files that the manifest no longer lists (only regular
/// `.json` files directly under `vex/YYYY/`). Call after the manifest was
/// saved. Returns the number of files removed.
pub fn prune_vex(dir: &Path, sources: &[SourceRaw]) -> usize {
    let keep: BTreeSet<&str> = sources
        .iter()
        .flat_map(|s| s.files.iter().map(|f| f.path.as_str()))
        .collect();
    let mut n = 0;
    // real directories only: a symlinked `vex` or year directory is never
    // followed (nothing outside the raw directory is removed)
    let real_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir());
    if !real_dir(&dir.join("vex")) {
        return 0;
    }
    let Ok(years) = fs::read_dir(dir.join("vex")) else {
        return 0;
    };
    for y in years.flatten() {
        let yname = y.file_name().to_string_lossy().to_string();
        if yname.len() != 4 || !yname.chars().all(|c| c.is_ascii_digit()) || !real_dir(&y.path()) {
            continue;
        }
        let Ok(files) = fs::read_dir(y.path()) else {
            continue;
        };
        for e in files.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let rel = format!("vex/{}/{}", yname, name);
            let regular = e.file_type().map(|t| t.is_file()).unwrap_or(false);
            if regular
                && name.ends_with(".json")
                && rel_ok(&rel)
                && !keep.contains(rel.as_str())
                && fs::remove_file(e.path()).is_ok()
            {
                n += 1;
            }
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert!(rel_ok("vex/2024/cve-2024-1.json"));
        assert!(!rel_ok("../x"));
        assert!(!rel_ok("/etc/passwd"));
        assert!(!rel_ok("a//b"));
        assert!(!rel_ok("a/./b"));
        assert_eq!(
            parse_iso_offset("2026-12-06T11:53:25+00:00"),
            nagiwrap::parse::parse_utc("2026-12-06T11:53:25Z")
        );
        assert_eq!(parse_iso_offset("2026-12-06T11:53:25+09:00"), None);
    }

    /// P2-3-A01 (Phase 3-1): a candidate document bigger than the former
    /// 64 MiB parse limit is decided by `parse_vex`, never failed or
    /// dropped because of its size alone.
    #[test]
    fn a01_big_candidates_are_parsed() {
        assert_eq!(sources::MAX_VEX_FILE, sources::MAX_VEX_SCAN);
        let pad = "x".repeat(65 * 1024 * 1024);
        let doc = |status: &str| {
            format!(
                concat!(
                    r#"{{"document": {{"title": "{}"}}, "#,
                    r#""product_tree": {{"branches": [{{"product": {{"product_id": "rhel9", "name": "rhel9", "#,
                    r#""product_identification_helper": {{"cpe": "cpe:/o:redhat:enterprise_linux:9::baseos"}}}}}}]}}, "#,
                    r#""vulnerabilities": [{{"cve": "CVE-2099-0001", "product_status": {}}}]}}"#
                ),
                pad, status
            )
        };
        // nothing about the product: parsed and dropped (not "too large")
        let t = doc(r#"{"known_not_affected": ["rhel9:openssl"]}"#);
        assert!(t.len() > 64 * 1024 * 1024);
        assert!(matches!(evaluate_doc("big", t.into_bytes()), Ok(Doc::Drop)));
        // a product-wide statement: parsed and kept
        let t = doc(r#"{"known_affected": ["rhel9"]}"#);
        assert!(matches!(
            evaluate_doc("big", t.into_bytes()),
            Ok(Doc::Keep(_))
        ));
        // above the scan limit: still a failure (never a silent drop)
        let huge = vec![b' '; sources::MAX_VEX_SCAN + 1];
        assert!(matches!(evaluate_doc("huge", huge), Err(e) if e.contains("too large")));
    }
}
