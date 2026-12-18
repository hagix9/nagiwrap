//! Static files (P3-1-B02, design `01` §3.5).
//!
//! Only files named in an explicit list are served (production: the asset
//! list of the installed Nagios RPM, Phase 3-5; this phase: the test assets
//! of `test_static_files`). A request is first matched against that list,
//! then the deny list and the extension table; only then is the file
//! system touched, through `safefs::read_tree_file`: every directory is
//! opened from the root descriptor with `O_NOFOLLOW`, owners and write bits
//! are checked, the file is pinned before it is opened (Linux `O_PATH`, so
//! a FIFO, socket or device is never opened), hard-linked files are
//! refused, and the file must not change while it is read. The size limit
//! is checked before the read and the bytes read are bounded; the memory
//! all static responses may hold at once (from the start of the read until
//! the response bytes are freed) is bounded by a budget of 64 MiB. The
//! budget covers static file bytes only; it is not a limit on the RSS of
//! the process (connection and TLS buffers, the runtime and the code come
//! on top; design `06` §5).

use crate::host::Unavail;
use crate::safefs::{self, TreeRule};
use bytes::Bytes;
use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub const MAX_FILE: u64 = 16 * 1024 * 1024;
/// Bytes all static reads may hold at once (KiB permits).
pub const BUDGET_KIB: u32 = 64 * 1024;
const MAX_LIST: usize = 10_000;

/// Content type and CSP by extension (lower case). Anything else is not
/// served.
pub fn content_type(name: &str) -> Option<(&'static str, &'static str)> {
    let ext = name.rsplit_once('.')?.1;
    Some(match ext {
        "html" | "htm" => ("text/html; charset=utf-8", super::respond::CSP_STATIC_HTML),
        "css" => ("text/css; charset=utf-8", super::respond::CSP_ASSET),
        "js" => ("text/javascript; charset=utf-8", super::respond::CSP_ASSET),
        "png" => ("image/png", super::respond::CSP_ASSET),
        "gif" => ("image/gif", super::respond::CSP_ASSET),
        "jpg" | "jpeg" => ("image/jpeg", super::respond::CSP_ASSET),
        "ico" => ("image/x-icon", super::respond::CSP_ASSET),
        "svg" => ("image/svg+xml", super::respond::CSP_SVG),
        "txt" => ("text/plain; charset=utf-8", super::respond::CSP_ASSET),
        _ => return None,
    })
}

/// Names that are never served, even when listed (design `01` §3.5):
/// PHP, configuration and secrets, source maps, hidden and backup files,
/// and the directories of disabled pages.
pub fn denied(segments: &[String]) -> bool {
    let bad_dir = |s: &str| matches!(s, "includes" | "ssi" | "angularjs" | "cgi-bin");
    let bad_name = |s: &str| {
        let l = s.to_ascii_lowercase();
        l.starts_with('.')
            || l.ends_with('~')
            || [
                ".php", ".map", ".orig", ".rpmnew", ".rpmsave", ".bak", ".cfg", ".conf", ".pem",
                ".key",
            ]
            .iter()
            .any(|e| l.ends_with(e))
            || matches!(
                l.as_str(),
                "passwd" | "htpasswd" | "htpasswd.users" | "resource.cfg" | "config.inc.php"
            )
            || l.starts_with("bootstrap-")
            || l.starts_with("jsonquery")
    };
    segments.iter().any(|s| bad_name(s))
        || segments
            .iter()
            .take(segments.len().saturating_sub(1))
            .any(|s| bad_dir(s))
}

/// Every regular file under `root` that may be served, as relative paths
/// (the positive list of the Nagios HTML tree, design `18`): symlinks are
/// neither followed nor listed, the directories and names of [`denied`] are
/// skipped, and only the types of [`content_type`] are kept. The list is
/// capped.
pub fn list_tree(root: &str) -> Result<Vec<String>, String> {
    fn walk(
        dir: &std::path::Path,
        base: &std::path::Path,
        out: &mut Vec<String>,
    ) -> Result<(), String> {
        let rd = std::fs::read_dir(dir).map_err(|e| format!("static tree: {}", e.kind()))?;
        for e in rd {
            let e = e.map_err(|e| format!("static tree: {}", e.kind()))?;
            let p = e.path();
            let ft = e
                .file_type()
                .map_err(|e| format!("static tree: {}", e.kind()))?;
            if ft.is_symlink() {
                continue;
            }
            let rel = p
                .strip_prefix(base)
                .map_err(|_| "static tree".to_string())?;
            let segs: Vec<String> = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            if segs.iter().any(|s| s == "." || s == "..") {
                continue;
            }
            if ft.is_dir() {
                if denied(&segs) {
                    continue;
                }
                walk(&p, base, out)?;
                if out.len() > MAX_LIST {
                    return Err("static tree: too many files".into());
                }
            } else if ft.is_file() {
                if denied(&segs)
                    || content_type(segs.last().map(String::as_str).unwrap_or("")).is_none()
                {
                    continue;
                }
                out.push(segs.join("/"));
            }
        }
        Ok(())
    }
    let base = std::path::Path::new(root);
    let mut out = Vec::new();
    walk(base, base, &mut out)?;
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StaticError {
    /// Not listed, denied, wrong type, missing, a symlink, not a regular
    /// file, too large, wrong owner or mode, hard-linked: all look the
    /// same to the client (404).
    NotServed(&'static str),
    /// Changed while read, or the memory budget is exhausted (503).
    Busy(&'static str),
}

pub struct StaticTree {
    root: Arc<OwnedFd>,
    files: BTreeSet<String>,
    rule: TreeRule,
    budget: Arc<Semaphore>,
    max_file: u64,
}

fn reason(e: &Unavail) -> &'static str {
    match e {
        Unavail::NotFound => "missing",
        Unavail::Symlink => "symlink",
        Unavail::NotRegular => "not_regular",
        Unavail::TooLarge => "too_large",
        Unavail::Untrusted => "owner_or_mode",
        Unavail::Changed => "changed",
        Unavail::PermissionDenied => "permission",
        _ => "io",
    }
}

impl StaticTree {
    /// Open the root and check the list: every entry must be a relative
    /// path that passes the request path rules, has a served type and is
    /// not denied. `extra_owner`: an owner accepted besides root (tests run
    /// as an ordinary user; production uses root only).
    pub fn open(
        root: &str,
        list: &[String],
        extra_owner: Option<u32>,
        strict: bool,
    ) -> Result<StaticTree, String> {
        if list.len() > MAX_LIST {
            return Err("static file list too long".into());
        }
        let mut files = BTreeSet::new();
        for f in list {
            let (segs, trailing) = super::request::normalize_path(&format!("/{}", f))
                .map_err(|_| "static file list: invalid entry".to_string())?;
            if trailing
                || segs.is_empty()
                || denied(&segs)
                || content_type(segs.last().unwrap()).is_none()
            {
                return Err("static file list: an entry is denied or has no served type".into());
            }
            files.insert(segs.join("/"));
        }
        let rule = TreeRule {
            extra_owner,
            file_forbidden: 0o022,
            single_link: true,
        };
        let fd = safefs::open_tree_root(root, &rule, strict)
            .map_err(|e| format!("static root: {}", e.code()))?;
        Ok(StaticTree {
            root: Arc::new(fd),
            files,
            rule,
            budget: Arc::new(Semaphore::new(BUDGET_KIB as usize)),
            max_file: MAX_FILE,
        })
    }

    /// Lower the file size limit (tests).
    pub fn with_max_file(mut self, max: u64) -> StaticTree {
        self.max_file = max;
        self
    }

    /// The root descriptor (for the inherited-descriptor allowlist).
    pub fn root_fd(&self) -> i32 {
        use std::os::fd::AsRawFd;
        self.root.as_raw_fd()
    }

    /// The budget of this tree, for observing it (tests, diagnostics).
    pub fn budget(&self) -> Budget {
        Budget(self.budget.clone())
    }

    /// The checks every request goes through before the file system is
    /// touched: listed, not denied, a served type.
    fn precheck(&self, segments: &[String]) -> Result<(&'static str, &'static str), StaticError> {
        let key = segments.join("/");
        if !self.files.contains(&key) {
            return Err(StaticError::NotServed("not_listed"));
        }
        if denied(segments) {
            return Err(StaticError::NotServed("denied"));
        }
        content_type(segments.last().map(String::as_str).unwrap_or(""))
            .ok_or(StaticError::NotServed("type"))
    }

    async fn stat(&self, segments: &[String]) -> Result<u64, StaticError> {
        let (root, rule, max) = (self.root.clone(), self.rule, self.max_file);
        let segs = segments.to_vec();
        tokio::task::spawn_blocking(move || {
            let c: Vec<&str> = segs.iter().map(String::as_str).collect();
            safefs::stat_tree_file(&root, &c, max, &rule)
        })
        .await
        .map_err(|_| StaticError::Busy("task"))?
        .map_err(|e| StaticError::NotServed(reason(&e)))
    }

    /// A HEAD request: the same checks as GET (listed, file type, owner,
    /// mode, links, size limit), but nothing is read and no budget is
    /// taken. Returns the size, content type and CSP.
    pub async fn head(
        &self,
        segments: &[String],
    ) -> Result<(u64, &'static str, &'static str), StaticError> {
        let (ctype, csp) = self.precheck(segments)?;
        let size = self.stat(segments).await?;
        Ok((size, ctype, csp))
    }

    /// Read a listed file: bytes, content type, CSP.
    ///
    /// Memory budget (P3-2-R1, P3-2-B01): the permit for the file's size is
    /// taken before the read and moves with the bytes. It is released only
    /// when the last reference to them is gone: after the HTTP layer has
    /// written the last chunk or dropped the response (client gone, timeout, shutdown).
    /// If the caller stops waiting (a cancelled request), the blocking read
    /// still owns the permit until it ends. The buffer is the size before
    /// the read plus one byte and never grows, so a file that grows is
    /// refused without using more memory than was reserved.
    pub async fn get(
        &self,
        segments: &[String],
    ) -> Result<(Bytes, &'static str, &'static str), StaticError> {
        let (ctype, csp) = self.precheck(segments)?;
        let size = self.stat(segments).await?;
        // size + 1 byte (growth detection) in whole KiB permits
        let kib = u32::try_from((size + 1).div_ceil(1024))
            .map_err(|_| StaticError::NotServed("too_large"))?;
        let permit = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            self.budget.clone().acquire_many_owned(kib),
        )
        .await
        .map_err(|_| StaticError::Busy("budget"))?
        .map_err(|_| StaticError::Busy("budget"))?;
        let (root, rule) = (self.root.clone(), self.rule);
        let segs = segments.to_vec();
        // never more than was reserved: (size limit) and (permits - 1 byte)
        let cap = (u64::from(kib) * 1024 - 1).min(self.max_file);
        let r = tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            gate::wait();
            let c: Vec<&str> = segs.iter().map(String::as_str).collect();
            let r = safefs::read_tree_file(&root, &c, cap, &rule, &mut |_| {});
            r.map(|f| {
                Bytes::from_owner(Held {
                    bytes: f.bytes,
                    _permit: permit,
                })
            })
        })
        .await
        .map_err(|_| StaticError::Busy("task"))?;
        match r {
            Ok(b) => Ok((b, ctype, csp)),
            Err(Unavail::Changed) => Err(StaticError::Busy("changed")),
            Err(e) => Err(StaticError::NotServed(reason(&e))),
        }
    }
}

/// File bytes together with their budget permit: the permit is returned
/// when the bytes are freed.
struct Held {
    bytes: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A view of the static memory budget.
#[derive(Clone)]
pub struct Budget(Arc<Semaphore>);

impl Budget {
    /// KiB not reserved at the moment.
    pub fn available_kib(&self) -> usize {
        self.0.available_permits()
    }
    /// The whole budget in KiB.
    pub fn total_kib(&self) -> usize {
        BUDGET_KIB as usize
    }
}

/// Unit tests only: hold the blocking read before it starts.
#[cfg(test)]
mod gate {
    use std::sync::{Condvar, Mutex};
    pub static GATE: (Mutex<(bool, u32)>, Condvar) = (Mutex::new((false, 0)), Condvar::new());
    pub fn wait() {
        let (m, c) = &GATE;
        let mut g = m.lock().unwrap();
        g.1 += 1;
        c.notify_all();
        while g.0 {
            g = c.wait(g).unwrap();
        }
    }
    pub fn close() {
        GATE.0.lock().unwrap().0 = true;
    }
    pub fn open() {
        GATE.0.lock().unwrap().0 = false;
        GATE.1.notify_all();
    }
    /// Wait until `n` reads in all have reached the gate.
    pub fn reached(n: u32) {
        let (m, c) = &GATE;
        let mut g = m.lock().unwrap();
        while g.1 < n {
            g = c.wait(g).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str, files: &[(&str, usize)]) -> (String, StaticTree) {
        use std::os::unix::fs::PermissionsExt;
        let d = format!(
            "{}/nw-statics-{}-{}",
            std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".into()),
            tag,
            std::process::id()
        );
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        // no symlink on the way (macOS: /var -> /private/var)
        let d = std::fs::canonicalize(&d)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let mut list = Vec::new();
        for (n, size) in files {
            let p = format!("{}/{}", d, n);
            std::fs::write(&p, vec![b'a'; *size]).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            list.push(n.to_string());
        }
        let me = rustix::process::geteuid().as_raw();
        (
            d.clone(),
            StaticTree::open(&d, &list, Some(me), false).unwrap(),
        )
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    /// The gate is global: the tests that use it run one after another.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// P3-2-B01: a request cancelled while its read runs keeps the budget
    /// until the read ends; a file that grows before the read is refused
    /// and its budget returned; the bytes keep the budget until freed.
    #[test]
    fn budget_follows_the_bytes_and_survives_cancellation() {
        let _s = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let (d, t) = tree("budget", &[("a.css", 1024 * 1024), ("b.css", 4000)]);
        let b = t.budget();
        let full = b.total_kib();
        assert_eq!(b.available_kib(), full);
        let r = rt();
        let a = vec!["a.css".to_string()];
        // cancelled while the blocking read is held at the gate
        let before = GATE_COUNT();
        gate::close();
        r.block_on(async {
            let fut = t.get(&a);
            let mut fut = std::pin::pin!(fut);
            // poll until the read has started (permit taken)
            loop {
                if tokio::time::timeout(std::time::Duration::from_millis(20), fut.as_mut())
                    .await
                    .is_ok()
                {
                    panic!("finished while the gate was closed");
                }
                if GATE_COUNT() > before {
                    break;
                }
            }
        });
        // the future is dropped (cancelled); the read still holds the budget
        assert_eq!(b.available_kib(), full - 1025);
        gate::open();
        let t0 = std::time::Instant::now();
        while b.available_kib() != full {
            assert!(t0.elapsed() < std::time::Duration::from_secs(10));
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        // the bytes hold the budget until the last slice is freed
        let (bytes, _, _) = r.block_on(t.get(&a)).unwrap();
        let slice = bytes.slice(10..20);
        drop(bytes);
        assert_eq!(b.available_kib(), full - 1025);
        drop(slice);
        assert_eq!(b.available_kib(), full);
        // HEAD reads nothing and takes no budget
        let (n, _, _) = r.block_on(t.head(&a)).unwrap();
        assert_eq!(n, 1024 * 1024);
        assert_eq!(b.available_kib(), full);
        // grows between the size check and the read: refused, budget back
        let before = GATE_COUNT();
        gate::close();
        let bb = vec!["b.css".to_string()];
        std::thread::scope(|sc| {
            let h = sc.spawn(|| r.block_on(t.get(&bb)));
            gate::reached(before + 1);
            assert_eq!(b.available_kib(), full - 4);
            std::fs::write(format!("{}/b.css", d), vec![b'b'; 9000]).unwrap();
            gate::open();
            let got = h.join().unwrap();
            assert!(
                matches!(
                    got,
                    Err(StaticError::Busy("changed")) | Err(StaticError::NotServed("too_large"))
                ),
                "{:?}",
                got.map(|x| x.0.len())
            );
        });
        assert_eq!(b.available_kib(), full);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[allow(non_snake_case)]
    fn GATE_COUNT() -> u32 {
        gate::GATE.0.lock().unwrap().1
    }

    fn s(p: &[&str]) -> Vec<String> {
        p.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn deny_list_and_types() {
        for p in [
            vec!["config.inc.php"],
            vec!["index.php"],
            vec!["includes", "utils.css"],
            vec!["ssi", "a.html"],
            vec!["js", "app.js.map"],
            vec!["a.css~"],
            vec!["a.css.rpmnew"],
            vec!["passwd"],
            vec!["resource.cfg"],
            vec!["jsonquery.html"],
            vec!["bootstrap-3.3.7", "x.css"],
            vec!["server.key"],
        ] {
            assert!(denied(&s(&p)), "{:?}", p);
        }
        assert!(!denied(&s(&["stylesheets", "common.css"])));
        assert_eq!(content_type("a.css").unwrap().0, "text/css; charset=utf-8");
        assert!(content_type("a.cgi").is_none());
        assert!(content_type("a").is_none());
        assert!(content_type("a.CSS").is_none());
    }
}
