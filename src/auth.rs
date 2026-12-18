//! htpasswd analysis. Hashes and passwords never leave this module: the
//! result only carries user names, the format class and yes/no/unknown flags.
//! Verification uses maintained crates (bcrypt, sha-crypt); formats without a
//! maintained verifier are reported as unverified, never as safe.
//!
//! Resource limits (Phase 1b-R1, P1a-NB05). The hash checks run in a child
//! process (this executable started with [`crate::privsep::PWCHECK_ARG`],
//! privileges dropped and verified like the rpm helper) that the caller
//! kills with SIGKILL at [`CHECK_DEADLINE`]: no check keeps running after the
//! deadline, unlike a thread that is merely no longer waited for. The file
//! text reaches the child only through a pipe on its stdin (never a command
//! line, the environment or a file); the child writes back only an entry
//! index and two yes/no/unknown flags per entry. In the child: no core
//! dumps and not dumpable (no ptrace by the same uid), CPU time
//! ([`CHILD_CPU_SECS`]), address space ([`CHILD_AS_BYTES`]), file size 0
//! and descriptor limits. An entry without a result (deadline, a limit, a
//! child that refused or failed) is unknown, never "no default password".
//!
//! | limit | value |
//! |---|---|
//! | file size | [`MAX_FILE`] (larger: not analysed, unverified) |
//! | lines (all, including comments) | [`MAX_LINES`] |
//! | line length | [`MAX_LINE`] (user name 256, hash 1024) |
//! | entries | [`MAX_ENTRIES`] (more: not analysed) |
//! | entries whose hash is checked | [`MAX_VERIFIED_ENTRIES`] (later ones: unknown) |
//! | formats checked | bcrypt `$2a$`/`$2b$`/`$2y$`, SHA-crypt `$5$`/`$6$`; others unknown |
//! | bcrypt cost | at most [`MAX_BCRYPT_COST`] (higher: unknown, not checked) |
//! | SHA-crypt rounds | at most [`MAX_SHA_ROUNDS`] (higher: unknown, not checked) |
//! | one check | bounded by the cost/rounds limits; enforced by the deadline |
//! | all checks | [`CHECK_DEADLINE`] wall clock, then SIGKILL to the child and its group |
//! | whole call (stop, reap, read output) | `CHECK_DEADLINE` + [`OUTPUT_GRACE`] + reaping |

use crate::parse;
use crate::privsep;
use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

/// The default password shipped in the EPEL nagios RPM passwd file.
pub(crate) const DEFAULT_PASSWORD: &str = "nagiosadmin";
/// Upper bounds that keep verification time bounded on hostile input.
pub const MAX_BCRYPT_COST: u32 = 14;
pub const MAX_SHA_ROUNDS: u32 = 1_000_000;
pub const MAX_FILE: u64 = 1024 * 1024;
pub const MAX_LINES: usize = 20_000;
pub const MAX_LINE: usize = 2048;
pub const MAX_ENTRIES: usize = 2_000;
pub const MAX_VERIFIED_ENTRIES: usize = 200;
/// Wall-clock limit of all hash checks; the child is killed then.
pub const CHECK_DEADLINE: Duration = Duration::from_secs(20);

/// After the child has ended (or was killed at [`CHECK_DEADLINE`]): how long
/// the result reader and the input writer are waited for, together. The
/// whole check therefore takes at most `CHECK_DEADLINE + OUTPUT_GRACE` plus
/// the reaping of a killed process (Phase 1b-R1 NB01).
pub const OUTPUT_GRACE: Duration = Duration::from_secs(2);
/// CPU time limit of the child (a second guard behind the deadline).
pub const CHILD_CPU_SECS: u64 = 25;
/// Address-space limit of the child.
pub const CHILD_AS_BYTES: u64 = 512 * 1024 * 1024;
/// Child exit code: input too large or malformed.
const EXIT_BAD_INPUT: i32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Bcrypt,
    Sha256Crypt,
    Sha512Crypt,
    Apr1,
    Md5Crypt,
    Sha1,
    Des,
    Unknown,
}

impl Format {
    pub fn code(self) -> &'static str {
        match self {
            Format::Bcrypt => "bcrypt",
            Format::Sha256Crypt => "sha256_crypt",
            Format::Sha512Crypt => "sha512_crypt",
            Format::Apr1 => "apr1_md5",
            Format::Md5Crypt => "md5_crypt",
            Format::Sha1 => "sha1",
            Format::Des => "des_crypt",
            Format::Unknown => "unknown",
        }
    }
    /// Formats Nagiwrap accepts for login (design 04 §6.2).
    pub fn accepted(self) -> bool {
        matches!(
            self,
            Format::Bcrypt | Format::Sha256Crypt | Format::Sha512Crypt
        )
    }
}

/// yes / no / could not be determined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    Yes,
    No,
    Unknown,
}

impl Tri {
    pub fn code(self) -> &'static str {
        match self {
            Tri::Yes => "yes",
            Tri::No => "no",
            Tri::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub user: String,
    pub format: Format,
    pub default_password: Tri,
    pub username_password: Tri,
}

pub fn classify(hash: &str) -> Format {
    if hash.starts_with("$2y$") || hash.starts_with("$2b$") || hash.starts_with("$2a$") {
        Format::Bcrypt
    } else if hash.starts_with("$5$") {
        Format::Sha256Crypt
    } else if hash.starts_with("$6$") {
        Format::Sha512Crypt
    } else if hash.starts_with("$apr1$") {
        Format::Apr1
    } else if hash.starts_with("$1$") {
        Format::Md5Crypt
    } else if hash.starts_with("{SHA}") {
        Format::Sha1
    } else if hash.len() == 13
        && hash
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '/')
    {
        Format::Des
    } else {
        Format::Unknown
    }
}

pub(crate) fn bcrypt_cost(hash: &str) -> Option<u32> {
    hash.get(4..6)?.parse().ok()
}

pub(crate) fn sha_rounds(hash: &str) -> u32 {
    // "$6$rounds=N$salt$hash"; default 5000 when absent.
    let rest = hash.get(3..).unwrap_or("");
    match rest.strip_prefix("rounds=") {
        Some(r) => r
            .split('$')
            .next()
            .and_then(|n| n.parse().ok())
            .unwrap_or(u32::MAX),
        None => 5000,
    }
}

/// Does `password` match `hash`? `Unknown` when the format has no maintained
/// verifier here, or when the work factor exceeds the bounds above.
pub(crate) fn matches(hash: &str, format: Format, password: &str) -> Tri {
    match format {
        Format::Bcrypt => match bcrypt_cost(hash) {
            Some(c) if c <= MAX_BCRYPT_COST => match bcrypt::verify(password, hash) {
                Ok(true) => Tri::Yes,
                Ok(false) => Tri::No,
                Err(_) => Tri::Unknown,
            },
            _ => Tri::Unknown,
        },
        Format::Sha256Crypt | Format::Sha512Crypt => {
            if sha_rounds(hash) > MAX_SHA_ROUNDS {
                return Tri::Unknown;
            }
            use sha_crypt::PasswordVerifier;
            match sha_crypt::ShaCrypt::default().verify_password(password.as_bytes(), hash) {
                Ok(()) => Tri::Yes,
                Err(sha_crypt::password_hash::Error::PasswordInvalid) => Tri::No,
                Err(_) => Tri::Unknown,
            }
        }
        // No maintained verifier is used for these (design 04 §7).
        _ => Tri::Unknown,
    }
}

/// One parsed line: user name and hash (both stay in this module).
pub(crate) struct Raw<'a> {
    pub(crate) user: &'a str,
    pub(crate) hash: &'a str,
}

/// Parse an htpasswd file within the limits. Any malformed line makes the
/// whole file unanalysable (never silently skipped).
pub(crate) fn parse_entries(text: &str) -> Result<Vec<Raw<'_>>, String> {
    if text.len() as u64 > MAX_FILE {
        return Err("file too large".into());
    }
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i >= MAX_LINES {
            return Err("too many lines".into());
        }
        if line.len() > MAX_LINE {
            return Err(format!("line {}: too long", i + 1));
        }
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        if out.len() >= MAX_ENTRIES {
            return Err("too many entries".into());
        }
        let Some((user, hash)) = line.split_once(':') else {
            return Err(format!("line {}: malformed", i + 1));
        };
        if user.is_empty() || user.len() > 256 || hash.len() > 1024 {
            return Err(format!("line {}: malformed", i + 1));
        }
        out.push(Raw { user, hash });
    }
    Ok(out)
}

/// Results of the hash checks of the first entries: index -> (default
/// password, user name as password). A missing index is unknown.
pub type Checks = Vec<Option<(Tri, Tri)>>;

/// Parse and analyse an htpasswd file; `check` performs the hash checks
/// (production: [`check_in_child`]). Only the result leaves this function.
pub fn analyse_with(text: &str, check: &dyn Fn(&str) -> Checks) -> Result<Vec<Entry>, String> {
    let raw = parse_entries(text)?;
    let checks = if raw.is_empty() {
        Vec::new()
    } else {
        check(text)
    };
    Ok(raw
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let (default_password, username_password) = checks
                .get(i)
                .copied()
                .flatten()
                .unwrap_or((Tri::Unknown, Tri::Unknown));
            Entry {
                user: parse::sanitize(r.user),
                format: classify(r.hash),
                default_password,
                username_password,
            }
        })
        .collect())
}

/// The hash checks in this process. Only for tests and fixtures: there is
/// no way to stop a check that is running (production uses
/// [`check_in_child`]).
pub fn check_in_process(text: &str) -> Checks {
    let Ok(raw) = parse_entries(text) else {
        return Vec::new();
    };
    raw.iter()
        .take(MAX_VERIFIED_ENTRIES)
        .map(|r| {
            let f = classify(r.hash);
            Some((
                matches(r.hash, f, DEFAULT_PASSWORD),
                matches(r.hash, f, r.user),
            ))
        })
        .collect()
}

fn tri_char(t: Tri) -> char {
    match t {
        Tri::Yes => 'y',
        Tri::No => 'n',
        Tri::Unknown => 'u',
    }
}

fn char_tri(c: &str) -> Option<Tri> {
    match c {
        "y" => Some(Tri::Yes),
        "n" => Some(Tri::No),
        "u" => Some(Tri::Unknown),
        _ => None,
    }
}

/// Parse the child's output: lines `index<TAB>d<TAB>u`, strictly increasing
/// indexes below `n`. Anything else ends the parse (later entries unknown).
fn parse_child_output(out: &str, n: usize) -> Checks {
    let mut checks: Checks = vec![None; n.min(MAX_VERIFIED_ENTRIES)];
    for (next, line) in out.split_inclusive('\n').enumerate() {
        let Some(line) = line.strip_suffix('\n') else {
            break; // incomplete last line (killed mid-write)
        };
        if line == "end" {
            break;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let parsed = match f.as_slice() {
            [i, d, u] => i
                .parse::<usize>()
                .ok()
                .zip(char_tri(d))
                .zip(char_tri(u))
                .map(|((i, d), u)| (i, d, u)),
            _ => None,
        };
        let Some((i, d, u)) = parsed else {
            break;
        };
        if i != next || i >= checks.len() {
            break;
        }
        checks[i] = Some((d, u));
    }
    checks
}

/// The hash checks in a child process started from `exe` (this
/// executable), killed at `deadline`. See the module comment.
pub fn check_in_child(exe: &str, text: &str, deadline: Duration) -> Checks {
    let n = parse_entries(text).map_or(0, |r| r.len());
    if n == 0 {
        return Vec::new();
    }
    let Ok(mut cmd) = privsep::child_command(exe, privsep::PWCHECK_ARG, &[]) else {
        return Vec::new();
    };
    let Ok(mut child) = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return Vec::new();
    };
    let end = Instant::now() + deadline;
    let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
        privsep::kill_tree(&mut child);
        return Vec::new();
    };
    let input = text.as_bytes().to_vec();
    let (wtx, wrx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
        drop(stdin); // EOF for the child
        let _ = wtx.send(());
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = String::new();
        let _ = stdout.take(64 * 1024).read_to_string(&mut buf);
        let _ = tx.send(buf);
    });
    // The checks stop with the process at the deadline (SIGKILL to it and
    // its group, then reaped); see privsep::wait_until.
    let _ = privsep::wait_until(&mut child, end);
    // Both pipe ends of the child are closed now, so the pipe threads end at
    // once; still, neither is waited for beyond OUTPUT_GRACE (NB01). A
    // missing or cut output leaves the entries unknown.
    let grace = Instant::now() + OUTPUT_GRACE;
    let _ = wrx.recv_timeout(grace.saturating_duration_since(Instant::now()));
    let out = rx
        .recv_timeout(grace.saturating_duration_since(Instant::now()))
        .unwrap_or_default();
    parse_child_output(&out, n)
}

/// Entry point of the password-check child. Reads the file text from stdin,
/// writes one line per checked entry and `end`. Runs nothing when the
/// privilege checks fail.
pub fn child_main(parent: &str) -> i32 {
    if privsep::enter_child(parent, privsep::Role::PwCheck).is_err() {
        return privsep::EXIT_REFUSED;
    }
    if limit_child().is_err() {
        return privsep::EXIT_REFUSED;
    }
    let mut buf = Vec::new();
    if std::io::stdin()
        .lock()
        .take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() as u64 > MAX_FILE
    {
        return EXIT_BAD_INPUT;
    }
    let text = String::from_utf8_lossy(&buf);
    let Ok(raw) = parse_entries(&text) else {
        return EXIT_BAD_INPUT;
    };
    let mut out = std::io::stdout().lock();
    for (i, r) in raw.iter().take(MAX_VERIFIED_ENTRIES).enumerate() {
        let f = classify(r.hash);
        let d = matches(r.hash, f, DEFAULT_PASSWORD);
        let u = matches(r.hash, f, r.user);
        if writeln!(out, "{}\t{}\t{}", i, tri_char(d), tri_char(u))
            .and_then(|_| out.flush())
            .is_err()
        {
            return EXIT_BAD_INPUT;
        }
    }
    let _ = writeln!(out, "end").and_then(|_| out.flush());
    0
}

/// Resource limits of the password-check child (Linux).
#[cfg(target_os = "linux")]
fn limit_child() -> Result<(), ()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    let set = |r: Resource, v: u64| {
        setrlimit(
            r,
            Rlimit {
                current: Some(v),
                maximum: Some(v),
            },
        )
        .map_err(|_| ())
    };
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| ())?;
    set(Resource::Core, 0)?;
    set(Resource::Fsize, 0)?;
    set(Resource::Nofile, 32)?;
    set(Resource::As, CHILD_AS_BYTES)?;
    set(Resource::Cpu, CHILD_CPU_SECS)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn limit_child() -> Result<(), ()> {
    Err(())
}

/// Parse and analyse with the hash checks in this process (tests).
pub fn analyse(text: &str) -> Result<Vec<Entry>, String> {
    analyse_with(text, &check_in_process)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_formats() {
        assert_eq!(classify("$2y$05$abcdefghijklmnopqrstuu"), Format::Bcrypt);
        assert_eq!(classify("$6$salt$x"), Format::Sha512Crypt);
        assert_eq!(classify("$5$salt$x"), Format::Sha256Crypt);
        assert_eq!(classify("$apr1$salt$x"), Format::Apr1);
        assert_eq!(classify("$1$salt$x"), Format::Md5Crypt);
        assert_eq!(classify("{SHA}abc="), Format::Sha1);
        assert_eq!(classify("abcdefghijklm"), Format::Des);
        assert_eq!(classify("plain-text-password"), Format::Unknown);
    }

    #[test]
    fn bcrypt_cost_bound() {
        // A cost above the bound is not verified (bounded time) and is
        // reported as unknown, never as "not the default password".
        let h = "$2y$31$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234";
        assert_eq!(matches(h, Format::Bcrypt, "x"), Tri::Unknown);
    }

    #[test]
    fn sha_rounds_bound() {
        assert_eq!(
            matches("$6$rounds=999999999$s$h", Format::Sha512Crypt, "x"),
            Tri::Unknown
        );
    }

    #[test]
    fn sha_crypt_verified_with_runtime_hashes() {
        use sha_crypt::password_hash::PasswordHasher;
        let h = |pw: &str| {
            sha_crypt::ShaCrypt::default()
                .hash_password_with_salt(pw.as_bytes(), b"testsalt")
                .unwrap()
                .to_string()
        };
        let text = format!(
            "u1:{}\nnagiosadmin:{}\nu3:{}\n",
            h("nagiosadmin"),
            h("nagiosadmin"),
            h("Another-Strong-1")
        );
        let e = analyse(&text).unwrap();
        assert_eq!(e[0].format, Format::Sha512Crypt);
        assert_eq!(
            (e[0].default_password, e[0].username_password),
            (Tri::Yes, Tri::No)
        );
        assert_eq!(
            (e[1].default_password, e[1].username_password),
            (Tri::Yes, Tri::Yes)
        );
        assert_eq!(
            (e[2].default_password, e[2].username_password),
            (Tri::No, Tri::No)
        );
    }

    #[test]
    fn malformed_rejected() {
        assert!(analyse("no-colon-here\n").is_err());
    }

    #[test]
    fn input_limits() {
        let long = format!("u:{}\n", "x".repeat(MAX_LINE));
        assert!(analyse(&long).is_err());
        let many_lines = "#\n".repeat(MAX_LINES + 1);
        assert!(analyse(&many_lines).is_err());
        let many_entries = "u:x\n".repeat(MAX_ENTRIES + 1);
        assert!(analyse(&many_entries).is_err());
        let big = "#".repeat(MAX_FILE as usize + 1);
        assert!(analyse(&big).is_err());
    }

    #[test]
    fn missing_results_are_unknown() {
        // A check that produced nothing (killed, refused): every entry is
        // unknown, never "no".
        let e = analyse_with("a:$6$s$h\nb:$2y$05$x\n", &|_| Vec::new()).unwrap();
        assert!(e
            .iter()
            .all(|e| e.default_password == Tri::Unknown && e.username_password == Tri::Unknown));
    }

    #[test]
    fn child_output_parsing_is_strict() {
        assert_eq!(
            parse_child_output("0\ty\tn\n1\tn\tn\nend\n", 3),
            vec![Some((Tri::Yes, Tri::No)), Some((Tri::No, Tri::No)), None]
        );
        // killed mid-line: the incomplete line is not used
        assert_eq!(
            parse_child_output("0\tn\tn\n1\tn", 2),
            vec![Some((Tri::No, Tri::No)), None]
        );
        // out of order, bad values, extra fields: stop there
        assert_eq!(parse_child_output("1\tn\tn\n", 2), vec![None, None]);
        assert_eq!(parse_child_output("0\tx\tn\n", 1), vec![None]);
        assert_eq!(parse_child_output("0\tn\tn\tz\n", 1), vec![None]);
        assert_eq!(parse_child_output("5\tn\tn\n", 1), vec![None]);
        // more lines than entries are ignored
        assert_eq!(
            parse_child_output("0\tn\tn\n1\ty\ty\n", 1),
            vec![Some((Tri::No, Tri::No))]
        );
    }
}
