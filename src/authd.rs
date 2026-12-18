//! The auth role (Phase 3-3, design `12`): the only process that reads the
//! Nagios passwd file. It verifies a user name and password for the web
//! role and answers ok / denied / unavailable; it never returns a hash and
//! takes no path, file name or command.
//!
//! Start (`nagiwrap __auth --config FILE`, as the dedicated user, never
//! root):
//!
//! 1. not root; not dumpable, no core files;
//! 2. open what it will ever need, and nothing else: the passwd file
//!    (safe open: no symlink on the way, every directory owned by root and
//!    not writable by others, the file a regular file owned by root, not
//!    writable by group or others, exactly one link, at most 1 MiB),
//!    `/proc/self/status`, and [`CONNS`] connections to the web's socket
//!    (`auth_ipc`). Any other inherited descriptor makes the start fail;
//! 3. install the auth filters ([`crate::sandbox::Role::Auth`]) while it is
//!    the only thread: from then on it cannot open any file, run any
//!    program, make a child process or a socket, connect, or pass
//!    descriptors;
//! 4. check from inside that the isolation is in effect (refuse to work
//!    otherwise);
//! 5. one worker thread per connection.
//!
//! For each request the passwd file is read again through the held
//! descriptor and checked again (owner, mode, link count, size), and the
//! configured path, looked up again component by component before and
//! after the read, must still name that same file (Phase 3-3-R1,
//! P3-3-B02: [`crate::safefs::path_names_held`]). When it does not (the
//! file deleted, replaced by `rename`, a directory above it renamed or
//! replaced, a symlink or a mount put in its way), the answer is
//! unavailable and the process exits so that systemd starts it again and it
//! opens the path anew. When a connection ends, the process exits too (the
//! web's side was restarted or gave up the connection): the new process
//! connects again.
//!
//! There is no planned restart any more (Phase 3-3-R2): the web ends every
//! session when the auth process is replaced, so a restart every 15 minutes
//! would log everybody out; the passwd file is checked for every request
//! instead. Only a process without a usable passwd file ends after
//! [`NO_PASSWD_LIFETIME`] to try again.
//!
//! The fingerprint of a successful verification covers the state of the
//! file (device, inode, owner, mode, size, modification and change times;
//! P3-3-B01): any change of the file ends every session made before it,
//! and restoring the old content does not bring them back.
//!
//! Each verification and check has a wall-clock limit ([`DEADLINE`],
//! P3-3-B03): a watchdog in the main thread ends the whole process (every
//! thread with it) when one runs longer, also after the process was
//! stopped and continued, and a late result is never sent.
//!
//! A stopped process cannot end itself, so the systemd watchdog is the
//! outer limit (Phase 3-3-R2, P3-3-R1-B01): when the unit sets
//! `WatchdogSec=`, the process connects once to `$NOTIFY_SOCKET` before its
//! filters and writes `WATCHDOG=1` on that descriptor while its monitor is
//! healthy (never while a verification is past [`DEADLINE`]). After the
//! filters it can make no socket and connect nowhere: it only writes on the
//! descriptor it already holds. systemd kills the process when the
//! notifications stop (also while it is stopped) and starts it again.

use crate::authproto::{
    self, LineBuf, Request, Verdict, FP_LEN, INCARNATION_LEN, KEY_LEN, STATE_LEN,
};
use crate::safefs::{Held, TreeRule};
use crate::watchdog::Watchdog;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const AUTH_ARG: &str = "__auth";

/// Connections to the web (also the number of verifications at once).
pub const CONNS: usize = 2;
/// Attempts to connect to the web's socket before the filters, one per
/// second; then the process exits and systemd tries again later.
const CONNECT_TRIES: u32 = 30;
/// The wall-clock limit of one verification or check (P3-3-B03). Below the
/// web's answer timeout ([`crate::web::authipc::ANSWER`]), above the
/// slowest accepted work (bcrypt cost 14, SHA-crypt 1,000,000 rounds:
/// about a second on the test VMs).
pub const DEADLINE: Duration = Duration::from_secs(8);
/// How often the watchdog looks.
const TICK: Duration = Duration::from_millis(200);
/// Without a usable passwd file at start, every answer is unavailable and
/// the process ends after this time to try again.
const NO_PASSWD_LIFETIME: Duration = Duration::from_secs(60);
/// The bcrypt cost of the stand-in hash for unknown users (equal work).
const DUMMY_COST: u32 = 12;
/// Accepted work factors (design `01` §4).
const BCRYPT_COST: std::ops::RangeInclusive<u32> = 4..=crate::auth::MAX_BCRYPT_COST;
const SHA_ROUNDS: std::ops::RangeInclusive<u32> = 1000..=crate::auth::MAX_SHA_ROUNDS;
/// bcrypt uses at most 72 bytes of a password: a longer one is refused,
/// never truncated.
const BCRYPT_MAX_PASSWORD: usize = 72;

const EXIT_START: i32 = 1;
const EXIT_REFUSED: i32 = 2;
/// The process ended to be started again (connection lost, passwd file
/// replaced, lifetime reached).
const EXIT_RESTART: i32 = 3;

type Log = Arc<dyn Fn(&str) + Send + Sync>;

/// The passwd file behind a descriptor opened before the filters, and the
/// path it was opened from (looked up again for every request).
pub struct Passwd {
    fd: Option<OwnedFd>,
    rule: TreeRule,
    path: String,
    strict: bool,
}

/// The content and the file state it was read with, or why there is none.
pub enum Load {
    Text(Zeroizing<String>, [u8; STATE_LEN]),
    Unavailable(&'static str),
    /// The path no longer names the held file: answer unavailable and
    /// start again.
    Gone,
}

/// The file state of [`authproto::fingerprint`]. The field types differ
/// between platforms (the casts are needed on some, not on others).
#[allow(clippy::unnecessary_cast)]
pub fn state_of(st: &rustix::fs::Stat) -> [u8; STATE_LEN] {
    let v: [u64; STATE_LEN / 8] = [
        st.st_dev as u64,
        st.st_ino as u64,
        st.st_uid as u64,
        st.st_gid as u64,
        st.st_mode as u64,
        st.st_nlink as u64,
        st.st_size as u64,
        st.st_mtime as u64,
        st.st_mtime_nsec as u64,
        st.st_ctime as u64,
        st.st_ctime_nsec as u64,
    ];
    let mut out = [0u8; STATE_LEN];
    for (i, x) in v.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&x.to_le_bytes());
    }
    out
}

impl Passwd {
    pub fn new(fd: Option<OwnedFd>, rule: TreeRule, path: &str, strict: bool) -> Passwd {
        Passwd {
            fd,
            rule,
            path: path.to_string(),
            strict,
        }
    }
    pub fn load(&self) -> Load {
        let Some(fd) = &self.fd else {
            return Load::Unavailable("passwd_not_open");
        };
        let named = |st: &rustix::fs::Stat| {
            crate::safefs::path_names_held(&self.path, st, &self.rule, self.strict)
        };
        // one retry when the file changed during the read
        for _ in 0..2 {
            let before = match rustix::fs::fstat(fd) {
                Ok(st) => st,
                Err(_) => return Load::Unavailable("passwd_io"),
            };
            if let Err(e) = named(&before) {
                return held_load(e);
            }
            match crate::safefs::read_held_stat(fd, crate::auth::MAX_FILE, &self.rule) {
                Ok((b, after)) => {
                    let b = Zeroizing::new(b);
                    // the path still names the file that was read
                    if let Err(e) = named(&after) {
                        return held_load(e);
                    }
                    return match std::str::from_utf8(&b) {
                        Ok(t) => Load::Text(Zeroizing::new(t.to_string()), state_of(&after)),
                        Err(_) => Load::Unavailable("passwd_not_text"),
                    };
                }
                Err(Held::Changed) => continue,
                Err(e) => return held_load(e),
            }
        }
        Load::Unavailable("passwd_changing")
    }
}

fn held_load(e: Held) -> Load {
    match e {
        Held::Gone => Load::Gone,
        Held::Untrusted => Load::Unavailable("passwd_untrusted"),
        Held::TooLarge => Load::Unavailable("passwd_too_large"),
        Held::Changed => Load::Unavailable("passwd_changing"),
        Held::Io => Load::Unavailable("passwd_io"),
    }
}

/// The decision and the reason for auth's log (never sent to the web).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    pub reason: &'static str,
    /// The process must end after answering (the file was replaced).
    pub restart: bool,
}

fn decided(verdict: Verdict, reason: &'static str) -> Decision {
    Decision {
        verdict,
        reason,
        restart: false,
    }
}

pub struct Verifier {
    pub passwd: Passwd,
    /// A bcrypt hash of a random password, for the work of a refusal when
    /// the file has no accepted entry ([`Verifier::dummy_work`]).
    pub dummy: String,
}

enum Found<'a> {
    One(&'a str),
    None,
    Several,
    Unreadable,
}

fn find<'a>(text: &'a str, user: &str) -> Found<'a> {
    let Ok(entries) = crate::auth::parse_entries(text) else {
        return Found::Unreadable;
    };
    let mut it = entries.iter().filter(|e| e.user == user);
    match (it.next(), it.next()) {
        (Some(e), None) => Found::One(e.hash),
        (None, _) => Found::None,
        _ => Found::Several,
    }
}

/// An entry the product accepts for login: bcrypt or SHA-crypt within the
/// work factor bounds (design `01` §4); everything else is refused.
fn entry_refusal(hash: &str) -> Option<&'static str> {
    let f = crate::auth::classify(hash);
    if !f.accepted() {
        return Some("weak_or_unknown_format");
    }
    match f {
        crate::auth::Format::Bcrypt => match crate::auth::bcrypt_cost(hash) {
            Some(c) if BCRYPT_COST.contains(&c) => None,
            _ => Some("work_factor_out_of_range"),
        },
        _ => {
            if SHA_ROUNDS.contains(&crate::auth::sha_rounds(hash)) {
                None
            } else {
                Some("work_factor_out_of_range")
            }
        }
    }
}

/// The entry whose kind (format and work factor) is the most common among
/// the accepted entries of `text` (the first such entry; ties go to the
/// kind seen first). `None` when no entry is accepted.
fn representative(text: &str) -> Option<&str> {
    use crate::auth::Format;
    let entries = crate::auth::parse_entries(text).ok()?;
    let mut kinds: Vec<((Format, u32), usize, &str)> = Vec::new();
    for e in entries.iter().filter(|e| entry_refusal(e.hash).is_none()) {
        let f = crate::auth::classify(e.hash);
        let w = match f {
            Format::Bcrypt => crate::auth::bcrypt_cost(e.hash).unwrap_or(0),
            _ => crate::auth::sha_rounds(e.hash),
        };
        match kinds.iter_mut().find(|k| k.0 == (f, w)) {
            Some(k) => k.1 += 1,
            None => kinds.push(((f, w), 1, e.hash)),
        }
    }
    let mut best: Option<&((Format, u32), usize, &str)> = None;
    for k in &kinds {
        if best.is_none_or(|b| k.1 > b.1) {
            best = Some(k);
        }
    }
    best.map(|k| k.2)
}

impl Verifier {
    /// The work of a refusal that needs no hash check (unknown user,
    /// refused entry, refused plaintext): the same verification as the most
    /// common accepted kind of entry in the file, against one such entry,
    /// with the result thrown away. The time is then close to that of a
    /// real check of most users (design `12` §3); the fixed bcrypt dummy is
    /// used only when the file has no accepted entry.
    fn dummy_work(&self, password: &str, text: &str) {
        match representative(text) {
            Some(h) => {
                let _ = crate::auth::matches(h, crate::auth::classify(h), password);
            }
            None => {
                let _ = bcrypt::verify(password, &self.dummy);
            }
        }
    }

    pub fn verify(&self, key: &[u8; KEY_LEN], user: &str, password: &[u8]) -> Decision {
        // the user name was checked by the protocol parser; the password is
        // 1..=256 bytes there
        let Ok(pw) = std::str::from_utf8(password) else {
            return decided(Verdict::Denied, "password_not_utf8");
        };
        let (text, state) = match self.passwd.load() {
            Load::Text(t, st) => (t, st),
            Load::Unavailable(why) => return decided(Verdict::Unavailable, why),
            Load::Gone => {
                return Decision {
                    verdict: Verdict::Unavailable,
                    reason: "passwd_replaced",
                    restart: true,
                }
            }
        };
        let hash = match find(&text, user) {
            Found::One(h) => h,
            Found::None => {
                self.dummy_work(pw, &text);
                return decided(Verdict::Denied, "unknown_user");
            }
            Found::Several => {
                self.dummy_work(pw, &text);
                return decided(Verdict::Denied, "duplicate_user");
            }
            Found::Unreadable => return decided(Verdict::Unavailable, "passwd_malformed"),
        };
        if let Some(why) = entry_refusal(hash) {
            self.dummy_work(pw, &text);
            return decided(Verdict::Denied, why);
        }
        // the plaintext rules: the RPM's default password and the user name
        // as password are refused whatever the stored hash is
        if pw == crate::auth::DEFAULT_PASSWORD {
            self.dummy_work(pw, &text);
            return decided(Verdict::Denied, "default_password");
        }
        if pw == user {
            self.dummy_work(pw, &text);
            return decided(Verdict::Denied, "password_is_user_name");
        }
        let f = crate::auth::classify(hash);
        if f == crate::auth::Format::Bcrypt && password.len() > BCRYPT_MAX_PASSWORD {
            self.dummy_work(pw, &text);
            return decided(Verdict::Denied, "password_too_long_for_bcrypt");
        }
        match crate::auth::matches(hash, f, pw) {
            crate::auth::Tri::Yes => {
                // the check was made against a state read before the
                // expensive verification: read the file again and return no
                // success if anything changed meanwhile (P3-3-R1-NB01).
                // The same deadline covers this second read (the worker's
                // wall-clock check runs after the whole verification).
                let (text2, state2) = match self.passwd.load() {
                    Load::Text(t, st) => (t, st),
                    Load::Unavailable(why) => return decided(Verdict::Unavailable, why),
                    Load::Gone => {
                        return Decision {
                            verdict: Verdict::Unavailable,
                            reason: "passwd_replaced",
                            restart: true,
                        }
                    }
                };
                match find(&text2, user) {
                    Found::One(h2) if h2 == hash && state2 == state => decided(
                        Verdict::Ok(Some(authproto::fingerprint(key, user, hash, &state2))),
                        "ok",
                    ),
                    _ => decided(Verdict::Denied, "passwd_changed_during_verification"),
                }
            }
            crate::auth::Tri::No => decided(Verdict::Denied, "wrong_password"),
            crate::auth::Tri::Unknown => decided(Verdict::Denied, "unverifiable"),
        }
    }

    pub fn check(&self, key: &[u8; KEY_LEN], user: &str, fp: &[u8; FP_LEN]) -> Decision {
        let (text, state) = match self.passwd.load() {
            Load::Text(t, st) => (t, st),
            Load::Unavailable(why) => return decided(Verdict::Unavailable, why),
            Load::Gone => {
                return Decision {
                    verdict: Verdict::Unavailable,
                    reason: "passwd_replaced",
                    restart: true,
                }
            }
        };
        match find(&text, user) {
            Found::One(h) => {
                if entry_refusal(h).is_some() {
                    return decided(Verdict::Denied, "entry_no_longer_accepted");
                }
                if authproto::same(&authproto::fingerprint(key, user, h, &state), fp) {
                    decided(Verdict::Ok(None), "unchanged")
                } else {
                    // the entry or the file changed since the login
                    decided(Verdict::Denied, "passwd_changed")
                }
            }
            Found::None => decided(Verdict::Denied, "user_removed"),
            Found::Several => decided(Verdict::Denied, "duplicate_user"),
            Found::Unreadable => decided(Verdict::Unavailable, "passwd_malformed"),
        }
    }
}

/// Why a worker ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Lost,
    Protocol,
    Replaced,
    /// A verification or check ran past [`DEADLINE`]: no answer is sent.
    Deadline,
}

/// When each worker's current verification or check began, in
/// milliseconds since the process started, plus one (0: idle).
pub struct Busy {
    origin: Instant,
    starts: [AtomicU64; CONNS],
}

impl Busy {
    fn new() -> Busy {
        Busy {
            origin: Instant::now(),
            starts: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
    fn begin(&self, n: usize) -> Instant {
        self.starts[n].store(self.now_ms() + 1, Ordering::SeqCst);
        Instant::now()
    }
    fn end(&self, n: usize) {
        self.starts[n].store(0, Ordering::SeqCst);
    }
    fn overdue(&self) -> bool {
        let starts: Vec<u64> = self
            .starts
            .iter()
            .map(|a| a.load(Ordering::SeqCst))
            .collect();
        overdue(&starts, self.now_ms(), DEADLINE.as_millis() as u64)
    }
}

/// Is any piece of work (start + 1 in ms, 0 idle) older than `limit` ms?
fn overdue(starts: &[u64], now_ms: u64, limit: u64) -> bool {
    starts
        .iter()
        .any(|&s| s != 0 && now_ms.saturating_sub(s - 1) > limit)
}

fn read_line(c: &mut UnixStream, lb: &mut LineBuf) -> Result<Zeroizing<Vec<u8>>, End> {
    let mut buf = Zeroizing::new([0u8; 512]);
    loop {
        match lb.take_line() {
            Ok(Some(l)) => return Ok(l),
            Ok(None) => {}
            Err(_) => return Err(End::Protocol),
        }
        match c.read(&mut buf[..]) {
            Ok(0) => return Err(End::Lost),
            Ok(n) => lb.push(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(End::Lost),
        }
    }
}

/// Serve one connection until it ends. The first line must be the key.
fn serve(
    mut c: UnixStream,
    v: &Verifier,
    log: &Log,
    n: usize,
    busy: &Busy,
    incarnation: &[u8; INCARNATION_LEN],
) -> End {
    let mut lb = LineBuf::default();
    let key = match read_line(&mut c, &mut lb).map(|l| authproto::parse_request(&l)) {
        Ok(Some(Request::Key(k))) => Zeroizing::new(k),
        Ok(_) => return End::Protocol,
        Err(e) => return e,
    };
    if c.write_all(authproto::encode_hello(incarnation).as_bytes())
        .is_err()
    {
        return End::Lost;
    }
    loop {
        let line = match read_line(&mut c, &mut lb) {
            Ok(l) => l,
            Err(e) => return e,
        };
        let began = busy.begin(n - 1);
        let (id, d, kind) = match authproto::parse_request(&line) {
            Some(Request::Verify { id, user, password }) => {
                let d = v.verify(&key, &user, &password);
                // the user name only for a success (a failed attempt may
                // carry a password typed into the name field)
                if d.verdict != Verdict::Denied && d.verdict != Verdict::Unavailable {
                    log(&format!(
                        "nagiwrap-auth: event=verify conn={} id={} result=ok user={}",
                        n,
                        id,
                        crate::parse::sanitize(&user)
                    ));
                } else {
                    log(&format!(
                        "nagiwrap-auth: event=verify conn={} id={} result={} reason={}",
                        n,
                        id,
                        word(d.verdict),
                        d.reason
                    ));
                }
                (id, d, "verify")
            }
            Some(Request::Check { id, user, fp }) => {
                let d = v.check(&key, &user, &fp);
                if d.verdict != Verdict::Ok(None) {
                    log(&format!(
                        "nagiwrap-auth: event=check conn={} id={} result={} reason={}",
                        n,
                        id,
                        word(d.verdict),
                        d.reason
                    ));
                }
                (id, d, "check")
            }
            _ => {
                busy.end(n - 1);
                return End::Protocol;
            }
        };
        // a result past the limit is never sent (the web gave up waiting;
        // the watchdog ends the process)
        if began.elapsed() > DEADLINE {
            log(&format!(
                "nagiwrap-auth: event=deadline_exceeded conn={} id={} kind={} ms={}",
                n,
                id,
                kind,
                began.elapsed().as_millis()
            ));
            return End::Deadline;
        }
        busy.end(n - 1);
        if c.write_all(authproto::encode_reply(id, d.verdict).as_bytes())
            .is_err()
        {
            return End::Lost;
        }
        if d.restart {
            return End::Replaced;
        }
    }
}

fn word(v: Verdict) -> &'static str {
    match v {
        Verdict::Ok(_) => "ok",
        Verdict::Denied => "denied",
        Verdict::Unavailable => "unavailable",
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn random(buf: &mut [u8]) -> Result<(), ()> {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new().fill(buf).map_err(|_| ())
}

fn dummy_hash() -> Result<String, ()> {
    let mut pw = Zeroizing::new([0u8; 24]);
    let mut salt = [0u8; 16];
    random(&mut pw[..])?;
    random(&mut salt)?;
    let p = Zeroizing::new(authproto::hex_encode(&pw[..]));
    bcrypt::hash_with_salt(p.as_bytes(), DUMMY_COST, salt)
        .map(|h| h.to_string())
        .map_err(|_| ())
}

/// The peer of a connection to the web's socket must be root (systemd
/// created the listener) or the web user (test mode: this user).
#[cfg(target_os = "linux")]
fn peer_ok(c: &UnixStream, accepted: &[u32]) -> bool {
    match rustix::net::sockopt::socket_peercred(c) {
        Ok(cred) => accepted.contains(&cred.uid.as_raw()),
        Err(_) => false,
    }
}

#[cfg(not(target_os = "linux"))]
fn peer_ok(_c: &UnixStream, _accepted: &[u32]) -> bool {
    // test mode on a development host only (production needs Linux)
    true
}

fn connect_all(
    path: &str,
    accepted: &[u32],
    log: &Log,
    watchdog: &mut Option<Watchdog>,
) -> Result<Vec<UnixStream>, &'static str> {
    let mut out = Vec::new();
    let mut tries = 0;
    while out.len() < CONNS {
        if let Some(w) = watchdog {
            w.ping(log);
        }
        match UnixStream::connect(path) {
            Ok(c) => {
                if !peer_ok(&c, accepted) {
                    return Err("ipc_peer_untrusted");
                }
                out.push(c);
            }
            Err(_) => {
                tries += 1;
                if tries >= CONNECT_TRIES {
                    return Err("ipc_unreachable");
                }
                if tries == 1 {
                    log("nagiwrap-auth: event=waiting_for_web");
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    Ok(out)
}

/// The reasons of a refusal to start because the isolation is not in
/// effect (each has a message for the administrator).
pub const ISOLATION_REASONS: &[&str] = &[
    "running_as_root",
    "process_status_unreadable",
    "capabilities_present",
    "no_new_privileges_missing",
    "seccomp_not_in_effect",
    "sockets_allowed",
    "files_not_refused",
    "children_not_refused",
    "thread_not_restricted",
    "threads_before_sandbox",
    "unexpected_descriptors",
    "sandbox_failed",
    "sandbox_build_failed",
    "sandbox_unsupported_platform",
    "not_dumpable_failed",
];

pub fn refusal_message(lang: crate::report::Lang, why: &str) -> Option<String> {
    if !ISOLATION_REASONS.contains(&why) {
        return None;
    }
    Some(match lang {
        crate::report::Lang::Ja => format!(
            "nagiwrap-auth: 隔離を確認できなかったため、安全のため認証を行いません（理由: {}）。弱い設定では動作しません。",
            why
        ),
        crate::report::Lang::En => format!(
            "nagiwrap-auth: does not authenticate because its isolation could not be confirmed (reason: {}). It never works with weaker settings.",
            why
        ),
    })
}

/// What the self-check observed from inside the process.
#[derive(Clone, Debug)]
pub struct Observed {
    pub euid: u32,
    pub status: Option<crate::web::isolation::ProcStatus>,
    pub seccomp: Option<u32>,
    pub sockets_refused: bool,
    pub open_refused: bool,
    pub spawn_refused: bool,
    pub thread_refused: bool,
    /// Production: the capability bounding set must be empty too. Test
    /// mode on an ordinary account keeps the default bounding set.
    pub production: bool,
}

pub fn judge(o: &Observed) -> Result<(), &'static str> {
    if o.euid == 0 {
        return Err("running_as_root");
    }
    let s = o.status.as_ref().ok_or("process_status_unreadable")?;
    if s.cap_eff != 0 || s.cap_prm != 0 || (o.production && s.cap_bnd != 0) {
        return Err("capabilities_present");
    }
    if !s.no_new_privs {
        return Err("no_new_privileges_missing");
    }
    if o.seccomp != Some(2) {
        return Err("seccomp_not_in_effect");
    }
    if !o.sockets_refused {
        return Err("sockets_allowed");
    }
    if !o.open_refused {
        return Err("files_not_refused");
    }
    if !o.spawn_refused {
        return Err("children_not_refused");
    }
    if !o.thread_refused {
        return Err("thread_not_restricted");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_status(fd: &OwnedFd) -> Option<String> {
    let mut buf = vec![0u8; 16 * 1024];
    let mut n = 0;
    while n < buf.len() {
        match rustix::io::pread(fd, &mut buf[n..], n as u64) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => return None,
        }
    }
    buf.truncate(n);
    String::from_utf8(buf).ok()
}

#[cfg(target_os = "linux")]
fn files_refused() -> bool {
    use rustix::fs::{openat, Mode, OFlags, CWD};
    ["/", "/etc/passwd", "/proc/self/status"].iter().all(|p| {
        matches!(
            openat(CWD, *p, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()),
            Err(rustix::io::Errno::PERM)
        )
    })
}

/// Observe and judge (Linux, after the filters).
#[cfg(target_os = "linux")]
fn self_check(status_fd: &OwnedFd, production: bool) -> Result<(), &'static str> {
    let text = read_status(status_fd);
    let status = text
        .as_deref()
        .and_then(crate::web::isolation::parse_status);
    let seccomp = text.as_deref().and_then(crate::sandbox::parse_seccomp);
    let sockets_refused = crate::sandbox::sockets_refused().iter().all(|(_, r)| *r);
    let open_refused = files_refused();
    // making a process fails (clone without CLONE_THREAD, fork, execve)
    let spawn_refused = crate::host::process_creation_refused();
    let thread_refused = std::thread::Builder::new()
        .name("nagiwrap-probe".into())
        .spawn(|| crate::sandbox::sockets_refused().iter().all(|(_, r)| *r) && files_refused())
        .ok()
        .and_then(|h| h.join().ok())
        .unwrap_or(false);
    judge(&Observed {
        euid: euid(),
        status,
        seccomp,
        sockets_refused,
        open_refused,
        spawn_refused,
        thread_refused,
        production,
    })
}

fn config_arg(args: &[String]) -> Result<String, ()> {
    match args {
        [] => Ok(crate::web::config::DEFAULT_PATH.to_string()),
        [k, v] if k == "--config" => Ok(v.clone()),
        _ => Err(()),
    }
}

/// `nagiwrap __auth --config FILE`. Exit 1 when it cannot start, 2 when it
/// refuses (root, isolation not in effect), 3 when it ended to be started
/// again (systemd `Restart=always`).
pub fn auth_main(args: &[String]) -> i32 {
    let log: Log = Arc::new(|l: &str| {
        let _ = writeln!(std::io::stderr().lock(), "{}", l);
    });
    let lang = crate::env_lang(&|k| std::env::var(k).ok());
    let fail = |code: i32, why: &str| -> i32 {
        log(&format!("nagiwrap-auth: event=start_failed reason={}", why));
        if let Some(m) = refusal_message(lang, why) {
            log(&m);
        }
        code
    };
    if euid() == 0 {
        return fail(EXIT_REFUSED, "running_as_root");
    }
    let Ok(path) = config_arg(args) else {
        return fail(EXIT_START, "usage");
    };
    let cfg = match crate::web::config::load(&path) {
        Ok(c) => c,
        Err(_) => return fail(EXIT_START, "config"),
    };
    let test = cfg.test.is_some();
    if not_dumpable().is_err() {
        return fail(EXIT_REFUSED, "not_dumpable_failed");
    }
    // before the filters: the watchdog's notify socket is connected once
    // and only written on afterwards (P3-3-R1-B01)
    let mut watchdog = match Watchdog::from_env() {
        Ok(w) => w,
        Err(why) => return fail(EXIT_START, why),
    };
    let mut incarnation = [0u8; INCARNATION_LEN];
    if random(&mut incarnation).is_err() {
        return fail(EXIT_START, "random");
    }
    let rule = TreeRule {
        extra_owner: test.then(euid),
        file_forbidden: 0o022,
        single_link: true,
    };
    let passwd_fd = match crate::safefs::open_path_file(
        &cfg.auth_passwd,
        crate::auth::MAX_FILE,
        &rule,
        !test,
    ) {
        Ok(fd) => Some(fd),
        Err(e) => {
            log(&format!(
                "nagiwrap-auth: event=passwd_unusable reason={}",
                e.code()
            ));
            log(&match lang {
                    crate::report::Lang::Ja => "nagiwrap-auth: Nagios の passwd ファイルを安全に読めないため、ログインできません。所有者が root で、グループとその他の書き込みが無く、シンボリックリンクでない通常のファイルであることを確認してください（Nagiwrap はこのファイルを変更しません）。".to_string(),
                    crate::report::Lang::En => "nagiwrap-auth: the Nagios passwd file cannot be read safely, so nobody can log in. It must be a regular file owned by root, not writable by group or others, and not a symbolic link (Nagiwrap never changes it).".to_string(),
                });
            None
        }
    };
    let lifetime = passwd_fd.is_none().then_some(NO_PASSWD_LIFETIME);
    let dummy = match dummy_hash() {
        Ok(h) => h,
        Err(()) => return fail(EXIT_START, "random"),
    };
    #[cfg(target_os = "linux")]
    let status_fd = match rustix::fs::openat(
        rustix::fs::CWD,
        "/proc/self/status",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(_) => return fail(EXIT_REFUSED, "process_status_unreadable"),
    };
    // nothing but what was opened here may be held (no inherited
    // descriptor reaches the filtered process)
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let mut allowed = vec![status_fd.as_raw_fd()];
        if let Some(f) = &passwd_fd {
            allowed.push(f.as_raw_fd());
        }
        if let Some(w) = &watchdog {
            allowed.push(w.sock.as_raw_fd());
        }
        match crate::web::listen::unexpected_fds(&allowed) {
            Ok(v) if v.is_empty() => {}
            _ => return fail(EXIT_REFUSED, "unexpected_descriptors"),
        }
    }
    let mut accepted = vec![0u32];
    if let Some(w) = cfg.web_uid {
        accepted.push(w);
    }
    if test {
        accepted.push(euid());
    }
    let conns = match connect_all(&cfg.auth_ipc, &accepted, &log, &mut watchdog) {
        Ok(c) => c,
        Err(why) => return fail(EXIT_START, why),
    };
    #[cfg(target_os = "linux")]
    {
        match read_status(&status_fd).and_then(|t| crate::sandbox::parse_threads(&t)) {
            Some(1) => {}
            _ => return fail(EXIT_REFUSED, "threads_before_sandbox"),
        }
        if let Err(why) = crate::sandbox::apply(crate::sandbox::Role::Auth) {
            return fail(EXIT_REFUSED, why);
        }
        if let Err(why) = self_check(&status_fd, !test) {
            return fail(EXIT_REFUSED, why);
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !test {
            return fail(EXIT_REFUSED, "sandbox_unsupported_platform");
        }
        log("nagiwrap-auth: event=sandbox_skipped reason=test_mode_on_non_linux");
    }
    let v = Arc::new(Verifier {
        passwd: Passwd::new(passwd_fd, rule, &cfg.auth_passwd, !test),
        dummy,
    });
    log(&format!(
        "nagiwrap-auth: event=started conns={} lifetime_s={}",
        conns.len(),
        lifetime.map(|l| l.as_secs()).unwrap_or(0)
    ));
    let busy = Arc::new(Busy::new());
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel::<End>();
    for (i, c) in conns.into_iter().enumerate() {
        let (v, tx, log, busy) = (v.clone(), tx.clone(), log.clone(), busy.clone());
        if std::thread::Builder::new()
            .name(format!("nagiwrap-auth-{}", i + 1))
            .spawn(move || {
                let e = serve(c, &v, &log, i + 1, &busy, &incarnation);
                let _ = tx.send(e);
            })
            .is_err()
        {
            return fail(EXIT_START, "thread");
        }
    }
    drop(tx);
    // the monitor: the process ends (every thread with it: the caller
    // exits) when a worker ended or when a verification or check is past
    // DEADLINE (measured on the monotonic clock, which also runs while the
    // process is stopped). The systemd watchdog is the outer limit for a
    // process that cannot end itself (it is notified here while this loop
    // is healthy).
    let why = loop {
        if let Some(w) = watchdog.as_mut() {
            w.ping(&log);
        }
        match rx.recv_timeout(TICK) {
            Ok(End::Lost) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break "connection_lost"
            }
            Ok(End::Protocol) => break "protocol_error",
            Ok(End::Replaced) => break "passwd_replaced",
            Ok(End::Deadline) => break "deadline",
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if busy.overdue() {
                    break "deadline";
                }
                if lifetime.is_some_and(|l| started.elapsed() >= l) {
                    break "lifetime";
                }
            }
        }
    };
    log(&format!("nagiwrap-auth: event=restart reason={}", why));
    EXIT_RESTART
}

#[cfg(target_os = "linux")]
fn not_dumpable() -> Result<(), ()> {
    use rustix::process::{setrlimit, Resource, Rlimit};
    rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
        .map_err(|_| ())?;
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn not_dumpable() -> Result<(), ()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_work_of_a_refusal_follows_the_most_common_entry_kind() {
        let b4 = "$2y$04$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234";
        let b5 = "$2y$05$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234";
        let s6 = "$6$rounds=5000$salt$hash";
        let t =
            format!("a:{b5}\nb:{b4}\nc:{b4}\nd:{s6}\nw:$apr1$abcdefgh$0123456789abcdefghijkl\n");
        assert_eq!(representative(&t), Some(b4));
        // ties go to the kind seen first; refused entries never count
        let t = format!("a:{s6}\nb:{b5}\nw:$apr1$x$y\nx:$apr1$x$z\n");
        assert_eq!(representative(&t), Some(s6));
        // out of the work factor range: not accepted
        let t = "a:$2y$31$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234\n";
        assert_eq!(representative(t), None);
        assert_eq!(
            representative("w:$apr1$abcdefgh$0123456789abcdefghijkl\n"),
            None
        );
    }

    #[test]
    fn the_watchdog_finds_work_past_the_limit() {
        // idle workers never count
        assert!(!overdue(&[0, 0], 1_000_000, 8000));
        // started at 100 ms (stored as 101)
        assert!(!overdue(&[101, 0], 8100, 8000));
        assert!(overdue(&[101, 0], 8101, 8000));
        assert!(overdue(&[0, 101], 60_000, 8000));
        // a clock that seems to go back never underflows
        assert!(!overdue(&[5001], 10, 8000));
        let b = Busy::new();
        let t = b.begin(1);
        assert!(!b.overdue());
        b.end(1);
        assert!(t.elapsed() < DEADLINE && !b.overdue());
    }

    fn good() -> Observed {
        Observed {
            euid: 990,
            status: crate::web::isolation::parse_status(
                "CapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nNoNewPrivs:\t1\n",
            ),
            seccomp: Some(2),
            sockets_refused: true,
            open_refused: true,
            spawn_refused: true,
            thread_refused: true,
            production: true,
        }
    }

    #[test]
    fn isolation_judgement() {
        assert_eq!(judge(&good()), Ok(()));
        let with = |f: &dyn Fn(&mut Observed)| {
            let mut o = good();
            f(&mut o);
            judge(&o)
        };
        assert_eq!(with(&|o| o.euid = 0), Err("running_as_root"));
        assert_eq!(with(&|o| o.status = None), Err("process_status_unreadable"));
        assert_eq!(with(&|o| o.seccomp = Some(0)), Err("seccomp_not_in_effect"));
        assert_eq!(with(&|o| o.sockets_refused = false), Err("sockets_allowed"));
        assert_eq!(with(&|o| o.open_refused = false), Err("files_not_refused"));
        assert_eq!(
            with(&|o| o.spawn_refused = false),
            Err("children_not_refused")
        );
        assert_eq!(
            with(&|o| o.thread_refused = false),
            Err("thread_not_restricted")
        );
        let bnd = crate::web::isolation::parse_status(
            "CapPrm:\t0\nCapEff:\t0\nCapBnd:\t000001ffffffffff\nNoNewPrivs:\t1\n",
        );
        assert_eq!(
            with(&|o| o.status = bnd.clone()),
            Err("capabilities_present")
        );
        assert_eq!(
            with(&|o| {
                o.status = bnd.clone();
                o.production = false
            }),
            Ok(())
        );
        for r in ISOLATION_REASONS {
            assert!(refusal_message(crate::report::Lang::Ja, r).is_some());
        }
        assert!(refusal_message(crate::report::Lang::Ja, "config").is_none());
    }

    #[test]
    fn entry_rules() {
        assert_eq!(entry_refusal("$apr1$x$y"), Some("weak_or_unknown_format"));
        assert_eq!(entry_refusal("{SHA}abc="), Some("weak_or_unknown_format"));
        assert_eq!(
            entry_refusal("abcdefghijklm"),
            Some("weak_or_unknown_format")
        );
        assert_eq!(entry_refusal("plain"), Some("weak_or_unknown_format"));
        assert_eq!(
            entry_refusal("$2y$03$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"),
            Some("work_factor_out_of_range")
        );
        assert_eq!(
            entry_refusal("$2y$15$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"),
            Some("work_factor_out_of_range")
        );
        assert_eq!(
            entry_refusal("$2y$10$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234"),
            None
        );
        assert_eq!(
            entry_refusal("$6$rounds=999$s$h"),
            Some("work_factor_out_of_range")
        );
        assert_eq!(
            entry_refusal("$6$rounds=1000001$s$h"),
            Some("work_factor_out_of_range")
        );
        assert_eq!(entry_refusal("$6$s$h"), None);
        assert_eq!(entry_refusal("$5$rounds=1000$s$h"), None);
    }
}
