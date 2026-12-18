//! Sessions, CSRF tokens and login rate limits of the web role (Phase 3-3,
//! design `12` §8, §10, §11). Everything is in the web process's memory
//! only: no database, no file, no other service. A restart of the web
//! forgets every session (nobody stays logged in across it), which is the
//! intended behaviour.
//!
//! | item | value | why |
//! |---|---|---|
//! | session id | 32 bytes from the OS random source (`getrandom`), base64url | nothing derived from the user, the time or a counter |
//! | stored as | SHA-256 of the id | the table never holds a usable cookie value |
//! | cookie | `__Host-nagiwrap_session; Path=/; Secure; HttpOnly; SameSite=Strict` | no `Domain`, HTTPS only, no script access, never sent cross-site |
//! | idle limit | 30 minutes | design `01` §5 |
//! | absolute limit | 12 hours | design `01` §5 |
//! | sessions in all | 10,000 | memory bound (about 2 MB) |
//! | sessions per user | 16 (the oldest is ended) | one account cannot fill the table |
//! | login CSRF | signed token (HMAC-SHA256, per-start key) bound to a 16-byte pre-session cookie, 10 minutes | a login form cannot be posted from another site |
//! | logout CSRF | per-session token + `Origin` | |

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const SESSION_COOKIE: &str = "__Host-nagiwrap_session";
pub const PRE_COOKIE: &str = "__Host-nagiwrap_pre";
pub const IDLE: Duration = Duration::from_secs(30 * 60);
pub const ABSOLUTE: Duration = Duration::from_secs(12 * 60 * 60);
pub const MAX_SESSIONS: usize = 10_000;
pub const MAX_PER_USER: usize = 16;
pub const CSRF_LIFETIME: Duration = Duration::from_secs(10 * 60);

fn random<const N: usize>() -> Option<[u8; N]> {
    use ring::rand::SecureRandom;
    let mut b = [0u8; N];
    ring::rand::SystemRandom::new().fill(&mut b).ok()?;
    Some(b)
}

pub fn b64(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64<const N: usize>(s: &str) -> Option<[u8; N]> {
    use base64::Engine;
    if s.len() > 2 * N {
        return None;
    }
    let v = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()?;
    v.try_into().ok()
}

fn digest(id: &[u8; 32]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, id);
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

/// The value of one cookie from the request's `Cookie` headers. A name
/// that appears more than once is refused (no guessing which one counts).
pub fn cookie<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = None;
    for v in headers.get_all(hyper::header::COOKIE) {
        let s = v.to_str().ok()?;
        for part in s.split(';') {
            let Some((k, val)) = part.trim().split_once('=') else {
                continue;
            };
            if k == name {
                if found.is_some() {
                    return None;
                }
                found = Some(val);
            }
        }
    }
    found
}

#[derive(Clone, Debug)]
pub struct Session {
    pub user: String,
    pub fp: [u8; crate::authproto::FP_LEN],
    pub created: Instant,
    pub last: Instant,
    /// The auth generation this session was verified under (P3-3-R1-B02):
    /// a session of an earlier auth process is never accepted again.
    pub auth_gen: u64,
    /// The logout form's token (compared in constant time).
    pub csrf: [u8; 16],
}

/// A new session: the cookie value (only in the `Set-Cookie` of this one
/// response) and the logout token.
pub struct Issued {
    pub cookie: Zeroizing<String>,
}

#[derive(Default)]
pub struct Store {
    map: HashMap<[u8; 32], Session>,
    /// Counts [`Store::end_all`] (P3-3-B01): a login whose verification
    /// began before the last one gets no session.
    epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueErr {
    Full,
    Random,
}

impl Store {
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn expired(s: &Session, now: Instant) -> bool {
        now.saturating_duration_since(s.last) >= IDLE
            || now.saturating_duration_since(s.created) >= ABSOLUTE
    }

    pub fn purge(&mut self, now: Instant) {
        self.map.retain(|_, s| !Self::expired(s, now));
    }

    /// A new session for `user` (always a new id: a session id from before
    /// the login is never kept, so a fixed id cannot be planted).
    pub fn issue(
        &mut self,
        user: &str,
        fp: [u8; crate::authproto::FP_LEN],
        auth_gen: u64,
        now: Instant,
    ) -> Result<Issued, IssueErr> {
        if self.map.len() >= MAX_SESSIONS {
            self.purge(now);
        }
        // the user's oldest sessions end beyond the per-user cap
        let mut mine: Vec<([u8; 32], Instant)> = self
            .map
            .iter()
            .filter(|(_, s)| s.user == user)
            .map(|(k, s)| (*k, s.created))
            .collect();
        if mine.len() >= MAX_PER_USER {
            mine.sort_by_key(|(_, c)| *c);
            for (k, _) in mine.iter().take(mine.len() + 1 - MAX_PER_USER) {
                self.map.remove(k);
            }
        }
        if self.map.len() >= MAX_SESSIONS {
            return Err(IssueErr::Full);
        }
        let id = Zeroizing::new(random::<32>().ok_or(IssueErr::Random)?);
        let csrf = random::<16>().ok_or(IssueErr::Random)?;
        self.map.insert(
            digest(&id),
            Session {
                user: user.to_string(),
                fp,
                created: now,
                last: now,
                auth_gen,
                csrf,
            },
        );
        Ok(Issued {
            cookie: Zeroizing::new(b64(&id[..])),
        })
    }

    fn key(value: &str) -> Option<[u8; 32]> {
        let id = Zeroizing::new(unb64::<32>(value)?);
        Some(digest(&id))
    }

    /// The live session of a cookie value (expired ones are removed). Does
    /// not count as activity: see [`Store::touch`].
    pub fn get(&mut self, value: &str, now: Instant) -> Option<Session> {
        let k = Self::key(value)?;
        let s = self.map.get(&k)?;
        if Self::expired(s, now) {
            self.map.remove(&k);
            return None;
        }
        Some(s.clone())
    }

    pub fn touch(&mut self, value: &str, now: Instant) {
        if let Some(k) = Self::key(value) {
            if let Some(s) = self.map.get_mut(&k) {
                s.last = now;
            }
        }
    }

    pub fn remove(&mut self, value: &str) -> bool {
        Self::key(value).is_some_and(|k| self.map.remove(&k).is_some())
    }

    /// End every session (P3-3-B01: the passwd file can no longer be
    /// trusted or verified). Sessions never come back: the ids are gone
    /// from memory.
    pub fn end_all(&mut self) -> usize {
        let n = self.map.len();
        self.map.clear();
        self.epoch = self.epoch.wrapping_add(1);
        n
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Right before a protected answer (P3-3-NB01): is the session of
    /// `value` still there, unexpired, and the one that was checked (same
    /// user and fingerprint)? A session logged out, expired or ended while
    /// the check waited for the auth role gives `false`. Counts as activity
    /// when it gives `true`.
    pub fn confirm(&mut self, value: &str, checked: &Session, now: Instant) -> bool {
        let Some(k) = Self::key(value) else {
            return false;
        };
        let Some(s) = self.map.get_mut(&k) else {
            return false;
        };
        if Self::expired(s, now) {
            self.map.remove(&k);
            return false;
        }
        if s.user != checked.user
            || !crate::authproto::same(&s.fp, &checked.fp)
            || s.created != checked.created
        {
            return false;
        }
        s.last = now;
        true
    }
}

/// Signed login CSRF tokens: `ts.mac`, where `mac` = HMAC(key, "login" ‖
/// pre ‖ ts) and `pre` is the random value of the pre-session cookie. No
/// server state per visitor.
pub struct Csrf {
    key: ring::hmac::Key,
}

impl Csrf {
    pub fn new() -> Option<Csrf> {
        let k = Zeroizing::new(random::<32>()?);
        Some(Csrf {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &k[..]),
        })
    }

    pub fn new_pre() -> Option<String> {
        Some(b64(&random::<16>()?))
    }

    fn message(pre: &[u8; 16], ts: u64) -> Vec<u8> {
        let mut m = b"nagiwrap-login-csrf-v1\0".to_vec();
        m.extend_from_slice(pre);
        m.extend_from_slice(&ts.to_be_bytes());
        m
    }

    pub fn token(&self, pre: &str, ts: u64) -> Option<String> {
        let p = unb64::<16>(pre)?;
        let tag = ring::hmac::sign(&self.key, &Self::message(&p, ts));
        Some(format!("{}.{}", ts, b64(tag.as_ref())))
    }

    /// Valid for this pre-session cookie, issued at most
    /// [`CSRF_LIFETIME`] ago and not in the future.
    pub fn verify(&self, pre: &str, token: &str, now: u64) -> bool {
        let (Some(p), Some((ts, mac))) = (unb64::<16>(pre), token.split_once('.')) else {
            return false;
        };
        let Some(ts) = ts
            .parse::<u64>()
            .ok()
            .filter(|_| !ts.is_empty() && ts.len() <= 20 && ts.bytes().all(|b| b.is_ascii_digit()))
        else {
            return false;
        };
        if ts > now || now - ts > CSRF_LIFETIME.as_secs() {
            return false;
        }
        let Some(m) = unb64::<32>(mac) else {
            return false;
        };
        // constant-time comparison of the whole tag
        ring::hmac::verify(&self.key, &Self::message(&p, ts), &m).is_ok()
    }
}

/// Login rate limits (design `12` §8). Keys come from the TCP peer address
/// and the submitted user name only (`X-Forwarded-For` and similar headers
/// are never read). The same limits apply whether the account exists or
/// not, so the answers tell nothing about existence.
///
/// | limit | value |
/// |---|---|
/// | all attempts | 10 per second (bucket of 20) |
/// | failures per address | 20 per 15 minutes |
/// | failures per (user, address) | 5 per 15 minutes |
/// | per user, from addresses without a recent success for that user | after 10 failures in 15 minutes, 1 attempt per minute |
/// | known good: (user, address) with a success in the last 24 hours | not held back by the address and user limits (the (user, address) limit still applies) |
/// | tables | 4,096 entries each, oldest dropped first |
///
/// No limit locks an account for longer than the 15-minute window, and an
/// address that recently logged in as the user is not slowed down by
/// failures from elsewhere, so a third party cannot lock an account out.
pub struct Limiter {
    tokens: f64,
    refilled: Instant,
    per_ip: Window<IpAddr>,
    per_pair: Window<(String, IpAddr)>,
    per_user: Window<String>,
    user_last_try: HashMap<String, Instant>,
    known_good: HashMap<(String, IpAddr), Instant>,
}

pub const RATE_PER_SEC: f64 = 10.0;
pub const BURST: f64 = 20.0;
pub const WINDOW: Duration = Duration::from_secs(15 * 60);
pub const IP_FAILURES: usize = 20;
pub const PAIR_FAILURES: usize = 5;
pub const USER_FAILURES: usize = 10;
pub const USER_SLOW_INTERVAL: Duration = Duration::from_secs(60);
pub const GOOD_FOR: Duration = Duration::from_secs(24 * 60 * 60);
pub const MAX_TABLE: usize = 4096;
/// Failures remembered per key (the highest limit).
const MAX_EVENTS: usize = 20;

struct Window<K> {
    map: HashMap<K, VecDeque<Instant>>,
}

impl<K: std::hash::Hash + Eq + Clone> Window<K> {
    fn new() -> Self {
        Window {
            map: HashMap::new(),
        }
    }
    fn count(&mut self, k: &K, now: Instant) -> usize {
        let Some(q) = self.map.get_mut(k) else {
            return 0;
        };
        while q
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= WINDOW)
        {
            q.pop_front();
        }
        let n = q.len();
        if n == 0 {
            self.map.remove(k);
        }
        n
    }
    fn add(&mut self, k: K, now: Instant) {
        if !self.map.contains_key(&k) && self.map.len() >= MAX_TABLE {
            self.map.retain(|_, q| {
                q.back()
                    .is_some_and(|t| now.saturating_duration_since(*t) < WINDOW)
            });
            if self.map.len() >= MAX_TABLE {
                // drop the entry whose last failure is the oldest
                if let Some(old) = self
                    .map
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
                {
                    self.map.remove(&old);
                }
            }
        }
        let q = self.map.entry(k).or_default();
        q.push_back(now);
        while q.len() > MAX_EVENTS {
            q.pop_front();
        }
    }
    fn len(&self) -> usize {
        self.map.len()
    }
}

/// Why an attempt is not passed to the auth role.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limited {
    Global,
    Address,
    UserAddress,
    User,
}

impl Limited {
    pub fn code(self) -> &'static str {
        match self {
            Limited::Global => "rate_global",
            Limited::Address => "rate_address",
            Limited::UserAddress => "rate_user_address",
            Limited::User => "rate_user",
        }
    }
}

impl Limiter {
    pub fn new(now: Instant) -> Limiter {
        Limiter {
            tokens: BURST,
            refilled: now,
            per_ip: Window::new(),
            per_pair: Window::new(),
            per_user: Window::new(),
            user_last_try: HashMap::new(),
            known_good: HashMap::new(),
        }
    }

    /// May this attempt go to the auth role? Counts it against the global
    /// rate when it may.
    pub fn admit(&mut self, user: &str, ip: IpAddr, now: Instant) -> Result<(), Limited> {
        let el = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.tokens = (self.tokens + el * RATE_PER_SEC).min(BURST);
        self.refilled = now;
        if self.tokens < 1.0 {
            return Err(Limited::Global);
        }
        let pair = (user.to_string(), ip);
        if self.per_pair.count(&pair, now) >= PAIR_FAILURES {
            return Err(Limited::UserAddress);
        }
        // an address that recently logged in as this user is not held back
        // by failures of others (from the same address, or anywhere): a
        // third party cannot lock the user out. The (user, address) limit
        // above still applies to it.
        let good = self
            .known_good
            .get(&pair)
            .is_some_and(|t| now.saturating_duration_since(*t) < GOOD_FOR);
        if !good && self.per_ip.count(&ip, now) >= IP_FAILURES {
            return Err(Limited::Address);
        }
        if !good && self.per_user.count(&user.to_string(), now) >= USER_FAILURES {
            if let Some(t) = self.user_last_try.get(user) {
                if now.saturating_duration_since(*t) < USER_SLOW_INTERVAL {
                    return Err(Limited::User);
                }
            }
            if self.user_last_try.len() >= MAX_TABLE {
                self.user_last_try
                    .retain(|_, t| now.saturating_duration_since(*t) < USER_SLOW_INTERVAL);
            }
            if self.user_last_try.len() < MAX_TABLE {
                self.user_last_try.insert(user.to_string(), now);
            }
        }
        self.tokens -= 1.0;
        Ok(())
    }

    /// A refused attempt (wrong password, unknown user, refused entry,
    /// malformed name: all the same).
    pub fn failed(&mut self, user: &str, ip: IpAddr, now: Instant) {
        self.per_ip.add(ip, now);
        self.per_pair.add((user.to_string(), ip), now);
        self.per_user.add(user.to_string(), now);
    }

    pub fn succeeded(&mut self, user: &str, ip: IpAddr, now: Instant) {
        let pair = (user.to_string(), ip);
        self.per_pair.map.remove(&pair);
        if !self.known_good.contains_key(&pair) && self.known_good.len() >= MAX_TABLE {
            self.known_good
                .retain(|_, t| now.saturating_duration_since(*t) < GOOD_FOR);
            if self.known_good.len() >= MAX_TABLE {
                if let Some(old) = self
                    .known_good
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| k.clone())
                {
                    self.known_good.remove(&old);
                }
            }
        }
        self.known_good.insert(pair, now);
    }

    /// Entries held (for the memory measurements).
    pub fn sizes(&self) -> (usize, usize, usize, usize) {
        (
            self.per_ip.len(),
            self.per_pair.len(),
            self.per_user.len(),
            self.known_good.len(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FP: [u8; 16] = [3; 16];

    #[test]
    fn sessions_issue_get_expire_remove() {
        let t0 = Instant::now();
        let mut s = Store::default();
        let a = s.issue("alice", FP, 0, t0).unwrap();
        let b = s.issue("alice", FP, 0, t0).unwrap();
        assert_ne!(*a.cookie, *b.cookie, "a new id each time");
        assert_eq!(a.cookie.len(), 43);
        let got = s.get(&a.cookie, t0).unwrap();
        assert_eq!(got.user, "alice");
        // the table key is the digest, never the cookie value
        assert!(!s.map.keys().any(|k| b64(k) == *a.cookie));
        // idle expiry, and touch keeps it alive
        s.touch(&a.cookie, t0 + IDLE - Duration::from_secs(1));
        assert!(s
            .get(&a.cookie, t0 + IDLE + Duration::from_secs(10))
            .is_some());
        assert!(s.get(&b.cookie, t0 + IDLE).is_none());
        // absolute expiry whatever the activity
        let mut t = t0;
        while t < t0 + ABSOLUTE - IDLE {
            t += IDLE / 2;
            s.touch(&a.cookie, t);
        }
        assert!(s.get(&a.cookie, t0 + ABSOLUTE).is_none());
        let c = s.issue("bob", FP, 0, t0).unwrap();
        assert!(s.remove(&c.cookie));
        assert!(s.get(&c.cookie, t0).is_none(), "no revival after logout");
        assert!(!s.remove(&c.cookie));
        // forged, malformed and oversized cookie values find nothing
        for v in ["", "x", &"A".repeat(43), &"A".repeat(4000), "%%%", "a.b"] {
            assert!(s.get(v, t0).is_none(), "{}", v);
        }
    }

    #[test]
    fn session_caps() {
        let t0 = Instant::now();
        let mut s = Store::default();
        let first = s.issue("u", FP, 0, t0).unwrap();
        for i in 1..MAX_PER_USER + 3 {
            s.issue("u", FP, 0, t0 + Duration::from_millis(i as u64))
                .unwrap();
        }
        assert_eq!(s.len(), MAX_PER_USER);
        assert!(s.get(&first.cookie, t0).is_none(), "the oldest ended");
        let mut s = Store::default();
        for i in 0..MAX_SESSIONS {
            s.issue(&format!("u{}", i), FP, 0, t0).unwrap();
        }
        assert_eq!(s.issue("x", FP, 0, t0).err(), Some(IssueErr::Full));
        // expired sessions make room
        assert!(s.issue("x", FP, 0, t0 + IDLE).is_ok());
        assert_eq!(s.len(), 1);
    }

    #[test]
    fn cookies() {
        let mut h = hyper::HeaderMap::new();
        h.append(
            hyper::header::COOKIE,
            "a=1; __Host-nagiwrap_session=abc".parse().unwrap(),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), Some("abc"));
        assert_eq!(cookie(&h, PRE_COOKIE), None);
        h.append(
            hyper::header::COOKIE,
            "__Host-nagiwrap_session=def".parse().unwrap(),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), None, "two values: none");
        let mut h = hyper::HeaderMap::new();
        h.append(
            hyper::header::COOKIE,
            "nagiwrap_session=abc".parse().unwrap(),
        );
        assert_eq!(cookie(&h, SESSION_COOKIE), None, "no prefix match");
    }

    #[test]
    fn login_csrf() {
        let c = Csrf::new().unwrap();
        let pre = Csrf::new_pre().unwrap();
        let now = 1_000_000;
        let t = c.token(&pre, now).unwrap();
        assert!(c.verify(&pre, &t, now + 5));
        assert!(
            !c.verify(&pre, &t, now + CSRF_LIFETIME.as_secs() + 1),
            "expired"
        );
        assert!(!c.verify(&pre, &t, now - 1), "from the future");
        let other = Csrf::new_pre().unwrap();
        assert!(
            !c.verify(&other, &t, now),
            "bound to the pre-session cookie"
        );
        let c2 = Csrf::new().unwrap();
        assert!(!c2.verify(&pre, &t, now), "another key (a restarted web)");
        let (ts, mac) = t.split_once('.').unwrap();
        assert!(!c.verify(
            &pre,
            &format!("{}.{}", ts.parse::<u64>().unwrap() + 1, mac),
            now + 2
        ));
        for bad in [
            "",
            ".",
            "x.y",
            &format!("{}.", ts),
            &format!(".{}", mac),
            "1.AAAA",
        ] {
            assert!(!c.verify(&pre, bad, now), "{}", bad);
        }
    }

    #[test]
    fn rate_limits() {
        let t0 = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let mut l = Limiter::new(t0);
        // per (user, address)
        for i in 0..PAIR_FAILURES {
            let t = t0 + Duration::from_secs(i as u64);
            assert!(l.admit("u", ip, t).is_ok());
            l.failed("u", ip, t);
        }
        let t = t0 + Duration::from_secs(10);
        assert_eq!(l.admit("u", ip, t), Err(Limited::UserAddress));
        assert!(l.admit("v", ip, t).is_ok(), "another user from the address");
        assert!(
            l.admit("u", ip2, t).is_ok(),
            "the user from another address"
        );
        // the window ends: never permanent
        assert!(l
            .admit("u", ip, t0 + WINDOW + Duration::from_secs(5))
            .is_ok());

        // per address
        let mut l = Limiter::new(t0);
        for i in 0..IP_FAILURES {
            let t = t0 + Duration::from_secs(i as u64);
            l.admit(&format!("n{}", i), ip, t).unwrap();
            l.failed(&format!("n{}", i), ip, t);
        }
        assert_eq!(
            l.admit("other", ip, t0 + Duration::from_secs(30)),
            Err(Limited::Address)
        );
        // ... but not a user who logged in from this address before
        let mut l = Limiter::new(t0);
        l.succeeded("owner", ip, t0);
        for i in 0..IP_FAILURES {
            let t = t0 + Duration::from_secs(i as u64);
            l.admit(&format!("n{}", i), ip, t).unwrap();
            l.failed(&format!("n{}", i), ip, t);
        }
        let t = t0 + Duration::from_secs(30);
        assert_eq!(l.admit("other", ip, t), Err(Limited::Address));
        assert!(l.admit("owner", ip, t).is_ok());

        // per user, but not for an address that logged in as the user
        let mut l = Limiter::new(t0);
        l.succeeded("u", ip, t0);
        for i in 0..USER_FAILURES {
            let a: IpAddr = format!("198.51.100.{}", i + 1).parse().unwrap();
            let t = t0 + Duration::from_secs(i as u64);
            l.admit("u", a, t).unwrap();
            l.failed("u", a, t);
        }
        let t = t0 + Duration::from_secs(20);
        let stranger: IpAddr = "203.0.113.9".parse().unwrap();
        assert!(l.admit("u", stranger, t).is_ok(), "one attempt per minute");
        assert_eq!(
            l.admit("u", stranger, t + Duration::from_secs(1)),
            Err(Limited::User)
        );
        assert!(l.admit("u", stranger, t + USER_SLOW_INTERVAL).is_ok());
        assert!(
            l.admit("u", ip, t + Duration::from_secs(2)).is_ok(),
            "the user's own address is not slowed down"
        );

        // global bucket
        let mut l = Limiter::new(t0);
        let mut ok = 0;
        for i in 0..100 {
            let a: IpAddr = format!("10.0.{}.{}", i / 200, i % 200 + 1).parse().unwrap();
            if l.admit("g", a, t0).is_ok() {
                ok += 1;
            }
        }
        assert_eq!(ok, BURST as usize);
        assert!(l.admit("g", ip, t0 + Duration::from_millis(200)).is_ok());
    }

    #[test]
    fn rate_tables_are_bounded() {
        let t0 = Instant::now();
        let mut l = Limiter::new(t0);
        for i in 0..(MAX_TABLE + 500) as u32 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            l.failed(&format!("user{}", i), ip, t0);
            l.succeeded(&format!("ok{}", i), ip, t0);
        }
        let (a, b, c, d) = l.sizes();
        assert!(a <= MAX_TABLE && b <= MAX_TABLE && c <= MAX_TABLE && d <= MAX_TABLE);
    }

    /// P3-3-NB01 / B01: a session confirmed right before the protected
    /// answer must still be there, unexpired and the same one.
    #[test]
    fn confirm_after_the_check() {
        let mut st = Store::default();
        let t0 = Instant::now();
        let fp = [3u8; crate::authproto::FP_LEN];
        let i = st.issue("u", fp, 0, t0).unwrap();
        let s = st.get(&i.cookie, t0).unwrap();
        assert!(st.confirm(&i.cookie, &s, t0));
        // logged out meanwhile
        st.remove(&i.cookie);
        assert!(!st.confirm(&i.cookie, &s, t0));
        // every session ended meanwhile (and the epoch moved on)
        let i = st.issue("u", fp, 0, t0).unwrap();
        let s = st.get(&i.cookie, t0).unwrap();
        let e0 = st.epoch();
        assert_eq!(st.end_all(), 1);
        assert_ne!(st.epoch(), e0);
        assert!(!st.confirm(&i.cookie, &s, t0));
        assert!(st.is_empty());
        // expired meanwhile
        let i = st.issue("u", fp, 0, t0).unwrap();
        let s = st.get(&i.cookie, t0).unwrap();
        assert!(!st.confirm(&i.cookie, &s, t0 + IDLE));
        // another session behind the same cookie value can never be
        // confirmed for the one that was checked
        let i = st.issue("u", fp, 0, t0).unwrap();
        let mut other = st.get(&i.cookie, t0).unwrap();
        other.fp = [4u8; crate::authproto::FP_LEN];
        assert!(!st.confirm(&i.cookie, &other, t0));
        assert!(!st.confirm("not-a-cookie", &other, t0));
    }
}
