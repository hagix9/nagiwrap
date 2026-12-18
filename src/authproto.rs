//! The protocol between the web role and the auth role (Phase 3-3, design
//! `12` §6). Shared by both sides; pure functions only.
//!
//! One line per message, ASCII, ending with `\n`, at most [`MAX_LINE`]
//! bytes; fields are separated by one space; binary values are lowercase
//! hexadecimal. Anything else is a protocol error, after which the
//! connection is closed (never resynchronised):
//!
//! | direction | line | meaning |
//! |---|---|---|
//! | web → auth | `K <key>` | first line: the key of the entry fingerprints (32 bytes, new at each web start) |
//! | auth → web | `H <incarnation>` | the answer to `K`: a random value, new for each auth process (16 bytes) |
//! | web → auth | `V <id> <user> <password>` | verify a password |
//! | web → auth | `C <id> <user> <fp>` | is the entry of `user` still the one with fingerprint `fp`? |
//! | auth → web | `R <id> ok <fp>` | `V`: the password is right; `fp` identifies the entry |
//! | auth → web | `R <id> ok` | `C`: unchanged |
//! | auth → web | `R <id> denied` | refused (the reason stays in auth's log) |
//! | auth → web | `R <id> unavailable` | the decision cannot be made (passwd unreadable, untrusted, …) |
//!
//! The answer is one of three words: there is no field for a hash, a file
//! name, a path, an error text or a command, so the auth role cannot be
//! used as a general helper. `id` is decimal (1 to 20 digits) and must
//! match the request it answers.
//!
//! The hello's incarnation names one auth process (Phase 3-3-R2,
//! P3-3-R1-B02): the web ends every session made under an earlier one, so a
//! restarted auth never brings an old session back.

use zeroize::Zeroizing;

pub const MAX_LINE: usize = 1024;
pub const MAX_USER: usize = 64;
pub const MAX_PASSWORD: usize = 256;
pub const KEY_LEN: usize = 32;
pub const FP_LEN: usize = 16;
/// Length of the incarnation in the hello (P3-3-R1-B02).
pub const INCARNATION_LEN: usize = 16;

/// A user name the product accepts: 1 to 64 of `A-Z a-z 0-9 . _ @ -`
/// (design `01` §4). Other names are refused without a lookup.
pub fn valid_user(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= MAX_USER
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    Key([u8; KEY_LEN]),
    Verify {
        id: u64,
        user: String,
        password: Zeroizing<Vec<u8>>,
    },
    Check {
        id: u64,
        user: String,
        fp: [u8; FP_LEN],
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// `Some(fp)` for a verification, `None` for a check.
    Ok(Option<[u8; FP_LEN]>),
    Denied,
    Unavailable,
}

pub fn hex_encode(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Lowercase hexadecimal only, even length, at most `max` decoded bytes.
pub fn hex_decode(s: &str, max: usize) -> Option<Zeroizing<Vec<u8>>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) || b.len() / 2 > max {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = Zeroizing::new(Vec::with_capacity(b.len() / 2));
    for p in b.chunks(2) {
        out.push(v(p[0])? << 4 | v(p[1])?);
    }
    Some(out)
}

fn fixed<const N: usize>(s: &str) -> Option<[u8; N]> {
    let v = hex_decode(s, N)?;
    let mut a = [0u8; N];
    if v.len() != N {
        return None;
    }
    a.copy_from_slice(&v);
    Some(a)
}

fn parse_id(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse().ok().filter(|v| *v > 0)
}

fn parse_user(s: &str) -> Option<String> {
    let v = hex_decode(s, MAX_USER)?;
    let u = std::str::from_utf8(&v).ok()?;
    valid_user(u).then(|| u.to_string())
}

/// The fields of a line: no empty field, no other separator, no control
/// character.
fn fields(line: &[u8]) -> Option<Vec<&str>> {
    let line = line.strip_suffix(b"\n")?;
    if line.len() >= MAX_LINE || line.iter().any(|b| !(0x20..0x7f).contains(b)) {
        return None;
    }
    let s = std::str::from_utf8(line).ok()?;
    let f: Vec<&str> = s.split(' ').collect();
    if f.iter().any(|x| x.is_empty()) {
        return None;
    }
    Some(f)
}

pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
    format!("K {}\n", hex_encode(key))
}

/// The hello: the incarnation of this auth process.
pub fn encode_hello(incarnation: &[u8; INCARNATION_LEN]) -> String {
    format!("H {}\n", hex_encode(incarnation))
}

/// Parse the hello (web side). `None` is a protocol error.
pub fn parse_hello(line: &[u8]) -> Option<[u8; INCARNATION_LEN]> {
    match fields(line)?.as_slice() {
        ["H", i] => fixed::<INCARNATION_LEN>(i),
        _ => None,
    }
}

pub fn encode_verify(id: u64, user: &str, password: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(
        32 + user.len() * 2 + password.len() * 2,
    ));
    s.push_str("V ");
    s.push_str(&id.to_string());
    s.push(' ');
    s.push_str(&hex_encode(user.as_bytes()));
    s.push(' ');
    let p = Zeroizing::new(hex_encode(password));
    s.push_str(&p);
    s.push('\n');
    s
}

pub fn encode_check(id: u64, user: &str, fp: &[u8; FP_LEN]) -> String {
    format!(
        "C {} {} {}\n",
        id,
        hex_encode(user.as_bytes()),
        hex_encode(fp)
    )
}

/// Parse a request line (auth side). `None` is a protocol error.
pub fn parse_request(line: &[u8]) -> Option<Request> {
    let f = fields(line)?;
    match f.as_slice() {
        ["K", k] => Some(Request::Key(fixed::<KEY_LEN>(k)?)),
        ["V", id, u, p] => {
            let password = hex_decode(p, MAX_PASSWORD)?;
            if password.is_empty() {
                return None;
            }
            Some(Request::Verify {
                id: parse_id(id)?,
                user: parse_user(u)?,
                password,
            })
        }
        ["C", id, u, fp] => Some(Request::Check {
            id: parse_id(id)?,
            user: parse_user(u)?,
            fp: fixed::<FP_LEN>(fp)?,
        }),
        _ => None,
    }
}

pub fn encode_reply(id: u64, v: Verdict) -> String {
    match v {
        Verdict::Ok(Some(fp)) => format!("R {} ok {}\n", id, hex_encode(&fp)),
        Verdict::Ok(None) => format!("R {} ok\n", id),
        Verdict::Denied => format!("R {} denied\n", id),
        Verdict::Unavailable => format!("R {} unavailable\n", id),
    }
}

/// Parse an answer (web side). `verify` says which request it answers: an
/// `ok` of a verification must carry a fingerprint, an `ok` of a check
/// must not. `None` is a protocol error.
pub fn parse_reply(line: &[u8], verify: bool) -> Option<(u64, Verdict)> {
    let f = fields(line)?;
    match f.as_slice() {
        ["R", id, "ok", fp] if verify => Some((parse_id(id)?, Verdict::Ok(Some(fixed(fp)?)))),
        ["R", id, "ok"] if !verify => Some((parse_id(id)?, Verdict::Ok(None))),
        ["R", id, "denied"] => Some((parse_id(id)?, Verdict::Denied)),
        ["R", id, "unavailable"] => Some((parse_id(id)?, Verdict::Unavailable)),
        _ => None,
    }
}

/// The entry fingerprint (Owner ruling O-P3-05, plan B; Phase 3-3-R1,
/// P3-3-B01): HMAC-SHA256 with the web's per-start key over the user name,
/// the stored hash and the state of the passwd file the entry was read
/// from ([`STATE_LEN`] bytes: device, inode, owner, group, mode, link
/// count, size, and the modification and change times to the
/// nanosecond), truncated to 16 bytes. Any change of the entry, and any
/// change of the file at all (another user added, the content rewritten,
/// the mode or owner changed, the file replaced), changes it. The change
/// time cannot be set back by a file operation, so a file changed and
/// then restored to the same bytes gives another fingerprint: a session
/// made before a change never becomes valid again. It tells nothing about
/// the hash without the key, which only the running web and auth hold in
/// memory.
pub fn fingerprint(
    key: &[u8; KEY_LEN],
    user: &str,
    hash: &str,
    state: &[u8; STATE_LEN],
) -> [u8; FP_LEN] {
    let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
    let mut ctx = ring::hmac::Context::with_key(&k);
    ctx.update(b"nagiwrap-entry-fp-v2\0");
    ctx.update(state);
    ctx.update(user.as_bytes());
    ctx.update(b"\0");
    ctx.update(hash.as_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; FP_LEN];
    out.copy_from_slice(&tag.as_ref()[..FP_LEN]);
    out
}

/// The size of the passwd file state in [`fingerprint`].
pub const STATE_LEN: usize = 11 * 8;

/// Constant-time comparison of two equal-length byte strings.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Collects bytes into lines of at most [`MAX_LINE`] bytes. The buffer is
/// cleared from memory when dropped (passwords pass through it).
pub struct LineBuf {
    buf: Zeroizing<Vec<u8>>,
}

impl Default for LineBuf {
    fn default() -> Self {
        LineBuf {
            buf: Zeroizing::new(Vec::with_capacity(MAX_LINE)),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LineErr {
    TooLong,
}

impl LineBuf {
    /// Take one complete line (with its `\n`) if there is one.
    pub fn take_line(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, LineErr> {
        match self.buf.iter().position(|b| *b == b'\n') {
            Some(i) if i < MAX_LINE => {
                let rest = Zeroizing::new(self.buf[i + 1..].to_vec());
                let mut line = Zeroizing::new(std::mem::take(&mut *self.buf));
                line.truncate(i + 1);
                *self.buf = rest.to_vec();
                Ok(Some(line))
            }
            Some(_) => Err(LineErr::TooLong),
            None if self.buf.len() >= MAX_LINE => Err(LineErr::TooLong),
            None => Ok(None),
        }
    }
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn users() {
        for u in ["a", "nagiosadmin", "ops.team_1@example-x", &"x".repeat(64)] {
            assert!(valid_user(u), "{}", u);
        }
        for u in ["", " a", "a b", "a:b", "ä", "a\n", &"x".repeat(65), "a/b"] {
            assert!(!valid_user(u), "{:?}", u);
        }
    }

    #[test]
    fn hello() {
        let i = [0xabu8; INCARNATION_LEN];
        assert_eq!(parse_hello(encode_hello(&i).as_bytes()), Some(i));
        assert_ne!(
            parse_hello(encode_hello(&[1; INCARNATION_LEN]).as_bytes()),
            Some(i)
        );
        for b in [
            &b"H\n"[..],
            b"H 1\n",
            b"H zz\n",
            b"H 00\n",
            b"H 0\n",
            b"R 1 ok\n",
            b"H 00112233445566778899aabbccddeeff00\n",
        ] {
            assert_eq!(parse_hello(b), None, "{:?}", String::from_utf8_lossy(b));
        }
    }

    #[test]
    fn request_round_trip() {
        let k = [7u8; 32];
        assert_eq!(
            parse_request(encode_key(&k).as_bytes()),
            Some(Request::Key(k))
        );
        let v = encode_verify(12, "alice", b"pw with space");
        match parse_request(v.as_bytes()).unwrap() {
            Request::Verify { id, user, password } => {
                assert_eq!(
                    (id, user.as_str(), &password[..]),
                    (12, "alice", &b"pw with space"[..])
                );
            }
            o => panic!("{:?}", o),
        }
        let c = encode_check(u64::MAX, "bob", &[1; 16]);
        assert_eq!(
            parse_request(c.as_bytes()),
            Some(Request::Check {
                id: u64::MAX,
                user: "bob".into(),
                fp: [1; 16]
            })
        );
    }

    #[test]
    fn malformed_requests() {
        let long_pw = encode_verify(1, "a", &[b'x'; MAX_PASSWORD + 1]);
        let bad: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"\n".to_vec(),
            b"V 1 61 78".to_vec(),     // no newline (truncated)
            b"V 1 61 78\r\n".to_vec(), // CR
            b"V 1  61 78\n".to_vec(),  // empty field
            b"V 0 61 78\n".to_vec(),   // id 0
            b"V 01 61 78\n".to_vec(),  // leading zero
            b"V -1 61 78\n".to_vec(),
            b"V 1 61 \n".to_vec(),
            b"V 1 61\n".to_vec(),       // missing password
            b"V 1 61 7\n".to_vec(),     // odd hex
            b"V 1 61 7G\n".to_vec(),    // not hex
            b"V 1 61 7A\n".to_vec(),    // uppercase hex
            b"V 1 2061 78\n".to_vec(),  // user " a"
            b"V 1 61 78 79\n".to_vec(), // extra field
            b"C 1 61 0011\n".to_vec(),  // short fingerprint
            b"K 00\n".to_vec(),         // short key
            b"X 1\n".to_vec(),
            b"V 1 61 78\x00\n".to_vec(),
            b"V 99999999999999999999 61 78\n".to_vec(), // > u64
            long_pw.as_bytes().to_vec(),
            format!("V 1 {} 78\n", "61".repeat(65)).into_bytes(),
        ];
        for b in bad {
            assert!(
                parse_request(&b).is_none(),
                "{:?}",
                String::from_utf8_lossy(&b)
            );
        }
        let mut huge = vec![b'V'; MAX_LINE + 10];
        huge.push(b'\n');
        assert!(parse_request(&huge).is_none());
    }

    #[test]
    fn replies() {
        let fp = [9u8; 16];
        assert_eq!(
            parse_reply(encode_reply(3, Verdict::Ok(Some(fp))).as_bytes(), true),
            Some((3, Verdict::Ok(Some(fp))))
        );
        assert_eq!(
            parse_reply(encode_reply(3, Verdict::Ok(None)).as_bytes(), false),
            Some((3, Verdict::Ok(None)))
        );
        // ok without fingerprint answers no verification, and the reverse
        assert_eq!(parse_reply(b"R 3 ok\n", true), None);
        assert_eq!(
            parse_reply(encode_reply(3, Verdict::Ok(Some(fp))).as_bytes(), false),
            None
        );
        assert_eq!(
            parse_reply(b"R 3 denied\n", true),
            Some((3, Verdict::Denied))
        );
        assert_eq!(
            parse_reply(b"R 3 unavailable\n", false),
            Some((3, Verdict::Unavailable))
        );
        for b in [
            &b"R 3 maybe\n"[..],
            b"R 3 denied x\n",
            b"R x denied\n",
            b"R 3 denied",
            b"H 1\n",
        ] {
            assert_eq!(parse_reply(b, true), None);
        }
    }

    #[test]
    fn fingerprints() {
        let k = [1u8; 32];
        let st = [7u8; STATE_LEN];
        let a = fingerprint(&k, "u", "$2y$10$aaaa", &st);
        assert_eq!(a, fingerprint(&k, "u", "$2y$10$aaaa", &st));
        assert_ne!(a, fingerprint(&k, "u", "$2y$10$aaab", &st));
        assert_ne!(a, fingerprint(&k, "v", "$2y$10$aaaa", &st));
        assert_ne!(a, fingerprint(&[2u8; 32], "u", "$2y$10$aaaa", &st));
        // any change of the file state changes it (P3-3-B01)
        let mut st2 = st;
        st2[STATE_LEN - 1] ^= 1;
        assert_ne!(a, fingerprint(&k, "u", "$2y$10$aaaa", &st2));
        // no ambiguity between user and hash
        assert_ne!(
            fingerprint(&k, "ab", "c", &st),
            fingerprint(&k, "a", "bc", &st)
        );
        assert!(same(&a, &a) && !same(&a, &[0; 16]) && !same(&a, &a[..15]));
    }

    #[test]
    fn line_buffer() {
        let mut b = LineBuf::default();
        b.push(b"H 1\nR 1 ");
        assert_eq!(&b.take_line().unwrap().unwrap()[..], b"H 1\n");
        assert_eq!(b.take_line(), Ok(None));
        b.push(b"ok\n");
        assert_eq!(&b.take_line().unwrap().unwrap()[..], b"R 1 ok\n");
        assert!(b.is_empty());
        let mut b = LineBuf::default();
        b.push(&vec![b'x'; MAX_LINE]);
        assert_eq!(b.take_line(), Err(LineErr::TooLong));
        let mut b = LineBuf::default();
        let mut v = vec![b'x'; MAX_LINE];
        v.push(b'\n');
        b.push(&v);
        assert_eq!(b.take_line(), Err(LineErr::TooLong));
    }
}
