//! Signature chain of the vulnerability DB (design `05` §3–§4, Phase 2-1).
//!
//! ```text
//! root keys (embedded in the binary, TrustAnchors)
//!   ├─ sign → DB signing key certificate  (epoch, public key, validity)
//!   └─ sign → revocation list              (seq, revoked epochs, min epoch)
//! DB signing key (short-lived, named by a certificate)
//!   └─ sign → DB document (serial, validity, sources, records)
//! ```
//!
//! Signatures are minisign signatures, algorithm `ED` only: Ed25519
//! (`ed25519-dalek`, `verify_strict`) over the BLAKE2b-512 digest of the
//! signed bytes (`blake2`), plus minisign's global signature over the
//! signature and its trusted comment. The legacy non-prehashed `Ed`
//! signature algorithm is refused. No cryptographic primitive or
//! signature format is invented here; the file formats are minisign's, so
//! the signatures can be made and checked with the minisign tool.
//!
//! Signed bytes are verified first and then exactly those bytes are
//! parsed: nothing is read again after verification, so nothing can be
//! swapped in between (the caller holds the bytes in memory).
//!
//! The revocation list is signed by a root key, so a leaked DB signing key
//! is revoked without that key. Rollback protection uses the local state
//! ([`TrustState`]): a DB serial lower than an accepted one, the same
//! serial with other content, an older revocation list and a signing key
//! older than an accepted one are refused.

use crate::parse;
use crate::sjson::{self, obj};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use blake2::{Blake2b512, Digest};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};

/// Root public keys embedded in this build (minisign public key lines).
///
/// Empty: no production root key has been generated (Phase 2-1 does not
/// generate, store or distribute production keys). With no root key every
/// DB is "unverifiable" ("no trust anchor"). Test keys exist only in the
/// test code and are never compiled into the binary (tests check this).
pub const EMBEDDED_ROOT_KEYS: &[&str] = &[];

pub const MAX_BUNDLE: u64 = 32 * 1024 * 1024;
pub const MAX_DB_DOC: usize = 24 * 1024 * 1024;
const MAX_CERT: usize = 4 * 1024;
const MAX_REVOCATIONS: usize = 64 * 1024;
const MAX_SIG_TEXT: usize = 2048;
const MAX_COMMENT: usize = 1024;
const MAX_CERTS: usize = 4;
const MAX_ROOTS: usize = 4;
const MAX_REVOKED: usize = 1024;
/// A signing key certificate may not be valid for longer than this.
const MAX_CERT_VALIDITY: i64 = 400 * 86_400;
/// Accepted DBs remembered in the state (serial, digest, epoch).
pub const MAX_ACCEPTED: usize = 64;

pub const NO_TRUST_ANCHOR: &str =
    "no DB trust anchor (root public key) is configured in this build";

// ------------------------------------------------------------ minisign

/// A minisign public key: key id and Ed25519 key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub key_id: [u8; 8],
    key: VerifyingKey,
}

impl PublicKey {
    /// A minisign public key: the base64 line, optionally preceded by an
    /// `untrusted comment:` line.
    pub fn parse(text: &str) -> Result<PublicKey, String> {
        let lines: Vec<&str> = text.lines().collect();
        let b64 = match lines.as_slice() {
            [k] => *k,
            [c, k] if c.starts_with("untrusted comment: ") && c.len() <= MAX_COMMENT => *k,
            _ => return Err("public key: not a minisign public key".into()),
        };
        let bin = B64
            .decode(b64.trim_end_matches('\r'))
            .map_err(|_| "public key: invalid base64".to_string())?;
        if bin.len() != 42 || &bin[0..2] != b"Ed" {
            return Err("public key: not an Ed25519 minisign key".into());
        }
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&bin[2..10]);
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&bin[10..42]);
        let key = VerifyingKey::from_bytes(&pk)
            .map_err(|_| "public key: invalid Ed25519 point".to_string())?;
        if key.is_weak() {
            return Err("public key: weak Ed25519 key".into());
        }
        Ok(PublicKey { key_id, key })
    }

    /// The key id as minisign prints it (hex, little-endian).
    pub fn id_hex(&self) -> String {
        key_id_hex(&self.key_id)
    }

    /// Verify a minisign `ED` signature of `data` (and its global
    /// signature over the trusted comment).
    pub fn verify(&self, data: &[u8], sig: &MinisignSig) -> Result<(), String> {
        if sig.key_id != self.key_id {
            return Err("signature made by another key".into());
        }
        let digest = Blake2b512::digest(data);
        self.key
            .verify_strict(digest.as_slice(), &Signature::from_bytes(&sig.sig))
            .map_err(|_| "bad signature".to_string())?;
        let mut global = Vec::with_capacity(64 + sig.trusted_comment.len());
        global.extend_from_slice(&sig.sig);
        global.extend_from_slice(sig.trusted_comment.as_bytes());
        self.key
            .verify_strict(&global, &Signature::from_bytes(&sig.global))
            .map_err(|_| "bad global signature (trusted comment)".to_string())
    }
}

pub fn key_id_hex(id: &[u8; 8]) -> String {
    id.iter().rev().map(|b| format!("{:02X}", b)).collect()
}

/// A parsed minisign signature (algorithm `ED`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinisignSig {
    pub key_id: [u8; 8],
    sig: [u8; 64],
    pub trusted_comment: String,
    global: [u8; 64],
}

impl MinisignSig {
    pub fn parse(text: &str) -> Result<MinisignSig, String> {
        if text.len() > MAX_SIG_TEXT {
            return Err("signature: too large".into());
        }
        let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
        let [untrusted, l1, trusted, l2] = lines.as_slice() else {
            return Err("signature: not a minisign signature".into());
        };
        if !untrusted.starts_with("untrusted comment: ") || untrusted.len() > MAX_COMMENT {
            return Err("signature: missing untrusted comment line".into());
        }
        let Some(tc) = trusted.strip_prefix("trusted comment: ") else {
            return Err("signature: missing trusted comment line".into());
        };
        if tc.len() > MAX_COMMENT {
            return Err("signature: trusted comment too long".into());
        }
        let b1 = B64
            .decode(l1)
            .map_err(|_| "signature: invalid base64".to_string())?;
        let b2 = B64
            .decode(l2)
            .map_err(|_| "signature: invalid base64".to_string())?;
        if b1.len() != 74 || b2.len() != 64 {
            return Err("signature: wrong length".into());
        }
        match &b1[0..2] {
            b"ED" => {}
            b"Ed" => return Err("signature: legacy (non-prehashed) algorithm refused".into()),
            _ => return Err("signature: unsupported algorithm".into()),
        }
        let mut key_id = [0u8; 8];
        key_id.copy_from_slice(&b1[2..10]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&b1[10..74]);
        let mut global = [0u8; 64];
        global.copy_from_slice(&b2);
        Ok(MinisignSig {
            key_id,
            sig,
            trusted_comment: tc.to_string(),
            global,
        })
    }
}

// --------------------------------------------------------- trust anchors

/// The root public keys a build trusts.
#[derive(Clone, Debug, Default)]
pub struct TrustAnchors {
    roots: Vec<PublicKey>,
}

impl TrustAnchors {
    /// The anchors embedded in this build ([`EMBEDDED_ROOT_KEYS`]). A key
    /// that does not parse is a build defect: no anchor is used then.
    pub fn embedded() -> TrustAnchors {
        let keys: Result<Vec<PublicKey>, String> = EMBEDDED_ROOT_KEYS
            .iter()
            .map(|k| PublicKey::parse(k))
            .collect();
        keys.and_then(TrustAnchors::new).unwrap_or_default()
    }

    /// No anchor at all (every DB is unverifiable).
    pub const fn empty() -> TrustAnchors {
        TrustAnchors { roots: Vec::new() }
    }

    /// Anchors from explicit keys (at most 4, distinct key ids).
    pub fn new(roots: Vec<PublicKey>) -> Result<TrustAnchors, String> {
        if roots.len() > MAX_ROOTS {
            return Err("too many root keys".into());
        }
        let ids: BTreeSet<[u8; 8]> = roots.iter().map(|k| k.key_id).collect();
        if ids.len() != roots.len() {
            return Err("duplicate root key id".into());
        }
        Ok(TrustAnchors { roots })
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    pub fn ids(&self) -> Vec<String> {
        self.roots.iter().map(PublicKey::id_hex).collect()
    }

    fn by_id(&self, id: &[u8; 8]) -> Option<&PublicKey> {
        self.roots.iter().find(|k| &k.key_id == id)
    }

    fn verify(&self, data: &[u8], sig: &MinisignSig, what: &str) -> Result<(), VerifyError> {
        let root = self.by_id(&sig.key_id).ok_or_else(|| {
            VerifyError::new(
                "unknown_key",
                format!("{} is not signed by a trusted root key", what),
            )
        })?;
        root.verify(data, sig)
            .map_err(|e| VerifyError::new("bad_signature", format!("{}: {}", what, e)))
    }
}

// ------------------------------------------------------------ errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyError {
    /// Stable machine-readable reason.
    pub code: &'static str,
    /// Human-readable detail (never quotes the input).
    pub detail: String,
}

impl VerifyError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> VerifyError {
        VerifyError {
            code,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{} ({})", self.detail, self.code)
    }
}

// ------------------------------------------------------- signed documents

fn utc(v: &Value, what: &str) -> Result<i64, String> {
    v.as_str()
        .and_then(parse::parse_utc)
        .ok_or(format!("{}: invalid time", what))
}

fn uint(v: &Value, what: &str) -> Result<u64, String> {
    v.as_u64().ok_or(format!("{}: invalid number", what))
}

fn text_exact(v: &Value, want: &str, what: &str) -> Result<(), String> {
    if v.as_str() == Some(want) {
        Ok(())
    } else {
        Err(format!("{}: unsupported", what))
    }
}

/// A DB signing key certificate (signed by a root key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningCert {
    pub epoch: u64,
    pub key: PublicKey,
    pub valid_from: i64,
    pub valid_until: i64,
}

impl SigningCert {
    pub fn parse(text: &str) -> Result<SigningCert, String> {
        let v = sjson::parse(text, 1)?;
        let m = obj(
            &v,
            "certificate",
            &[
                "format",
                "version",
                "epoch",
                "public_key",
                "valid_from",
                "valid_until",
                "purpose",
            ],
        )?;
        text_exact(
            &m["format"],
            "nagiwrap-db-signing-key",
            "certificate format",
        )?;
        if m["version"].as_u64() != Some(1) {
            return Err("certificate version: unsupported".into());
        }
        text_exact(&m["purpose"], "db", "certificate purpose")?;
        let epoch = uint(&m["epoch"], "certificate epoch")?;
        let key = PublicKey::parse(m["public_key"].as_str().unwrap_or(""))?;
        let valid_from = utc(&m["valid_from"], "certificate valid_from")?;
        let valid_until = utc(&m["valid_until"], "certificate valid_until")?;
        if epoch == 0 || valid_until <= valid_from || valid_until - valid_from > MAX_CERT_VALIDITY {
            return Err("certificate: invalid epoch or validity".into());
        }
        Ok(SigningCert {
            epoch,
            key,
            valid_from,
            valid_until,
        })
    }
}

/// The revocation list (signed by a root key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocations {
    pub seq: u64,
    pub issued_at: i64,
    pub revoked_epochs: BTreeSet<u64>,
    pub min_valid_epoch: u64,
}

impl Revocations {
    pub fn parse(text: &str) -> Result<Revocations, String> {
        let v = sjson::parse(text, 2)?;
        let m = obj(
            &v,
            "revocations",
            &[
                "format",
                "version",
                "seq",
                "issued_at",
                "revoked_epochs",
                "min_valid_epoch",
            ],
        )?;
        text_exact(
            &m["format"],
            "nagiwrap-db-revocations",
            "revocations format",
        )?;
        if m["version"].as_u64() != Some(1) {
            return Err("revocations version: unsupported".into());
        }
        let arr = m["revoked_epochs"]
            .as_array()
            .filter(|a| a.len() <= MAX_REVOKED)
            .ok_or("revocations: revoked_epochs invalid")?;
        let mut revoked = BTreeSet::new();
        for e in arr {
            if !revoked.insert(uint(e, "revoked epoch")?) {
                return Err("revocations: duplicate epoch".into());
            }
        }
        Ok(Revocations {
            seq: uint(&m["seq"], "revocations seq")?,
            issued_at: utc(&m["issued_at"], "revocations issued_at")?,
            revoked_epochs: revoked,
            min_valid_epoch: uint(&m["min_valid_epoch"], "revocations min_valid_epoch")?,
        })
    }
}

// ------------------------------------------------------------ bundle

/// One signed part of a bundle: the exact signed bytes and the signature.
#[derive(Clone, Debug)]
pub struct Part {
    pub data: Vec<u8>,
    pub sig: MinisignSig,
}

/// A DB bundle: one JSON file carrying the signed DB document, the
/// signing key certificates and the revocation list, each as the exact
/// signed bytes (base64) with its minisign signature.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub db: Part,
    pub certs: Vec<Part>,
    pub revocations: Part,
}

fn part(v: &Value, what: &str, max: usize) -> Result<Part, String> {
    let m = obj(v, what, &["data", "sig"])?;
    let b64 = m["data"]
        .as_str()
        .ok_or(format!("{}: data invalid", what))?;
    if b64.len() > max.div_ceil(3) * 4 {
        return Err(format!("{}: too large", what));
    }
    let data = B64
        .decode(b64)
        .map_err(|_| format!("{}: data is not valid base64", what))?;
    if data.len() > max {
        return Err(format!("{}: too large", what));
    }
    let sig = MinisignSig::parse(m["sig"].as_str().ok_or(format!("{}: sig invalid", what))?)
        .map_err(|e| format!("{}: {}", what, e))?;
    Ok(Part { data, sig })
}

/// Size and envelope checks shared by both bundle kinds, then the JSON
/// tree (depth 3).
fn envelope(text: &str) -> Result<Value, String> {
    if text.len() as u64 > MAX_BUNDLE {
        return Err("bundle too large".into());
    }
    // The envelope has a few dozen JSON values; its large parts are
    // strings. Count values before building the tree, so an unsigned
    // input of many small values cannot use much memory (review NB-2).
    if envelope_values(text) > MAX_ENVELOPE_VALUES {
        return Err("bundle: too many JSON values".into());
    }
    sjson::parse(text, 3)
}

impl Bundle {
    pub fn parse(text: &str) -> Result<Bundle, String> {
        Bundle::from_value(&envelope(text)?)
    }

    fn from_value(v: &Value) -> Result<Bundle, String> {
        let m = obj(
            v,
            "bundle",
            &["format", "version", "db", "certs", "revocations"],
        )?;
        text_exact(&m["format"], "nagiwrap-db-bundle", "bundle format")?;
        if m["version"].as_u64() != Some(1) {
            return Err("bundle version: unsupported".into());
        }
        let certs = m["certs"]
            .as_array()
            .filter(|a| !a.is_empty() && a.len() <= MAX_CERTS)
            .ok_or("bundle: certs invalid")?
            .iter()
            .map(|c| part(c, "certificate", MAX_CERT))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Bundle {
            db: part(&m["db"], "db", MAX_DB_DOC)?,
            certs,
            revocations: part(&m["revocations"], "revocations", MAX_REVOCATIONS)?,
        })
    }
}

/// Format name of a revocation-only bundle (`01` §6.2).
pub const REVOCATION_BUNDLE: &str = "nagiwrap-db-revocation-bundle";

/// A revocation-only bundle: a root-signed revocation list without a DB
/// (`01` §6.2). It lets a leaked signing key be revoked before a new
/// legitimate DB exists, also on a host that has no DB yet.
#[derive(Clone, Debug)]
pub struct RevocationBundle {
    pub revocations: Part,
}

/// Either kind of bundle that `db import` and `db verify` accept.
#[derive(Clone, Debug)]
pub enum AnyBundle {
    Db(Box<Bundle>),
    Revocations(RevocationBundle),
}

impl AnyBundle {
    pub fn parse(text: &str) -> Result<AnyBundle, String> {
        let v = envelope(text)?;
        match v.get("format").and_then(Value::as_str) {
            Some("nagiwrap-db-bundle") => {
                Bundle::from_value(&v).map(|b| AnyBundle::Db(Box::new(b)))
            }
            Some(REVOCATION_BUNDLE) => {
                let m = obj(
                    &v,
                    "revocation bundle",
                    &["format", "version", "revocations"],
                )?;
                if m["version"].as_u64() != Some(1) {
                    return Err("revocation bundle version: unsupported".into());
                }
                Ok(AnyBundle::Revocations(RevocationBundle {
                    revocations: part(&m["revocations"], "revocations", MAX_REVOCATIONS)?,
                }))
            }
            _ => Err("bundle format: unsupported".into()),
        }
    }
}

/// Encode a revocation-only bundle (tests and the generator; signing is not
/// part of this binary).
pub fn encode_revocation_bundle(rev: (&[u8], &str)) -> String {
    json!({
        "format": REVOCATION_BUNDLE,
        "version": 1,
        "revocations": {"data": B64.encode(rev.0), "sig": rev.1},
    })
    .to_string()
}

/// Upper bound on the `,`, `[` and `{` outside strings of a bundle
/// envelope (a valid one has fewer than 40).
pub const MAX_ENVELOPE_VALUES: usize = 256;

/// Count `,`, `[` and `{` outside JSON strings (a cheap bound on the
/// number of values; malformed JSON is left to the parser).
fn envelope_values(text: &str) -> usize {
    let (mut n, mut in_str, mut esc) = (0usize, false, false);
    for b in text.bytes() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else {
            match b {
                b'"' => in_str = true,
                b',' | b'[' | b'{' => n += 1,
                _ => {}
            }
        }
    }
    n
}

/// Encode a bundle (used by tests and by future DB generation tooling;
/// signing itself is not part of this binary).
pub fn encode_bundle(db: (&[u8], &str), certs: &[(&[u8], &str)], rev: (&[u8], &str)) -> String {
    let p = |d: &[u8], s: &str| json!({"data": B64.encode(d), "sig": s});
    let v = json!({
        "format": "nagiwrap-db-bundle",
        "version": 1,
        "db": p(db.0, db.1),
        "certs": certs.iter().map(|(d, s)| p(d, s)).collect::<Vec<_>>(),
        "revocations": p(rev.0, rev.1),
    });
    v.to_string()
}

// ------------------------------------------------------------- state

/// One accepted DB in the local state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accepted {
    pub serial: u64,
    pub sha256: [u8; 32],
    pub epoch: u64,
}

/// Local trust state (design `05` §4: rollback protection). Persistent,
/// written only by `db import` (`dbstore`), always in the same store file
/// as the DB it belongs to ([`encode_store`]): the two change together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustState {
    /// Accepted DBs, ascending by serial, at most [`MAX_ACCEPTED`].
    pub accepted: Vec<Accepted>,
    /// Highest serial dropped from `accepted`, per signing key epoch. Kept
    /// per epoch so that a later revocation of that epoch also removes the
    /// floor its DBs set (P2-1-NB02).
    pub pruned: BTreeMap<u64, u64>,
    pub max_epoch: u64,
    pub revocation_seq: Option<u64>,
    pub revocation_sha256: Option<[u8; 32]>,
    pub revoked_epochs: BTreeSet<u64>,
    pub min_valid_epoch: u64,
    /// Never decreases (each import stores the later of it and the clock).
    pub last_import_at: Option<i64>,
    /// The DB in use: one of `accepted`. `None` only when no DB was ever
    /// accepted.
    pub current: Option<Accepted>,
}

pub const MAX_STATE: u64 = 256 * 1024;
/// Epochs with a pruned floor remembered in the state.
pub const MAX_PRUNED: usize = 64;
const STATE_VERSION: u64 = 2;

/// 32 bytes as 64 lowercase hexadecimal ASCII characters. Anything else,
/// including non-ASCII text of the same byte length, is an error (never a
/// panic: P2-1-NB01).
fn hex32(v: &Value, what: &str) -> Result<[u8; 32], String> {
    let bad = || format!("{}: invalid", what);
    let s = v.as_str().ok_or_else(bad)?.as_bytes();
    if s.len() != 64 || !s.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad());
    }
    let nib = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = nib(s[2 * i]) << 4 | nib(s[2 * i + 1]);
    }
    Ok(out)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn accepted_of(v: &Value, what: &str) -> Result<Accepted, String> {
    let e = obj(v, what, &["serial", "sha256", "epoch"])?;
    Ok(Accepted {
        serial: uint(&e["serial"], "state serial")?,
        sha256: hex32(&e["sha256"], "state sha256")?,
        epoch: uint(&e["epoch"], "state epoch")?,
    })
}

fn accepted_json(a: &Accepted) -> Value {
    json!({"serial": a.serial, "sha256": hex(&a.sha256), "epoch": a.epoch})
}

impl TrustState {
    pub fn parse(text: &str) -> Result<TrustState, String> {
        let v = sjson::parse(text, 3)?;
        let m = obj(
            &v,
            "state",
            &[
                "format",
                "version",
                "accepted",
                "pruned",
                "max_epoch",
                "revocation_seq",
                "revocation_sha256",
                "revoked_epochs",
                "min_valid_epoch",
                "last_import_at",
                "current",
            ],
        )?;
        text_exact(&m["format"], "nagiwrap-db-state", "state format")?;
        if m["version"].as_u64() != Some(STATE_VERSION) {
            return Err("state version: unsupported".into());
        }
        let accepted = m["accepted"]
            .as_array()
            .filter(|a| a.len() <= MAX_ACCEPTED)
            .ok_or("state: accepted invalid")?
            .iter()
            .map(|a| accepted_of(a, "state entry"))
            .collect::<Result<Vec<_>, _>>()?;
        let mut pruned = BTreeMap::new();
        for e in m["pruned"]
            .as_array()
            .filter(|a| a.len() <= MAX_PRUNED)
            .ok_or("state: pruned invalid")?
        {
            let p = obj(e, "state pruned entry", &["epoch", "serial"])?;
            let epoch = uint(&p["epoch"], "state pruned epoch")?;
            if pruned
                .insert(epoch, uint(&p["serial"], "state pruned serial")?)
                .is_some()
            {
                return Err("state: duplicate pruned epoch".into());
            }
        }
        let opt_u = |k: &str| -> Result<Option<u64>, String> {
            match &m[k] {
                Value::Null => Ok(None),
                x => uint(x, k).map(Some),
            }
        };
        let mut revoked = BTreeSet::new();
        for e in m["revoked_epochs"]
            .as_array()
            .filter(|a| a.len() <= MAX_REVOKED)
            .ok_or("state: revoked_epochs invalid")?
        {
            if !revoked.insert(uint(e, "state revoked epoch")?) {
                return Err("state: duplicate revoked epoch".into());
            }
        }
        let st = TrustState {
            accepted,
            pruned,
            max_epoch: uint(&m["max_epoch"], "state max_epoch")?,
            revocation_seq: opt_u("revocation_seq")?,
            revocation_sha256: match &m["revocation_sha256"] {
                Value::Null => None,
                x => Some(hex32(x, "state revocation_sha256")?),
            },
            revoked_epochs: revoked,
            min_valid_epoch: uint(&m["min_valid_epoch"], "state min_valid_epoch")?,
            last_import_at: match &m["last_import_at"] {
                Value::Null => None,
                x => Some(utc(x, "state last_import_at")?),
            },
            current: match &m["current"] {
                Value::Null => None,
                x => Some(accepted_of(x, "state current")?),
            },
        };
        st.consistent()?;
        Ok(st)
    }

    /// Internal consistency (P2-1-B01): a state that contradicts itself is
    /// never used, so an emptied or partly edited state cannot lower the
    /// rollback protection without being noticed.
    pub fn consistent(&self) -> Result<(), String> {
        let bad = |what: &str| Err(format!("state: {}", what));
        if self.accepted.len() > MAX_ACCEPTED
            || self.pruned.len() > MAX_PRUNED
            || self.revoked_epochs.len() > MAX_REVOKED
        {
            return bad("too many entries");
        }
        if self.accepted.windows(2).any(|w| w[0].serial >= w[1].serial) {
            return bad("accepted not strictly ascending");
        }
        if self
            .accepted
            .iter()
            .map(|a| a.epoch)
            .chain(self.pruned.keys().copied())
            .any(|e| e == 0 || e > self.max_epoch)
        {
            return bad("epoch out of range");
        }
        if self.revocation_seq.is_some() != self.revocation_sha256.is_some() {
            return bad("revocation fields inconsistent");
        }
        match &self.current {
            None if self.accepted.is_empty() && self.pruned.is_empty() => {
                // Either nothing at all, or a revocation-only state (a
                // revocation list imported before any DB, `01` §6.2): it
                // has a list and an import time, and no DB records.
                if self.max_epoch != 0 {
                    return bad("records without an accepted DB");
                }
                let revocation_only =
                    self.revocation_seq.is_some() && self.last_import_at.is_some();
                let empty = self.revocation_seq.is_none()
                    && self.last_import_at.is_none()
                    && self.revoked_epochs.is_empty()
                    && self.min_valid_epoch == 0;
                if !revocation_only && !empty {
                    return bad("records without an accepted DB");
                }
            }
            None => return bad("accepted DBs but no current DB"),
            Some(c) => {
                if !self.accepted.contains(c) {
                    return bad("current DB is not an accepted DB");
                }
                if self.revocation_seq.is_none() || self.last_import_at.is_none() {
                    return bad("accepted DB without revocation list or import time");
                }
            }
        }
        Ok(())
    }

    /// One line of JSON (the first part of the store file).
    pub fn to_json(&self) -> String {
        json!({
            "format": "nagiwrap-db-state",
            "version": STATE_VERSION,
            "accepted": self.accepted.iter().map(accepted_json).collect::<Vec<_>>(),
            "pruned": self.pruned.iter().map(|(e, s)| json!({"epoch": e, "serial": s})).collect::<Vec<_>>(),
            "max_epoch": self.max_epoch,
            "revocation_seq": self.revocation_seq,
            "revocation_sha256": self.revocation_sha256.map(|h| hex(&h)),
            "revoked_epochs": self.revoked_epochs.iter().collect::<Vec<_>>(),
            "min_valid_epoch": self.min_valid_epoch,
            "last_import_at": self.last_import_at.map(parse::fmt_utc),
            "current": self.current.as_ref().map(accepted_json),
        })
        .to_string()
    }

    /// The lowest serial a DB may have now: the highest serial, accepted or
    /// pruned, of a key that is not revoked (`revoked`, `min_epoch`: the
    /// effective revocation). A DB accepted under a key that was revoked
    /// later (for example a DB signed with a leaked key and a huge serial)
    /// does not block legitimate DBs, also after it was pruned (NB02).
    pub fn floor_serial(&self, revoked: &BTreeSet<u64>, min_epoch: u64) -> Option<u64> {
        let live = |e: u64| !revoked.contains(&e) && e >= min_epoch;
        self.accepted
            .iter()
            .filter(|a| live(a.epoch))
            .map(|a| a.serial)
            .chain(
                self.pruned
                    .iter()
                    .filter(|(e, _)| live(**e))
                    .map(|(_, s)| *s),
            )
            .max()
    }
}

// --------------------------------------------------------- store file

/// The store file: the DB in use and its rollback protection state in one
/// file, replaced by one `rename` (the single commit point, P2-1-B02).
pub const STORE: &str = "db.store";
const STORE_HEADER: &str = "nagiwrap-db-store 1";
/// Upper bound of the store file.
pub const MAX_STORE: u64 = MAX_BUNDLE + MAX_STATE + 64;

/// `header \n state-json \n bundle`.
pub fn encode_store(state: &TrustState, bundle: &str) -> String {
    format!("{}\n{}\n{}", STORE_HEADER, state.to_json(), bundle)
}

/// Split and parse a store file: the state (consistent) and the bundle
/// text (verified by the caller).
pub fn parse_store(text: &str) -> Result<(TrustState, &str), String> {
    let (head, rest) = text.split_once('\n').ok_or("store: no header")?;
    if head != STORE_HEADER {
        return Err("store: unknown format".into());
    }
    let (st, bundle) = rest.split_once('\n').ok_or("store: no state")?;
    if st.len() as u64 > MAX_STATE {
        return Err("store: state too large".into());
    }
    let state = TrustState::parse(st)?;
    // A DB store has a current DB and its bundle; a revocation-only store
    // has a revocation list and no bundle. A store with neither is never
    // written: it is damaged (an empty state must not stand in for the
    // rollback protection of a real one).
    match (&state.current, bundle.is_empty()) {
        (Some(_), false) => {}
        (None, true) if state.revocation_seq.is_some() => {}
        (None, true) => return Err("store: empty".into()),
        _ => return Err("store: the DB and its state do not match".into()),
    }
    Ok((state, bundle))
}

// ---------------------------------------------------------- verification

/// The result of a verified bundle. `doc` was parsed from exactly the
/// signed bytes whose digest is `db_sha256`.
#[derive(Clone, Debug)]
pub struct Verified {
    pub db_sha256: [u8; 32],
    pub cert: SigningCert,
    pub revocations: Revocations,
    pub revocation_sha256: [u8; 32],
    /// Effective revocation (bundle list ∪ local state).
    pub revoked_epochs: BTreeSet<u64>,
    pub min_valid_epoch: u64,
    pub doc: crate::dbdoc::DbDoc,
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

/// Verify a bundle against the anchors and the local state. Order: the
/// revocation list (root), the certificates (root), revocation of the
/// signing key, the DB signature, then the DB document (parsed from the
/// signed bytes), then serial monotonicity. Time is checked by the
/// caller ([`time_check`]) because `scan` and `db import` treat an expired
/// DB differently.
pub fn verify(
    bundle: &Bundle,
    anchors: &TrustAnchors,
    state: &TrustState,
) -> Result<Verified, VerifyError> {
    if anchors.is_empty() {
        return Err(VerifyError::new("no_trust_anchor", NO_TRUST_ANCHOR));
    }
    // 1. Revocation list.
    let r = &bundle.revocations;
    anchors.verify(&r.data, &r.sig, "revocation list")?;
    let rtext = std::str::from_utf8(&r.data)
        .map_err(|_| VerifyError::new("invalid_revocation_list", "not UTF-8"))?;
    let revocations =
        Revocations::parse(rtext).map_err(|e| VerifyError::new("invalid_revocation_list", e))?;
    let revocation_sha256 = sha256(&r.data);
    // A list older than the accepted one is not a rollback here (`01`
    // §6.2): a DB bundle carries the list of its generation time, and a
    // newer list (for example from a revocation-only bundle) stays in
    // force through the union below and in the state ([`next_state`]).
    // The same sequence number with other content is a conflict.
    if state.revocation_seq == Some(revocations.seq)
        && state.revocation_sha256 != Some(revocation_sha256)
    {
        return Err(VerifyError::new(
            "revocation_rollback",
            "revocation list has the sequence number of an accepted one but other content",
        ));
    }
    let revoked: BTreeSet<u64> = revocations
        .revoked_epochs
        .union(&state.revoked_epochs)
        .copied()
        .collect();
    let min_epoch = revocations.min_valid_epoch.max(state.min_valid_epoch);
    // The union is never truncated (a dropped entry would un-revoke a
    // key): a list that grows beyond the limit must use min_valid_epoch.
    if revoked.len() > MAX_REVOKED {
        return Err(VerifyError::new(
            "invalid_revocation_list",
            "too many revoked epochs (use min_valid_epoch)",
        ));
    }

    // 2. Certificates: every certificate must verify; the DB names one.
    let mut certs = Vec::new();
    for c in &bundle.certs {
        anchors.verify(&c.data, &c.sig, "signing key certificate")?;
        let t = std::str::from_utf8(&c.data)
            .map_err(|_| VerifyError::new("invalid_key_certificate", "not UTF-8"))?;
        let cert =
            SigningCert::parse(t).map_err(|e| VerifyError::new("invalid_key_certificate", e))?;
        if anchors.by_id(&cert.key.key_id).is_some() {
            return Err(VerifyError::new(
                "invalid_key_certificate",
                "a root key cannot be a DB signing key",
            ));
        }
        if certs
            .iter()
            .any(|x: &SigningCert| x.key.key_id == cert.key.key_id || x.epoch == cert.epoch)
        {
            return Err(VerifyError::new(
                "invalid_key_certificate",
                "duplicate signing key certificate",
            ));
        }
        certs.push(cert);
    }
    let cert = certs
        .into_iter()
        .find(|c| c.key.key_id == bundle.db.sig.key_id)
        .ok_or_else(|| {
            VerifyError::new(
                "unknown_key",
                "the DB is not signed by a key named in a certificate",
            )
        })?;
    // 3. Revocation and key rollback.
    if revoked.contains(&cert.epoch) || cert.epoch < min_epoch {
        return Err(VerifyError::new(
            "key_revoked",
            format!("DB signing key epoch {} is revoked", cert.epoch),
        ));
    }
    if cert.epoch < state.max_epoch {
        return Err(VerifyError::new(
            "key_rollback",
            "DB signing key is older than an accepted one",
        ));
    }
    // 4. DB signature, then the document from exactly those bytes.
    cert.key
        .verify(&bundle.db.data, &bundle.db.sig)
        .map_err(|e| VerifyError::new("bad_signature", format!("DB: {}", e)))?;
    let db_sha256 = sha256(&bundle.db.data);
    let dtext = std::str::from_utf8(&bundle.db.data)
        .map_err(|_| VerifyError::new("db_malformed", "DB document is not UTF-8"))?;
    let doc = crate::dbdoc::parse(dtext).map_err(|e| VerifyError::new("db_malformed", e))?;
    if doc.signing_epoch != cert.epoch {
        return Err(VerifyError::new(
            "db_malformed",
            "DB names another signing key epoch than its signature",
        ));
    }
    if doc.generated_at < cert.valid_from || doc.generated_at > cert.valid_until {
        return Err(VerifyError::new(
            "db_malformed",
            "DB was generated outside the signing key's validity",
        ));
    }
    // 5. Serial monotonicity.
    if let Some(floor) = state.floor_serial(&revoked, min_epoch) {
        if doc.serial < floor {
            return Err(VerifyError::new(
                "serial_rollback",
                format!(
                    "DB serial {} is older than an accepted DB (serial {})",
                    doc.serial, floor
                ),
            ));
        }
    }
    // An accepted DB signed by a key revoked since then does not reserve
    // its serial: the legitimate DB with that serial replaces it.
    let live = |a: &&Accepted| !revoked.contains(&a.epoch) && a.epoch >= min_epoch;
    if let Some(a) = state
        .accepted
        .iter()
        .filter(live)
        .find(|a| a.serial == doc.serial)
    {
        if a.sha256 != db_sha256 {
            return Err(VerifyError::new(
                "serial_reused",
                "DB has the serial of an accepted DB but other content",
            ));
        }
    }
    Ok(Verified {
        db_sha256,
        cert,
        revocations,
        revocation_sha256,
        revoked_epochs: revoked,
        min_valid_epoch: min_epoch,
        doc,
    })
}

/// Host clock earlier than a start time by more than this is a time
/// anomaly (the clock is never adjusted by nagiwrap).
pub const CLOCK_SKEW: i64 = 3600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeCheck {
    Ok,
    /// The host clock is before the DB's or the key's start.
    Anomaly,
    /// The DB or its signing key has expired.
    DbExpired,
    KeyExpired,
}

/// `last_import_at` is the time of the last import (local state): a clock
/// set back before it is an anomaly, so an expired DB cannot be made
/// valid again by turning the clock back.
pub fn time_check(v: &Verified, last_import_at: Option<i64>, now: i64) -> TimeCheck {
    let d = &v.doc;
    if now < d.not_before
        || last_import_at.is_some_and(|t| now + CLOCK_SKEW < t)
        || now + CLOCK_SKEW < d.generated_at
        || now + CLOCK_SKEW < v.cert.valid_from
    {
        TimeCheck::Anomaly
    } else if now > v.cert.valid_until {
        TimeCheck::KeyExpired
    } else if now > d.expires_at {
        TimeCheck::DbExpired
    } else {
        TimeCheck::Ok
    }
}

/// The state after accepting `v` at `now` (it becomes the current DB).
/// Refused only when the pruned floors of more than [`MAX_PRUNED`] live
/// epochs would have to be kept (never dropped: that would lower the
/// rollback protection).
pub fn next_state(state: &TrustState, v: &Verified, now: i64) -> Result<TrustState, VerifyError> {
    let live = |e: u64| !v.revoked_epochs.contains(&e) && e >= v.min_valid_epoch;
    let mut s = state.clone();
    let me = Accepted {
        serial: v.doc.serial,
        sha256: v.db_sha256,
        epoch: v.cert.epoch,
    };
    // an entry with this serial from a key revoked since then is replaced
    s.accepted
        .retain(|a| a.serial != me.serial || live(a.epoch));
    if !s.accepted.iter().any(|a| a.serial == me.serial) {
        s.accepted.push(me.clone());
        s.accepted.sort_by_key(|a| a.serial);
    }
    // floors of revoked keys no longer count
    s.pruned.retain(|e, _| live(*e));
    // Prune (never the DB being accepted): entries of revoked keys first,
    // they set no floor; then the lowest serial, whose floor is kept.
    while s.accepted.len() > MAX_ACCEPTED {
        let i = s
            .accepted
            .iter()
            .position(|a| *a != me && !live(a.epoch))
            .or_else(|| s.accepted.iter().position(|a| *a != me))
            .unwrap_or(0);
        let old = s.accepted.remove(i);
        if live(old.epoch) {
            let f = s.pruned.entry(old.epoch).or_insert(old.serial);
            *f = (*f).max(old.serial);
        }
    }
    if s.pruned.len() > MAX_PRUNED {
        return Err(VerifyError::new(
            "state_full",
            "too many signing key epochs with a rollback floor",
        ));
    }
    s.max_epoch = s.max_epoch.max(v.cert.epoch);
    // the newer list stays the reference (never moved back)
    if state.revocation_seq.is_none_or(|q| v.revocations.seq >= q) {
        s.revocation_seq = Some(v.revocations.seq);
        s.revocation_sha256 = Some(v.revocation_sha256);
    }
    s.revoked_epochs = v.revoked_epochs.clone();
    s.min_valid_epoch = v.min_valid_epoch;
    s.last_import_at = Some(state.last_import_at.map_or(now, |t| t.max(now)));
    s.current = Some(me);
    s.consistent()
        .map_err(|e| VerifyError::new("state_invalid", e))?;
    Ok(s)
}

/// A verified revocation-only bundle.
#[derive(Clone, Debug)]
pub struct RevocationsVerified {
    pub revocations: Revocations,
    pub sha256: [u8; 32],
    /// Effective revocation (this list ∪ local state).
    pub revoked_epochs: BTreeSet<u64>,
    pub min_valid_epoch: u64,
    /// The same list is already in force (nothing to change).
    pub already: bool,
}

/// Verify a revocation-only bundle against the anchors, the local state
/// and the clock (`01` §6.2). Root signature; then monotonicity: an older
/// list than the accepted one is refused (it would change nothing, and a
/// replayed list must never look like progress), the same sequence number
/// with other content is a conflict. The clock must not be before the
/// list's issue time or the last import (minus [`CLOCK_SKEW`]).
pub fn verify_revocations(
    rb: &RevocationBundle,
    anchors: &TrustAnchors,
    state: &TrustState,
    now: i64,
) -> Result<RevocationsVerified, VerifyError> {
    if anchors.is_empty() {
        return Err(VerifyError::new("no_trust_anchor", NO_TRUST_ANCHOR));
    }
    let r = &rb.revocations;
    anchors.verify(&r.data, &r.sig, "revocation list")?;
    let text = std::str::from_utf8(&r.data)
        .map_err(|_| VerifyError::new("invalid_revocation_list", "not UTF-8"))?;
    let revocations =
        Revocations::parse(text).map_err(|e| VerifyError::new("invalid_revocation_list", e))?;
    let sha256 = sha256(&r.data);
    let already = match state.revocation_seq {
        Some(q) if revocations.seq < q => {
            return Err(VerifyError::new(
                "revocation_rollback",
                "revocation list is older than the one in force",
            ))
        }
        Some(q) if revocations.seq == q => {
            if state.revocation_sha256 != Some(sha256) {
                return Err(VerifyError::new(
                    "revocation_rollback",
                    "revocation list has the sequence number of the one in force but other content",
                ));
            }
            true
        }
        _ => false,
    };
    if now + CLOCK_SKEW < revocations.issued_at
        || state.last_import_at.is_some_and(|t| now + CLOCK_SKEW < t)
    {
        return Err(VerifyError::new(
            "time_anomaly",
            "the host clock is before the revocation list issue time or the last import (nagiwrap never changes the clock)",
        ));
    }
    let revoked_epochs: BTreeSet<u64> = revocations
        .revoked_epochs
        .union(&state.revoked_epochs)
        .copied()
        .collect();
    if revoked_epochs.len() > MAX_REVOKED {
        return Err(VerifyError::new(
            "invalid_revocation_list",
            "too many revoked epochs (use min_valid_epoch)",
        ));
    }
    let min_valid_epoch = revocations.min_valid_epoch.max(state.min_valid_epoch);
    Ok(RevocationsVerified {
        revocations,
        sha256,
        revoked_epochs,
        min_valid_epoch,
        already,
    })
}

/// The state after applying a revocation-only bundle: the revocation part
/// changes, the DB in use (if any) and its records stay. Floors of keys
/// revoked now no longer count; nothing else is removed.
pub fn next_state_revocations(
    state: &TrustState,
    v: &RevocationsVerified,
    now: i64,
) -> Result<TrustState, VerifyError> {
    let live = |e: u64| !v.revoked_epochs.contains(&e) && e >= v.min_valid_epoch;
    let mut s = state.clone();
    s.revocation_seq = Some(v.revocations.seq);
    s.revocation_sha256 = Some(v.sha256);
    s.revoked_epochs = v.revoked_epochs.clone();
    s.min_valid_epoch = v.min_valid_epoch;
    s.pruned.retain(|e, _| live(*e));
    s.last_import_at = Some(state.last_import_at.map_or(now, |t| t.max(now)));
    s.consistent()
        .map_err(|e| VerifyError::new("state_invalid", e))?;
    Ok(s)
}

/// The store binding (P2-1-R1-NB01), the same rule for every reader and
/// for `db import`: the bundle in the store is exactly the accepted DB the
/// state names as current (digest of the signed DB bytes, serial, signing
/// key epoch), and the last import is not before the DB's generation
/// (minus [`CLOCK_SKEW`]). A revocation-only state has no bundle. Checks
/// only the binding, not signatures or time (the caller verifies those
/// when it uses the DB).
pub fn store_binding(state: &TrustState, bundle_text: &str) -> Result<(), VerifyError> {
    let mismatch = || {
        VerifyError::new(
            "state_mismatch",
            "the rollback state does not belong to the DB in use",
        )
    };
    let Some(cur) = &state.current else {
        return if bundle_text.is_empty() {
            Ok(())
        } else {
            Err(mismatch())
        };
    };
    let b = Bundle::parse(bundle_text)
        .map_err(|e| VerifyError::new("malformed_bundle", format!("DB bundle: {}", e)))?;
    if sha256(&b.db.data) != cur.sha256 {
        return Err(mismatch());
    }
    let text = std::str::from_utf8(&b.db.data)
        .map_err(|_| VerifyError::new("db_malformed", "DB document is not UTF-8"))?;
    let doc = crate::dbdoc::parse(text).map_err(|e| VerifyError::new("db_malformed", e))?;
    bound_to(
        state,
        sha256(&b.db.data),
        doc.serial,
        doc.signing_epoch,
        doc.generated_at,
    )
}

/// The rule of [`store_binding`] for a DB already parsed (a reader that
/// has verified the bundle uses the verified values; the rule is the same
/// code for both).
pub fn bound_to(
    state: &TrustState,
    db_sha256: [u8; 32],
    serial: u64,
    epoch: u64,
    generated_at: i64,
) -> Result<(), VerifyError> {
    let me = Accepted {
        serial,
        sha256: db_sha256,
        epoch,
    };
    if state.current.as_ref() != Some(&me)
        || state
            .last_import_at
            .is_none_or(|t| t + CLOCK_SKEW < generated_at)
    {
        return Err(VerifyError::new(
            "state_mismatch",
            "the rollback state does not belong to the DB in use",
        ));
    }
    Ok(())
}

/// Count of each kind of item, for status output.
pub fn summary(v: &Verified) -> BTreeMap<&'static str, usize> {
    let mut m = BTreeMap::new();
    m.insert("records", v.doc.records.len());
    m.insert("sources", v.doc.sources.len());
    m.insert("vulnerabilities", v.doc.vulns.len());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public interoperability vector of the minisign-verify crate (MIT,
    // github.com/jedisct1/rust-minisign-verify, test `verify_prehashed`):
    // a signature made by the minisign tool over the bytes "test".
    const PK: &str = "RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3";
    const SIG: &str = "untrusted comment: signature from minisign secret key\nRUQf6LRCGA9i559r3g7V1qNyJDApGip8MfqcadIgT9CuhV3EMhHoN1mGTkUidF/z7SrlQgXdy8ofjb7bNJJylDOocrCo8KLzZwo=\ntrusted comment: timestamp:1556193335\tfile:test\ny/rUw2y8/hOUYjZU71eHp/Wo1KZ40fGy2VJEDl34XMJM+TX48Ss/17u3IvIfbVR1FkZZSNCisQbuQY+bHwhEBg==\n";
    // The legacy (non-prehashed `Ed`) signature of the same vector set.
    const SIG_LEGACY: &str = "untrusted comment: signature from minisign secret key\nRWQf6LRCGA9i59SLOFxz6NxvASXDJeRtuZykwQepbDEGt87ig1BNpWaVWuNrm73YiIiJbq71Wi+dP9eKL8OC351vwIasSSbXxwA=\ntrusted comment: timestamp:1555779966\tfile:test\nQtKMXWyYcwdpZAlPF7tE2ENJkRd1ujvKjlj1m9RtHTBnZPa5WKU5uWRs5GoP5M/VqE81QFuMKI5k/SfNQUaOAA==\n";

    #[test]
    fn minisign_interop_vector() {
        let pk = PublicKey::parse(PK).unwrap();
        assert_eq!(pk.id_hex(), "E7620F1842B4E81F");
        let pk2 = PublicKey::parse(&format!(
            "untrusted comment: minisign public key E7620F1842B4E81F\n{}\n",
            PK
        ))
        .unwrap();
        assert_eq!(pk, pk2);
        let sig = MinisignSig::parse(SIG).unwrap();
        assert_eq!(sig.trusted_comment, "timestamp:1556193335\tfile:test");
        pk.verify(b"test", &sig).unwrap();
        assert!(pk.verify(b"Test", &sig).is_err());
        assert!(pk.verify(b"test\n", &sig).is_err());
        // trusted comment changed: the global signature fails
        let mut s2 = sig.clone();
        s2.trusted_comment.push('x');
        assert!(pk.verify(b"test", &s2).is_err());
        // legacy algorithm is refused at parse time
        assert!(MinisignSig::parse(SIG_LEGACY)
            .unwrap_err()
            .contains("legacy"));
    }

    #[test]
    fn malformed_signatures_and_keys() {
        assert!(PublicKey::parse("").is_err());
        assert!(PublicKey::parse("RWQf6LRCGA9i5").is_err());
        assert!(PublicKey::parse(&format!("x\n{}", PK)).is_err());
        let lines: Vec<&str> = SIG.lines().collect();
        // missing lines, swapped lines, extra line
        assert!(MinisignSig::parse(&lines[..3].join("\n")).is_err());
        assert!(MinisignSig::parse(&[lines[1], lines[0], lines[2], lines[3]].join("\n")).is_err());
        assert!(MinisignSig::parse(&format!("{}\nextra", SIG.trim_end())).is_err());
        // non-canonical base64 (trailing bits)
        let mut l1 = lines[1].to_string();
        l1.replace_range(l1.len() - 2..l1.len() - 1, "x");
        assert!(MinisignSig::parse(&[lines[0], &l1, lines[2], lines[3]].join("\n")).is_err());
        assert!(MinisignSig::parse(&"a".repeat(MAX_SIG_TEXT + 1)).is_err());
    }

    #[test]
    fn anchors() {
        let pk = PublicKey::parse(PK).unwrap();
        assert!(TrustAnchors::new(vec![pk.clone(), pk.clone()]).is_err());
        assert!(TrustAnchors::new(vec![pk.clone(); 5]).is_err());
        // this build embeds no root key
        assert!(EMBEDDED_ROOT_KEYS.is_empty());
        assert!(TrustAnchors::embedded().is_empty());
    }

    #[test]
    fn state_roundtrip_and_strictness() {
        let a3 = Accepted {
            serial: 3,
            sha256: [1; 32],
            epoch: 1,
        };
        let a9 = Accepted {
            serial: 9,
            sha256: [2; 32],
            epoch: 2,
        };
        let s = TrustState {
            accepted: vec![a3.clone(), a9.clone()],
            pruned: [(1u64, 1u64)].into_iter().collect(),
            max_epoch: 2,
            revocation_seq: Some(4),
            revocation_sha256: Some([3; 32]),
            revoked_epochs: [5u64].into_iter().collect(),
            min_valid_epoch: 1,
            last_import_at: Some(1_700_000_000),
            current: Some(a9.clone()),
        };
        let t = s.to_json();
        assert!(!t.contains('\n'));
        assert_eq!(TrustState::parse(&t).unwrap(), s);
        assert!(TrustState::parse(&t.replace("\"version\":2", "\"version\":1")).is_err());
        assert!(TrustState::parse(&t.replacen("\"serial\":9", "\"serial\":2", 1)).is_err());
        assert!(TrustState::parse("{}").is_err());
        // inconsistent states
        let mut x = s.clone();
        x.current = None;
        assert!(x.consistent().is_err());
        let mut x = s.clone();
        x.current = Some(Accepted {
            serial: 10,
            ..a9.clone()
        });
        assert!(x.consistent().is_err());
        let mut x = s.clone();
        x.max_epoch = 1;
        assert!(x.consistent().is_err());
        let mut x = s.clone();
        x.last_import_at = None;
        assert!(x.consistent().is_err());
        let x = TrustState {
            max_epoch: 3,
            ..TrustState::default()
        };
        assert!(x.consistent().is_err());
        assert!(TrustState::default().consistent().is_ok());
        // floor ignores serials of revoked keys, accepted and pruned
        let rev: BTreeSet<u64> = [2u64].into_iter().collect();
        assert_eq!(s.floor_serial(&BTreeSet::new(), 0), Some(9));
        assert_eq!(s.floor_serial(&rev, 0), Some(3));
        assert_eq!(s.floor_serial(&BTreeSet::new(), 3), None);
        assert_eq!(s.floor_serial(&BTreeSet::new(), 2), Some(9));
        // store file
        let st = encode_store(&s, "{\"x\":1}\nmore");
        let (s2, b) = parse_store(&st).unwrap();
        assert_eq!((s2, b), (s.clone(), "{\"x\":1}\nmore"));
        assert!(parse_store("nagiwrap-db-store 1\n").is_err());
        assert!(parse_store(&encode_store(&TrustState::default(), "{}")).is_err());
        assert!(parse_store(&st.replacen("store 1", "store 9", 1)).is_err());
    }

    #[test]
    fn hex32_never_panics() {
        let ok = "ab".repeat(32);
        assert!(hex32(&json!(ok), "x").is_ok());
        for bad in [
            "AB".repeat(32),
            "ab".repeat(31),
            "gg".repeat(32),
            // 64 bytes with multi-byte characters (would split a character)
            format!("{}é{}", "a".repeat(31), "b".repeat(31)),
            "é".repeat(32),
            format!("{}\u{200b}", "a".repeat(61)),
            "+1".repeat(32),
        ] {
            assert!(bad.len() >= 62);
            assert!(hex32(&json!(bad), "x").is_err(), "{:?}", bad);
        }
        assert!(hex32(&json!(5), "x").is_err());
    }
}
