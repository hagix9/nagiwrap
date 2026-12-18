//! TLS certificates and keys as verified generations (P3-1-B04, O-P3-04,
//! O-P3-09).
//!
//! **Generation store** (`tls_dir`, default `/var/lib/nagiwrap/tls`,
//! written only by the root CLI: `nagiwrap tls reload` and the stage step
//! before the web starts):
//!
//! | name | content |
//! |---|---|
//! | `current` | which generation is in use: its name, source, the SHA-256 of its certificate and key files together, the leaf fingerprint, `notAfter`, the names of a self-signed certificate |
//! | `gNNNNNN/cert.pem`, `gNNNNNN/key.pem` | one generation: the certificate chain and its key, always written and replaced together |
//! | `lock` | `flock` target: one stage at a time |
//! | `reload-lock` | `flock` target: one `nagiwrap tls reload` at a time, held from the stage until the web's answer is confirmed (P3-2-R1, P3-2-B03) |
//! | `.current-gNNNNNN.tmp` | the next record, while it is written (Phase 4-2-R4: one a crash left is undone by the next stage or the uninstall when it is complete and shows itself as the store's) |
//! | `.current-g000000.tmp` | Phase 4-2-R5: while such a crashed stage's new generation is removed, the record of that removal (`drop` only), so that a removal stopped part-way completes |
//!
//! A new generation is validated completely before anything is written:
//! PEM syntax, one unencrypted private key, at most 8 certificates, key and
//! leaf certificate match (SubjectPublicKeyInfo comparison by rustls; an
//! unknown result is a failure), validity period, no MD5 / SHA-1
//! signature, no RSA key below 2048 bits, and a rustls server
//! configuration can be built from it. Then:
//!
//! 1. the generation is made under its final name `gNNNNNN/` (`O_EXCL`,
//!    key 0640 or 0600), each file `fsync`ed, the directory and the store
//!    directory `fsync`ed (Phase 4-2-R4: no work name and no rename; no
//!    record names it yet);
//! 2. `.current-gNNNNNN.tmp` is written with the identities and change
//!    times of the new generation, `fsync`ed and renamed over `current`
//!    (the **switch**), then the store directory is `fsync`ed.
//!
//! A failure before the rename of `current` leaves the old generation in
//! use ([`StageError::NotSwitched`]). After it, a failed directory `fsync`
//! means the switch happened but may not survive a power loss
//! ([`StageError::NotDurable`], exit 70, never reported as success; both
//! generations are complete and valid). Old generations are removed only
//! after a durable switch; the previous one is kept (Phase 4-2-R4: their
//! removal is recorded in the switch's record as `drop` before anything
//! of them is removed). The web role reads
//! `current`, checks the digest of the generation's files against it and
//! validates the material again before using it: a damaged or partial
//! generation is never loaded, and a failed reload keeps the generation in
//! use. TLS problems never make the web serve plain HTTP.
//!
//! Private key bytes are kept in `Zeroizing` buffers, never logged, never
//! put into an error message, a status file or a command line.

use super::config::{Config, ServerName, TlsSource};
use crate::host::Unavail;
use crate::safefs::{self, TreeRule};
use rustix::fs::{AtFlags, FlockOperation, Mode, OFlags};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::Digest as _;
use std::fs::File;
use std::io::Write;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const MAX_PEM: u64 = 1024 * 1024;
const MAX_CHAIN: usize = 8;
const CURRENT: &str = "current";
const LOCK: &str = "lock";
const RELOAD_LOCK: &str = "reload-lock";
const MAGIC: &str = "nagiwrap-tls-current 1";
/// Phase 4-2-R3 (P42-R2-B01): the record also names every generation the
/// store made and still keeps, with the identity it had when made.
const MAGIC2: &str = "nagiwrap-tls-current 2";
/// Phase 4-2-R4 (P42-R3-B02): the record also names the generations whose
/// removal has begun (`drop`); the stage journal is gone.
const MAGIC3: &str = "nagiwrap-tls-current 3";
/// Upper bound on the generations one record names.
const MAX_RECORDED: usize = 64;
/// Upper bound on the size of a record (`current`).
const MAX_RECORD: u64 = 16 * 1024;
/// A self-signed certificate is renewed when fewer days than this remain.
pub const RENEW_DAYS: i64 = 30;
const SELF_SIGNED_DAYS: i64 = 397;

/// Why material was refused. Codes only: nothing of the material itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    TooLarge,
    BadPem,
    NoCertificate,
    TooManyCertificates,
    NoKey,
    MultipleKeys,
    EncryptedKey,
    UnsupportedKey,
    KeyMismatch,
    BadCertificate,
    Expired,
    NotYetValid,
    WeakSignature,
    WeakKey,
    Config,
    /// A source or generation file could not be read safely (symlink,
    /// FIFO, owner, mode, hard link, ...): the `safefs` code.
    Unreadable(&'static str),
    /// `current` is missing, malformed, or the generation's files do not
    /// match its digest.
    StoreDamaged,
    NoGeneration,
}

impl TlsError {
    pub fn code(&self) -> &'static str {
        match self {
            TlsError::TooLarge => "too_large",
            TlsError::BadPem => "bad_pem",
            TlsError::NoCertificate => "no_certificate",
            TlsError::TooManyCertificates => "too_many_certificates",
            TlsError::NoKey => "no_key",
            TlsError::MultipleKeys => "multiple_keys",
            TlsError::EncryptedKey => "encrypted_key",
            TlsError::UnsupportedKey => "unsupported_key",
            TlsError::KeyMismatch => "key_mismatch",
            TlsError::BadCertificate => "bad_certificate",
            TlsError::Expired => "expired",
            TlsError::NotYetValid => "not_yet_valid",
            TlsError::WeakSignature => "weak_signature",
            TlsError::WeakKey => "weak_key",
            TlsError::Config => "config",
            TlsError::Unreadable(c) => c,
            TlsError::StoreDamaged => "store_damaged",
            TlsError::NoGeneration => "no_generation",
        }
    }
}

/// Validated TLS material.
pub struct Material {
    pub chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    /// SHA-256 of the leaf certificate (DER), lower-case hex.
    pub fingerprint: String,
    pub not_after: i64,
}

impl std::fmt::Debug for Material {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Material")
            .field("fingerprint", &self.fingerprint)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

const WEAK_SIG_OIDS: &[&str] = &[
    "1.2.840.113549.1.1.2", // md2WithRSA
    "1.2.840.113549.1.1.4", // md5WithRSA
    "1.2.840.113549.1.1.5", // sha1WithRSA
    "1.3.14.3.2.29",        // sha1WithRSA (OIW)
    "1.2.840.10045.4.1",    // ecdsa-with-SHA1
    "1.2.840.10040.4.3",    // dsa-with-sha1
];

/// Validate a certificate chain and key (PEM) at time `now` (Unix
/// seconds). The two may be the same file.
pub fn validate(cert_pem: &[u8], key_pem: &[u8], now: i64) -> Result<Material, TlsError> {
    if cert_pem.len() as u64 > MAX_PEM || key_pem.len() as u64 > MAX_PEM {
        return Err(TlsError::TooLarge);
    }
    let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    if has(key_pem, b"ENCRYPTED") {
        return Err(TlsError::EncryptedKey);
    }
    let mut chain = Vec::new();
    for c in CertificateDer::pem_slice_iter(cert_pem) {
        let c = c.map_err(|_| TlsError::BadPem)?;
        chain.push(c);
        if chain.len() > MAX_CHAIN {
            return Err(TlsError::TooManyCertificates);
        }
    }
    if chain.is_empty() {
        return Err(TlsError::NoCertificate);
    }
    let mut keys = PrivateKeyDer::pem_slice_iter(key_pem);
    let key = match keys.next() {
        Some(Ok(k)) => k,
        Some(Err(_)) => return Err(TlsError::BadPem),
        None => return Err(TlsError::NoKey),
    };
    if keys.next().is_some() {
        return Err(TlsError::MultipleKeys);
    }
    // ring provider, as for db update (no aws-lc-rs; the deprecation is
    // about post-quantum key exchange, which ring does not offer)
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let signing = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|_| TlsError::UnsupportedKey)?;
    let ck = rustls::sign::CertifiedKey::new(chain.clone(), signing);
    // Only a positive comparison is accepted (from_der would accept
    // "unknown").
    ck.keys_match().map_err(|_| TlsError::KeyMismatch)?;
    let mut not_after = i64::MAX;
    for (i, der) in chain.iter().enumerate() {
        let (rest, cert) = x509_parser::parse_x509_certificate(der.as_ref())
            .map_err(|_| TlsError::BadCertificate)?;
        if !rest.is_empty() {
            return Err(TlsError::BadCertificate);
        }
        let oid = cert.signature_algorithm.algorithm.to_id_string();
        if WEAK_SIG_OIDS.contains(&oid.as_str()) {
            return Err(TlsError::WeakSignature);
        }
        if let Ok(x509_parser::public_key::PublicKey::RSA(k)) = cert.public_key().parsed() {
            if k.key_size() < 2048 {
                return Err(TlsError::WeakKey);
            }
        }
        if i == 0 {
            let v = cert.validity();
            if now < v.not_before.timestamp() {
                return Err(TlsError::NotYetValid);
            }
            if now > v.not_after.timestamp() {
                return Err(TlsError::Expired);
            }
            not_after = v.not_after.timestamp();
        }
    }
    let fingerprint = hex(&sha2::Sha256::digest(chain[0].as_ref()));
    let m = Material {
        chain,
        key,
        fingerprint,
        not_after,
    };
    server_config(&m)?;
    Ok(m)
}

/// The rustls server configuration: TLS 1.3 and 1.2 only, the ring
/// provider's default (safe) cipher suites, no client certificates, ALPN
/// `http/1.1` only, no early data.
pub fn server_config(m: &Material) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| TlsError::Config)?
        .with_no_client_auth()
        .with_single_cert(m.chain.clone(), m.key.clone_key())
        .map_err(|_| TlsError::Config)?;
    c.alpn_protocols = vec![b"http/1.1".to_vec()];
    c.max_early_data_size = 0;
    Ok(Arc::new(c))
}

/// Days since 1970-01-01 → (year, month, day) (proleptic Gregorian).
fn civil(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y as i32, m, d)
}

/// A self-signed certificate (ECDSA P-256, made with rcgen and ring) for
/// the configured names, valid from yesterday for 397 days. It is not
/// trusted by browsers: the administrator compares the fingerprint.
pub fn self_signed(
    names: &[ServerName],
    now: i64,
) -> Result<(String, Zeroizing<String>), TlsError> {
    let sans: Vec<String> = names.iter().map(ServerName::san).collect();
    let mut p = rcgen::CertificateParams::new(sans).map_err(|_| TlsError::Config)?;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, "Nagiwrap self-signed");
    p.distinguished_name = dn;
    let day = now.div_euclid(86_400);
    let (y, m, d) = civil(day - 1);
    p.not_before = rcgen::date_time_ymd(y, m, d);
    let (y, m, d) = civil(day + SELF_SIGNED_DAYS);
    p.not_after = rcgen::date_time_ymd(y, m, d);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|_| TlsError::Config)?;
    let cert = p.self_signed(&key).map_err(|_| TlsError::Config)?;
    Ok((cert.pem(), Zeroizing::new(key.serialize_pem())))
}

// ------------------------------------------------------------------ store

/// Points of a stage where tests inject a failure (the hook returns an
/// error) or a crash (the hook panics).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    BeforeWrite,
    BeforeFileSync,
    BeforeCurrentWrite,
    BeforeSwitch,
    BeforeDirSync,
    AfterCommit,
    /// Before each older generation is removed (after the durable switch).
    BeforePrune,
    /// Phase 4-2-R4: the removal of generations (prune, uninstall).
    /// Uninstall: before the record of the removals begun is written.
    BeforeDropRecord,
    /// Uninstall: once the removals begun are recorded (durably).
    AfterDropRecord,
    /// A generation's `key.pem` was removed.
    AfterKeyUnlink,
    /// Its `cert.pem` was removed (before its directory is synced).
    AfterCertUnlink,
    /// Its directory was synced (before it is removed).
    AfterGenDirSync,
    /// Its directory was removed.
    AfterGenRmdir,
    /// Before the record without the removed generations is written
    /// (prune), or the record itself is removed (uninstall).
    BeforeCleanRecord,
    /// After that (durably).
    AfterCleanRecord,
    /// Phase 4-2-R5: resolving what a crashed stage left. Before the
    /// intent of the removal of its new generation is written.
    BeforeTempIntent,
    /// The intent is durable (nothing removed yet).
    AfterTempIntent,
    /// The crashed stage's temporary record was removed (durably).
    AfterTempUnlink,
    /// The generations of the intent are removed: before the intent goes.
    BeforeIntentClean,
    /// The intent was removed (durably).
    AfterIntentClean,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageOutcome {
    /// A new generation is in use (durably).
    Switched {
        generation: String,
        fingerprint: String,
        pruned: usize,
        /// Older generations (with their keys) that could not be removed
        /// or listed: still on disk. Reported, never hidden (O-P3-2-01).
        prune_failed: usize,
    },
    /// The source equals the generation in use; nothing was written.
    Unchanged {
        generation: String,
        fingerprint: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageError {
    /// The new material is invalid; nothing was written.
    Invalid(TlsError),
    /// Another stage holds the lock; nothing was written.
    Locked,
    /// The store directory or its files are not usable; nothing was
    /// written.
    Store(String),
    /// Writing the new generation failed before the switch: the old
    /// generation is still in use.
    NotSwitched(String),
    /// The switch happened, but making it durable failed: it may not
    /// survive a power loss.
    NotDurable(String),
}

impl StageError {
    pub fn code(&self) -> String {
        match self {
            StageError::Invalid(e) => format!("invalid:{}", e.code()),
            StageError::Locked => "locked".into(),
            StageError::Store(_) => "store".into(),
            StageError::NotSwitched(_) => "not_switched".into(),
            StageError::NotDurable(_) => "not_durable".into(),
        }
    }
}

/// What `current` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub generation: String,
    pub source: TlsSource,
    pub digest: String,
    pub fingerprint: String,
    pub not_after: i64,
    pub names: Vec<String>,
    /// Phase 4-2-R3: the identity of the record itself (format 2): a file
    /// put at `current` by anybody else is not the store's record.
    pub self_id: Option<(u64, u64)>,
    /// Phase 4-2-R3: the generations the store made and still records
    /// (the one in use first). Empty for a record of format 1 (made
    /// before Phase 4-2-R3), which shows nothing as made by the store.
    pub gens: Vec<GenRecord>,
    /// Phase 4-2-R4: the generations the store made whose removal has
    /// begun (recorded before anything of them is removed; format 3).
    pub drops: Vec<GenRecord>,
}

impl Current {
    /// Phase 4-2-R4: every generation of the record is being removed (an
    /// uninstall that did not complete): none is in use.
    pub fn removing(&self) -> bool {
        self.gens.is_empty() && !self.drops.is_empty()
    }
}

/// Phase 4-2-R3 (P42-R2-B01): the creation evidence of one generation:
/// the device/inode of its directory and of its two files as the store
/// made them (taken from the descriptors it created them through), and the
/// digest of their contents. Only a generation that still has exactly
/// these is the store's to remove; a name, an owner or a mode never is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenRecord {
    pub name: String,
    pub dir: (u64, u64),
    pub cert: (u64, u64),
    pub key: (u64, u64),
    pub digest: String,
    /// The change times (ns) of the directory, `cert.pem` and `key.pem`
    /// once the generation was complete (Phase 4-2-R3: a file system that
    /// reuses an inode number at once, such as XFS, gives a deleted and
    /// re-created object the same device/inode; its change time differs)
    pub ctime: [i64; 3],
}

fn id_text(i: (u64, u64)) -> String {
    format!("{}:{}", i.0, i.1)
}

fn parse_id(s: &str) -> Option<(u64, u64)> {
    let (d, i) = s.split_once(':')?;
    let ok = |x: &str| !x.is_empty() && x.len() <= 20 && x.bytes().all(|b| b.is_ascii_digit());
    if !ok(d) || !ok(i) {
        return None;
    }
    Some((d.parse().ok()?, i.parse().ok()?))
}

fn parse_ctimes(s: &str) -> Option<[i64; 3]> {
    let v: Vec<&str> = s.split(',').collect();
    let one = |x: &str| {
        (!x.is_empty() && x.len() <= 19 && x.bytes().all(|b| b.is_ascii_digit()))
            .then(|| x.parse::<i64>().ok())
            .flatten()
    };
    match v.as_slice() {
        [a, b, c] => Some([one(a)?, one(b)?, one(c)?]),
        _ => None,
    }
}

fn parse_gen(v: &str) -> Result<GenRecord, TlsError> {
    let w: Vec<&str> = v.split(' ').collect();
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    match w.as_slice() {
        [name, d, c, k, digest, ct] if gen_name_ok(name) && hex64(digest) => Ok(GenRecord {
            name: name.to_string(),
            dir: parse_id(d).ok_or(TlsError::StoreDamaged)?,
            cert: parse_id(c).ok_or(TlsError::StoreDamaged)?,
            key: parse_id(k).ok_or(TlsError::StoreDamaged)?,
            digest: digest.to_string(),
            ctime: parse_ctimes(ct).ok_or(TlsError::StoreDamaged)?,
        }),
        _ => Err(TlsError::StoreDamaged),
    }
}

fn gen_name_ok(s: &str) -> bool {
    s.len() == 7 && s.starts_with('g') && s[1..].bytes().all(|b| b.is_ascii_digit())
}

fn parse_current(text: &str) -> Result<Current, TlsError> {
    let mut lines = text.lines();
    let (v2, v3) = match lines.next() {
        Some(MAGIC) => (false, false),
        Some(MAGIC2) => (true, false),
        Some(MAGIC3) => (true, true),
        _ => return Err(TlsError::StoreDamaged),
    };
    let mut kv = std::collections::BTreeMap::new();
    let mut gens: Vec<GenRecord> = Vec::new();
    let mut drops: Vec<GenRecord> = Vec::new();
    for l in lines {
        let (k, v) = l.split_once(' ').ok_or(TlsError::StoreDamaged)?;
        if (v2 && k == "gen") || (v3 && k == "drop") {
            let g = parse_gen(v)?;
            if gens.len() + drops.len() >= MAX_RECORDED
                || gens.iter().chain(&drops).any(|x| x.name == g.name)
            {
                return Err(TlsError::StoreDamaged);
            }
            if k == "gen" {
                gens.push(g);
            } else {
                drops.push(g);
            }
            continue;
        }
        if kv.insert(k, v).is_some() {
            return Err(TlsError::StoreDamaged);
        }
    }
    let get = |k: &str| kv.get(k).copied().ok_or(TlsError::StoreDamaged);
    let generation = get("generation")?.to_string();
    let digest = get("digest")?.to_string();
    let fingerprint = get("fingerprint")?.to_string();
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !gen_name_ok(&generation) || !hex64(&digest) || !hex64(&fingerprint) {
        return Err(TlsError::StoreDamaged);
    }
    let source = match get("source")? {
        "files" => TlsSource::Files,
        "self-signed" => TlsSource::SelfSigned,
        _ => return Err(TlsError::StoreDamaged),
    };
    let not_after = get("not_after")?
        .parse()
        .map_err(|_| TlsError::StoreDamaged)?;
    let names = match get("names")? {
        "-" => Vec::new(),
        n => n.split(',').map(String::from).collect(),
    };
    let self_id = if v2 {
        Some(parse_id(get("self")?).ok_or(TlsError::StoreDamaged)?)
    } else {
        None
    };
    // format 2 and 3: the generation in use is recorded first, with its
    // digest; format 3 without any kept generation: it is among those
    // being removed (an uninstall that did not complete)
    let is_it = |g: &GenRecord| g.name == generation && g.digest == digest;
    if v2 {
        let ok = match gens.first() {
            Some(g) => is_it(g),
            None => drops.iter().any(is_it),
        };
        if !ok {
            return Err(TlsError::StoreDamaged);
        }
    }
    Ok(Current {
        generation,
        source,
        digest,
        fingerprint,
        not_after,
        names,
        self_id,
        gens,
        drops,
    })
}

fn render_current(c: &Current) -> String {
    let mut gens = String::new();
    let lines = c.gens.iter().map(|g| ("gen", g));
    for (k, g) in lines.chain(c.drops.iter().map(|g| ("drop", g))) {
        gens.push_str(&format!(
            "{} {} {} {} {} {} {},{},{}\n",
            k,
            g.name,
            id_text(g.dir),
            id_text(g.cert),
            id_text(g.key),
            g.digest,
            g.ctime[0],
            g.ctime[1],
            g.ctime[2]
        ));
    }
    format!(
        "{}\nself {}\ngeneration {}\nsource {}\ndigest {}\nfingerprint {}\nnot_after {}\nnames {}\n{}",
        MAGIC3,
        c.self_id.map_or_else(|| "-".to_string(), id_text),
        c.generation,
        match c.source {
            TlsSource::Files => "files",
            TlsSource::SelfSigned => "self-signed",
        },
        c.digest,
        c.fingerprint,
        c.not_after,
        if c.names.is_empty() {
            "-".to_string()
        } else {
            c.names.join(",")
        },
        gens
    )
}

fn digest_of(cert: &[u8], key: &[u8]) -> String {
    let mut h = sha2::Sha256::new();
    h.update((cert.len() as u64).to_be_bytes());
    h.update(cert);
    h.update(key);
    hex(&h.finalize())
}

/// File rules of the store. `owner`: accepted owner besides root (the
/// test user; production: root only).
fn rules(owner: Option<u32>) -> (TreeRule, TreeRule) {
    let cert = TreeRule {
        extra_owner: owner,
        file_forbidden: 0o022,
        single_link: true,
    };
    // the key: its group (the web role) may read it, nobody else
    let key = TreeRule {
        extra_owner: owner,
        file_forbidden: 0o037,
        single_link: true,
    };
    (cert, key)
}

fn unreadable(e: Unavail) -> TlsError {
    match e {
        Unavail::NotFound => TlsError::NoGeneration,
        e => TlsError::Unreadable(e.code()),
    }
}

/// A generation as loaded by the web role.
pub struct Loaded {
    pub current: Current,
    pub material: Material,
    pub config: Arc<rustls::ServerConfig>,
}

/// Load the generation in use (web role, at start and on SIGHUP).
/// `owner`: accepted owner besides root.
pub fn load_current(tls_dir: &str, owner: Option<u32>, now: i64) -> Result<Loaded, TlsError> {
    let (cert_rule, key_rule) = rules(owner);
    let dir =
        safefs::open_tree_root(tls_dir, &cert_rule, safefs::privileged()).map_err(unreadable)?;
    let cur = safefs::read_tree_file(&dir, &[CURRENT], MAX_RECORD, &cert_rule, &mut |_| {})
        .map_err(unreadable)?;
    let current =
        parse_current(std::str::from_utf8(&cur.bytes).map_err(|_| TlsError::StoreDamaged)?)?;
    // Phase 4-2-R4: a generation whose removal has begun is never loaded
    if current.removing() {
        return Err(TlsError::NoGeneration);
    }
    let g = current.generation.as_str();
    let cert = safefs::read_tree_file(&dir, &[g, "cert.pem"], MAX_PEM, &cert_rule, &mut |_| {})
        .map_err(|e| match e {
            Unavail::NotFound => TlsError::StoreDamaged,
            e => TlsError::Unreadable(e.code()),
        })?;
    let key = safefs::read_tree_file(&dir, &[g, "key.pem"], MAX_PEM, &key_rule, &mut |_| {})
        .map_err(|e| match e {
            Unavail::NotFound => TlsError::StoreDamaged,
            e => TlsError::Unreadable(e.code()),
        })?;
    let key_bytes = Zeroizing::new(key.bytes);
    if digest_of(&cert.bytes, &key_bytes) != current.digest {
        return Err(TlsError::StoreDamaged);
    }
    let material = validate(&cert.bytes, &key_bytes, now)?;
    if material.fingerprint != current.fingerprint {
        return Err(TlsError::StoreDamaged);
    }
    let config = server_config(&material)?;
    Ok(Loaded {
        current,
        material,
        config,
    })
}

/// Read the generation in use without validating it (CLI: to know what
/// the web should report).
pub fn read_current(tls_dir: &str, owner: Option<u32>) -> Result<Current, TlsError> {
    let (rule, _) = rules(owner);
    let dir = safefs::open_tree_root(tls_dir, &rule, safefs::privileged()).map_err(unreadable)?;
    let cur = safefs::read_tree_file(&dir, &[CURRENT], MAX_RECORD, &rule, &mut |_| {})
        .map_err(unreadable)?;
    parse_current(std::str::from_utf8(&cur.bytes).map_err(|_| TlsError::StoreDamaged)?)
}

fn errno(e: rustix::io::Errno) -> String {
    std::io::Error::from(e).kind().to_string()
}

/// Open (creating one missing level) the store directory: owned by this
/// user, not writable by group or others.
fn open_store(path: &str, group: Option<u32>, strict: bool) -> Result<OwnedFd, StageError> {
    let st = |m: &str| StageError::Store(m.to_string());
    let trimmed = path.trim_end_matches('/');
    let (parent, name) = safefs::resolve_opts(trimmed, safefs::Policy::NoSymlinks, false, strict)
        .map_err(|e| StageError::Store(format!("store path: {}", e.code())))?;
    if name.is_empty() || name == "." || name == ".." {
        return Err(st("store path is not valid"));
    }
    let created = match rustix::fs::mkdirat(&parent, name.as_str(), Mode::from_raw_mode(0o700)) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(e) => {
            return Err(StageError::Store(format!(
                "cannot create the store: {}",
                errno(e)
            )))
        }
    };
    let fd = rustix::fs::openat(
        &parent,
        name.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| StageError::Store(format!("cannot open the store: {}", errno(e))))?;
    if created {
        if let Some(g) = group {
            rustix::fs::fchown(&fd, None, Some(rustix::fs::Gid::from_raw(g))).map_err(|e| {
                StageError::Store(format!("cannot set the store group: {}", errno(e)))
            })?;
        }
        let mode = if group.is_some() { 0o750 } else { 0o700 };
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode as _))
            .and_then(|_| rustix::fs::fsync(&fd))
            .and_then(|_| rustix::fs::fsync(&parent))
            .map_err(|e| StageError::Store(format!("cannot prepare the store: {}", errno(e))))?;
    }
    let s = rustix::fs::fstat(&fd).map_err(|e| StageError::Store(errno(e)))?;
    let euid = rustix::process::geteuid().as_raw();
    #[allow(clippy::unnecessary_cast)]
    let mode = s.st_mode as u32;
    if s.st_uid != euid || mode & 0o022 != 0 {
        return Err(st(
            "the store must belong to this user and not be writable by others",
        ));
    }
    Ok(fd)
}

struct Lock(#[allow(dead_code)] OwnedFd);

/// The lock of a whole `nagiwrap tls reload` (stage, request, confirmation),
/// released when dropped.
pub struct ReloadLock {
    _lock: Lock,
}

/// Take the reload lock without waiting ([`StageError::Locked`] when
/// another reload holds it). The store is created as by [`stage`].
pub fn reload_lock(cfg: &Config) -> Result<ReloadLock, StageError> {
    let strict = safefs::privileged();
    let dfd = open_store(&cfg.tls_dir, cfg.tls_group, strict)?;
    Ok(ReloadLock {
        _lock: lock_named(&dfd, RELOAD_LOCK, strict)?,
    })
}

fn lock(dfd: &OwnedFd, strict: bool) -> Result<Lock, StageError> {
    lock_named(dfd, LOCK, strict)
}

fn lock_named(dfd: &OwnedFd, name: &str, strict: bool) -> Result<Lock, StageError> {
    let fd = match rustix::fs::openat(
        dfd,
        name,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::EXIST) => {
            let (fd, m, nlink) = safefs::open_existing_at(dfd, name, strict)
                .map_err(|e| StageError::Store(format!("lock file: {}", e.code())))?;
            let euid = rustix::process::geteuid().as_raw();
            if nlink != 1 || m.uid != euid || m.mode & 0o022 != 0 {
                return Err(StageError::Store(
                    "the lock file is not a private regular file".into(),
                ));
            }
            fd
        }
        Err(e) => {
            return Err(StageError::Store(format!(
                "cannot create the lock file: {}",
                errno(e)
            )))
        }
    };
    match rustix::fs::flock(&fd, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Lock(fd)),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(StageError::Locked),
        Err(e) => Err(StageError::Store(format!("cannot lock: {}", errno(e)))),
    }
}

// ---------------------------------------------------------------------
// Phase 4-2-R3 / R4: what the store made, and nothing else.
//
// One record, `current`, is the store's evidence (Phase 4-2-R4: the stage
// journal of R3 is gone: it had no evidence of its own, P42-R3-B01). It
// names its own device/inode (`self`) and every generation the store keeps
// (`gen`, the one in use first) or has begun to remove (`drop`, Phase
// 4-2-R4), each with the device/inode and the change time of its directory
// and two files as they were once complete, and the digest of their
// contents. A generation is removed only while it still has exactly these:
// the change time tells an object re-created at a reused inode number (XFS
// reuses one at once) from the store's own. A name, an owner, a mode or a
// link count is never such evidence.
//
// Making a generation: it is created under its final name and complete
// (synced) before any record names it; it is the store's once a record
// naming it has been renamed over `current`. A stage that fails undoes its
// own work itself, through the descriptors it still holds (the inode of an
// open object cannot be reused, so its identity is still proof). A stage
// that crashes leaves either
// - a complete temporary record `.current-gNNNNNN.tmp` naming its own
//   identity: the generation it names and `current` does not is checked to
//   be still exactly as recorded; its removal is then recorded first (the
//   intent `.current-g000000.tmp`, naming it as `drop`), the temporary
//   record goes, and the generation is removed as a `drop` one, the intent
//   last (Phase 4-2-R5: a removal stopped part-way completes); or
// - a generation (perhaps with a cut temporary record) that no record
//   names: it has no evidence, is kept, and the uninstall names it.
//
// Removing a generation (prune, uninstall): the intent is recorded first
// (the generation moves to `drop`, durable before anything is removed),
// then `key.pem`, `cert.pem` and the directory are removed. A crash in
// between leaves a `drop` generation partly removed: what is left is
// removed only if each remaining file still has its recorded identity and
// change time and the directory its recorded identity, with nothing else
// in it. Only the directory's change time is not compared there (removing
// its entries changes it). Only a generation recorded as `drop` may be
// partly present; a `gen` one must be complete.
//
// Race windows (P42-R2-NB01): every removal re-checks the identity right
// before `unlinkat`; Linux cannot unlink "this inode", so a root process
// that swaps the name in between is not excluded. The store is root's,
// reached without symlinks, and nothing but root can change its entries.

type Id = (u64, u64);
/// A file the store made: its identity, change time and contents.
type OwnFile = (Id, i64, Zeroizing<Vec<u8>>);
type Hook<'a> = &'a mut dyn FnMut(Step) -> std::io::Result<()>;

/// Upper bound on the entries of the store that are examined.
const MAX_ENTRIES: usize = 1000;

#[allow(clippy::unnecessary_cast)]
fn id_of(st: &rustix::fs::Stat) -> Id {
    (st.st_dev as u64, st.st_ino as u64)
}

#[allow(clippy::unnecessary_cast)]
fn kind_of(st: &rustix::fs::Stat) -> u32 {
    (st.st_mode as u32) & 0o170000
}

const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;

fn fire(hook: Hook<'_>, s: Step) -> Result<(), String> {
    hook(s).map_err(|e| e.kind().to_string())
}

/// The entry `name` of `d`, not followed (absent: `None`).
fn stat_name(d: &OwnedFd, name: &str) -> Result<Option<rustix::fs::Stat>, String> {
    match rustix::fs::statat(d, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(s) => Ok(Some(s)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(errno(e)),
    }
}

/// A plain file of `euid` with one link and the identity `id`.
fn is_own_file(st: &rustix::fs::Stat, id: Id, euid: u32) -> bool {
    kind_of(st) == S_IFREG && st.st_nlink == 1 && st.st_uid == euid && id_of(st) == id
}

/// A directory of `euid` with the identity `id`.
fn is_own_dir(st: &rustix::fs::Stat, id: Id, euid: u32) -> bool {
    kind_of(st) == S_IFDIR && st.st_uid == euid && id_of(st) == id
}

/// Remove the file `name` of `d` if it is still the object `id` and, when
/// given, still has the change time `ctime` (checked right before
/// `unlinkat`; absent: done).
fn unlink_own(
    d: &OwnedFd,
    name: &str,
    id: Id,
    ctime: Option<i64>,
    euid: u32,
) -> Result<(), String> {
    match stat_name(d, name)? {
        None => Ok(()),
        Some(st)
            if is_own_file(&st, id, euid)
                && ctime.is_none_or(|c| crate::safefs::ctime_ns(&st) == c) =>
        {
            match rustix::fs::unlinkat(d, name, AtFlags::empty()) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                Err(e) => Err(errno(e)),
            }
        }
        Some(_) => Err(not_own(name)),
    }
}

fn not_own(name: &str) -> String {
    let shown: String = name
        .chars()
        .take(64)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect();
    format!("{shown}: not shown by the store's record as made by the store; left in place")
}

fn open_dir_at(d: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
    rustix::fs::openat(
        d,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(errno)
}

/// The names in `d` (without `.` and `..`), bounded.
fn entries(d: &OwnedFd) -> Result<Vec<String>, String> {
    let dd = open_dir_at(d, ".")?;
    let mut out = Vec::new();
    for e in rustix::fs::Dir::read_from(&dd).map_err(errno)? {
        let e = e.map_err(errno)?;
        let n = e.file_name().to_string_lossy().into_owned();
        if n == "." || n == ".." {
            continue;
        }
        out.push(n);
        if out.len() > MAX_ENTRIES {
            return Err("the store holds too many entries".into());
        }
    }
    out.sort();
    Ok(out)
}

/// Read a plain file of `euid` with one link, by name, up to `max`
/// bytes: its identity, change time and bytes (absent: `None`).
fn read_own(d: &OwnedFd, name: &str, max: u64, euid: u32) -> Result<Option<OwnFile>, String> {
    let fd = match rustix::fs::openat(
        d,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(not_own(name)),
    };
    let st = rustix::fs::fstat(&fd).map_err(errno)?;
    if kind_of(&st) != S_IFREG || st.st_nlink != 1 || st.st_uid != euid {
        return Err(not_own(name));
    }
    #[allow(clippy::unnecessary_cast)]
    if st.st_size as u64 > max {
        return Err(not_own(name));
    }
    let mut buf = Zeroizing::new(Vec::new());
    use std::io::Read as _;
    File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| e.kind().to_string())?;
    if buf.len() as u64 > max {
        return Err(not_own(name));
    }
    Ok(Some((id_of(&st), crate::safefs::ctime_ns(&st), buf)))
}

/// Whether the generation recorded as `g` is in the store, exactly as the
/// store made it: its directory and two files with the recorded
/// identities and change times, nothing else in it, and the recorded
/// contents. Absent: `Ok(false)`; present but not that: refused.
fn gen_is_own(dfd: &OwnedFd, g: &GenRecord, euid: u32) -> Result<bool, String> {
    let Some(st) = stat_name(dfd, &g.name)? else {
        return Ok(false);
    };
    if !is_own_dir(&st, g.dir, euid) {
        return Err(not_own(&g.name));
    }
    let d = open_dir_at(dfd, &g.name).map_err(|_| not_own(&g.name))?;
    let dst = rustix::fs::fstat(&d).map_err(errno)?;
    if !is_own_dir(&dst, g.dir, euid) || crate::safefs::ctime_ns(&dst) != g.ctime[0] {
        return Err(not_own(&g.name));
    }
    if entries(&d)? != ["cert.pem", "key.pem"] {
        return Err(not_own(&g.name));
    }
    let cert = read_own(&d, "cert.pem", MAX_PEM, euid)?;
    let key = read_own(&d, "key.pem", MAX_PEM, euid)?;
    match (cert, key) {
        (Some((ci, cc, c)), Some((ki, kc, k)))
            if ci == g.cert && ki == g.key && cc == g.ctime[1] && kc == g.ctime[2] =>
        {
            if digest_of(&c, &k) != g.digest {
                return Err(not_own(&g.name));
            }
            Ok(true)
        }
        _ => Err(not_own(&g.name)),
    }
}

/// Phase 4-2-R4 (P42-R3-B02): remove the generation recorded as `drop`
/// `g` (its removal was recorded as begun, durably), complete or partly
/// removed by a crash: the directory must still have its recorded
/// identity and hold nothing but `cert.pem` / `key.pem`, each still with
/// its recorded identity and change time (both present: the recorded
/// digest too). Then `key.pem`, `cert.pem` and the directory are removed,
/// each re-checked right before its `unlinkat`. `apply = false`: only
/// check. `Ok(true)`: it was there. Absent: done.
fn remove_dropped(
    dfd: &OwnedFd,
    g: &GenRecord,
    euid: u32,
    apply: bool,
    hook: Hook<'_>,
) -> Result<bool, String> {
    let Some(st) = stat_name(dfd, &g.name)? else {
        return Ok(false);
    };
    if !is_own_dir(&st, g.dir, euid) {
        return Err(not_own(&g.name));
    }
    let d = open_dir_at(dfd, &g.name).map_err(|_| not_own(&g.name))?;
    if !is_own_dir(&rustix::fs::fstat(&d).map_err(errno)?, g.dir, euid) {
        return Err(not_own(&g.name));
    }
    if entries(&d)?
        .iter()
        .any(|n| n != "cert.pem" && n != "key.pem")
    {
        return Err(not_own(&g.name));
    }
    let cert = read_own(&d, "cert.pem", MAX_PEM, euid)?;
    let key = read_own(&d, "key.pem", MAX_PEM, euid)?;
    let as_made = |f: &Option<OwnFile>, id: Id, ct: i64| {
        f.as_ref().is_none_or(|(i, c, _)| *i == id && *c == ct)
    };
    if !as_made(&cert, g.cert, g.ctime[1]) || !as_made(&key, g.key, g.ctime[2]) {
        return Err(not_own(&g.name));
    }
    if let (Some((_, _, c)), Some((_, _, k))) = (&cert, &key) {
        if digest_of(c, k) != g.digest {
            return Err(not_own(&g.name));
        }
    }
    if !apply {
        return Ok(true);
    }
    // the key first: what a crash leaves is the least sensitive part
    if key.is_some() {
        unlink_own(&d, "key.pem", g.key, Some(g.ctime[2]), euid)?;
    }
    fire(hook, Step::AfterKeyUnlink)?;
    if cert.is_some() {
        unlink_own(&d, "cert.pem", g.cert, Some(g.ctime[1]), euid)?;
    }
    fire(hook, Step::AfterCertUnlink)?;
    rustix::fs::fsync(&d).map_err(errno)?;
    fire(hook, Step::AfterGenDirSync)?;
    rmdir_own(dfd, &g.name, g.dir, euid)?;
    fire(hook, Step::AfterGenRmdir)?;
    Ok(true)
}

fn rmdir_own(dfd: &OwnedFd, name: &str, id: Id, euid: u32) -> Result<(), String> {
    match stat_name(dfd, name)? {
        None => Ok(()),
        Some(st) if is_own_dir(&st, id, euid) => {
            match rustix::fs::unlinkat(dfd, name, AtFlags::REMOVEDIR) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
                Err(e) => Err(format!("{name}: {}", errno(e))),
            }
        }
        Some(_) => Err(not_own(name)),
    }
}

/// The number of a name the store uses (or used before Phase 4-2-R4) for
/// generation `gNNNNNN`: such a number is never reused.
fn gen_no_of(n: &str) -> Option<u32> {
    let b = n
        .strip_prefix(".tmp-")
        .or_else(|| n.strip_prefix(".stage-"))
        .or_else(|| {
            n.strip_prefix(".current-")
                .and_then(|x| x.strip_suffix(".tmp"))
        })
        .unwrap_or(n);
    if gen_name_ok(b) {
        b[1..].parse().ok()
    } else {
        None
    }
}

/// A temporary record name: `.current-gNNNNNN.tmp`.
fn temp_name_ok(n: &str) -> bool {
    n.strip_prefix(".current-")
        .and_then(|x| x.strip_suffix(".tmp"))
        .is_some_and(gen_name_ok)
}

/// The record `current`, if the store made it: format 2 or 3, a plain
/// file of `euid` with one link whose identity is the one it records.
/// Absent: `Ok(None)`; anything else: refused.
fn own_current(dfd: &OwnedFd, euid: u32) -> Result<Option<Current>, String> {
    let Some((id, _, bytes)) = read_own(dfd, CURRENT, MAX_RECORD, euid)? else {
        return Ok(None);
    };
    let c = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|t| parse_current(t).ok())
        .ok_or_else(|| not_own(CURRENT))?;
    if c.self_id != Some(id) {
        return Err(format!(
            "{}: the record was not made by this version of the store, or was replaced; left in place",
            CURRENT
        ));
    }
    Ok(Some(c))
}

/// Phase 4-2-R5 (P42-R4-B01): the record of the removal of what a crashed
/// stage left: a temporary record that names those generations as `drop`
/// only. Generation numbers start at 1, so no stage writes this name.
const INTENT: &str = ".current-g000000.tmp";

/// The temporary records among `names`, the removal intent last: a record
/// of a crashed stage is resolved before the intent it may already have
/// (see [`resolve_temp`]).
fn temps_in_order(names: &[String]) -> Vec<String> {
    let mut v: Vec<String> = names.iter().filter(|n| temp_name_ok(n)).cloned().collect();
    v.sort_by_key(|n| (n == INTENT, n.clone()));
    v
}

/// Phase 4-2-R4, R5: a temporary record a crashed write left. Only a
/// complete one naming its own identity counts. A generation it names
/// that `cur` names too must be recorded the same (otherwise it refuses).
/// The others are what the crashed stage made:
/// - named as `gen` (the stage's new generation): it must be exactly as
///   recorded (complete). With `apply`, the removal is recorded first: the
///   intent [`INTENT`] names them as `drop` (durable), then this record is
///   removed, then the intent is resolved as below. The ownership check
///   before the removal and the recovery after it begun stay apart.
/// - named as `drop` (the intent, after a crash during its removal): what
///   is left must be as recorded, partly removed allowed
///   ([`remove_dropped`]); with `apply` it is removed, then the intent.
///
/// Returns the names it accounts for (itself first).
fn resolve_temp(
    dfd: &OwnedFd,
    name: &str,
    cur: Option<&Current>,
    euid: u32,
    apply: bool,
    hook: Hook<'_>,
) -> Result<Vec<String>, String> {
    let Some((id, _, bytes)) = read_own(dfd, name, MAX_RECORD, euid)? else {
        return Ok(Vec::new());
    };
    let t = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|t| parse_current(t).ok())
        .filter(|t| t.self_id == Some(id))
        .ok_or_else(|| not_own(name))?;
    let mut covered = vec![name.to_string()];
    let mut made: Vec<GenRecord> = Vec::new();
    let mut begun: Vec<GenRecord> = Vec::new();
    for (g, dropped) in t
        .gens
        .iter()
        .map(|g| (g, false))
        .chain(t.drops.iter().map(|g| (g, true)))
    {
        match cur.and_then(|c| c.gens.iter().chain(&c.drops).find(|x| x.name == g.name)) {
            Some(x) if x == g => {}
            Some(_) => return Err(not_own(name)),
            None if dropped => {
                // one already removed is nothing to do
                if remove_dropped(dfd, g, euid, false, &mut |_| Ok(()))? {
                    covered.push(g.name.clone());
                    begun.push(g.clone());
                }
            }
            None => {
                gen_is_own(dfd, g, euid)?;
                covered.push(g.name.clone());
                made.push(g.clone());
            }
        }
    }
    if !apply {
        return Ok(covered);
    }
    if made.is_empty() {
        for g in &begun {
            remove_dropped(dfd, g, euid, true, hook)?;
        }
        rustix::fs::fsync(dfd).map_err(errno)?;
        fire(hook, Step::BeforeIntentClean)?;
        unlink_own(dfd, name, id, None, euid)?;
        rustix::fs::fsync(dfd).map_err(errno)?;
        fire(hook, Step::AfterIntentClean)?;
        return Ok(covered);
    }
    // the removal of what the crashed stage made begins: its intent first
    fire(hook, Step::BeforeTempIntent)?;
    let mut r = t.clone();
    r.gens = Vec::new();
    r.drops = made;
    r.drops.extend(begun);
    if !r.drops.iter().any(|g| g.name == r.generation) {
        r.generation = r.drops[0].name.clone();
    }
    match read_own(dfd, INTENT, MAX_RECORD, euid)? {
        // an intent a crash left right after it was written: it must be
        // the store's and record (at least) this removal, each the same
        Some((iid, _, ib)) => {
            let same = std::str::from_utf8(&ib)
                .ok()
                .and_then(|x| parse_current(x).ok())
                .is_some_and(|x| {
                    x.self_id == Some(iid)
                        && x.gens.is_empty()
                        && r.drops.iter().all(|g| x.drops.contains(g))
                });
            if !same {
                return Err(not_own(INTENT));
            }
        }
        None => write_record(dfd, INTENT, &mut r, &mut |_| Ok(()), None, euid, None)?,
    }
    rustix::fs::fsync(dfd).map_err(errno)?;
    fire(hook, Step::AfterTempIntent)?;
    unlink_own(dfd, name, id, None, euid)?;
    rustix::fs::fsync(dfd).map_err(errno)?;
    fire(hook, Step::AfterTempUnlink)?;
    resolve_temp(dfd, INTENT, cur, euid, true, hook)?;
    Ok(covered)
}

/// Which entries of the store the store's records account for. `Err`:
/// an entry they do not (it is named), or a record that is not the
/// store's. The lock files are the ledger's (Phase 4-2-R3: registered by
/// apply) and are not judged here.
struct Inventory {
    current: Option<Current>,
    temps: Vec<String>,
}

fn inventory(dfd: &OwnedFd, euid: u32) -> Result<Inventory, String> {
    let names = entries(dfd)?;
    let current = own_current(dfd, euid)?;
    let mut covered: Vec<String> = vec![CURRENT.into(), LOCK.into(), RELOAD_LOCK.into()];
    if let Some(c) = &current {
        for g in &c.gens {
            gen_is_own(dfd, g, euid)?;
            covered.push(g.name.clone());
        }
        for g in &c.drops {
            remove_dropped(dfd, g, euid, false, &mut |_| Ok(()))?;
            covered.push(g.name.clone());
        }
    }
    let mut temps = Vec::new();
    for n in temps_in_order(&names) {
        covered.extend(resolve_temp(
            dfd,
            &n,
            current.as_ref(),
            euid,
            false,
            &mut |_| Ok(()),
        )?);
        temps.push(n);
    }
    for n in &names {
        if !covered.contains(n) {
            return Err(not_own(n));
        }
    }
    Ok(Inventory { current, temps })
}

fn open_existing_store(path: &str) -> Result<Option<OwnedFd>, String> {
    let strict = safefs::privileged();
    let trimmed = path.trim_end_matches('/');
    let (parent, name) = safefs::resolve_opts(trimmed, safefs::Policy::NoSymlinks, false, strict)
        .map_err(|e| format!("store path: {}", e.code()))?;
    match rustix::fs::openat(
        &parent,
        name.as_str(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(d) => Ok(Some(d)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(e) => Err(format!("cannot open the store: {}", errno(e))),
    }
}

/// Phase 4-2-R3: whether [`clear_store`] would remove everything in the
/// store but its lock files, changing nothing (for the plan of an
/// uninstall, before any change). Absent store: nothing to do.
pub fn check_store(path: &str) -> Result<(), String> {
    let Some(dfd) = open_existing_store(path)? else {
        return Ok(());
    };
    inventory(&dfd, rustix::process::geteuid().as_raw()).map(|_| ())
}

/// Empty the generation store for `nagiwrap uninstall` (Phase 4-2,
/// Phase 4-2-R3, R4): under the stage lock, every entry is first accounted
/// for by the store's own records ([`inventory`]); any other entry, or a
/// record that is not the store's, refuses the whole removal with nothing
/// removed. Then what crashed stages left is undone, every recorded
/// generation is recorded as begun to be removed (`drop`, durable), each
/// is removed (re-checked), and the record last. A crash anywhere leaves a
/// record that accounts for what is left, and running it again completes.
/// The lock files and the store directory are the ledger's. Absent store:
/// nothing to do.
pub fn clear_store(path: &str) -> Result<(), String> {
    clear_store_with(path, &mut |_| Ok(()))
}

/// [`clear_store`] with a hook at each of its steps (tests: a failure or
/// a crash there).
#[doc(hidden)]
pub fn clear_store_with(path: &str, hook: Hook<'_>) -> Result<(), String> {
    let strict = safefs::privileged();
    let Some(dfd) = open_existing_store(path)? else {
        return Ok(());
    };
    let euid = rustix::process::geteuid().as_raw();
    // the lock is taken only if it exists (never created here: the lock
    // files are ledger assets)
    let _lock = match stat_name(&dfd, LOCK)? {
        Some(_) => Some(lock(&dfd, strict).map_err(|e| match e {
            StageError::Locked => "a TLS stage is running; nothing was removed".to_string(),
            other => other.code(),
        })?),
        None => None,
    };
    let inv = inventory(&dfd, euid)?;
    for t in &inv.temps {
        resolve_temp(&dfd, t, inv.current.as_ref(), euid, true, hook)?;
    }
    let Some(mut c) = inv.current else {
        return rustix::fs::fsync(&dfd).map_err(errno);
    };
    fire(hook, Step::BeforeDropRecord)?;
    if !c.gens.is_empty() {
        let mut all: Vec<GenRecord> = std::mem::take(&mut c.gens);
        all.append(&mut c.drops);
        c.drops = all;
        let tmp = format!(".current-{}.tmp", c.generation);
        write_record(
            &dfd,
            &tmp,
            &mut c,
            &mut |_| Ok(()),
            None,
            euid,
            Some(CURRENT),
        )?;
        rustix::fs::fsync(&dfd).map_err(errno)?;
    }
    fire(hook, Step::AfterDropRecord)?;
    for g in &c.drops {
        remove_dropped(&dfd, g, euid, true, hook)?;
    }
    rustix::fs::fsync(&dfd).map_err(errno)?;
    fire(hook, Step::BeforeCleanRecord)?;
    if let Some(id) = c.self_id {
        unlink_own(&dfd, CURRENT, id, None, euid)?;
    }
    rustix::fs::fsync(&dfd).map_err(errno)?;
    fire(hook, Step::AfterCleanRecord)
}

/// Write `c` (its own identity set here) to the temporary record `tmp`
/// (created exclusively, no link followed), sync it, fire `before` and
/// rename it over `to` (`current`; `None`: it stays a temporary record).
/// On a failure the temporary record is removed, through its identity
/// while it is still open.
fn write_record(
    dfd: &OwnedFd,
    tmp: &str,
    c: &mut Current,
    hook: Hook<'_>,
    before: Option<Step>,
    euid: u32,
    to: Option<&str>,
) -> Result<(), String> {
    let fd = rustix::fs::openat(
        dfd,
        tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(errno)?;
    let rid = id_of(&rustix::fs::fstat(&fd).map_err(errno)?);
    c.self_id = Some(rid);
    let mut f = File::from(fd);
    let r = (|| -> Result<(), String> {
        rustix::fs::fchmod(&f, Mode::from_raw_mode(0o644)).map_err(errno)?;
        f.write_all(render_current(c).as_bytes())
            .and_then(|_| f.sync_all())
            .map_err(|e| e.kind().to_string())?;
        if let Some(s) = before {
            fire(hook, s)?;
        }
        match to {
            Some(to) => rustix::fs::renameat(dfd, tmp, dfd, to).map_err(errno),
            None => Ok(()),
        }
    })();
    if r.is_err() {
        let _ = unlink_own(dfd, tmp, rid, None, euid);
    }
    drop(f);
    r
}

/// Create a file the store makes (`O_EXCL`, no link followed), then set
/// group and mode, write and sync it. The file is returned open: its
/// identity stays proof of it while it is held.
fn write_new(
    dir: &OwnedFd,
    name: &str,
    bytes: &[u8],
    mode: u32,
    group: Option<u32>,
) -> Result<(File, Id), String> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )
    .map_err(errno)?;
    let id = id_of(&rustix::fs::fstat(&fd).map_err(errno)?);
    let mut f = File::from(fd);
    let r = (|| -> Result<(), String> {
        if let Some(g) = group {
            rustix::fs::fchown(&f, None, Some(rustix::fs::Gid::from_raw(g))).map_err(errno)?;
        }
        rustix::fs::fchmod(&f, Mode::from_raw_mode(mode as _)).map_err(errno)?;
        f.write_all(bytes).map_err(|e| e.kind().to_string())?;
        f.sync_all().map_err(|e| e.kind().to_string())
    })();
    if let Err(e) = r {
        let _ = unlink_own(dir, name, id, None, rustix::process::geteuid().as_raw());
        return Err(e);
    }
    Ok((f, id))
}

/// What one stage made so far, held open (its identity stays proof while
/// held): undone through these when the stage fails.
#[derive(Default)]
struct Made {
    dir: Option<(OwnedFd, Id)>,
    cert: Option<(File, Id)>,
    key: Option<(File, Id)>,
}

impl Made {
    fn undo(&self, dfd: &OwnedFd, gen: &str, euid: u32) {
        let Some((d, did)) = &self.dir else {
            return;
        };
        if let Some((_, id)) = &self.key {
            let _ = unlink_own(d, "key.pem", *id, None, euid);
        }
        if let Some((_, id)) = &self.cert {
            let _ = unlink_own(d, "cert.pem", *id, None, euid);
        }
        let _ = rustix::fs::fsync(d);
        let _ = rmdir_own(dfd, gen, *did, euid);
        let _ = rustix::fs::fsync(dfd);
    }
}

/// Read the administrator's source files (`tls_source = files`).
fn read_source(
    cfg: &Config,
    owner: Option<u32>,
    strict: bool,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), TlsError> {
    let (cert_rule, key_rule) = rules(owner);
    // The key of the source may be private to root (0600) or readable by
    // its group (0640, for example Apache's ssl group); never by others.
    let src_key_rule = TreeRule {
        file_forbidden: 0o027,
        ..key_rule
    };
    let cp = cfg.tls_cert.as_deref().ok_or(TlsError::NoCertificate)?;
    let kp = cfg.tls_key.as_deref().ok_or(TlsError::NoKey)?;
    let cert = safefs::read_path_file(cp, MAX_PEM, &cert_rule, strict)
        .map_err(|e| TlsError::Unreadable(e.code()))?;
    let key = safefs::read_path_file(kp, MAX_PEM, &src_key_rule, strict)
        .map_err(|e| TlsError::Unreadable(e.code()))?;
    let _ = &cert_rule;
    Ok((cert.bytes, Zeroizing::new(key.bytes)))
}

/// Stage the configured source as the generation in use, if it differs
/// from the current one (`nagiwrap tls reload`, and the stage step before
/// the web starts). `owner`: accepted owner besides root for files read.
pub fn stage(
    cfg: &Config,
    now: i64,
    owner: Option<u32>,
    hook: Hook<'_>,
) -> Result<StageOutcome, StageError> {
    let strict = safefs::privileged();
    let dfd = open_store(&cfg.tls_dir, cfg.tls_group, strict)?;
    let _lock = lock(&dfd, strict)?;
    let (cert_rule, _) = rules(owner);
    let current =
        match safefs::read_tree_file(&dfd, &[CURRENT], MAX_RECORD, &cert_rule, &mut |_| {}) {
            Ok(f) => Some(
                std::str::from_utf8(&f.bytes)
                    .ok()
                    .and_then(|t| parse_current(t).ok())
                    .ok_or_else(|| StageError::Store("current is damaged".into()))?,
            ),
            Err(Unavail::NotFound) => None,
            Err(e) => return Err(StageError::Store(format!("current: {}", e.code()))),
        };
    // a record whose generations are all being removed (an uninstall that
    // did not complete) has no generation in use
    let in_use = current.as_ref().filter(|c| !c.removing());
    let names: Vec<String> = cfg.server_names.iter().map(ServerName::san).collect();
    // The new material, validated before anything is written.
    let (cert, key, source) = match cfg.tls_source {
        TlsSource::Files => {
            let (c, k) = read_source(cfg, owner, strict).map_err(StageError::Invalid)?;
            (c, k, TlsSource::Files)
        }
        TlsSource::SelfSigned => {
            if let Some(c) = in_use {
                if c.source == TlsSource::SelfSigned
                    && c.names == names
                    && c.not_after - now > RENEW_DAYS * 86_400
                {
                    return Ok(StageOutcome::Unchanged {
                        generation: c.generation.clone(),
                        fingerprint: c.fingerprint.clone(),
                    });
                }
            }
            let (c, k) = self_signed(&cfg.server_names, now).map_err(StageError::Invalid)?;
            (
                c.into_bytes(),
                Zeroizing::new(k.as_bytes().to_vec()),
                TlsSource::SelfSigned,
            )
        }
    };
    let material = validate(&cert, &key, now).map_err(StageError::Invalid)?;
    let digest = digest_of(&cert, &key);
    if let Some(c) = in_use {
        if c.digest == digest {
            return Ok(StageOutcome::Unchanged {
                generation: c.generation.clone(),
                fingerprint: c.fingerprint.clone(),
            });
        }
    }
    let euid = rustix::process::geteuid().as_raw();
    // Phase 4-2-R3: the generations the record shows the store made. A
    // record of format 1 (before Phase 4-2-R3) shows none: what it points
    // to is kept, never pruned. A record of format 2 or 3 that is not the
    // store's own (replaced) stops the stage.
    let own = match own_current(&dfd, euid) {
        Ok(c) => c,
        Err(_) if current.as_ref().is_some_and(|c| c.self_id.is_none()) => None,
        Err(e) => return Err(StageError::Store(e)),
    };
    // Phase 4-2-R4: what crashed stages left (we hold the lock). One that
    // cannot be shown to be the store's is left in place, and its number
    // is not reused.
    let listed = entries(&dfd).map_err(StageError::Store)?;
    for n in temps_in_order(&listed) {
        let _ = resolve_temp(&dfd, &n, own.as_ref(), euid, true, hook);
    }
    let listed = entries(&dfd).map_err(StageError::Store)?;
    // Phase 4-2-R5: a temporary record still left (one that could not be
    // resolved) keeps the numbers it names reserved too
    let in_temps: Vec<String> = temps_in_order(&listed)
        .iter()
        .filter_map(|n| read_own(&dfd, n, MAX_RECORD, euid).ok().flatten())
        .filter_map(|(_, _, b)| {
            std::str::from_utf8(&b)
                .ok()
                .and_then(|t| parse_current(t).ok())
        })
        .flat_map(|t| t.gens.into_iter().chain(t.drops).map(|g| g.name))
        .collect();
    let next_no = listed
        .iter()
        .chain(&in_temps)
        .filter_map(|n| gen_no_of(n))
        .chain(
            current
                .iter()
                .flat_map(|c| c.gens.iter().chain(&c.drops).map(|g| g.name.as_str()))
                .chain(current.as_ref().map(|c| c.generation.as_str()))
                .filter_map(gen_no_of),
        )
        .max()
        .unwrap_or(0)
        + 1;
    if next_no > 999_999 {
        return Err(StageError::Store("generation numbers are exhausted".into()));
    }
    let gen = format!("g{:06}", next_no);
    let rec = format!(".current-{}.tmp", gen);
    // What the new record carries: the generation in use until now is
    // kept (the previous); older ones still exactly as the store made
    // them, and removals begun earlier, are recorded as `drop` (removed
    // after the switch). One that is not as recorded stays recorded as it
    // is (left in place, counted, never hidden).
    let mut keep: Vec<GenRecord> = Vec::new();
    let mut drops: Vec<GenRecord> = Vec::new();
    let mut prune_failed = 0;
    if let Some(c) = &own {
        let prev = (!c.removing()).then_some(c.generation.as_str());
        for g in &c.gens {
            if Some(g.name.as_str()) == prev {
                keep.push(g.clone());
                continue;
            }
            match gen_is_own(&dfd, g, euid) {
                Ok(true) => drops.push(g.clone()),
                Ok(false) => {}
                Err(_) => {
                    keep.push(g.clone());
                    prune_failed += 1;
                }
            }
        }
        drops.extend(c.drops.iter().cloned());
    }
    if keep.len() + drops.len() + 1 > MAX_RECORDED {
        return Err(StageError::Store(
            "the store keeps too many generations it could not remove".into(),
        ));
    }
    let not_switched = |w: &str, e: String| StageError::NotSwitched(format!("{}: {}", w, e));
    hook(Step::BeforeWrite).map_err(|e| not_switched("write", e.kind().to_string()))?;
    let (dmode, fmode) = if cfg.tls_group.is_some() {
        (0o750, 0o640)
    } else {
        (0o700, 0o600)
    };
    let mut made = Made::default();
    let mut record = Current {
        generation: gen.clone(),
        source,
        digest: digest.clone(),
        fingerprint: material.fingerprint.clone(),
        not_after: material.not_after,
        names: if source == TlsSource::SelfSigned {
            names.clone()
        } else {
            Vec::new()
        },
        self_id: None,
        gens: Vec::new(),
        drops,
    };
    let r = (|| -> Result<(), String> {
        // the generation, under its final name; no record names it yet
        rustix::fs::mkdirat(&dfd, gen.as_str(), Mode::from_raw_mode(0o700)).map_err(errno)?;
        let g = open_dir_at(&dfd, &gen)?;
        let dir_id = id_of(&rustix::fs::fstat(&g).map_err(errno)?);
        made.dir = Some((g, dir_id));
        let g = &made.dir.as_ref().map(|x| &x.0).ok_or("no directory")?;
        if let Some(gid) = cfg.tls_group {
            rustix::fs::fchown(g, None, Some(rustix::fs::Gid::from_raw(gid))).map_err(errno)?;
        }
        rustix::fs::fchmod(g, Mode::from_raw_mode(dmode as _)).map_err(errno)?;
        let c = write_new(g, "cert.pem", &cert, fmode, cfg.tls_group)?;
        made.cert = Some(c);
        let g = &made.dir.as_ref().map(|x| &x.0).ok_or("no directory")?;
        let k = write_new(g, "key.pem", &key, fmode, cfg.tls_group)?;
        made.key = Some(k);
        let g = &made.dir.as_ref().map(|x| &x.0).ok_or("no directory")?;
        hook(Step::BeforeFileSync).map_err(|e| e.kind().to_string())?;
        rustix::fs::fsync(g).map_err(errno)?;
        rustix::fs::fsync(&dfd).map_err(errno)?;
        hook(Step::BeforeCurrentWrite).map_err(|e| e.kind().to_string())?;
        // the identities and change times of the complete generation,
        // from the descriptors it was made through
        fn at<F: rustix::fd::AsFd>(fd: F) -> Result<(Id, i64), String> {
            let st = rustix::fs::fstat(fd).map_err(errno)?;
            Ok((id_of(&st), crate::safefs::ctime_ns(&st)))
        }
        let (di, dc) = at(g)?;
        let (ci, cc) = at(&made.cert.as_ref().ok_or("no certificate")?.0)?;
        let (ki, kc) = at(&made.key.as_ref().ok_or("no key")?.0)?;
        let ids_ok = Some(di) == made.dir.as_ref().map(|x| x.1)
            && Some(ci) == made.cert.as_ref().map(|x| x.1)
            && Some(ki) == made.key.as_ref().map(|x| x.1);
        if !ids_ok {
            return Err("the new generation changed".into());
        }
        record.gens.push(GenRecord {
            name: gen.clone(),
            dir: di,
            cert: ci,
            key: ki,
            digest: digest.clone(),
            ctime: [dc, cc, kc],
        });
        record.gens.extend(keep.iter().cloned());
        write_record(
            &dfd,
            &rec,
            &mut record,
            &mut *hook,
            Some(Step::BeforeSwitch),
            euid,
            Some(CURRENT),
        )
    })();
    if let Err(e) = r {
        // undone through what this stage still holds: only what it made
        made.undo(&dfd, &gen, euid);
        return Err(not_switched("write", e));
    }
    drop(made);
    // From here a failure leaves the result not durable.
    let not_durable = |e: String| StageError::NotDurable(e);
    hook(Step::BeforeDirSync).map_err(|e| not_durable(e.kind().to_string()))?;
    rustix::fs::fsync(&dfd).map_err(|e| not_durable(errno(e)))?;
    hook(Step::AfterCommit).map_err(|e| not_durable(e.kind().to_string()))?;
    // Durable, and the removals are recorded as begun: each `drop`
    // generation is removed (re-checked); then a record without the
    // removed ones. One that cannot be removed stays recorded as `drop`
    // and is counted, never hidden.
    let mut pruned = 0;
    let mut left: Vec<GenRecord> = Vec::new();
    let drops = std::mem::take(&mut record.drops);
    for g in &drops {
        let r = match fire(&mut *hook, Step::BeforePrune) {
            Ok(()) => remove_dropped(&dfd, g, euid, true, &mut *hook),
            Err(e) => Err(e),
        };
        match r {
            Ok(true) => pruned += 1,
            Ok(false) => {}
            Err(_) => {
                prune_failed += 1;
                left.push(g.clone());
            }
        }
    }
    if !drops.is_empty() {
        record.drops = left;
        let r = (|| -> Result<(), String> {
            rustix::fs::fsync(&dfd).map_err(errno)?;
            fire(&mut *hook, Step::BeforeCleanRecord)?;
            write_record(
                &dfd,
                &rec,
                &mut record,
                &mut |_| Ok(()),
                None,
                euid,
                Some(CURRENT),
            )?;
            rustix::fs::fsync(&dfd).map_err(errno)?;
            fire(&mut *hook, Step::AfterCleanRecord)
        })();
        if r.is_err() {
            prune_failed += 1;
        }
    }
    Ok(StageOutcome::Switched {
        generation: gen,
        fingerprint: material.fingerprint,
        pruned,
        prune_failed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(19_723), (2024, 1, 1));
        assert_eq!(civil(19_782), (2024, 2, 29));
        assert_eq!(civil(-1), (1969, 12, 31));
    }

    #[test]
    fn current_round_trip_and_damage() {
        let g = |n: &str, d: &str| GenRecord {
            name: n.into(),
            dir: (1, 10),
            cert: (1, 11),
            key: (1, 12),
            digest: d.repeat(64),
            ctime: [1_700_000_000_000_000_001, 2, 3],
        };
        let c = Current {
            generation: "g000012".into(),
            source: TlsSource::SelfSigned,
            digest: "a".repeat(64),
            fingerprint: "b".repeat(64),
            not_after: 1_900_000_000,
            names: vec!["nagios.example.test".into(), "192.0.2.10".into()],
            self_id: Some((1, 9)),
            gens: vec![g("g000012", "a"), g("g000011", "c")],
            drops: vec![g("g000010", "d")],
        };
        let t = render_current(&c);
        assert!(t.starts_with(MAGIC3));
        assert_eq!(parse_current(&t).unwrap(), c);
        assert!(!c.removing());
        // format 2 (Phase 4-2-R3) still reads: no `drop` there
        let v2 = t.replace(MAGIC3, MAGIC2);
        let v2: String = v2
            .lines()
            .filter(|l| !l.starts_with("drop "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(parse_current(&v2).unwrap().drops.len(), 0);
        // Phase 4-2-R4: an uninstall that did not complete: every
        // generation is being removed, the one in use among them
        let mut u = c.clone();
        u.drops = std::mem::take(&mut u.gens);
        let ut = render_current(&u);
        let up = parse_current(&ut).unwrap();
        assert!(up.removing() && up.gens.is_empty() && up.drops.len() == 2);
        assert_eq!(
            parse_current(&ut.replace("drop g000012 ", "drop g000013 ")),
            Err(TlsError::StoreDamaged)
        );
        // format 1 (before Phase 4-2-R3) still reads, recording nothing
        let v1 = format!(
            "{MAGIC}\ngeneration g000012\nsource self-signed\ndigest {}\nfingerprint {}\nnot_after 1900000000\nnames -\n",
            "a".repeat(64),
            "b".repeat(64)
        );
        let p1 = parse_current(&v1).unwrap();
        assert_eq!((p1.self_id, p1.gens.len()), (None, 0));
        for bad in [
            t.replace(MAGIC3, "nagiwrap-tls-current 4"),
            // a name both kept and being removed, twice, or a drop line cut
            t.replace("drop g000010", "drop g000011"),
            t.replace("drop g000010 1:10 1:11 1:12", "drop g000010 1:10 1:11"),
            t.replace("generation g000012", "generation ../etc"),
            t.replace("generation g000012", "generation g12"),
            t.replace(&format!("digest {}", "a".repeat(64)), "digest zz"),
            format!("{}generation g000013\n", t),
            t.replace("not_after 1900000000", "not_after soon"),
            t.replace("source self-signed", "source http"),
            // Phase 4-2-R3: the record of the generation in use comes
            // first and matches it; its own identity is given; ids parse
            t.replace("self 1:9\n", ""),
            t.replace("self 1:9", "self 1:x"),
            t.replace("gen g000012 ", "gen g000013 "),
            t.replace("gen g000011 1:10", "gen g000012 1:10"),
            t.replace("1:11 1:12", "1:11 1:12 extra"),
            t.replace("gen g000011 1:10", "gen g000011 :10"),
            // a generation line without its three change times
            t.replace(",2,3\n", ",2\n"),
            t.replace(",2,3\n", "\n"),
            t.replace(",2,3\n", ",2,x\n"),
            format!(
                "{t}{}",
                "gen g000001 1:1 1:2 1:3 ".to_string() + &"c".repeat(63) + "\n"
            ),
            String::new(),
        ] {
            assert_eq!(
                parse_current(&bad),
                Err(TlsError::StoreDamaged),
                "{:?}",
                bad
            );
        }
    }

    #[test]
    fn generation_and_record_names() {
        assert!(temp_name_ok(".current-g000007.tmp"));
        for bad in [
            ".current.tmp",
            ".current-g7.tmp",
            ".current-g000007",
            "current",
        ] {
            assert!(!temp_name_ok(bad), "{bad}");
        }
        assert_eq!(gen_no_of("g000004"), Some(4));
        assert_eq!(gen_no_of(".tmp-g000005"), Some(5));
        assert_eq!(gen_no_of(".stage-g000006"), Some(6));
        assert_eq!(gen_no_of(".current-g000007.tmp"), Some(7));
        assert_eq!(gen_no_of(".current.tmp"), None);
        assert_eq!(gen_no_of("g12"), None);
    }

    #[test]
    fn self_signed_material_validates() {
        let now = 1_800_000_000;
        let names = vec![
            ServerName::parse("nagios.example.test").unwrap(),
            ServerName::parse("192.0.2.10").unwrap(),
        ];
        let (c, k) = self_signed(&names, now).unwrap();
        let m = validate(c.as_bytes(), k.as_bytes(), now).unwrap();
        assert!(m.not_after > now + 390 * 86_400);
        assert_eq!(
            validate(c.as_bytes(), k.as_bytes(), now + 400 * 86_400).unwrap_err(),
            TlsError::Expired
        );
        assert_eq!(
            validate(c.as_bytes(), k.as_bytes(), now - 3 * 86_400).unwrap_err(),
            TlsError::NotYetValid
        );
        let (_, k2) = self_signed(&names, now).unwrap();
        assert_eq!(
            validate(c.as_bytes(), k2.as_bytes(), now).unwrap_err(),
            TlsError::KeyMismatch
        );
        assert!(!format!("{:?}", m).contains("PRIVATE"));
    }
}
