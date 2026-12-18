//! Bundles. Production signatures are made outside this tool, with
//! minisign and the Owner's keys (the root key never leaves its offline
//! medium; see `docs/phase2/04-dbgen-and-distribution.md`): `assemble`
//! only puts signed files and their `.minisig` signatures together.
//!
//! `TestKeys` exist for local tests only. They are derived from a seed
//! given on the command line, are written with a warning, and are never
//! part of the product (the product embeds no root key; tests check that
//! no test key reaches the product binary).

use base64::Engine as _;
use blake2::Digest as _;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;
pub const TEST_WARNING: &str = "TEST KEY - never use it for a real DB";

pub struct TestKey {
    sk: ed25519_dalek::SigningKey,
    id: [u8; 8],
}

impl TestKey {
    /// Derived from (label, seed): the same seed gives the same key.
    pub fn derive(label: &str, seed: &str) -> TestKey {
        let d = <sha2::Sha256 as sha2::Digest>::digest(
            format!("nagiwrap-dbgen-test-key\0{}\0{}", label, seed).as_bytes(),
        );
        let mut sk = [0u8; 32];
        sk.copy_from_slice(d.as_slice());
        let idd = <sha2::Sha256 as sha2::Digest>::digest(sk);
        let mut id = [0u8; 8];
        id.copy_from_slice(&idd[..8]);
        TestKey {
            sk: ed25519_dalek::SigningKey::from_bytes(&sk),
            id,
        }
    }
    pub fn public_line(&self) -> String {
        let mut b = b"Ed".to_vec();
        b.extend_from_slice(&self.id);
        b.extend_from_slice(self.sk.verifying_key().as_bytes());
        B64.encode(b)
    }
    /// A minisign `ED` signature file (BLAKE2b-512 prehash).
    pub fn sign(&self, data: &[u8], trusted_comment: &str) -> String {
        let digest = blake2::Blake2b512::digest(data);
        let sig = self.sk.sign(digest.as_slice()).to_bytes();
        let mut g = sig.to_vec();
        g.extend_from_slice(trusted_comment.as_bytes());
        let global = self.sk.sign(&g).to_bytes();
        let mut l1 = b"ED".to_vec();
        l1.extend_from_slice(&self.id);
        l1.extend_from_slice(&sig);
        format!(
            "untrusted comment: {}\n{}\ntrusted comment: {}\n{}\n",
            TEST_WARNING,
            B64.encode(l1),
            trusted_comment,
            B64.encode(global)
        )
    }
}

pub struct TestKeys {
    pub root: TestKey,
    pub seed: String,
}

impl TestKeys {
    pub fn new(seed: &str) -> TestKeys {
        TestKeys {
            root: TestKey::derive("root", seed),
            seed: seed.into(),
        }
    }
    pub fn signer(&self, epoch: u64) -> TestKey {
        TestKey::derive(&format!("db-signer-{}", epoch), &self.seed)
    }
    pub fn cert(&self, epoch: u64, valid_from: i64, valid_until: i64) -> (String, String) {
        let c = json!({
            "format": "nagiwrap-db-signing-key", "version": 1, "epoch": epoch,
            "public_key": self.signer(epoch).public_line(),
            "valid_from": nagiwrap::parse::fmt_utc(valid_from),
            "valid_until": nagiwrap::parse::fmt_utc(valid_until),
            "purpose": "db",
        })
        .to_string();
        let s = self.root.sign(c.as_bytes(), "nagiwrap test certificate");
        (c, s)
    }
    pub fn revocations(
        &self,
        seq: u64,
        issued_at: i64,
        revoked: &[u64],
        min_valid: u64,
    ) -> (String, String) {
        let r = json!({
            "format": "nagiwrap-db-revocations", "version": 1, "seq": seq,
            "issued_at": nagiwrap::parse::fmt_utc(issued_at),
            "revoked_epochs": revoked, "min_valid_epoch": min_valid,
        })
        .to_string();
        let s = self
            .root
            .sign(r.as_bytes(), "nagiwrap test revocation list");
        (r, s)
    }
    pub fn anchors(&self) -> nagiwrap::dbsig::TrustAnchors {
        let k = nagiwrap::dbsig::PublicKey::parse(&self.root.public_line()).expect("test root key");
        nagiwrap::dbsig::TrustAnchors::new(vec![k]).expect("test anchors")
    }
}

/// Assemble a bundle from signed files and their signatures.
pub fn assemble(db: (&str, &str), certs: &[(String, String)], rev: (&str, &str)) -> String {
    let c: Vec<(&[u8], &str)> = certs
        .iter()
        .map(|(d, s)| (d.as_bytes(), s.as_str()))
        .collect();
    nagiwrap::dbsig::encode_bundle((db.0.as_bytes(), db.1), &c, (rev.0.as_bytes(), rev.1))
}

/// Verify a bundle the way the product does (`db verify`), with the given
/// root public keys, at time `now`. Returns a short JSON summary.
pub fn verify(bundle: &str, roots: &[String], now: i64) -> Result<Value, String> {
    verify_common(bundle, roots, now, false)
}

/// Verify a bundle for formal distribution: the same signature, state and
/// time checks as [`verify`], plus the source allow list of
/// [`crate::build::RELEASE_SOURCES`]. A validly signed development bundle
/// that contains an unapproved source is refused here.
pub fn verify_release(bundle: &str, roots: &[String], now: i64) -> Result<Value, String> {
    verify_common(bundle, roots, now, true)
}

fn verify_common(bundle: &str, roots: &[String], now: i64, release: bool) -> Result<Value, String> {
    let keys = roots
        .iter()
        .map(|r| nagiwrap::dbsig::PublicKey::parse(r))
        .collect::<Result<Vec<_>, _>>()?;
    let anchors = nagiwrap::dbsig::TrustAnchors::new(keys)?;
    let b = nagiwrap::dbsig::Bundle::parse(bundle)?;
    let v = nagiwrap::dbsig::verify(&b, &anchors, &nagiwrap::dbsig::TrustState::default())
        .map_err(|e| e.to_string())?;
    if release {
        for s in &v.doc.sources {
            if !crate::build::release_source_ok(&s.name) {
                return Err(format!(
                    "formal distribution refuses unapproved source {:?} (approved: {})",
                    s.name,
                    crate::build::RELEASE_SOURCES.join(", ")
                ));
            }
        }
        if v.doc.source("rhel-vex").is_none() {
            return Err("formal distribution requires the rhel-vex source".into());
        }
    }
    let t = nagiwrap::dbsig::time_check(&v, None, now);
    Ok(json!({
        "serial": v.doc.serial,
        "signing_epoch": v.cert.epoch,
        "db_sha256": nagiwrap::dbsig::hex(&v.db_sha256),
        "time": format!("{:?}", t),
        "records": v.doc.records.len(),
    }))
}

/// Verify a minisign `ED` signature of a distribution file (or any other
/// bytes) with an explicit public key. This is a verification helper for
/// release candidates and synthetic-key tests; it never holds a private key.
pub fn verify_file(data: &[u8], sig_text: &str, pub_text: &str) -> Result<(), String> {
    let pk = nagiwrap::dbsig::PublicKey::parse(pub_text)?;
    let sig = nagiwrap::dbsig::MinisignSig::parse(sig_text)?;
    pk.verify(data, &sig)
}

/// Write the public part of the test keys and a warning file. The seed is
/// the only secret; it is never written by this tool.
pub fn write_test_public(dir: &Path, keys: &TestKeys) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.kind().to_string())?;
    fs::write(
        dir.join("test-root.pub"),
        format!("{}\n", keys.root.public_line()),
    )
    .map_err(|e| e.kind().to_string())?;
    fs::write(dir.join("WARNING.txt"), format!("{}\n", TEST_WARNING))
        .map_err(|e| e.kind().to_string())
}
