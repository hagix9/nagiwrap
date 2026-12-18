//! Phase 2-1: the DB signature chain (root keys → signing key certificate
//! and revocation list → DB). Synthetic test keys only (tests/common).

mod common;
use common::*;
use nagiwrap::dbsig::{self, Accepted, Bundle, TimeCheck, TrustAnchors, TrustState, VerifyError};

const G: &str = "2026-11-30T00:00:00Z";
const E: &str = "2026-12-07T00:00:00Z";

fn spec() -> DbSpec {
    let mut s = DbSpec::new(G, E);
    s.records.push(record(
        "TEST-0001",
        "el9",
        "nagios",
        "fixed",
        Some("4.5.9-1.el9"),
        "test-src",
    ));
    s
}

fn verify_text(
    text: &str,
    a: &TrustAnchors,
    st: &TrustState,
) -> Result<dbsig::Verified, VerifyError> {
    let b = Bundle::parse(text).map_err(|e| VerifyError::new("malformed_bundle", e))?;
    dbsig::verify(&b, a, st)
}

fn code(text: &str, a: &TrustAnchors, st: &TrustState) -> &'static str {
    match verify_text(text, a, st) {
        Ok(_) => "ok",
        Err(e) => e.code,
    }
}

/// A bundle from explicit parts.
fn bundle(
    doc: &str,
    db_key: &TestKey,
    certs: &[(String, &TestKey)],
    rev: (&str, &TestKey),
) -> String {
    let sigs: Vec<(String, String)> = certs
        .iter()
        .map(|(c, k)| (c.clone(), k.sign(c.as_bytes())))
        .collect();
    let cs: Vec<(&[u8], &str)> = sigs
        .iter()
        .map(|(c, s)| (c.as_bytes(), s.as_str()))
        .collect();
    dbsig::encode_bundle(
        (doc.as_bytes(), &db_key.sign(doc.as_bytes())),
        &cs,
        (rev.0.as_bytes(), &rev.1.sign(rev.0.as_bytes())),
    )
}

fn cert(epoch: u64) -> String {
    cert_json(epoch, &signer(epoch), &shift(G, -30), &shift(G, 90))
}

#[test]
fn valid_bundle_verifies_and_parses_signed_bytes() {
    let v = verify_text(&spec().bundle(), &anchors(true), &TrustState::default()).unwrap();
    assert_eq!(v.doc.serial, 7);
    assert_eq!(v.cert.epoch, 1);
    assert_eq!(v.doc.records.len(), 1);
    assert_eq!(dbsig::time_check(&v, None, t0()), TimeCheck::Ok);
    // a second root key in the anchors does not change anything
    let a = anchors_with(&[&root2(), &root()]);
    assert!(verify_text(&spec().bundle(), &a, &TrustState::default()).is_ok());
}

#[test]
fn tampered_db_or_signature_is_refused() {
    let s = spec();
    let doc = s.doc();
    let k = signer(1);
    let r = root();
    let rev = rev_json(1, &[], 0);
    // DB changed after signing (one record status)
    let sig = k.sign(doc.as_bytes());
    let doc2 = doc
        .replace("\"fixed\"", "\"not_affected\"")
        .replace("\"fixed_evr\":\"4.5.9-1.el9\"", "\"fixed_evr\":null");
    assert_ne!(doc, doc2);
    let c = cert(1);
    let t = dbsig::encode_bundle(
        (doc2.as_bytes(), &sig),
        &[(c.as_bytes(), &r.sign(c.as_bytes()))],
        (rev.as_bytes(), &r.sign(rev.as_bytes())),
    );
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "bad_signature"
    );
    // signature bytes changed (every position of the signature line)
    let good = k.sign(doc.as_bytes());
    let lines: Vec<&str> = good.lines().collect();
    for pos in [12usize, 20, 40, 60, 90] {
        let mut l1 = lines[1].as_bytes().to_vec();
        l1[pos] = if l1[pos] == b'A' { b'B' } else { b'A' };
        let bad = format!(
            "{}\n{}\n{}\n{}\n",
            lines[0],
            String::from_utf8(l1).unwrap(),
            lines[2],
            lines[3]
        );
        let t = dbsig::encode_bundle(
            (doc.as_bytes(), &bad),
            &[(c.as_bytes(), &r.sign(c.as_bytes()))],
            (rev.as_bytes(), &r.sign(rev.as_bytes())),
        );
        let got = code(&t, &anchors(true), &TrustState::default());
        assert!(
            matches!(got, "bad_signature" | "unknown_key" | "malformed_bundle"),
            "pos {} gave {}",
            pos,
            got
        );
    }
    // trusted comment changed (global signature)
    let bad = good.replace("nagiwrap test signature", "nagiwrap test signaturX");
    let t = dbsig::encode_bundle(
        (doc.as_bytes(), &bad),
        &[(c.as_bytes(), &r.sign(c.as_bytes()))],
        (rev.as_bytes(), &r.sign(rev.as_bytes())),
    );
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "bad_signature"
    );
    // certificate changed after the root signed it (other validity)
    let csig = r.sign(c.as_bytes());
    let c2 = c.replace("2027-02-28", "2027-03-28");
    assert_ne!(c, c2);
    let t = dbsig::encode_bundle(
        (doc.as_bytes(), &good),
        &[(c2.as_bytes(), &csig)],
        (rev.as_bytes(), &r.sign(rev.as_bytes())),
    );
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "bad_signature"
    );
}

#[test]
fn unknown_keys_are_refused() {
    let doc = spec().doc();
    let rev = rev_json(1, &[], 0);
    let r = root();
    // no anchor at all (the production build)
    assert_eq!(
        code(
            &spec().bundle(),
            &TrustAnchors::empty(),
            &TrustState::default()
        ),
        "no_trust_anchor"
    );
    assert_eq!(
        code(
            &spec().bundle(),
            &TrustAnchors::embedded(),
            &TrustState::default()
        ),
        "no_trust_anchor"
    );
    // anchors that never signed anything
    assert_eq!(
        code(&spec().bundle(), &anchors(false), &TrustState::default()),
        "unknown_key"
    );
    // DB signed by a key that no certificate names
    let t = bundle(&doc, &signer(5), &[(cert(1), &r)], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
    // certificate signed by an untrusted root (a self-made signing key)
    let t = bundle(&doc, &signer(1), &[(cert(1), &rogue_root())], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
    // revocation list signed by an untrusted root or by the signing key
    let t = bundle(&doc, &signer(1), &[(cert(1), &r)], (&rev, &rogue_root()));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
    let t = bundle(&doc, &signer(1), &[(cert(1), &r)], (&rev, &signer(1)));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
    // a DB signed directly by the root key is not accepted either
    let t = bundle(&doc, &r, &[(cert(1), &r)], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
}

#[test]
fn expired_signing_key() {
    // key valid until before now: scan sees "expired" (reference only),
    // import refuses it
    let mut s = spec();
    s.cert_valid = (shift(G, -60), shift(G, 1)); // until 2026-12-01 < now+?
    s.cert_valid.1 = "2026-11-30T12:00:00Z".into();
    let v = verify_text(&s.bundle(), &anchors(true), &TrustState::default()).unwrap();
    assert_eq!(dbsig::time_check(&v, None, t0()), TimeCheck::KeyExpired);
    let b = Bundle::parse(&s.bundle()).unwrap();
    let e = nagiwrap::dbstore::check(&b, &anchors(true), &TrustState::default(), t0()).unwrap_err();
    assert_eq!(e.code, "signing_key_expired");
    // scan on the fixture: DB expired by its key, judgment unverified
    let mut h = FixtureHost::rocky9();
    install_bundle(&mut h, &s.bundle());
    let (code, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "expired");
    assert_eq!(v["db"]["reason_code"], "signing_key_expired");
    assert_eq!(judgment(&v, "TEST-0001"), "unverified");
    assert_eq!(
        finding(&v, "TEST-0001")["current"]["reason"],
        "signing_key_expired"
    );
    assert_eq!(code, 2);
    // a DB generated outside the key's validity is malformed
    let mut s = spec();
    s.cert_valid = (shift(G, 1), shift(G, 90));
    assert_eq!(code_of(&s), "db_malformed");
}

fn code_of(s: &DbSpec) -> &'static str {
    code(&s.bundle(), &anchors(true), &TrustState::default())
}

#[test]
fn revoked_key_and_min_valid_epoch() {
    let mut s = spec();
    s.rev = (2, vec![1], 0);
    assert_eq!(code_of(&s), "key_revoked");
    let mut s = spec();
    s.rev = (2, vec![], 2);
    assert_eq!(code_of(&s), "key_revoked");
    // revocation remembered in the state applies to a bundle carrying an
    // older-looking (but same-seq) list
    let st = TrustState {
        revocation_seq: Some(1),
        revocation_sha256: Some(dbsig::sha256(rev_json(1, &[], 0).as_bytes())),
        revoked_epochs: [1u64].into_iter().collect(),
        ..Default::default()
    };
    assert_eq!(code(&spec().bundle(), &anchors(true), &st), "key_revoked");
    // scan: a revoked key makes the DB unverifiable (no reference use)
    let mut h = FixtureHost::rocky9();
    let mut s = spec();
    s.rev = (2, vec![1], 0);
    install_bundle(&mut h, &s.bundle());
    let (c, v) = json(&h, &anchors(true), &["scan"]);
    assert_eq!(v["db"]["state"], "unverifiable");
    assert_eq!(v["db"]["reason_code"], "key_revoked");
    assert!(v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .all(|f| f["id"] != "TEST-0001"));
    assert_eq!(c, 2);
}

#[test]
fn invalid_key_updates_are_refused() {
    let doc = spec().doc();
    let rev = rev_json(1, &[], 0);
    let r = root();
    // older key than an accepted one (key rollback)
    let st = TrustState {
        max_epoch: 2,
        ..Default::default()
    };
    assert_eq!(code(&spec().bundle(), &anchors(true), &st), "key_rollback");
    // root key used as a signing key
    let c = cert_json(1, &r, &shift(G, -30), &shift(G, 90));
    let t = bundle(&doc, &r, &[(c, &r)], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "invalid_key_certificate"
    );
    // wrong purpose, epoch 0, validity too long, reversed validity
    for c in [
        cert(1).replace("\"purpose\":\"db\"", "\"purpose\":\"web\""),
        cert_json(0, &signer(0), &shift(G, -30), &shift(G, 90)),
        cert_json(1, &signer(1), &shift(G, -30), &shift(G, 400)),
        cert_json(1, &signer(1), &shift(G, 90), &shift(G, -30)),
        cert(1).replace("\"version\":1", "\"version\":2"),
        cert(1).replacen('{', "{\"extra\":1,", 1),
        cert(1).replacen('{', "{\"epoch\":2,", 1),
    ] {
        let t = bundle(&doc, &signer(1), &[(c.clone(), &r)], (&rev, &r));
        assert_eq!(
            code(&t, &anchors(true), &TrustState::default()),
            "invalid_key_certificate",
            "{}",
            c
        );
    }
    // two certificates for the same epoch
    let other = cert_json(1, &signer(7), &shift(G, -30), &shift(G, 90));
    let t = bundle(&doc, &signer(1), &[(cert(1), &r), (other, &r)], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "invalid_key_certificate"
    );
    // DB naming another epoch than its signature
    let mut s = spec();
    s.epoch = 2;
    let d2 = s.doc();
    let t = bundle(&d2, &signer(1), &[(cert(1), &r)], (&rev, &r));
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "db_malformed"
    );
    // key rotation: epoch 2 certified by the second root key is accepted
    // when that root is trusted
    let mut s = spec();
    s.epoch = 2;
    let d2 = s.doc();
    let t = bundle(&d2, &signer(2), &[(cert(2), &root2())], (&rev, &r));
    assert_eq!(
        code(&t, &anchors_with(&[&r, &root2()]), &TrustState::default()),
        "ok"
    );
    assert_eq!(
        code(&t, &anchors(true), &TrustState::default()),
        "unknown_key"
    );
}

#[test]
fn invalid_revocation_lists_are_refused() {
    let r = root();
    // the union of remembered and new revocations is never truncated
    let big = TrustState {
        revoked_epochs: (1000..2000).collect(),
        ..Default::default()
    };
    let mut s = spec();
    s.rev = (1, (3000..3100).collect(), 0);
    assert_eq!(
        code(&s.bundle(), &anchors(true), &big),
        "invalid_revocation_list"
    );
    let st = TrustState {
        revocation_seq: Some(5),
        revocation_sha256: Some(dbsig::sha256(rev_json(5, &[], 0).as_bytes())),
        ..Default::default()
    };
    // An older list inside a DB bundle (Phase 2-2, design `01` §6.2): a
    // DB carries the list of its generation time, and a newer list in the
    // state (for example from a revocation-only bundle) must not make a
    // legitimate DB unusable. It is accepted, the state's newer list stays
    // in force (union of revocations, the state keeps seq 5). Phase 2-1
    // refused it as `revocation_rollback`; the protection it gave (no
    // revival of a revoked key) is kept by the union, checked below and
    // in `revocation_after_a_signing_key_leak`.
    let st9 = TrustState {
        revoked_epochs: [9].into(),
        ..st.clone()
    };
    let mut s = spec();
    s.rev = (4, vec![], 0);
    let v = verify_text(&s.bundle(), &anchors(true), &st9).unwrap();
    assert!(v.revoked_epochs.contains(&9), "older list never un-revokes");
    let n = dbsig::next_state(&st9, &v, t0()).unwrap_or_else(|e| panic!("{}", e));
    assert_eq!(
        n.revocation_seq,
        Some(5),
        "the newer list stays the reference"
    );
    assert_eq!(n.revocation_sha256, st.revocation_sha256);
    assert!(n.revoked_epochs.contains(&9));
    // A revocation-only bundle with an older list is refused (it can only
    // be a replay).
    let rv = rev_json(4, &[], 0);
    let rb = dbsig::encode_revocation_bundle((rv.as_bytes(), &r.sign(rv.as_bytes())));
    let dbsig::AnyBundle::Revocations(rb) = dbsig::AnyBundle::parse(&rb).unwrap() else {
        panic!("revocation bundle")
    };
    assert_eq!(
        dbsig::verify_revocations(&rb, &anchors(true), &st, t0())
            .unwrap_err()
            .code,
        "revocation_rollback"
    );
    // same sequence number, other content (an epoch silently un-revoked)
    let mut s = spec();
    s.rev = (5, vec![9], 0);
    assert_eq!(
        code(&s.bundle(), &anchors(true), &st),
        "revocation_rollback"
    );
    // the same list again is fine
    let mut s = spec();
    s.rev = (5, vec![], 0);
    assert_eq!(code(&s.bundle(), &anchors(true), &st), "ok");
    // malformed lists
    let doc = spec().doc();
    for rv in [
        rev_json(1, &[3, 3], 0),
        rev_json(1, &[], 0).replace("\"seq\":1", "\"seq\":-1"),
        rev_json(1, &[], 0).replace("nagiwrap-db-revocations", "other"),
        rev_json(1, &[], 0).replacen('{', "{\"seq\":2,", 1),
        "{}".to_string(),
    ] {
        let t = bundle(&doc, &signer(1), &[(cert(1), &r)], (&rv, &r));
        assert_eq!(
            code(&t, &anchors(true), &TrustState::default()),
            "invalid_revocation_list",
            "{}",
            rv
        );
    }
}

#[test]
fn revocation_after_a_signing_key_leak() {
    // Epoch 1 leaks. The attacker signs a DB with a huge serial; a client
    // that has not yet learned of the revocation accepts it.
    let mut evil = spec();
    evil.serial = 1_000_000;
    evil.records[0]["status"] = "not_affected".into();
    evil.records[0]["fixed_evr"] = serde_json::Value::Null;
    let v = verify_text(&evil.bundle(), &anchors(true), &TrustState::default()).unwrap();
    let st = dbsig::next_state(&TrustState::default(), &v, t0()).unwrap();
    // The root key (offline, not leaked) publishes revocation seq 2 for
    // epoch 1 and certifies epoch 2. The leaked key is not needed.
    let mut good = spec();
    good.serial = 8;
    good.epoch = 2;
    good.rev = (2, vec![1], 0);
    let v2 = verify_text(&good.bundle(), &anchors(true), &st)
        .expect("legitimate DB after revocation is accepted despite the attacker's serial");
    let st2 = dbsig::next_state(&st, &v2, t0()).unwrap();
    assert!(st2.revoked_epochs.contains(&1));
    // The attacker's DB is refused from now on, with the old list or with
    // the new one: the key is revoked in the state (Phase 2-2: an older
    // list in a DB bundle is no longer a `revocation_rollback` by itself,
    // design `01` §6.2; the revocation in the state still applies).
    assert_eq!(code(&evil.bundle(), &anchors(true), &st2), "key_revoked");
    let mut evil2 = evil.clone();
    evil2.rev = (2, vec![1], 0);
    assert_eq!(code(&evil2.bundle(), &anchors(true), &st2), "key_revoked");
    // and an older legitimate DB is still a rollback
    let mut old = good.clone();
    old.serial = 3;
    assert_eq!(code(&old.bundle(), &anchors(true), &st2), "serial_rollback");
}

/// Review NB-1: the attacker's DB signed with the leaked key took the next
/// serial; the legitimate DB with that serial, signed after the revocation,
/// is accepted and replaces the attacker's entry in the state.
#[test]
fn revoked_key_db_does_not_reserve_its_serial() {
    let mut evil = spec();
    evil.serial = 20;
    evil.records[0]["status"] = "not_affected".into();
    evil.records[0]["fixed_evr"] = serde_json::Value::Null;
    let v = verify_text(&evil.bundle(), &anchors(true), &TrustState::default()).unwrap();
    let st = dbsig::next_state(&TrustState::default(), &v, t0()).unwrap();
    let mut good = spec();
    good.serial = 20;
    good.epoch = 2;
    good.rev = (2, vec![1], 0);
    let v2 = verify_text(&good.bundle(), &anchors(true), &st)
        .expect("legitimate DB with the attacker's serial is accepted after revocation");
    let st2 = dbsig::next_state(&st, &v2, t0()).unwrap();
    let e: Vec<_> = st2.accepted.iter().filter(|a| a.serial == 20).collect();
    assert_eq!(e.len(), 1);
    assert_eq!((e[0].epoch, e[0].sha256), (2, v2.db_sha256));
    // a third DB with serial 20 from a valid key is still a reuse
    let mut other = good.clone();
    other.records[0]["fixed_evr"] = "4.5.8-1.el9".into();
    assert_eq!(code(&other.bundle(), &anchors(true), &st2), "serial_reused");
    // the same serial with min_valid_epoch instead of a revoked list
    let mut good3 = spec();
    good3.serial = 20;
    good3.epoch = 2;
    good3.rev = (2, vec![], 2);
    assert_eq!(code(&good3.bundle(), &anchors(true), &st), "ok");
}

/// P2-1-NB02: DBs signed with the leaked key that were pushed out of the
/// accepted list (pruned) before the revocation do not keep their floor
/// after the key is revoked: the legitimate DB is accepted. A pruned floor
/// of a key that is not revoked still holds.
#[test]
fn pruned_history_of_a_revoked_key_does_not_block_recovery() {
    let mut st = TrustState::default();
    // the attacker floods the client with DBs of the leaked epoch 1
    for i in 0..(dbsig::MAX_ACCEPTED as u64 + 5) {
        let mut evil = spec();
        evil.serial = 1_000_000 + i;
        let v = verify_text(&evil.bundle(), &anchors(true), &st).unwrap();
        st = dbsig::next_state(&st, &v, t0()).unwrap();
    }
    assert_eq!(st.pruned.get(&1), Some(&1_000_004));
    // still unrevoked: the floor holds against an ordinary serial
    let mut good = spec();
    good.serial = 8;
    good.epoch = 2;
    assert_eq!(code(&good.bundle(), &anchors(true), &st), "serial_rollback");
    // after root revokes epoch 1, the legitimate DB is accepted
    good.rev = (2, vec![1], 0);
    let v = verify_text(&good.bundle(), &anchors(true), &st)
        .expect("legitimate DB accepted after revocation despite pruned history");
    let st2 = dbsig::next_state(&st, &v, t0()).unwrap();
    assert!(st2.pruned.is_empty(), "floors of revoked keys are dropped");
    assert_eq!(st2.current.as_ref().unwrap().serial, 8);
    // the same through min_valid_epoch
    good.rev = (2, vec![], 2);
    assert_eq!(code(&good.bundle(), &anchors(true), &st), "ok");
    // and the floor of the live epoch 2 history holds afterwards
    let mut old = good.clone();
    old.rev = (2, vec![1], 0);
    old.serial = 7;
    assert_eq!(code(&old.bundle(), &anchors(true), &st2), "serial_rollback");
}

/// P2-1-B03: last_import_at never decreases.
#[test]
fn last_import_time_is_monotonic() {
    let v = verify_text(&spec().bundle(), &anchors(true), &TrustState::default()).unwrap();
    let st = dbsig::next_state(&TrustState::default(), &v, t0() + 600).unwrap();
    assert_eq!(st.last_import_at, Some(t0() + 600));
    let mut s2 = spec();
    s2.serial = 8;
    let v2 = verify_text(&s2.bundle(), &anchors(true), &st).unwrap();
    // an import within the allowed skew but earlier: the time stays
    let st2 = dbsig::next_state(&st, &v2, t0() + 100).unwrap();
    assert_eq!(st2.last_import_at, Some(t0() + 600));
}

#[test]
fn clock_set_back_before_the_last_import() {
    let v = verify_text(&spec().bundle(), &anchors(true), &TrustState::default()).unwrap();
    let later = t0() + 2 * 86_400;
    assert_eq!(dbsig::time_check(&v, Some(later), t0()), TimeCheck::Anomaly);
    assert_eq!(
        dbsig::time_check(&v, Some(t0() + dbsig::CLOCK_SKEW - 1), t0()),
        TimeCheck::Ok
    );
    assert_eq!(dbsig::time_check(&v, Some(t0()), t0()), TimeCheck::Ok);
}

#[test]
fn serial_rollback_and_reuse() {
    let v = verify_text(&spec().bundle(), &anchors(true), &TrustState::default()).unwrap();
    let st = dbsig::next_state(&TrustState::default(), &v, t0()).unwrap();
    // same bundle again: fine
    assert_eq!(code(&spec().bundle(), &anchors(true), &st), "ok");
    // same serial, other content
    let mut s = spec();
    s.records[0]["fixed_evr"] = "4.5.8-1.el9".into();
    assert_eq!(code(&s.bundle(), &anchors(true), &st), "serial_reused");
    // older serial
    let mut s = spec();
    s.serial = 6;
    assert_eq!(code(&s.bundle(), &anchors(true), &st), "serial_rollback");
    // pruned entries keep the floor
    let mut st = TrustState::default();
    for i in 0..(dbsig::MAX_ACCEPTED as u64 + 10) {
        let mut s = spec();
        s.serial = 100 + i;
        let v = verify_text(&s.bundle(), &anchors(true), &st).unwrap();
        st = dbsig::next_state(&st, &v, t0()).unwrap();
    }
    assert_eq!(st.accepted.len(), dbsig::MAX_ACCEPTED);
    assert_eq!(st.pruned.get(&1), Some(&109));
    let mut s = spec();
    s.serial = 105;
    assert_eq!(code(&s.bundle(), &anchors(true), &st), "serial_rollback");
    // the state file round-trips
    assert_eq!(TrustState::parse(&st.to_json()).unwrap(), st);
    let _ = Accepted {
        serial: 0,
        sha256: [0; 32],
        epoch: 0,
    };
}

#[test]
fn malformed_bundles() {
    let good = spec().bundle();
    for (what, t) in [
        ("empty", String::new()),
        ("not json", "nagiwrap".to_string()),
        ("dup key", good.replacen('{', "{\"version\":1,", 1)),
        ("unknown field", good.replacen('{', "{\"x\":1,", 1)),
        ("bad format", good.replace("nagiwrap-db-bundle", "other")),
        (
            "no certs",
            good.replace(
                &good[good.find("\"certs\":[").unwrap()..good.find("],\"db\"").unwrap() + 1],
                "\"certs\":[]",
            ),
        ),
        ("deep", format!("{}{}", "[".repeat(10), "]".repeat(10))),
        (
            "bad base64",
            good.replacen("\"data\":\"", "\"data\":\"!", 1),
        ),
    ] {
        assert_eq!(
            code(&t, &anchors(true), &TrustState::default()),
            "malformed_bundle",
            "{}",
            what
        );
    }
    assert!(Bundle::parse(&" ".repeat(dbsig::MAX_BUNDLE as usize + 1)).is_err());
    // many small values are refused before the tree is built (review NB-2)
    let many = format!(
        "{{\"format\":\"nagiwrap-db-bundle\",\"certs\":[{}0]}}",
        "0,".repeat(1_000_000)
    );
    let e = Bundle::parse(&many).err().unwrap();
    assert!(e.contains("too many JSON values"), "{}", e);
    let at = format!("[{}0]", "0,".repeat(dbsig::MAX_ENVELOPE_VALUES - 1));
    assert!(!Bundle::parse(&at).unwrap_err().contains("too many"));
    let over = format!("[{}0]", "0,".repeat(dbsig::MAX_ENVELOPE_VALUES));
    assert!(Bundle::parse(&over).unwrap_err().contains("too many"));
    // commas, brackets and escaped quotes inside strings do not count
    let s = format!("\"{}\\\"[{{\"", ",".repeat(10_000));
    assert!(!Bundle::parse(&s).unwrap_err().contains("too many"));
}

#[test]
fn malformed_db_documents() {
    let base = spec();
    let mut cases: Vec<(&str, DbSpec)> = Vec::new();
    let mut s = base.clone();
    s.records.push(s.records[0].clone());
    cases.push(("duplicate statement", s));
    let mut s = base.clone();
    s.records[0]["status"] = "maybe".into();
    cases.push(("status", s));
    let mut s = base.clone();
    s.records[0]["fixed_evr"] = serde_json::Value::Null;
    cases.push(("fixed without evr", s));
    let mut s = base.clone();
    s.records[0]["status"] = "affected".into();
    cases.push(("affected with evr", s));
    let mut s = base.clone();
    s.records[0]["package"] = "nagios;rm".into();
    cases.push(("package charset", s));
    let mut s = base.clone();
    s.records[0]["os"] = "el9x".into();
    cases.push(("os tag", s));
    let mut s = base.clone();
    s.records[0]["rationale"] = "a\u{202e}b".into();
    cases.push(("bidi text", s));
    let mut s = base.clone();
    s.records[0].as_object_mut().unwrap().remove("arch");
    cases.push(("missing field", s));
    let mut s = base.clone();
    s.expires = shift(G, 40);
    cases.push(("validity too long", s));
    let mut s = base.clone();
    s.expires = shift(G, -1);
    cases.push(("expires before generated", s));
    let mut s = base.clone();
    s.sources.push(source("test-src", "ok"));
    cases.push(("duplicate source", s));
    let mut s = base.clone();
    s.sources[0]["fetched_at"] = serde_json::Value::Null;
    cases.push(("ok source without fetch time", s));
    let mut s = base.clone();
    s.coverage[0]["sources"] = serde_json::json!(["nope"]);
    cases.push(("coverage unknown source", s));
    let mut s = base.clone();
    s.vulns.push(
        serde_json::json!({"cve": "TEST-1", "kev": true, "urgency": "critical", "summary": null}),
    );
    s.vulns.push(
        serde_json::json!({"cve": "TEST-1", "kev": false, "urgency": "low", "summary": null}),
    );
    cases.push(("duplicate vulnerability", s));
    let mut s = base.clone();
    s.records = (0..=nagiwrap::dbdoc::MAX_RECORDS)
        .map(|i| {
            record(
                &format!("T-{}", i),
                "el9",
                "nagios",
                "unknown",
                None,
                "test-src",
            )
        })
        .collect();
    cases.push(("too many records", s));
    for (what, s) in cases {
        assert_eq!(code_of(&s), "db_malformed", "{}", what);
    }
}

#[test]
fn no_test_key_in_the_product() {
    // The product embeds no root key; no test key (public line or seed)
    // appears in the source of the binary.
    assert!(dbsig::EMBEDDED_ROOT_KEYS.is_empty());
    assert!(TrustAnchors::embedded().is_empty());
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let keys: Vec<String> = [
        root(),
        root2(),
        rogue_root(),
        signer(0),
        signer(1),
        signer(2),
        signer(5),
        signer(7),
    ]
    .iter()
    .map(|k| k.public_line())
    .collect();
    // every source file, including the web base in src/web (Phase 3-2)
    let mut files = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            for e in std::fs::read_dir(&p).unwrap() {
                files.push(e.unwrap().path());
            }
        } else {
            files.push(p);
        }
    }
    assert!(files.iter().any(|p| p.ends_with("web/tls.rs")));
    for p in files {
        let src = std::fs::read_to_string(&p).unwrap();
        for k in &keys {
            assert!(
                !src.contains(k.as_str()),
                "{} contains a test key",
                p.display()
            );
            assert!(
                !src.contains(&k[2..14]),
                "{} contains a test key fragment",
                p.display()
            );
        }
        assert!(!src.contains("SigningKey"), "{} can sign", p.display());
    }
    // The release binary, when built, contains no test public key bytes
    // (checked here if present; the evidence run checks it explicitly).
    let bin = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("target/release/nagiwrap");
    if let Ok(b) = std::fs::read(&bin) {
        for k in [root(), root2(), signer(1)] {
            let pk = k.public();
            let raw = base64_raw(&k.public_line());
            assert!(
                !contains(&b, &raw[10..]),
                "release binary contains test key {}",
                pk.id_hex()
            );
        }
    }
}

fn base64_raw(s: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    h.windows(n.len()).any(|w| w == n)
}

fn large_path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("large-db")
}

/// Resource use with the largest DB the limits allow (100,000 records):
/// step 1 writes the bundle, step 2 (a separate process) only loads,
/// verifies and judges it, so its peak memory is that of the product
/// path. Run explicitly:
/// `cargo test --release --test dbsig -- --ignored large_db_1_write`, then
/// `... -- --ignored large_db_2_load` under `/usr/bin/time`.
#[test]
#[ignore]
fn large_db_1_write() {
    let mut s = spec();
    s.records = (0..nagiwrap::dbdoc::MAX_RECORDS)
        .map(|i| {
            record(
                &format!("TEST-{:06}", i),
                "el9",
                ["nagios", "httpd", "php-fpm", "mod_ssl"][i % 4],
                "fixed",
                Some("4.5.10-1.el9"),
                "test-src",
            )
        })
        .collect();
    let b = s.bundle();
    println!("bundle bytes: {}", b.len());
    assert!(b.len() as u64 <= dbsig::MAX_BUNDLE);
    let d = large_path();
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join(dbsig::STORE), store_for(&b)).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(d.join(dbsig::STORE), std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
#[ignore]
fn large_db_2_load() {
    let d = large_path();
    let input = nagiwrap::vuln::VulnInput {
        collected_at: t0(),
        os_id: Some("rocky".into()),
        os_version_id: Some("9.6".into()),
        arch: Some("x86_64".into()),
        packages_ok: true,
        packages: vec![nagiwrap::parse::Pkg {
            name: "nagios".into(),
            epoch: None,
            version: "4.5.9".into(),
            release: "1.el9".into(),
            arch: "x86_64".into(),
            vendor: Some(vendor_for("x").into()),
            module: None,
        }],
        queried: nagiwrap::host::PACKAGES
            .iter()
            .map(|s| s.to_string())
            .collect(),
        nagios_non_rpm: Some(false),
    };
    let t = std::time::Instant::now();
    let db = nagiwrap::vuln::load_db(&RealAt(t0()), d.to_str().unwrap(), &anchors(true), t0());
    let load = t.elapsed();
    let a = nagiwrap::vuln::judge(&input, &db);
    println!(
        "load+verify: {:?}, judge: {:?}, findings: {}",
        load,
        t.elapsed() - load,
        a.findings.len()
    );
    assert_eq!(db.state, nagiwrap::vuln::DbState::Valid);
}
