//! Limited fuzzing target 2: signed bundles, certificates, revocation lists and trust state parsers.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = nagiwrap::dbsig::AnyBundle::parse(s);
    let _ = nagiwrap::dbsig::Bundle::parse(s);
    let _ = nagiwrap::dbsig::Revocations::parse(s);
    let _ = nagiwrap::dbsig::SigningCert::parse(s);
    let _ = nagiwrap::dbsig::MinisignSig::parse(s);
    let _ = nagiwrap::dbsig::PublicKey::parse(s);
    let _ = nagiwrap::dbsig::TrustState::parse(s);
    let _ = nagiwrap::dbsig::parse_store(s);
});
