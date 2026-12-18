//! Limited fuzzing target 6 (Phase 5-1B): embedded vulnerability snapshot
//! parser and the unavailable/damaged path. The parser must never panic and
//! a failed parse must never yield a usable (safe) database.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let parsed = nagiwrap::snapshot::parse(s);
        let db = nagiwrap::snapshot::load_text(s, 1_797_000_000);
        if parsed.is_err() {
            assert!(db.snapshot.is_none(), "invalid snapshot must not produce metadata");
            assert!(db.doc.is_none(), "invalid snapshot must not produce a document");
        }
        let _ = nagiwrap::snapshot::evaluate_mitigation(
            db.snapshot.as_ref(),
            "CVE-2026-48548",
            "affected",
            &nagiwrap::snapshot::ProtectionState::unavailable(),
        );
    }
});
