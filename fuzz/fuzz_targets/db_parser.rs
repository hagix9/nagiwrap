//! Limited fuzzing target 1: CVE DB document parser (`dbdoc::parse`).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = nagiwrap::dbdoc::parse(s);
    }
});
