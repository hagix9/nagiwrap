//! Limited fuzzing target 4: CGI request, query/path and login form parsers.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nagiwrap::cgi::parse_request(data);
    let _ = nagiwrap::cgi::error_code(data);
    let _ = nagiwrap::cmd::parse_pairs(data, true);
    let _ = nagiwrap::cmd::parse_pairs(data, false);
    let _ = nagiwrap::web::login::parse_form(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = nagiwrap::web::request::normalize_path(s);
        let _ = nagiwrap::cmd::parse_datetime_wall(s);
    }
});
