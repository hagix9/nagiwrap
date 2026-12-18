//! Limited fuzzing target 3: IPC/auth/update message line parsers.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nagiwrap::authproto::parse_hello(data);
    let _ = nagiwrap::authproto::parse_request(data);
    let _ = nagiwrap::authproto::parse_reply(data, true);
    let _ = nagiwrap::authproto::parse_reply(data, false);
    let _ = nagiwrap::cmd::parse_ipc_request(data);
    let _ = nagiwrap::cmd::parse_ipc_response(data, 1);
    let _ = nagiwrap::update::decode_request(data);
    let _ = nagiwrap::update::decode_reply(data, 1024 * 1024);
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = nagiwrap::update::parse_proxy(s);
        let _ = nagiwrap::update::check_url(s);
    }
});
