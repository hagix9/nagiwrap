//! Limited fuzzing target 5: configuration, ledger JSON and parser primitives.
//! The ledger document is JSON validated through `sjson::parse` (and the
//! same strict JSON parser is used by the config and DB parsers).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = nagiwrap::sjson::parse(s, 8);
    let _ = nagiwrap::web::config::parse(s, false);
    let _ = nagiwrap::web::config::parse(s, true);
    let _ = nagiwrap::cmd::parse_cgi_cfg(s);
    let _ = nagiwrap::cmd::parse_main_cfg(s);
    let _ = nagiwrap::cmd::parse_objects(s);
    let _ = nagiwrap::cmd::parse_status_ids(s);
    let _ = nagiwrap::parse::os_release(s);
    let _ = nagiwrap::parse::nagios_kv(s);
    let _ = nagiwrap::parse::systemctl_show(s);
    let _ = nagiwrap::parse::rpm_q(s);
    let _ = nagiwrap::parse::rpm_q_strict(s, &[], 64);
    let _ = nagiwrap::parse::rpm_v(s);
    let _ = nagiwrap::parse::rpm_v_strict(s, &[], "nagiwrap-fuzz-end");
    let _ = nagiwrap::parse::proc_net_listen(s);
    let _ = nagiwrap::parse::proc_net_unix_paths(s);
});
