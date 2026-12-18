#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    // The synthetic CGI of the acceptance tests: an argument-less execution
    // with the test variable (the view sets it only when the CGI is selected
    // for a test; the variable is never on the internal entry points, whose
    // argv is not empty). A copied product binary run as a CGI is argv[0]
    // only, so it runs the probe here.
    if args.is_empty() && std::env::var("NAGIWRAP_TEST_CGI").as_deref() == Ok("1") {
        std::process::exit(nagiwrap::cgiprobe::cgi_probe_main());
    }
    // Hidden entry points of the unprivileged children (privsep, auth).
    // They verify their own credentials and run nothing otherwise.
    match args.first().map(String::as_str) {
        Some(nagiwrap::privsep::HELPER_ARG) => {
            std::process::exit(nagiwrap::privsep::helper_main(&args[1..]))
        }
        Some(nagiwrap::privsep::PWCHECK_ARG) if args.len() == 2 => {
            std::process::exit(nagiwrap::auth::child_main(&args[1]))
        }
        // Phase 4-6 (O02): the unprivileged fetch child of `db update`
        Some(nagiwrap::privsep::FETCH_ARG) if args.len() == 2 => {
            std::process::exit(nagiwrap::db_fetch_child_main(&args[1]))
        }
        // The web role and the TLS stage step (Phase 3-2). Not commands
        // for users: production start needs units that are not installed.
        Some(nagiwrap::web::cli::WEB_ARG) => {
            std::process::exit(nagiwrap::web::cli::web_main(&args[1..]))
        }
        // The web role's start-time check runs this in a child to see that
        // the filters are inherited (Phase 3-2-R2). It only tries to make
        // sockets and exits.
        Some(nagiwrap::sandbox::PROBE_ARG) if args.len() == 1 => {
            std::process::exit(nagiwrap::sandbox::probe_main())
        }
        // The auth role (Phase 3-3): verifies passwords for the web role.
        // Not a command for users: production start needs units that are
        // not installed (Phase 4).
        // Phase 4-2-EL7-R1: the EL7 view socket's start step (root): the
        // flags of Nagiwrap's own mounts below the view root
        Some(nagiwrap::el7::EL7_FLAGS_ARG) => {
            std::process::exit(nagiwrap::el7::root_flags_main(&args[1..]))
        }
        // Phase 4-4-B-R1: the EL8 view unit's start (root) and the PID 1 of
        // its own PID namespace; both end in the view above, unprivileged
        Some(nagiwrap::viewns::VIEW_NS_ARG) => {
            std::process::exit(nagiwrap::viewns::ns_main(&args[1..]))
        }
        Some(nagiwrap::viewns::VIEW_NS_INIT_ARG) => {
            std::process::exit(nagiwrap::viewns::ns_init_main(&args[1..]))
        }
        Some(nagiwrap::viewd::VIEW_ARG) => {
            std::process::exit(nagiwrap::viewd::view_main(&args[1..]))
        }
        Some(nagiwrap::viewd::CGI_EXEC_ARG) => {
            std::process::exit(nagiwrap::viewd::cgi_exec_main(&args[1..]))
        }
        Some(nagiwrap::viewd::CGI_RUN_ARG) => {
            std::process::exit(nagiwrap::viewd::cgi_run_main(&args[1..]))
        }
        Some(nagiwrap::authd::AUTH_ARG) => {
            std::process::exit(nagiwrap::authd::auth_main(&args[1..]))
        }
        // The cmd helper (Phase 3-5): the only FIFO writer. Not a command
        // for users: production start needs units that are not installed.
        Some(nagiwrap::cmdd::CMD_ARG) => std::process::exit(nagiwrap::cmdd::cmd_main(&args[1..])),
        Some(nagiwrap::web::cli::STAGE_ARG) => {
            std::process::exit(nagiwrap::web::cli::stage_main(&args[1..]))
        }
        _ => {}
    }
    let env = |k: &str| std::env::var(k).ok();
    let code = nagiwrap::run(
        &args,
        &nagiwrap::host::RealHost,
        &nagiwrap::dbsig::TrustAnchors::embedded(),
        &env,
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    );
    std::process::exit(code);
}
