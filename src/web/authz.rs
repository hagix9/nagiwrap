//! The authorization base (Phase 3-3, design `12` §12). Separate from
//! authentication: a logged-in user is only a user, never an administrator.
//!
//! - Every action not listed as allowed is refused (unknown → refused).
//! - Nothing is inferred from the user name: `nagiosadmin` (or any name in
//!   `cgi.cfg`) gets nothing more than anyone else in this phase.
//! - No permission comes from the request (headers, cookies, form fields):
//!   the only input is the server-side session.
//! - Unimplemented features are refused even when logged in: the Nagios
//!   pages and CGIs (Phase 3-4 adds their authorization from `cgi.cfg`),
//!   and `cmd.cgi` stays disabled whatever happens.

/// What a request wants to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// Nagiwrap's own page for a logged-in user.
    ViewHome,
    /// End the own session.
    Logout,
    /// A Nagios page or CGI (not implemented in this phase).
    Nagios,
    /// `cmd.cgi` and the other disabled CGIs (never).
    Disabled,
    /// Any administrative function (none exists).
    Admin,
}

/// An authenticated user (from a session the server holds).
#[derive(Clone, Copy, Debug)]
pub struct Principal<'a> {
    pub user: &'a str,
}

/// Whether `who` may perform `a`. `None` is an anonymous request.
pub fn allowed(who: Option<Principal<'_>>, a: Action) -> bool {
    match (who, a) {
        (Some(_), Action::ViewHome) | (Some(_), Action::Logout) => true,
        // Phase 3-4: the Nagios CGI itself authorizes the user against
        // cgi.cfg (contact / contactgroup / authorized_for_*). Nagiwrap only
        // requires a verified session; a login alone gives no Nagios data
        // (the CGI decides). cmd.cgi and the other disabled ones stay out.
        (Some(_), Action::Nagios) => true,
        // every other combination, including anything added later and not
        // listed here, is refused
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_by_default() {
        let all = [
            Action::ViewHome,
            Action::Logout,
            Action::Nagios,
            Action::Disabled,
            Action::Admin,
        ];
        for a in all {
            assert!(!allowed(None, a), "anonymous {:?}", a);
        }
        for user in ["alice", "nagiosadmin", "root", "admin", "*"] {
            let p = Some(Principal { user });
            assert!(allowed(p, Action::ViewHome));
            assert!(allowed(p, Action::Logout));
            assert!(allowed(p, Action::Nagios));
            for a in [Action::Disabled, Action::Admin] {
                assert!(!allowed(p, a), "{} {:?}", user, a);
            }
        }
    }
}
