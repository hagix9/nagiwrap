//! The web base (Phase 3-2): an HTTP/1.1 and HTTPS server with fixed
//! routes, the Host check, safe static files, TLS generations and their
//! reload, limits and timeouts, socket activation and the isolation
//! self-check. Design: `docs/phase3/01-web-auth-design.md`,
//! `docs/phase3/02-isolation-and-permissions.md`.
//!
//! Phase 3-3 adds login, sessions, CSRF, login rate limits and the
//! authorization base (`authipc`, `session`, `login`, `authz`; design
//! `docs/phase3/12-phase3-3-auth-design-and-implementation.md`). Still not
//! here: the CGI runner and the Nagios pages: every Nagios route is refused
//! (fail closed) even when logged in, no Nagios CGI is run and no Nagios
//! file is read by the web.

pub mod authipc;
pub mod authz;
pub mod cli;
pub mod cmdform;
pub mod cmdipc;
pub mod config;
pub mod isolation;
pub mod listen;
pub mod login;
pub mod nagios;
pub mod request;
pub mod respond;
pub mod server;
pub mod session;
pub mod statics;
pub mod tls;
pub mod viewipc;
