//! HTTPS retrieval of the sources (generator side). HTTPS only, certificate
//! and host name verification by rustls with the OS trusted CA bundle
//! (Phase 4-8, Owner decision O-04: no webpki-roots dependency). The bundle
//! is read with the product's safe reader (`nagiwrap::update::load_roots`
//! with `System` and the process's strictness, `safefs::privileged()`);
//! no built-in root set and no environment CA override. Missing,
//! unreadable, untrusted or invalid CA material fails closed.
//! Bounded time, size, redirects and retries. Proxy settings come from the
//! standard environment variables; a proxy's user name and password are
//! never printed (URLs are shown without userinfo).

use std::io::Read as _;
use std::sync::Arc;
use std::time::Duration;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_REDIRECTS: u32 = 3;
pub const RETRIES: u32 = 3;

pub struct Fetcher {
    agent: ureq::Agent,
}

/// A URL for messages: scheme, host and path only (no userinfo, no query).
pub fn display_url(u: &str) -> String {
    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
    let rest = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    format!("{}://{}", scheme, rest)
}

impl Fetcher {
    /// Build a fetcher using the OS trusted CA bundle (Phase 4-8, O-04).
    /// Missing or untrusted CA material is an error before any request is
    /// made.
    pub fn new(user_agent: &str) -> Result<Fetcher, String> {
        let (roots, _path) = nagiwrap::update::load_roots(
            &nagiwrap::update::CaSource::System,
            nagiwrap::safefs::privileged(),
        )
        .map_err(|e| format!("OS CA bundle unavailable ({}): {}", e.code, e.detail))?;
        Ok(Self::with_roots(user_agent, roots))
    }

    /// Build a fetcher with an explicit parsed root set. Used by `new` with
    /// the OS bundle and by TLS regression tests with synthetic test CAs.
    pub fn with_roots(user_agent: &str, roots: Vec<ureq::tls::Certificate<'static>>) -> Fetcher {
        // ring: marked deprecated in rustls 0.23.48 only because it has no
        // post-quantum key exchange; the classical TLS 1.2 / 1.3 suites stay
        // supported. aws-lc-rs would add a C/CMake build for musl targets
        // (design doc 04 §3.2).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider)
            .root_certs(ureq::tls::RootCerts::Specific(Arc::new(roots)))
            .disable_verification(false)
            .build();
        let agent = ureq::Agent::config_builder()
            .https_only(true)
            .max_redirects(MAX_REDIRECTS)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_global(Some(TOTAL_TIMEOUT))
            .user_agent(user_agent)
            .proxy(ureq::Proxy::try_from_env())
            .tls_config(tls)
            .build()
            .new_agent();
        Fetcher { agent }
    }

    /// GET `url`, at most `max` bytes. Retries transient failures (network
    /// errors, 429, 5xx) up to `RETRIES` times with a growing pause.
    pub fn get(&self, url: &str, max: usize) -> Result<Vec<u8>, String> {
        if !url.starts_with("https://") {
            return Err(format!("not an https URL: {}", display_url(url)));
        }
        let mut last = String::new();
        for attempt in 0..=RETRIES {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(2u64.pow(attempt)));
            }
            match self.agent.get(url).call() {
                Ok(mut resp) => {
                    let mut buf = Vec::new();
                    let r = resp
                        .body_mut()
                        .as_reader()
                        .take(max as u64 + 1)
                        .read_to_end(&mut buf);
                    match r {
                        Ok(_) if buf.len() > max => {
                            return Err(format!("{}: larger than {} bytes", display_url(url), max))
                        }
                        Ok(_) => return Ok(buf),
                        Err(e) => last = format!("{}: read: {}", display_url(url), e.kind()),
                    }
                }
                Err(ureq::Error::StatusCode(c)) if c == 429 || c >= 500 => {
                    last = format!("{}: HTTP {}", display_url(url), c)
                }
                Err(ureq::Error::StatusCode(c)) => {
                    return Err(format!("{}: HTTP {}", display_url(url), c))
                }
                Err(e) => last = format!("{}: {}", display_url(url), error_class(&e)),
            }
        }
        Err(last)
    }
}

/// Error text without URLs or proxy details.
fn error_class(e: &ureq::Error) -> &'static str {
    match e {
        ureq::Error::Timeout(_) => "timeout",
        ureq::Error::Io(_) => "I/O error",
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "TLS error",
        ureq::Error::TooManyRedirects => "too many redirects",
        ureq::Error::HostNotFound => "host not found",
        ureq::Error::ConnectProxyFailed(_) => "proxy connection failed",
        ureq::Error::RequireHttpsOnly(_) => "not https",
        _ => "request failed",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn urls_are_shown_without_secrets() {
        assert_eq!(
            super::display_url("https://user:pass@example.invalid/a/b?token=x"),
            "https://example.invalid/a/b"
        );
    }
}
