//! Phase 3-3-R1 (P3-3-NB03): the web's in-memory tables at their caps, in a
//! process of their own: 10,000 sessions (the session cap) and the four
//! rate-limit tables at 4,096 entries each (many user names, many
//! addresses). Prints the resident memory before and after (Linux) and
//! checks that the caps hold, that expiry frees the sessions and that the
//! tables keep working when full. This measures the data structures, not
//! the web process (the VM acceptance measures the process with 1,000
//! real sessions).

use nagiwrap::web::session::{
    Limiter, Store, ABSOLUTE, IDLE, MAX_PER_USER, MAX_SESSIONS, MAX_TABLE,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

fn rss_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

fn show(v: Option<u64>) -> String {
    v.map(|k| k.to_string()).unwrap_or_else(|| "n/a".into())
}

#[test]
fn tables_at_their_caps() {
    let t0 = Instant::now();
    let before = rss_kib();

    // sessions: MAX_SESSIONS over enough users (each user at most
    // MAX_PER_USER), one more is refused, expiry frees them all
    let mut st = Store::default();
    let users = MAX_SESSIONS / MAX_PER_USER + 1;
    let mut issued = 0;
    'outer: for u in 0..users {
        for _ in 0..MAX_PER_USER {
            if st.len() >= MAX_SESSIONS {
                break 'outer;
            }
            st.issue(&format!("user{:05}", u), [u as u8; 16], 0, t0)
                .unwrap();
            issued += 1;
        }
    }
    assert_eq!(st.len(), MAX_SESSIONS);
    assert_eq!(issued, MAX_SESSIONS);
    let with_sessions = rss_kib();
    assert!(st.issue("one-more", [0; 16], 0, t0).is_err(), "cap holds");
    assert_eq!(st.len(), MAX_SESSIONS);
    // idle expiry: a new login purges and succeeds
    let later = t0 + IDLE + Duration::from_secs(1);
    assert!(st.issue("after-idle", [0; 16], 0, later).is_ok());
    assert_eq!(st.len(), 1, "every expired session was freed");
    st.purge(t0 + ABSOLUTE + IDLE + Duration::from_secs(2));
    assert!(st.is_empty());
    // every session ended at once (P3-3-B01)
    for u in 0..1000 {
        st.issue(&format!("e{}", u), [1; 16], 0, t0).unwrap();
    }
    assert_eq!(st.end_all(), 1000);
    assert!(st.is_empty());

    // rate limits: many user names and many addresses (v4 and v6) fill
    // every table to its cap and never beyond
    let mut l = Limiter::new(t0);
    for i in 0..(MAX_TABLE as u32 * 3) {
        let ip = if i % 2 == 0 {
            IpAddr::from(Ipv4Addr::from(0x0a00_0000 + i))
        } else {
            IpAddr::from(Ipv6Addr::from(
                0x2001_0db8_0000_0000_0000_0000_0000_0000u128 + i as u128,
            ))
        };
        let _ = l.admit(&format!("name{}", i), ip, t0);
        l.failed(&format!("name{}", i), ip, t0);
        l.succeeded(&format!("good{}", i), ip, t0);
    }
    let (a, b, c, d) = l.sizes();
    assert!(a <= MAX_TABLE && b <= MAX_TABLE && c <= MAX_TABLE && d <= MAX_TABLE);
    let with_tables = rss_kib();
    // a full table still limits: one pair failing again and again
    let ip: IpAddr = "192.0.2.10".parse().unwrap();
    let t1 = t0 + Duration::from_secs(5);
    let mut limited = false;
    for k in 0..20 {
        let now = t1 + Duration::from_millis(200 * k);
        if l.admit("victim", ip, now).is_err() {
            limited = true;
            break;
        }
        l.failed("victim", ip, now);
    }
    assert!(limited, "limits still act with full tables");
    eprintln!(
        "NB03 scale: rss_kib before={} sessions_{}={} rate_tables_{}x4={} sizes={},{},{},{}",
        show(before),
        MAX_SESSIONS,
        show(with_sessions),
        MAX_TABLE,
        show(with_tables),
        a,
        b,
        c,
        d
    );
    if let (Some(x), Some(y)) = (before, with_tables) {
        assert!(y.saturating_sub(x) < 64 * 1024, "bounded memory");
    }
}
