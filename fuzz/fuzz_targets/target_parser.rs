#![no_main]

use libfuzzer_sys::fuzz_target;
use rmap::target::{parse_literal, MAX_CIDR_HOSTS};

// Exercises IPv4/IPv6 literals, CIDR (including oversized prefixes), hostnames
// and multiple whitespace-separated targets. No DNS or network access occurs.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let _ = parse_literal(&text);
    for token in text.split_whitespace().take(64) {
        if let Some(ips) = parse_literal(token) {
            assert!(ips.len() <= MAX_CIDR_HOSTS, "CIDR cap was bypassed");
        }
    }
});
