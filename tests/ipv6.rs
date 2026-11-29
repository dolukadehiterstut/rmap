//! End-to-end IPv6 coverage: literals, CIDR ranges, mapped-IPv4 normalization
//! and the lower concurrency used for IPv6 scans.

use std::process::{Command, Output};

use serde_json::Value;

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

fn json_output(args: &[&str]) -> Value {
    let output = rmap(args);
    assert!(
        output.status.success(),
        "rmap failed with status {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

#[test]
fn ipv6_literal_is_scanned() {
    let json = json_output(&[
        "::1",
        "-p",
        "1",
        "-t",
        "50",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--json",
    ]);
    assert_eq!(json["schema_version"], "3");
    assert_eq!(json["hosts_scanned"], 1);
    assert_eq!(json["hosts"][0]["ip"], "::1");
    assert_eq!(json["hosts"][0]["proto"], "tcp");
}

#[test]
fn ipv4_mapped_target_is_reported_as_ipv4() {
    let json = json_output(&[
        "::ffff:127.0.0.1",
        "-p",
        "1",
        "-t",
        "50",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--json",
    ]);
    assert_eq!(json["hosts"][0]["ip"], "127.0.0.1");
}

#[test]
fn ipv6_cidr_expands_to_multiple_hosts() {
    let json = json_output(&[
        "2001:db8::/126",
        "-p",
        "1",
        "-t",
        "50",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--json",
    ]);
    let scanned = json["hosts_scanned"].as_u64().unwrap();
    assert!((2..=4).contains(&scanned), "{json}");
    assert!(json["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .all(|h| h["ip"].as_str().unwrap().contains(':')));
}

#[test]
fn ipv6_scan_uses_lower_concurrency() {
    let output = rmap(&[
        "::1",
        "-p",
        "1",
        "-t",
        "50",
        "-c",
        "500",
        "--no-rescan",
        "--no-shuffle",
    ]);
    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cap 64"),
        "missing IPv6 cap notice: {stderr}"
    );
    let reported: usize = stderr
        .lines()
        .find_map(|line| line.strip_prefix("IPv6: concurrency limited to "))
        .expect("IPv6 concurrency notice")
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .expect("numeric concurrency");
    assert!(
        (1..=64).contains(&reported),
        "IPv6 concurrency should be capped: {stderr}"
    );
}
