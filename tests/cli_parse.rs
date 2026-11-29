//! Characterization tests for the command-line surface.
//!
//! These tests execute the real binary so they keep working across the Phase 0
//! module split, when the parsing helpers stop being reachable from a binary-only
//! crate. They deliberately assert observable CLI behaviour (exit codes, JSON
//! fields) instead of internal function names.

use std::process::{Command, Output};

use serde_json::Value;

/// Fast, deterministic settings for tests that only care about the selected
/// ports or hosts. Port 1 on loopback is closed, so the scan finishes with RST.
const FAST_FLAGS: &[&str] = &[
    "-t",
    "50",
    "-c",
    "1",
    "--no-rescan",
    "--no-shuffle",
    "--json",
];

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn scan_json(extra: &[&str]) -> Value {
    let mut args = vec!["127.0.0.1"];
    args.extend_from_slice(FAST_FLAGS);

    // Keep the default fast unless the test selects its own ports.
    let selects_ports = extra
        .iter()
        .any(|arg| matches!(*arg, "-p" | "--ports" | "--top" | "--all"));
    if !selects_ports {
        args.extend(["-p", "1"]);
    }
    args.extend_from_slice(extra);

    let output = rmap(&args);
    assert!(
        output.status.success(),
        "rmap failed with status {:?}: {}",
        output.status.code(),
        stderr(&output)
    );
    serde_json::from_slice(&output.stdout).expect("stdout was not valid JSON")
}

fn ports_per_host(report: &Value) -> u64 {
    report["ports_per_host"]
        .as_u64()
        .expect("ports_per_host must be a number")
}

#[test]
fn finished_scan_exits_zero_even_without_open_ports() {
    let mut args = vec!["127.0.0.1", "-p", "1"];
    args.extend_from_slice(FAST_FLAGS);
    let output = rmap(&args);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
}

#[test]
fn single_port_spec_selects_one_port() {
    let report = scan_json(&[]);
    assert_eq!(ports_per_host(&report), 1);
}

#[test]
fn range_and_list_spec_is_accepted() {
    let report = scan_json(&["-p", "79-81,80,443"]);
    assert_eq!(ports_per_host(&report), 4);
}

#[test]
fn duplicate_ports_are_deduplicated() {
    let report = scan_json(&["-p", "80,80,79-81,80"]);
    assert_eq!(ports_per_host(&report), 3);
}

#[test]
fn invalid_port_specs_exit_with_code_2() {
    for spec in ["abc", "100-50", "70000", "1-", "", ","] {
        let output = rmap(&["127.0.0.1", "-p", spec, "--json"]);
        assert_eq!(
            output.status.code(),
            Some(2),
            "port spec {spec:?} should exit 2"
        );
        assert!(
            stderr(&output).contains("invalid port expression"),
            "port spec {spec:?} should report an invalid expression, got: {}",
            stderr(&output)
        );
    }
}

#[test]
fn cidr_target_expands_to_usable_hosts() {
    let mut args = vec!["127.0.0.0/30"];
    args.extend_from_slice(FAST_FLAGS);
    args.extend(["-p", "1"]);

    let output = rmap(&args);
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["hosts_scanned"], 2);
    let hosts = report["hosts"].as_array().expect("hosts array");
    assert_eq!(hosts.len(), 2);
    assert_eq!(hosts[0]["ip"], "127.0.0.1");
    assert_eq!(hosts[1]["ip"], "127.0.0.2");
}

#[test]
fn top_zero_is_clamped_to_one_port() {
    let report = scan_json(&["--top", "0"]);
    assert_eq!(ports_per_host(&report), 1);
}

#[test]
fn top_one_selects_one_port() {
    let report = scan_json(&["--top", "1"]);
    assert_eq!(ports_per_host(&report), 1);
}

#[test]
fn top_takes_precedence_over_ports() {
    let report = scan_json(&["--top", "2", "-p", "1"]);
    assert_eq!(ports_per_host(&report), 2);
}

#[test]
fn missing_target_is_a_clap_error() {
    let output = rmap(&[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("<TARGETS>"));
}

#[test]
fn unknown_flag_is_a_clap_error() {
    let output = rmap(&["127.0.0.1", "--definitely-not-a-flag"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("unexpected argument"));
}

#[test]
fn non_numeric_top_is_a_clap_error() {
    let output = rmap(&["127.0.0.1", "--top", "abc"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("invalid value"));
}

#[test]
fn help_lists_every_existing_flag() {
    let output = rmap(&["--help"]);
    assert!(output.status.success());

    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("Legacy alias"), "{help}");
    for flag in [
        "-p, --ports",
        "--top",
        "-a, --all",
        "-c, --concurrency",
        "--min-concurrency",
        "--no-adapt",
        "-t, --timeout-ms",
        "-r, --retries",
        "-b, --banner",
        "--no-banner",
        "--service",
        "--probe-dir <DIR>",
        "--os-detect",
        "--ping",
        "--json",
        "--udp",
        "--no-shuffle",
        "--no-rescan",
        "--rescan-rounds",
        "--max-rate",
        "-h, --help",
        "-V, --version",
    ] {
        assert!(help.contains(flag), "help is missing {flag:?}:\n{help}");
    }
}

#[test]
fn banner_is_on_stdout_by_default_and_no_banner_suppresses_it() {
    let mut args = vec![
        "127.0.0.1",
        "-p",
        "1",
        "-t",
        "50",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
    ];
    let shown = rmap(&args);
    assert!(shown.status.success());
    let stdout = String::from_utf8_lossy(&shown.stdout);
    let stderr = String::from_utf8_lossy(&shown.stderr);
    assert!(stdout.contains(" _ __ _ __ ___"), "{stdout}");
    assert!(
        !stderr.contains(" _ __ _ __ ___"),
        "banner must not go to stderr"
    );

    args.push("--no-banner");
    let hidden = rmap(&args);
    assert!(hidden.status.success());
    let stdout = String::from_utf8_lossy(&hidden.stdout);
    assert!(!stdout.contains(" _ __ _ __ ___"), "{stdout}");
    assert!(stdout.contains("Host: 127.0.0.1"), "{stdout}");
}

#[test]
fn version_is_reported() {
    let output = rmap(&["--version"]);
    assert!(output.status.success());
    let version = String::from_utf8_lossy(&output.stdout);
    assert_eq!(version.trim(), concat!("rmap ", env!("CARGO_PKG_VERSION")));
}
