//! The documented exit-code contract: 0 finished, 2 bad argument, 3 runtime failure.

use std::process::{Command, Output};

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

#[test]
fn finished_scan_exits_zero_even_with_no_open_ports() {
    let output = rmap(&[
        "127.0.0.1",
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
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.starts_with(b"{\n"));
}

#[test]
fn invalid_arguments_exit_two() {
    let cases: [&[&str]; 3] = [
        &["127.0.0.1", "-p", "abc"],
        &["127.0.0.1", "--probe-dir", "/does/not/exist"],
        &["--not-a-flag", "127.0.0.1"],
    ];
    for args in cases {
        let output = rmap(args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "expected exit 2 for {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn runtime_failure_exits_three() {
    let output = rmap(&["does-not-exist.invalid", "-p", "1"]);
    assert_eq!(
        output.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
