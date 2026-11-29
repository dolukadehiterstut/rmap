//! End-to-end coverage of the Phase 2 flags and the terminal summary.
//!
//! Network behaviour is covered by pure controller and scan-pass unit tests;
//! these tests check what a real user sees from the binary.

use std::process::{Command, Output};

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn terminal_summary(concurrency: &str, extra: &[&str]) -> String {
    let mut args = vec![
        "127.0.0.1",
        "-p",
        "1,2,3",
        "-t",
        "50",
        "-c",
        concurrency,
        "--no-rescan",
        "--no-shuffle",
    ];
    args.extend_from_slice(extra);
    let output = rmap(&args);
    assert!(
        output.status.success(),
        "rmap failed with status {:?}: {}",
        output.status.code(),
        stderr(&output)
    );
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

#[test]
fn adaptive_summary_is_printed_without_json() {
    let text = terminal_summary("2", &[]);
    assert!(text.contains("concurrency: 2 → 2, 0 adaptations"), "{text}");
}

#[test]
fn no_adapt_reports_fixed_concurrency() {
    let text = terminal_summary("2", &["--no-adapt"]);
    assert!(text.contains("concurrency: 2 → 2, 0 adaptations"), "{text}");
}

#[test]
fn min_concurrency_is_clamped_to_starting_concurrency() {
    let text = terminal_summary("1", &["--min-concurrency", "3"]);
    assert!(text.contains("concurrency: 1 → 1, 0 adaptations"), "{text}");
}

#[test]
fn max_rate_is_accepted_by_the_adaptive_pass() {
    let text = terminal_summary("2", &["--max-rate", "100"]);
    assert!(text.contains("concurrency: 2 → 2, 0 adaptations"), "{text}");
}

#[test]
fn help_documents_adaptive_defaults_once() {
    let output = rmap(&["--help"]);
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("--min-concurrency <MIN_CONCURRENCY>"));
    assert!(help.contains("Lower bound for adaptive concurrency [default: 1]"));
    assert!(help.contains("--no-adapt"));
    assert!(!help.contains("[default: 1] [default: 1]"));
}
