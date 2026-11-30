//! Bounded-memory regression for malformed signature TOML.
//!
//! The fuzz run showed libFuzzer's process RSS growing over 60 seconds because
//! it repeatedly compiles regexes and retains a large corpus. The parser must
//! not make that worse: one malicious document has a hard cap on document
//! size, signature count and compiled regex size. This Linux-only test checks
//! the actual high-water mark across many malformed compilations.

#![cfg(target_os = "linux")]

use rmap::service::{Detector, MAX_SIGNATURES};

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("read /proc/self/status")
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .expect("VmHWM field")
}

fn adversarial_toml() -> String {
    let count = MAX_SIGNATURES / 4;
    let mut text = String::new();
    for index in 0..count {
        text.push_str(&format!(
            "[[signature]]\nname = 's{index}'\nconfidence = 'low'\nmatch = '[a-z]{{1,1000}}'\n"
        ));
    }
    text
}

#[test]
fn malformed_signature_input_keeps_peak_memory_bounded() {
    const ITERATIONS: usize = 16;
    const MAX_GROWTH_KB: u64 = 64 * 1024;

    let before = vm_hwm_kb();
    for _ in 0..ITERATIONS {
        let text = adversarial_toml();
        let detector = Detector::from_toml(&text);
        // Both outcomes are acceptable; only the memory bound matters.
        drop(detector);
    }
    let after = vm_hwm_kb();
    let growth = after.saturating_sub(before);
    eprintln!(
        "VmHWM before={before} KB after={after} KB growth={growth} KB over {ITERATIONS} inputs"
    );
    assert!(
        growth < MAX_GROWTH_KB,
        "peak RSS grew by {growth} KB over {ITERATIONS} malformed inputs (limit {MAX_GROWTH_KB} KB)"
    );
}
