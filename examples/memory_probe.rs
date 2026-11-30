//! Diagnostic for the bounded-memory claims in `tests/memory_bounds.rs`.
//!
//! Run: `cargo run --release --example memory_probe`
//! Prints Linux VmHWM (peak RSS) before/after adversarial signature inputs.

use rmap::service::{Detector, MAX_PATTERN_BYTES, MAX_SIGNATURES, MAX_TOML_BYTES};

fn vm_hwm_kb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("read /proc/self/status")
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse().ok())
        .expect("VmHWM field")
}

fn signatures(count: usize, pattern: &str) -> String {
    (0..count)
        .map(|index| {
            format!("[[signature]]\nname = 's{index}'\nconfidence = 'low'\nmatch = '{pattern}'\n")
        })
        .collect()
}

fn measure(label: &str, build: impl FnOnce() -> Result<Detector, String>) {
    let before = vm_hwm_kb();
    let result = build();
    let after = vm_hwm_kb();
    println!(
        "{label}: VmHWM {before} -> {after} KB (delta {}) accepted={}",
        after.saturating_sub(before),
        result.is_ok()
    );
}

fn main() {
    println!("limits: MAX_SIGNATURES={MAX_SIGNATURES} MAX_PATTERN_BYTES={MAX_PATTERN_BYTES} MAX_TOML_BYTES={MAX_TOML_BYTES}");
    measure("embedded_detector", || Ok(Detector::embedded().clone()));
    measure("bounded_adversarial", || {
        Detector::from_toml(&signatures(32, "[a-z]{1,1000}"))
    });
    measure("too_many_signatures", || {
        Detector::from_toml(&signatures(MAX_SIGNATURES + 1, "x"))
    });
    measure("expanding_regex", || {
        Detector::from_toml(&signatures(1, "(?:a|b){100000}"))
    });
    measure("oversized_document", || {
        let text = format!("# {}\n", "x".repeat(MAX_TOML_BYTES));
        rmap::service::Detector::from_toml(&text)
    });
}
