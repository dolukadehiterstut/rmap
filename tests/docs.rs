//! Guardrails for the documentation contracts in the task checklist.

use std::path::Path;

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

#[test]
fn readme_first_ten_lines_cover_purpose_and_real_output() {
    let readme = read("README.md");
    let first_ten: Vec<&str> = readme.lines().take(10).collect();
    let head = first_ten.join("\n");

    assert!(head.contains("Fast async TCP/UDP port scanner"));
    assert!(head.contains(" _ __ _ __ ___"), "{head}");
    assert!(readme.contains("80/tcp"));
    assert!(readme.contains("cargo install rmap-scanner"));
    assert!(readme.contains("The crates.io package is `rmap-scanner`"));
    assert!(readme.contains("cargo install --git"));
    assert!(readme.contains("scanme.nmap.org"));
    assert!(readme.contains(" _ __ _ __ ___   __ _ _ __"));
}

#[test]
fn legal_notice_and_security_link_are_preserved() {
    let readme = read("README.md");
    assert!(readme.contains("**Legal notice:**"));
    assert!(readme.contains("[SECURITY.md](SECURITY.md)"));
    assert!(!readme.contains("SECURITY.MD"));
}

#[test]
fn json_schema_doc_matches_the_current_version() {
    let doc = read("docs/json-schema.md");
    assert!(doc.contains("\"schema_version\": \"3\""));
    assert!(doc.contains("hosts_scanned"));
    assert!(doc.contains("filtered_ports"));
    assert!(doc.contains("`hosts[].open[].version`"));
    assert!(doc.contains("`hosts[].open[].confidence`"));
    assert!(doc.contains("`hosts[].proto`"));
    assert!(doc.contains("`hosts[].open_filtered`"));
    assert!(doc.contains("`hosts[].open_filtered_ports`"));
    assert!(doc.contains("`hosts[].os`"));
    assert!(doc.contains("\"family\""));
    assert!(doc.contains("\"confidence\""));
    assert!(doc.contains("\"evidence\""));
}

#[test]
fn os_detection_docs_state_the_heuristic_limits() {
    let readme = read("README.md");
    let doc = read("docs/os-detection.md");
    assert!(readme.contains("--os-detect"));
    assert!(readme.contains("no extra probes"));
    for phrase in [
        "no extra probes",
        "TTL",
        "TCP window",
        "Unknown",
        "High",
        "Medium",
        "Low",
        "Linux",
        "Windows",
        "FreeBSD",
        "OpenBSD",
        "macOS",
    ] {
        assert!(doc.contains(phrase), "OS doc is missing {phrase:?}");
    }
    assert!(!doc.contains("definitive identification is possible"));
}

#[test]
fn local_docs_and_demo_links_exist() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let paths = [
        "docs/benchmark.md",
        "docs/service-signatures.md",
        "docs/json-schema.md",
        "docs/demo.cast",
        "scripts/record-demo.sh",
        "docs/screenshot-service-detection.png",
        "docs/exit-codes.md",
        "docs/os-detection.md",
        "docs/release.md",
        "docs/aur.md",
    ];
    let readme = read("README.md");
    for path in paths {
        assert!(root.join(path).exists(), "missing {path}");
        assert!(readme.contains(path), "README is missing a link to {path}");
    }
    assert!(!readme.contains("TODO:"), "README still has a TODO");
    assert!(
        readme.contains("pip install asciinema"),
        "README must state the asciinema playback dependency"
    );
}

#[test]
fn readme_has_requirements_and_limitations() {
    let readme = read("README.md");
    assert!(readme.contains("## Requirements"));
    assert!(readme.contains("Rust **1.85.0+**"));
    assert!(readme.contains("No root/admin privileges"));
    assert!(
        readme.contains("Windows is not supported"),
        "Windows support must not be claimed without CI coverage"
    );
    assert!(readme.contains("## Limitations"));
    for phrase in ["NAT devices", "open|filtered", "--probe-dir", "--max-rate"] {
        assert!(
            readme.contains(phrase),
            "limitations are missing {phrase:?}"
        );
    }
    assert!(read("Cargo.toml").contains("rust-version = \"1.85.0\""));
}

#[test]
fn benchmark_doc_reports_real_measurements() {
    let readme = read("README.md");
    assert!(readme.contains("docs/benchmark.md"));
    assert!(readme.contains("### Local baseline"));
    assert!(
        readme.find("### Local baseline").unwrap()
            < readme
                .find("### Authorized public targets (verified 2026-11-29)")
                .unwrap(),
        "local baseline must come before the public target table"
    );
    assert!(readme.contains("2026-11-29"));
    assert!(readme.contains("outside our control"));
    assert!(readme.contains("VPS measurement"));
    assert!(readme.contains("0.2572 s") && readme.contains("0.1230 s"));
    assert!(!readme.contains("TBD"), "README still has benchmark TBDs");

    let bench = read("docs/benchmark.md");
    assert!(bench.contains("not a VPS benchmark"));
    assert!(bench.contains("demo.owasp-juice.shop"));
    assert!(bench.contains("100%"));
    assert!(bench.contains("weak signal"));
    assert!(bench.contains("1.76") && bench.contains("5.42"));
    assert!(bench.contains("--rescan-rounds 3") && bench.contains("no --no-rescan"));
    assert!(bench.contains("### Local baseline") && bench.contains("### Remote host"));
    assert!(bench.contains("0.059 s"));
    assert!(!bench.contains("TBD"), "benchmark doc still has TBDs");
}

#[test]
fn fuzz_targets_are_isolated_and_documented() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "fuzz/Cargo.toml",
        "fuzz/README.md",
        "fuzz/fuzz_targets/target_parser.rs",
        "fuzz/fuzz_targets/port_parser.rs",
        "fuzz/fuzz_targets/signature_parser.rs",
        "fuzz/scripts/record_fuzz.py",
        "fuzz/evidence/fuzz-20261129T2331Z.json",
        "fuzz/evidence/fuzz-20261129T2331Z.md",
        "fuzz/evidence/fuzz-20261129T2331Z.log",
    ] {
        assert!(root.join(path).exists(), "missing fuzz file {path}");
    }
    let manifest = read("fuzz/Cargo.toml");
    assert!(
        manifest.contains("[workspace]"),
        "fuzz deps must be isolated"
    );
    assert!(manifest.contains("libfuzzer-sys"));
    assert!(manifest.contains("publish = false"));

    let guide = read("fuzz/README.md");
    for command in [
        "cargo fuzz run target_parser",
        "cargo fuzz run port_parser",
        "cargo fuzz run signature_parser",
        "-minimize_crash=1",
    ] {
        assert!(guide.contains(command), "fuzz guide is missing {command:?}");
    }
    let guide_run = read("fuzz/README.md");
    for phrase in [
        "./fuzz/scripts/record_fuzz.py --root . --seconds 60",
        "Recorded run: 2026-11-29",
        "1,568,085",
    ] {
        assert!(
            guide_run.contains(phrase),
            "fuzz guide is missing {phrase:?}"
        );
    }
    let script = read("fuzz/scripts/record_fuzz.py");
    for phrase in [
        "max_total_time",
        "stat::number_of_executed_units",
        "crash_artifacts",
        "fuzz/evidence",
    ] {
        assert!(
            script.contains(phrase),
            "fuzz recorder is missing {phrase:?}"
        );
    }

    let report: serde_json::Value =
        serde_json::from_str(&read("fuzz/evidence/fuzz-20261129T2331Z.json"))
            .expect("valid fuzz evidence JSON");
    assert_eq!(report["totals"]["executed_units"].as_u64(), Some(1_568_085));
    assert_eq!(report["totals"]["crashes"].as_u64(), Some(0));
    assert_eq!(report["totals"]["wall_seconds"].as_f64(), Some(184.69));
    for target in ["target_parser", "port_parser", "signature_parser"] {
        assert_eq!(
            report["runs"][target]["stats"]["clean_finish"].as_bool(),
            Some(true),
            "{target} did not finish cleanly"
        );
        assert_eq!(report["runs"][target]["exit_code"].as_u64(), Some(0));
    }

    let readme = read("README.md");
    assert!(readme.contains("fuzz/README.md"));
    assert!(readme.contains("cargo fuzz run signature_parser"));
    for phrase in [
        "### Fuzzing evidence",
        "1,568,085 executed test units",
        "Bugs found: 0",
        "fuzz/evidence/fuzz-20261129T2331Z.log",
        "fuzz/evidence/fuzz-20261129T2331Z.json",
    ] {
        assert!(readme.contains(phrase), "README is missing {phrase:?}");
    }

    for target in [
        "fuzz/fuzz_targets/target_parser.rs",
        "fuzz/fuzz_targets/port_parser.rs",
        "fuzz/fuzz_targets/signature_parser.rs",
    ] {
        let source = read(target);
        assert!(
            source.contains("fuzz_target!"),
            "{target} has no fuzz target"
        );
    }
}

#[test]
fn memory_bounds_are_enforced_documented_and_measured() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "src/service.rs",
        "tests/memory_bounds.rs",
        "examples/memory_probe.rs",
        "benchmarks/evidence/memory-probe-20261129T2357Z.log",
    ] {
        assert!(root.join(path).exists(), "missing memory file {path}");
    }

    let source = read("src/service.rs");
    for phrase in [
        "MAX_SIGNATURES",
        "MAX_PATTERN_BYTES",
        "MAX_TOML_BYTES",
        "size_limit(REGEX_SIZE_LIMIT)",
    ] {
        assert!(source.contains(phrase), "parser is missing {phrase:?}");
    }
    let regression = read("tests/memory_bounds.rs");
    for phrase in ["VmHWM", "MAX_GROWTH_KB", "ITERATIONS"] {
        assert!(
            regression.contains(phrase),
            "memory test missing {phrase:?}"
        );
    }
    let probe = read("examples/memory_probe.rs");
    assert!(probe.contains("VmHWM"), "probe must measure peak RSS");

    let evidence = read("benchmarks/evidence/memory-probe-20261129T2357Z.log");
    for phrase in [
        "limits: MAX_SIGNATURES=128 MAX_PATTERN_BYTES=2048 MAX_TOML_BYTES=1048576",
        "bounded_adversarial",
        "too_many_signatures: VmHWM",
        "expanding_regex: VmHWM",
        "oversized_document: VmHWM",
        "accepted=false",
    ] {
        assert!(
            evidence.contains(phrase),
            "memory evidence missing {phrase:?}"
        );
    }
    // Rejected adversarial documents must not allocate at all.
    for line in evidence.lines().filter(|line| {
        line.starts_with("too_many_signatures:")
            || line.starts_with("expanding_regex:")
            || line.starts_with("oversized_document:")
    }) {
        assert!(
            line.contains("delta 0") && line.ends_with("accepted=false"),
            "rejected input grew memory: {line}"
        );
    }

    let guide = read("docs/service-signatures.md");
    for phrase in ["1 MiB", "128", "2,048", "512 KiB"] {
        assert!(guide.contains(phrase), "signature guide missing {phrase:?}");
    }
    let readme = read("README.md");
    for phrase in [
        "### Memory bounds for malformed signatures",
        "506 MB peak RSS",
        "14,280 KB",
        "MAX_SIGNATURES",
        "tests/memory_bounds.rs",
        "benchmarks/evidence/memory-probe-20261129T2357Z.log",
        "164 passed, 0 failed",
    ] {
        assert!(readme.contains(phrase), "README is missing {phrase:?}");
    }
    let changelog = read("CHANGELOG.md");
    assert!(
        changelog.contains("Bounded service-signature parsing"),
        "CHANGELOG is missing the memory-bounds change"
    );
}

#[test]
fn benchmark_harness_is_present_and_fail_closed() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "benchmarks/README.md",
        "benchmarks/config/benchmark.toml",
        "benchmarks/scenarios/local.toml",
        "benchmarks/scenarios/low-latency.toml",
        "benchmarks/scenarios/high-latency.toml",
        "benchmarks/scenarios/packet-loss.toml",
        "benchmarks/scenarios/filtered.toml",
        "benchmarks/scripts/run-benchmark.sh",
        "benchmarks/scripts/run_benchmark.py",
        "benchmarks/scripts/compare-results.py",
        "benchmarks/scripts/summarize.py",
        "benchmarks/scripts/udp_ns_probe.sh",
        "benchmarks/scripts/udp_accuracy.py",
        "benchmarks/results/.gitkeep",
    ] {
        assert!(root.join(path).exists(), "missing benchmark file {path}");
    }
    let readme = read("README.md");
    assert!(readme.contains("benchmarks/README.md"));
    assert!(readme.contains("./benchmarks/scripts/run-benchmark.sh local"));
    assert!(read("docs/benchmark.md").contains("benchmarks/README.md"));

    let guide = read("benchmarks/README.md");
    for phrase in [
        "Five measured runs",
        "false negatives",
        "filtered-port agreement",
        "median and p95",
        "authorized = true",
        "external VPS",
    ] {
        assert!(
            guide.contains(phrase),
            "benchmark guide is missing {phrase:?}"
        );
    }

    let runner = read("benchmarks/scripts/run_benchmark.py");
    for phrase in [
        "MIN_RUNS = 5",
        "authorized",
        "perf_counter",
        "getrusage",
        "open_accuracy",
        "filtered_behaviour",
        "precision",
        "recall",
    ] {
        assert!(runner.contains(phrase), "runner is missing {phrase:?}");
    }
    let config = read("benchmarks/config/benchmark.toml");
    assert!(config.contains("--no-rescan"));
    assert!(config.contains("runs = 5"));
    for scenario in [
        "low-latency.toml",
        "high-latency.toml",
        "packet-loss.toml",
        "filtered.toml",
    ] {
        let path = format!("benchmarks/scenarios/{scenario}");
        let data = read(&path);
        assert!(
            data.contains("authorized = false"),
            "{path} is not fail-closed"
        );
        assert!(
            data.contains("target = \"\""),
            "{path} has an invented target"
        );
    }
}

#[test]
fn public_benchmark_evidence_is_allowlisted_and_documented() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(root.join("benchmarks/evidence").is_dir());

    let runner = read("benchmarks/scripts/run_public.py");
    for target in ["scanme.nmap.org", "demo.owasp-juice.shop"] {
        assert!(runner.contains(target), "public script missing {target}");
    }
    assert!(
        !runner.contains("http://example.com"),
        "no placeholder targets in the public runner"
    );
    assert!(
        runner.contains("oracle_probe"),
        "independent oracle must be present"
    );
    for metric in ["false_positive", "false_negative", "precision", "recall"] {
        assert!(
            runner.contains(metric),
            "public runner is missing {metric:?}"
        );
    }

    let guide = read("benchmarks/README.md");
    assert!(guide.contains("Public authorized targets"));
    assert!(guide.contains("independent stdlib"));
    assert!(guide.contains("UDP accuracy fixtures"));
    for path in [
        "benchmarks/scenarios/public/scanme-nmap.toml",
        "benchmarks/scenarios/public/juice-shop.toml",
        "benchmarks/evidence/scanme-nmap-20261129T2305Z.json",
        "benchmarks/evidence/scanme-nmap-20261129T2305Z.md",
        "benchmarks/evidence/juice-shop-20261129T2305Z.json",
        "benchmarks/evidence/juice-shop-20261129T2305Z.md",
        "benchmarks/evidence/test-run-20261130T0004Z.log",
    ] {
        assert!(root.join(path).exists(), "missing evidence file {path}");
    }

    let readme = read("README.md");
    for link in [
        "https://nmap.org/book/man.html",
        "https://owasp.org/www-project-juice-shop/",
        "benchmarks/evidence/scanme-nmap-20261129T2305Z.json",
        "benchmarks/evidence/juice-shop-20261129T2305Z.json",
        "benchmarks/evidence/test-run-20261130T0004Z.log",
        "passed, 0 failed",
    ] {
        assert!(readme.contains(link), "README is missing {link:?}");
    }
    for phrase in [
        "False positives",
        "False negatives",
        "Precision | Recall",
        "independent TCP oracle",
        "164 passed, 0 failed",
    ] {
        assert!(readme.contains(phrase), "README is missing {phrase:?}");
    }
    for scenario in ["scanme-nmap.toml", "juice-shop.toml"] {
        let data = read(&format!("benchmarks/scenarios/public/{scenario}"));
        assert!(
            data.contains("authorized = true"),
            "{scenario} is not authorized"
        );
        assert!(
            data.contains("permission_url"),
            "{scenario} has no permission source"
        );
    }
}

#[test]
fn udp_accuracy_evidence_is_isolated_and_documented() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    for path in [
        "benchmarks/scripts/udp_ns_probe.sh",
        "benchmarks/scripts/udp_accuracy.py",
        "tests/udp_accuracy.rs",
        "benchmarks/evidence/udp-accuracy-20261129T2305Z.json",
        "benchmarks/evidence/udp-accuracy-20261129T2305Z.md",
    ] {
        assert!(root.join(path).exists(), "missing UDP evidence file {path}");
    }

    let script = read("benchmarks/scripts/udp_ns_probe.sh");
    for phrase in [
        "unshare -Urn",
        "iptables -A INPUT -p udp",
        "-j DROP",
        "UDP_PORTS_FILE",
    ] {
        assert!(script.contains(phrase), "UDP fixture is missing {phrase:?}");
    }
    assert!(
        !script.contains("iptables -F"),
        "isolated fixture must never flush host firewall rules"
    );
    let runner = read("benchmarks/scripts/udp_accuracy.py");
    for phrase in ["unshare", "confusion", "open|filtered", "precision"] {
        assert!(runner.contains(phrase), "UDP runner is missing {phrase:?}");
    }

    let test = read("tests/udp_accuracy.rs");
    for name in [
        "open_udp_service_is_reported_open",
        "closed_udp_port_is_reported_closed",
        "firewall_dropped_udp_packets_are_reported_open_filtered",
    ] {
        assert!(test.contains(name), "UDP test suite is missing {name:?}");
    }

    let readme = read("README.md");
    for phrase in [
        "UDP accuracy: open, closed and firewall-dropped packets",
        "loopback socket replies",
        "ICMP port-unreachable",
        "host firewall is never",
        "3/3 fixtures classified correctly",
        "benchmarks/evidence/udp-accuracy-20261129T2305Z.json",
    ] {
        assert!(readme.contains(phrase), "README is missing {phrase:?}");
    }
}

#[test]
fn release_assets_pin_version_and_publish_path() {
    let cargo = read("Cargo.toml");
    assert!(cargo.contains("name = \"rmap-scanner\""));
    assert!(
        cargo.contains("[[bin]]"),
        "explicit rmap binary target is required"
    );
    assert!(cargo.contains("version = \"0.4.0\""));
    assert!(cargo.contains("description = \"Fast async TCP and UDP"));

    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("## [0.4.0]"));

    let release = read(".github/workflows/release.yml");
    assert!(release.contains("tags:"));
    assert!(release.contains("- \"v*\""));
    assert!(release.contains("cargo publish --locked"));

    let pkgbuild = read("packaging/aur/PKGBUILD");
    assert!(pkgbuild.contains("pkgname=rmap-bin"));
    assert!(pkgbuild.contains("pkgver=0.4.0"));
    assert!(pkgbuild.contains("/usr/bin/rmap"));
}

#[test]
fn release_workflow_uses_oidc_and_checksums_without_hardcoded_tokens() {
    let release = read(".github/workflows/release.yml");
    for phrase in [
        "validate tag and crate",
        "tag == f\"v{version}\"",
        "rust-lang/crates-io-auth-action@v1",
        "id-token: write",
        "sha256",
        "gh release view",
        "already exists",
        "x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        assert!(
            release.contains(phrase),
            "release workflow missing {phrase:?}"
        );
    }
    assert!(
        !release.contains("CARGO_REGISTRY_TOKEN: ${{ secrets."),
        "no hardcoded registry token secret is allowed"
    );

    let guide = read("docs/release.md");
    assert!(guide.contains("Trusted Publishing"));
    assert!(guide.contains("No API token is stored"));
    let aur = read("docs/aur.md");
    assert!(aur.contains("has **not** been submitted"));
}

#[test]
fn aur_binary_package_and_srcinfo_are_consistent() {
    let pkgbuild = read("packaging/aur/PKGBUILD");
    let srcinfo = read("packaging/aur/.SRCINFO");
    for phrase in [
        "pkgname=rmap-bin",
        "arch=('x86_64')",
        "rmap-${pkgver}-x86_64-unknown-linux-gnu.tar.gz",
        "releases/download/v${pkgver}",
        "install -Dm755 rmap \"${pkgdir}/usr/bin/rmap\"",
        "sha256sums=('SKIP')",
    ] {
        assert!(pkgbuild.contains(phrase), "PKGBUILD missing {phrase:?}");
    }
    assert!(
        !pkgbuild.contains("cargo build"),
        "rmap-bin must install the release binary"
    );
    for phrase in [
        "pkgbase = rmap-bin",
        "pkgver = 0.4.0",
        "arch = x86_64",
        "https://github.com/dolukadehiterstut/rmap/releases/download/v0.4.0/rmap-0.4.0-x86_64-unknown-linux-gnu.tar.gz",
        "sha256sums = SKIP",
    ] {
        assert!(srcinfo.contains(phrase), ".SRCINFO missing {phrase:?}");
    }
    assert!(read("README.md").contains("https://aur.archlinux.org/rmap-bin.git"));
}

#[test]
fn readme_documents_adaptive_concurrency_flags() {
    let readme = read("README.md");
    assert!(readme.contains("--min-concurrency"));
    assert!(readme.contains("--no-adapt"));
    assert!(readme.contains("cap adaptive growth"));
}

#[test]
fn readme_documents_service_detection() {
    let readme = read("README.md");
    assert!(readme.contains("--service"));
    assert!(readme.contains("--probe-dir"));
    assert!(readme.contains("Legacy alias for --service"));
    assert!(readme.contains("--no-banner"));
    assert!(readme.contains("goes to **stdout**"));
    assert!(readme.contains("TOML + regex signatures"));
    assert!(readme.contains("docs/service-signatures.md"));
    assert!(readme.contains("XML output (not planned for 1.0)"));
    assert!(readme.contains("Service/version detection"));
    assert!(readme.contains("schema v3"));
}

#[test]
fn exit_code_contract_is_documented_and_tested() {
    let readme = read("README.md");
    for code in ["| `0` |", "| `2` |", "| `3` |"] {
        assert!(readme.contains(code), "exit code row missing: {code}");
    }
    assert!(!readme.contains("| `1` |"), "stale exit code 1 row");
    assert!(readme.contains("jq '.hosts[0].open[].port'"));
    assert!(read("docs/exit-codes.md").contains("tests/exit_codes.rs"));
    assert!(Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/exit_codes.rs")
        .exists());
}

#[test]
fn readme_has_a_machine_readable_json_example() {
    let readme = read("README.md");
    for field in [
        "\"schema_version\": \"3\"",
        "\"open_filtered_ports\"",
        "jq '.hosts[0].open[].service'",
        "\"duration_ms\": 1",
    ] {
        assert!(readme.contains(field), "JSON example is missing {field:?}");
    }
}

#[test]
fn service_signatures_are_documented_as_toml_regex() {
    let data = read("data/service-signatures.toml");
    for field in [
        "[[signature]]",
        "confidence = ",
        "match = ",
        "version = ",
        "ports = ",
    ] {
        assert!(
            data.contains(field),
            "signature schema is missing {field:?}"
        );
    }

    let guide = read("docs/service-signatures.md");
    assert!(guide.contains("--probe-dir"));
    assert!(guide.contains("named capture"));

    let schema = read("docs/json-schema.md");
    assert!(schema.contains("regex capture"));

    let cargo = read("Cargo.toml");
    assert!(cargo.contains("regex = \"=1.13.2\""));
    assert!(cargo.contains("toml = \"=0.8.23\""));
}

#[test]
fn readme_documents_udp_scanning() {
    let readme = read("README.md");
    assert!(readme.contains("--udp"));
    assert!(readme.contains("open|filtered"));
    assert!(readme.contains("UDP scanning"));
}

#[test]
fn readme_documents_ipv6_support() {
    let readme = read("README.md");
    assert!(readme.contains("2001:db8::/126"));
    assert!(readme.contains("IPv4-mapped IPv6"));
    assert!(readme.contains("concurrency capped at 64"));
}

#[test]
fn ci_triggers_on_main_not_master() {
    let ci = read(".github/workflows/ci.yml");
    assert!(ci.contains("branches: [main]"));
    assert!(!ci.contains("branches: [master]"));
}

#[test]
fn ci_runs_all_required_checks() {
    let ci = read(".github/workflows/ci.yml");
    for command in [
        "cargo fmt --all -- --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test --all-targets",
        "cargo deny check",
        "cargo audit",
        "cargo build --locked --release",
        "cargo package --list",
        "cargo publish --dry-run --locked",
    ] {
        assert!(ci.contains(command), "CI is missing {command:?}");
    }
    assert!(
        ci.contains("toolchain: 1.85.0"),
        "CI must verify the declared MSRV"
    );
}
