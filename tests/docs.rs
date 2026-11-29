//! Guardrails for the documentation contracts in the task checklist.

use std::path::Path;

fn read(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path))
        .unwrap_or_else(|e| panic!("cannot read {path}: {e}"))
}

#[test]
fn readme_first_ten_lines_cover_purpose_install_and_real_output() {
    let readme = read("README.md");
    let first_ten: Vec<&str> = readme.lines().take(10).collect();
    let head = first_ten.join("\n");

    assert!(head.contains("Fast async TCP/UDP port scanner"));
    assert!(head.contains("cargo install rmap-scanner"));
    assert!(head.contains("scanme.nmap.org"));
    assert!(head.contains("80/tcp"));

    let readme = read("README.md");
    assert!(readme.contains("The crates.io package is `rmap-scanner`"));
    assert!(readme.contains("cargo install --git"));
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
}

#[test]
fn benchmark_doc_is_an_honest_skeleton() {
    let readme = read("README.md");
    assert!(readme.contains("docs/benchmark.md"));
    assert!(readme.contains("local loopback baseline"));
    assert!(readme.contains("not a remote-network benchmark"));

    let bench = read("docs/benchmark.md");
    assert!(bench.contains("remote numbers are not measured yet"));
    assert!(bench.contains("`TBD`"));
    assert!(bench.contains("Local loopback baseline"));
    assert!(bench.contains("0.059 s"));
}

#[test]
fn release_assets_pin_version_and_publish_path() {
    let cargo = read("Cargo.toml");
    assert!(cargo.contains("name = \"rmap-scanner\""));
    assert!(cargo.contains("version = \"0.3.0\""));
    assert!(cargo.contains("description = \"Fast async TCP and UDP"));

    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("## [0.3.0]"));

    let release = read(".github/workflows/release.yml");
    assert!(release.contains("tags:"));
    assert!(release.contains("- \"v*\""));
    assert!(release.contains("cargo publish --locked"));

    let pkgbuild = read("packaging/aur/PKGBUILD");
    assert!(pkgbuild.contains("pkgname=rmap-scanner"));
    assert!(pkgbuild.contains("pkgver=0.3.0"));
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
    assert!(readme.contains("TOML + regex signatures"));
    assert!(readme.contains("docs/service-signatures.md"));
    assert!(readme.contains("Service/version detection"));
    assert!(readme.contains("schema v3"));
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
    ] {
        assert!(ci.contains(command), "CI is missing {command:?}");
    }
}
