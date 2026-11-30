//! Extensible service detection: TOML signatures compiled to case-insensitive
//! regular expressions. No network access happens in this module.
//!
//! Each `[[signature]]` entry provides a `match` regex and, optionally, a
//! `version` regex plus a `ports` allow-list. A `Detector` can load user files
//! with [`Detector::with_dir`]; those signatures are checked before the
//! embedded ones so a local probe can override a built-in label.

use std::{fs, path::Path, sync::OnceLock};

use regex::{Regex, RegexBuilder};
use serde::Deserialize;

const SIGNATURE_DATA: &str = include_str!("../data/service-signatures.toml");

/// Hard limits for user-supplied signature files. The embedded table has 19
/// entries and is ~3 KB, so these leave ample room for real custom signatures
/// while keeping a malformed document from compiling an unbounded number of
/// large automata. Fuzz runs showed process RSS growing with repeated regex
/// compilation; these caps bound the memory needed by any single input.
pub const MAX_SIGNATURES: usize = 128;
pub const MAX_PATTERN_BYTES: usize = 2048;
pub const MAX_TOML_BYTES: usize = 1024 * 1024;
const REGEX_SIZE_LIMIT: usize = 512 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// One TOML `[[signature]]` entry. `match` is a regex; `version`, when present,
/// is a regex whose `version` named group (or first group, or whole match) is
/// reported. An empty `ports` list matches every port.
#[derive(Clone, Debug, Deserialize)]
pub struct Signature {
    pub name: String,
    pub confidence: Confidence,
    #[serde(rename = "match")]
    pub pattern: String,
    pub version: Option<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Clone, Debug)]
struct CompiledSignature {
    name: String,
    confidence: Confidence,
    matcher: Regex,
    version: Option<Regex>,
    ports: Vec<u16>,
}

/// A compiled, ordered set of service signatures.
#[derive(Clone, Debug, Default)]
pub struct Detector {
    signatures: Vec<CompiledSignature>,
}

#[derive(Debug, Deserialize)]
struct SignatureFile {
    #[serde(default)]
    signature: Vec<Signature>,
}

fn compile(pattern: &str, field: &str, name: &str) -> Result<Regex, String> {
    if pattern.is_empty() {
        return Err(format!(
            "signature {name:?}: {field} regex must not be empty"
        ));
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(format!(
            "signature {name:?}: {field} regex exceeds {MAX_PATTERN_BYTES} bytes"
        ));
    }
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| format!("signature {name:?}: invalid {field} regex: {e}"))
}

fn compile_all(signatures: Vec<Signature>) -> Result<Detector, String> {
    if signatures.len() > MAX_SIGNATURES {
        return Err(format!(
            "too many signatures: {} > {MAX_SIGNATURES}",
            signatures.len()
        ));
    }
    let mut compiled = Vec::with_capacity(signatures.len());
    for sig in signatures {
        if sig.name.trim().is_empty() {
            return Err("signature name must not be empty".to_string());
        }
        compiled.push(CompiledSignature {
            name: sig.name.clone(),
            confidence: sig.confidence,
            matcher: compile(&sig.pattern, "match", &sig.name)?,
            version: sig
                .version
                .as_deref()
                .map(|p| compile(p, "version", &sig.name))
                .transpose()?,
            ports: sig.ports,
        });
    }
    Ok(Detector {
        signatures: compiled,
    })
}

/// Parse a TOML document containing one or more `[[signature]]` entries.
fn parse(data: &str) -> Result<Vec<Signature>, String> {
    if data.len() > MAX_TOML_BYTES {
        return Err(format!("signature TOML exceeds {MAX_TOML_BYTES} bytes"));
    }
    let file: SignatureFile =
        toml::from_str(data).map_err(|e| format!("invalid signature TOML: {e}"))?;
    if file.signature.is_empty() {
        return Err("no [[signature]] entries".to_string());
    }
    Ok(file.signature)
}

/// Parsed embedded signatures, exposed for library users who want the raw data.
pub fn signatures() -> &'static [Signature] {
    static SIGNATURES: OnceLock<Vec<Signature>> = OnceLock::new();
    SIGNATURES.get_or_init(|| parse(SIGNATURE_DATA).expect("embedded signatures must be valid"))
}

fn version_from(re: &Regex, banner: &str) -> Option<String> {
    let captures = re.captures(banner)?;
    let value = captures
        .name("version")
        .or_else(|| captures.get(1))
        .or_else(|| captures.get(0))?
        .as_str()
        .trim();
    (!value.is_empty()).then(|| value.to_string())
}

impl Detector {
    /// The compiled embedded table (MIT licensed, shipped with rmap).
    pub fn embedded() -> &'static Self {
        static DETECTOR: OnceLock<Detector> = OnceLock::new();
        DETECTOR.get_or_init(|| {
            compile_all(signatures().to_vec()).expect("embedded signatures must compile")
        })
    }

    /// Build a detector from a single TOML document.
    pub fn from_toml(data: &str) -> Result<Self, String> {
        compile_all(parse(data)?)
    }

    /// Load all `.toml` files in `dir`, sorted by path. User signatures come
    /// first, so they take precedence over embedded signatures on a tie.
    pub fn with_dir(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref();
        let mut files = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("toml") {
                files.push(path);
            }
        }
        files.sort();
        if files.is_empty() {
            return Err(format!("no .toml signature files in {}", dir.display()));
        }

        let mut all = Vec::new();
        for path in files {
            let data = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            all.extend(parse(&data).map_err(|e| format!("{}: {e}", path.display()))?);
        }
        all.extend(signatures().iter().cloned());
        compile_all(all)
    }

    /// Identify a service from a banner, falling back to the port-number label
    /// with low confidence. Pure: no network or clock access.
    pub fn detect(&self, banner: Option<&str>, port: u16) -> Option<ServiceInfo> {
        if let Some(text) = banner {
            for sig in &self.signatures {
                if !sig.ports.is_empty() && !sig.ports.contains(&port) {
                    continue;
                }
                if sig.matcher.is_match(text) {
                    return Some(ServiceInfo {
                        name: sig.name.clone(),
                        version: sig.version.as_ref().and_then(|re| version_from(re, text)),
                        confidence: sig.confidence,
                    });
                }
            }
        }

        let name = crate::ports::service_name(port);
        (name != "unknown").then(|| ServiceInfo {
            name: name.to_string(),
            version: None,
            confidence: Confidence::Low,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub version: Option<String>,
    pub confidence: Confidence,
}

/// Compatibility wrapper using the embedded detector. Callers with custom
/// signatures should use [`Detector::detect`] instead.
pub fn detect(banner: Option<&str>, port: u16) -> Option<ServiceInfo> {
    Detector::embedded().detect(banner, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_signatures_are_valid() {
        let list = signatures();
        assert!(list.len() >= 17);
        assert!(list
            .iter()
            .all(|s| !s.name.is_empty() && !s.pattern.is_empty()));
        assert!(list.iter().any(|s| s.ports == vec![11211]));
        assert!(Detector::embedded().signatures.len() >= list.len());
    }

    #[test]
    fn parse_rejects_malformed_documents() {
        let missing_match = "[[signature]]\nname = \"http\"\nconfidence = \"high\"\n";
        assert!(parse(missing_match).is_err());
        assert!(
            parse("[[signature]]\nname = \"http\"\nconfidence = \"bogus\"\nmatch = 'http'\n")
                .is_err()
        );
        assert!(parse("# only a comment\n").is_err());
    }

    #[test]
    fn malformed_signatures_are_rejected_at_compile_time() {
        assert!(Detector::from_toml(
            "[[signature]]\nname = \"\"\nconfidence = \"high\"\nmatch = 'http'\n"
        )
        .is_err());
        assert!(Detector::from_toml(
            "[[signature]]\nname = \"http\"\nconfidence = \"high\"\nmatch = '['\n"
        )
        .is_err());
        assert!(Detector::from_toml(
            "[[signature]]\nname = \"http\"\nconfidence = \"high\"\nmatch = 'http'\nversion = '('\n"
        )
        .is_err());
    }

    #[test]
    fn adversarial_signature_documents_are_bounded() {
        // Oversized document, signature count and pattern length are all
        // rejected before any regex is compiled.
        let huge = format!("# {}\n", "x".repeat(MAX_TOML_BYTES));
        let error = parse(&huge).unwrap_err();
        assert!(error.contains("exceeds"), "{error}");

        let many = (0..=MAX_SIGNATURES)
            .map(|i| format!("[[signature]]\nname = \"s{i}\"\nconfidence = \"low\"\nmatch = 'x'\n"))
            .collect::<String>();
        let error = Detector::from_toml(&many).unwrap_err();
        assert!(error.contains("too many signatures"), "{error}");

        let long_pattern = format!(
            "[[signature]]\nname = \"s\"\nconfidence = \"low\"\nmatch = '{}'\n",
            "x".repeat(MAX_PATTERN_BYTES + 1)
        );
        let error = Detector::from_toml(&long_pattern).unwrap_err();
        assert!(error.contains("exceeds"), "{error}");

        // A pattern whose NFA would exceed the size limit is rejected rather
        // than allocating an unbounded automaton.
        let expanding =
            "[[signature]]\nname = 's'\nconfidence = 'low'\nmatch = '(?:a|b){100000}'\n";
        assert!(Detector::from_toml(expanding).is_err());
    }

    #[test]
    fn version_regex_accepts_named_and_positional_groups() {
        let detector = Detector::from_toml(
            r#"
            [[signature]]
            name = "named"
            confidence = "high"
            match = '^HELLO '
            version = '^HELLO (?P<version>[0-9.]+)'

            [[signature]]
            name = "positional"
            confidence = "low"
            match = '^HI '
            version = '^HI ([0-9.]+)'
            "#,
        )
        .unwrap();
        let named = detector.detect(Some("HELLO 4.2"), 1234).unwrap();
        assert_eq!(named.version.as_deref(), Some("4.2"));
        let positional = detector.detect(Some("HI 7.8"), 1234).unwrap();
        assert_eq!(positional.version.as_deref(), Some("7.8"));
    }

    #[test]
    fn regex_matching_is_case_insensitive() {
        let found = detect(Some("SSH-2.0-OpenSSH_9.6"), 2222).unwrap();
        assert_eq!(found.name, "ssh");
        assert_eq!(found.version.as_deref(), Some("9.6"));
        assert_eq!(found.confidence, Confidence::High);

        let upper = detect(Some("SERVER: NGINX/1.25"), 8080).unwrap();
        assert_eq!(upper.name, "nginx");
        assert_eq!(upper.version.as_deref(), Some("1.25"));
    }

    #[test]
    fn detects_server_header_and_http_status_line() {
        let nginx = detect(Some("Server: nginx/1.25"), 8080).unwrap();
        assert_eq!(nginx.name, "nginx");
        assert_eq!(nginx.version.as_deref(), Some("1.25"));

        let http = detect(Some("HTTP/1.1 200 OK"), 8080).unwrap();
        assert_eq!(http.name, "http");
        assert_eq!(http.version.as_deref(), Some("1.1"));
        assert_eq!(http.confidence, Confidence::Medium);
    }

    #[test]
    fn port_specific_signatures_ignore_other_ports() {
        let redis = detect(Some("redis_version:7.2.4"), 6379).unwrap();
        assert_eq!(redis.name, "redis");
        assert_eq!(redis.version.as_deref(), Some("7.2.4"));

        // The same text on another port falls back to that port's label.
        let other = detect(Some("redis_version:7.2.4"), 22).unwrap();
        assert_eq!(other.name, "ssh");
        assert_eq!(other.confidence, Confidence::Low);
    }

    #[test]
    fn version_extraction_stops_at_separators() {
        let found = detect(Some("220 (vsFTPd 3.0.3)"), 21).unwrap();
        assert_eq!(found.name, "vsftpd");
        assert_eq!(found.version.as_deref(), Some("3.0.3"));
    }

    #[test]
    fn unknown_port_without_banner_is_not_reported() {
        assert_eq!(detect(None, 12345), None);
        assert_eq!(detect(Some("random bytes"), 12345), None);
    }

    #[test]
    fn port_label_is_a_low_confidence_fallback() {
        let fallback = detect(Some("unrecognized greeting"), 3306).unwrap();
        assert_eq!(fallback.name, "mysql");
        assert_eq!(fallback.version, None);
        assert_eq!(fallback.confidence, Confidence::Low);
    }
}
