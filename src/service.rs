//! Minimal, MIT-licensed service signature table and pure banner matching.
//!
//! Matching is deliberately dependency-free: the embedded table is parsed once
//! and every detection call is a case-insensitive substring search. No network
//! access happens in this module.

use std::sync::OnceLock;

const SIGNATURE_DATA: &str = include_str!("../data/service-signatures.txt");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub name: &'static str,
    pub confidence: Confidence,
    pub needle: &'static str,
    pub version_marker: &'static str,
    pub port: Option<u16>,
}

/// Parse `name|confidence|needle|version_marker|port` lines.
fn parse(data: &'static str) -> Result<Vec<Signature>, String> {
    let mut out = Vec::new();
    for (line_no, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        let bad = || format!("invalid signature on line {}: {line}", line_no + 1);
        if fields.len() != 5 {
            return Err(bad());
        }
        let confidence = match fields[1] {
            "high" => Confidence::High,
            "medium" => Confidence::Medium,
            "low" => Confidence::Low,
            _ => return Err(bad()),
        };
        let port = if fields[4] == "-" {
            None
        } else {
            Some(fields[4].parse::<u16>().map_err(|_| bad())?)
        };
        out.push(Signature {
            name: fields[0],
            confidence,
            needle: fields[2],
            version_marker: fields[3],
            port,
        });
    }
    Ok(out)
}

pub fn signatures() -> &'static [Signature] {
    static SIGNATURES: OnceLock<Vec<Signature>> = OnceLock::new();
    SIGNATURES.get_or_init(|| parse(SIGNATURE_DATA).expect("embedded signatures must be valid"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub version: Option<String>,
    pub confidence: Confidence,
}

/// Read a version after `marker`, skipping separators such as `/` or `_` and
/// stopping at the first character that cannot be part of a version token.
fn version_after(banner: &str, marker: &str) -> Option<String> {
    let lower = banner.to_ascii_lowercase();
    let marker = marker.to_ascii_lowercase();
    let pos = lower.find(&marker)?;
    let rest = &banner[pos + marker.len()..];
    let rest = rest.trim_start_matches([' ', '/', '_', '-', ':', '=']);
    let version: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || ['.', '+', '_', '-'].contains(c))
        .collect();
    (!version.is_empty()).then_some(version)
}

/// Identify a service from a banner, falling back to the port-number label with
/// low confidence. Pure: no network or clock access.
pub fn detect(banner: Option<&str>, port: u16) -> Option<ServiceInfo> {
    if let Some(text) = banner {
        let lower = text.to_ascii_lowercase();
        for sig in signatures() {
            if sig.port.is_some_and(|p| p != port) {
                continue;
            }
            if lower.contains(sig.needle) {
                return Some(ServiceInfo {
                    name: sig.name.to_string(),
                    version: version_after(text, sig.version_marker),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_signatures_are_valid() {
        let list = signatures();
        assert!(list.len() >= 10);
        assert!(list
            .iter()
            .all(|s| !s.name.is_empty() && !s.needle.is_empty()));
        assert!(list.iter().any(|s| s.port == Some(11211)));
    }

    #[test]
    fn parse_rejects_malformed_lines() {
        assert!(parse("http|high|http/1.|http/|").is_err());
        assert!(parse("http|unknown|http/1.|http/|-").is_err());
        assert!(parse("http|high|http/1.|http/|abc").is_err());
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let parsed = parse("# comment\n\nssh|high|ssh-|ssh-|-").unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "ssh");
    }

    #[test]
    fn detects_openssh_version_from_banner() {
        let found = detect(Some("SSH-2.0-OpenSSH_9.6"), 2222).unwrap();
        assert_eq!(found.name, "ssh");
        assert_eq!(found.version.as_deref(), Some("9.6"));
        assert_eq!(found.confidence, Confidence::High);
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
