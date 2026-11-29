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
}
