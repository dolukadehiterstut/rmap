//! Best-effort operating-system family heuristics.
//!
//! This module never probes the network. It only classifies evidence that the
//! TCP scan already collected: detected service names, captured versions and
//! short banners. A TCP `connect()` scan cannot observe TTL, TCP windows or
//! other packet-level fingerprints, so those values are deliberately absent.
//! Every result is a guess: `Unknown` is returned when evidence is missing or
//! points at more than one family.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::output::PortOut;

/// OS families this heuristic can suggest. `Unknown` means no reliable guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    Linux,
    Windows,
    FreeBSD,
    OpenBSD,
    MacOS,
    Unknown,
}

impl Family {
    /// Human-readable label used in terminal reports.
    pub fn label(self) -> &'static str {
        match self {
            Self::Linux => "Linux",
            Self::Windows => "Windows",
            Self::FreeBSD => "FreeBSD",
            Self::OpenBSD => "OpenBSD",
            Self::MacOS => "macOS",
            Self::Unknown => "Unknown",
        }
    }
}

/// Strength of an OS guess. Never claim more than the evidence supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    High,
    Medium,
    Low,
    Unknown,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Self::High => "High",
            Self::Medium => "Medium",
            Self::Low => "Low",
            Self::Unknown => "Unknown",
        }
    }
}

/// Heuristic OS result attached to one host when `--os-detect` is requested.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OsGuess {
    pub family: Family,
    pub confidence: Confidence,
    /// Human-readable reasons for the guess, in a stable order.
    pub evidence: Vec<String>,
}

type Rule = (Family, u8, &'static str);

const DISTRO_LINUX: &[&str] = &[
    "ubuntu", "debian", "fedora", "centos", "rhel", "alpine", "linux",
];

fn add(evidence: &mut Vec<Rule>, family: Family, weight: u8, text: &'static str) {
    if !evidence
        .iter()
        .any(|(f, _, existing)| *f == family && *existing == text)
    {
        evidence.push((family, weight, text));
    }
}

fn has_any(text: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| text.contains(needle))
}

/// Classify evidence already gathered by the scanner. Pure and deterministic:
/// no I/O, clock or network access, and no extra probes.
pub fn detect(ports: &[PortOut]) -> OsGuess {
    let mut evidence: Vec<Rule> = Vec::new();

    for port in ports {
        let banner = port.banner.as_deref().unwrap_or("");
        let text = format!(
            "{} {} {}",
            port.service,
            port.version.as_deref().unwrap_or(""),
            banner
        )
        .to_ascii_lowercase();

        if has_any(&text, DISTRO_LINUX) {
            add(
                &mut evidence,
                Family::Linux,
                3,
                "Service banner names a Linux distribution",
            );
        }
        if port.service == "iis"
            || has_any(
                &text,
                &["windows server", "microsoft windows", "win32", "win64"],
            )
        {
            add(
                &mut evidence,
                Family::Windows,
                3,
                "Microsoft IIS or Windows service banner",
            );
        }
        if text.contains("freebsd") {
            add(
                &mut evidence,
                Family::FreeBSD,
                3,
                "FreeBSD named in a service banner",
            );
        }
        if text.contains("openbsd") {
            add(
                &mut evidence,
                Family::OpenBSD,
                3,
                "OpenBSD named in a service banner",
            );
        }
        if has_any(&text, &["darwin", "mac os x"]) {
            add(
                &mut evidence,
                Family::MacOS,
                3,
                "Darwin or Mac OS X named in a service banner",
            );
        }

        // Weaker hints: common hosting patterns, not exclusive to an OS.
        if matches!(port.service.as_str(), "ssh" | "openssh") && !has_any(&text, DISTRO_LINUX) {
            add(
                &mut evidence,
                Family::Linux,
                1,
                "OpenSSH service signature (common on Linux, not definitive)",
            );
        }
        if port.service == "docker" {
            add(
                &mut evidence,
                Family::Linux,
                2,
                "Docker service (most common on Linux hosts)",
            );
        }
        if port.service == "mariadb" {
            add(
                &mut evidence,
                Family::Linux,
                1,
                "MariaDB service (frequently hosted on Linux)",
            );
        }
    }

    let mut scores: BTreeMap<Family, u8> = BTreeMap::new();
    for (family, weight, _) in &evidence {
        *scores.entry(*family).or_default() += weight;
    }
    let mut ranked: Vec<(Family, u8)> =
        scores.into_iter().filter(|(_, score)| *score > 0).collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    if ranked.is_empty() {
        return OsGuess {
            family: Family::Unknown,
            confidence: Confidence::Unknown,
            evidence: vec!["No OS-specific evidence in the collected banners".to_string()],
        };
    }
    if ranked.len() > 1 && ranked[0].1 == ranked[1].1 {
        let families = ranked
            .iter()
            .map(|(family, score)| format!("{} ({score})", family.label()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut reasons = vec![format!("Conflicting OS evidence: {families}")];
        reasons.extend(evidence.iter().map(|(_, _, text)| (*text).to_string()));
        return OsGuess {
            family: Family::Unknown,
            confidence: Confidence::Unknown,
            evidence: reasons,
        };
    }

    let (family, score) = ranked[0];
    let strong = evidence
        .iter()
        .any(|(f, weight, _)| *f == family && *weight >= 3);
    let confidence = if strong {
        Confidence::High
    } else if score >= 2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    OsGuess {
        family,
        confidence,
        evidence: evidence
            .iter()
            .filter(|(f, _, _)| *f == family)
            .map(|(_, _, text)| (*text).to_string())
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(service: &str, banner: Option<&str>) -> PortOut {
        PortOut {
            port: 22,
            state: "open",
            service: service.to_string(),
            version: None,
            confidence: None,
            banner: banner.map(str::to_string),
        }
    }

    #[test]
    fn linux_distribution_banner_is_high_confidence() {
        let guess = detect(&[port("apache", Some("Server: Apache/2.4.7 (Ubuntu)"))]);
        assert_eq!(guess.family, Family::Linux);
        assert_eq!(guess.confidence, Confidence::High);
        assert_eq!(guess.evidence.len(), 1);
    }

    #[test]
    fn windows_iis_is_high_confidence() {
        let guess = detect(&[port("iis", Some("Server: Microsoft-IIS/10.0"))]);
        assert_eq!(guess.family, Family::Windows);
        assert_eq!(guess.confidence, Confidence::High);
    }

    #[test]
    fn bsd_and_macos_banners_classify_correctly() {
        for (banner, expected) in [
            ("220 FreeBSD 13.2", Family::FreeBSD),
            ("220 OpenBSD 7.4", Family::OpenBSD),
            ("SSH-2.0-OpenSSH_9.6 Darwin", Family::MacOS),
        ] {
            let guess = detect(&[port("ssh", Some(banner))]);
            assert_eq!(guess.family, expected, "{banner}");
            assert_eq!(guess.confidence, Confidence::High);
        }
    }

    #[test]
    fn bare_openssh_is_only_low_confidence() {
        let guess = detect(&[port("ssh", Some("SSH-2.0-OpenSSH_9.6"))]);
        assert_eq!(guess.family, Family::Linux);
        assert_eq!(guess.confidence, Confidence::Low);
    }

    #[test]
    fn combined_linux_hints_reach_medium_by_scoring() {
        let guess = detect(&[
            port("ssh", Some("SSH-2.0-OpenSSH_9.6")),
            port("docker", None),
        ]);
        assert_eq!(guess.family, Family::Linux);
        assert_eq!(guess.confidence, Confidence::Medium);
        assert_eq!(guess.evidence.len(), 2);
    }

    #[test]
    fn insufficient_evidence_is_unknown() {
        for ports in [
            vec![],
            vec![port("snmp", None)],
            vec![port("nginx", Some("Server: nginx/1.25"))],
        ] {
            let guess = detect(&ports);
            assert_eq!(guess.family, Family::Unknown);
            assert_eq!(guess.confidence, Confidence::Unknown);
        }
    }

    #[test]
    fn conflicting_equal_evidence_is_unknown() {
        let guess = detect(&[
            port("iis", Some("Server: Microsoft-IIS/10.0")),
            port("apache", Some("Server: Apache/2.4.7 (Ubuntu)")),
        ]);
        assert_eq!(guess.family, Family::Unknown);
        assert_eq!(guess.confidence, Confidence::Unknown);
        assert!(
            guess.evidence[0].starts_with("Conflicting OS evidence"),
            "{:?}",
            guess.evidence
        );
    }

    #[test]
    fn stronger_evidence_wins_over_weaker_conflict() {
        let guess = detect(&[
            port("iis", Some("Server: Microsoft-IIS/10.0")),
            port("ssh", Some("SSH-2.0-OpenSSH_9.6")),
        ]);
        assert_eq!(guess.family, Family::Windows);
        assert_eq!(guess.confidence, Confidence::High);
        assert_eq!(guess.evidence.len(), 1);
    }

    #[test]
    fn evidence_is_deduplicated_and_stable() {
        let guess = detect(&[
            port("ssh", Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu")),
            port("ssh", Some("SSH-2.0-OpenSSH_9.6p1 Ubuntu")),
        ]);
        assert_eq!(guess.evidence.len(), 1);
        assert_eq!(
            guess.evidence[0],
            "Service banner names a Linux distribution"
        );
    }

    #[test]
    fn labels_are_display_ready() {
        assert_eq!(Family::MacOS.label(), "macOS");
        assert_eq!(Confidence::Medium.label(), "Medium");
        assert_eq!(Family::Unknown.label(), "Unknown");
    }
}
