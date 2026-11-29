//! Result aggregation and rendering for the terminal and JSON output.

use std::{collections::BTreeMap, fmt::Write, net::IpAddr, time::Duration};

use serde::Serialize;

use crate::{
    adaptive::AdaptiveSummary,
    os::OsGuess,
    ports::service_name,
    scan::{ProbeResult, State},
    service::Detector,
    util::fmt_dur,
};

/// rmap logo, printed once at the top of terminal reports. This is the exact
/// `figlet -f standard rmap` artwork (outer blank lines and trailing spaces
/// trimmed). JSON output never includes it, so `--json` stdout stays
/// machine-readable.
pub const ASCII_LOGO: &str = r" _ __ _ __ ___   __ _ _ __
| '__| '_ ` _ \ / _` | '_ \
| |  | | | | | | (_| | |_) |
|_|  |_| |_| |_|\__,_| .__/
                     |_|";

#[derive(Serialize)]
pub struct PortOut {
    pub port: u16,
    pub state: &'static str,
    pub service: String,
    pub version: Option<String>,
    pub confidence: Option<&'static str>,
    pub banner: Option<String>,
}

#[derive(Serialize)]
pub struct HostOut {
    pub ip: String,
    pub open: Vec<PortOut>,
    pub closed: usize,
    pub filtered: usize,
    pub filtered_ports: Vec<u16>,
    /// Scan protocol for this host: `"tcp"` or `"udp"`.
    pub proto: &'static str,
    /// UDP ports that stayed silent: open or filtered, which UDP cannot tell apart.
    pub open_filtered: usize,
    pub open_filtered_ports: Vec<u16>,
    /// Additive v3 field, present only with `--os-detect`. A heuristic guess,
    /// never a definitive OS identification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<OsGuess>,
}

/// Version of the JSON document contract documented in `docs/json-schema.md`.
pub const JSON_SCHEMA_VERSION: &str = "3";

#[derive(Serialize)]
pub struct Report {
    pub schema_version: &'static str,
    pub hosts_scanned: usize,
    pub ports_per_host: usize,
    pub duration_ms: u128,
    pub hosts: Vec<HostOut>,
}

#[derive(Default)]
struct HostAcc {
    open: Vec<PortOut>,
    closed: usize,
    filtered: usize,
    filtered_ports: Vec<u16>,
    open_filtered: usize,
    open_filtered_ports: Vec<u16>,
}

/// Aggregate probe results per host. Hosts with nothing to report are skipped
/// unless host discovery explicitly asked to keep them. A UDP host with only
/// `open|filtered` ports is kept: silence is the useful result for UDP.
pub fn build_hosts(
    ips: &[IpAddr],
    results: Vec<ProbeResult>,
    keep_empty: bool,
    udp: bool,
    detector: &Detector,
) -> Vec<HostOut> {
    let proto = if udp { "udp" } else { "tcp" };
    let mut hosts: BTreeMap<IpAddr, HostAcc> =
        ips.iter().map(|&ip| (ip, HostAcc::default())).collect();
    for (ip, port, state, banner) in results {
        let acc = hosts.entry(ip).or_default();
        match state {
            State::Open => {
                let detected = detector.detect(banner.as_deref(), port);
                acc.open.push(PortOut {
                    port,
                    state: "open",
                    service: detected
                        .as_ref()
                        .map_or_else(|| service_name(port).to_string(), |d| d.name.clone()),
                    version: detected.as_ref().and_then(|d| d.version.clone()),
                    confidence: detected.map(|d| d.confidence.as_str()),
                    banner,
                });
            }
            State::Closed => acc.closed += 1,
            State::Filtered => {
                acc.filtered += 1;
                acc.filtered_ports.push(port);
            }
            State::OpenFiltered => {
                acc.open_filtered += 1;
                acc.open_filtered_ports.push(port);
            }
        }
    }

    let mut out_hosts = Vec::new();
    for (ip, mut acc) in hosts {
        acc.open.sort_by_key(|p| p.port);
        acc.filtered_ports.sort_unstable();
        acc.open_filtered_ports.sort_unstable();
        // Without --ping, skip hosts with nothing to report to keep output short.
        // UDP silence is a reportable result even when nothing else was found.
        if !keep_empty && acc.open.is_empty() && acc.closed == 0 && acc.open_filtered == 0 {
            continue;
        }
        out_hosts.push(HostOut {
            ip: ip.to_string(),
            open: acc.open,
            closed: acc.closed,
            filtered: acc.filtered,
            filtered_ports: acc.filtered_ports,
            proto,
            open_filtered: acc.open_filtered,
            open_filtered_ports: acc.open_filtered_ports,
            os: None,
        });
    }
    out_hosts
}

pub fn render_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).unwrap()
}

/// Render the nmap-style terminal report with the ASCII banner.
pub fn render_terminal(
    out_hosts: &[HostOut],
    hosts_scanned: usize,
    total_probes: usize,
    elapsed: Duration,
    phases: &[(String, Duration)],
    adaptive: AdaptiveSummary,
) -> String {
    render_terminal_inner(
        out_hosts,
        hosts_scanned,
        total_probes,
        elapsed,
        phases,
        adaptive,
        true,
    )
}

/// Same report without the banner, for `--no-banner`.
pub fn render_terminal_without_banner(
    out_hosts: &[HostOut],
    hosts_scanned: usize,
    total_probes: usize,
    elapsed: Duration,
    phases: &[(String, Duration)],
    adaptive: AdaptiveSummary,
) -> String {
    render_terminal_inner(
        out_hosts,
        hosts_scanned,
        total_probes,
        elapsed,
        phases,
        adaptive,
        false,
    )
}

fn render_terminal_inner(
    out_hosts: &[HostOut],
    hosts_scanned: usize,
    total_probes: usize,
    elapsed: Duration,
    phases: &[(String, Duration)],
    adaptive: AdaptiveSummary,
    banner: bool,
) -> String {
    let mut out = String::new();
    if banner {
        writeln!(out, "{ASCII_LOGO}\n").unwrap();
    }
    let mut total_open = 0;
    // Keep the historical spacing for TCP; `open|filtered` needs a wider column.
    let state_width = if out_hosts.iter().any(|h| h.open_filtered > 0) {
        14
    } else {
        10
    };

    for h in out_hosts {
        let mut counts = format!("{} closed, {} filtered", h.closed, h.filtered);
        if h.open_filtered > 0 {
            counts.push_str(&format!(", {} open|filtered", h.open_filtered));
        }
        writeln!(out, "\nHost: {}  ({counts})", h.ip).unwrap();
        if let Some(guess) = &h.os {
            writeln!(out, "\nOS Detection:").unwrap();
            writeln!(out, "  OS: {}", guess.family.label()).unwrap();
            writeln!(out, "  Confidence: {}", guess.confidence.label()).unwrap();
            writeln!(out, "  Evidence:").unwrap();
            for reason in &guess.evidence {
                writeln!(out, "    - {reason}").unwrap();
            }
        }
        let mut rows: Vec<(u16, &str, String, &str)> = h
            .open
            .iter()
            .map(|p| {
                let service = p
                    .version
                    .as_ref()
                    .map_or_else(|| p.service.clone(), |v| format!("{} {}", p.service, v));
                (p.port, p.state, service, p.banner.as_deref().unwrap_or(""))
            })
            .collect();
        if h.filtered <= 25 {
            rows.extend(
                h.filtered_ports
                    .iter()
                    .map(|&p| (p, "filtered", service_name(p).to_string(), "")),
            );
        }
        if h.open_filtered <= 25 {
            rows.extend(
                h.open_filtered_ports
                    .iter()
                    .map(|&p| (p, "open|filtered", service_name(p).to_string(), "")),
            );
        }
        rows.sort_by_key(|r| r.0);
        if rows.is_empty() {
            writeln!(out, "  no open ports").unwrap();
            continue;
        }
        writeln!(
            out,
            "  {:<10}{:<w$}{:<16}BANNER",
            "PORT",
            "STATE",
            "SERVICE",
            w = state_width
        )
        .unwrap();
        for (port, state, service, banner) in rows {
            if state == "open" {
                total_open += 1;
            }
            writeln!(
                out,
                "  {:<10}{:<w$}{:<16}{}",
                format!("{port}/{}", h.proto),
                state,
                service,
                banner,
                w = state_width
            )
            .unwrap();
        }
    }

    let first_pass = phases.first().map_or(0.001, |(_, d)| d.as_secs_f64());
    let rate = total_probes as f64 / first_pass.max(0.001);
    writeln!(out, "\n{hosts_scanned} hosts, {total_open} open ports").unwrap();
    writeln!(
        out,
        "Total time: {} (first pass {rate:.0} probes/s)",
        fmt_dur(elapsed)
    )
    .unwrap();
    let breakdown: Vec<String> = phases
        .iter()
        .map(|(n, d)| format!("{n} {}", fmt_dur(*d)))
        .collect();
    writeln!(out, "Phases: {}", breakdown.join(", ")).unwrap();
    let noun = if adaptive.adaptations == 1 {
        "adaptation"
    } else {
        "adaptations"
    };
    writeln!(
        out,
        "concurrency: {} → {}, {} {noun}",
        adaptive.start, adaptive.end, adaptive.adaptations
    )
    .unwrap();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(ip: &str, port: u16, state: State) -> ProbeResult {
        (ip.parse().unwrap(), port, state, None)
    }

    #[test]
    fn aggregates_and_sorts_results() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let hosts = build_hosts(
            &ips,
            vec![
                result("127.0.0.1", 443, State::Open),
                result("127.0.0.1", 22, State::Open),
                result("127.0.0.1", 80, State::Closed),
                result("127.0.0.1", 81, State::Filtered),
            ],
            false,
            false,
            Detector::embedded(),
        );

        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].closed, 1);
        assert_eq!(hosts[0].filtered, 1);
        assert_eq!(hosts[0].filtered_ports, vec![81]);
        assert_eq!(
            hosts[0].open.iter().map(|p| p.port).collect::<Vec<_>>(),
            vec![22, 443]
        );
        assert_eq!(hosts[0].open[0].service, "ssh");
    }

    #[test]
    fn build_hosts_uses_detected_service_and_version() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let hosts = build_hosts(
            &ips,
            vec![(
                "127.0.0.1".parse().unwrap(),
                2222,
                State::Open,
                Some("SSH-2.0-OpenSSH_9.6".into()),
            )],
            false,
            false,
            Detector::embedded(),
        );

        let port = &hosts[0].open[0];
        assert_eq!(port.service, "ssh");
        assert_eq!(port.version.as_deref(), Some("9.6"));
        assert_eq!(port.confidence, Some("high"));
    }

    #[test]
    fn build_hosts_uses_the_supplied_detector() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let detector = Detector::from_toml(
            r#"
            [[signature]]
            name = "acme"
            confidence = "medium"
            match = '^ACME ready'
            version = '^ACME ready (?P<version>[0-9.]+)'
            "#,
        )
        .unwrap();
        let hosts = build_hosts(
            &ips,
            vec![(
                "127.0.0.1".parse().unwrap(),
                9000,
                State::Open,
                Some("ACME ready 4.2".into()),
            )],
            false,
            false,
            &detector,
        );

        assert_eq!(hosts[0].open[0].service, "acme");
        assert_eq!(hosts[0].open[0].version.as_deref(), Some("4.2"));
    }

    #[test]
    fn build_hosts_falls_back_to_port_label() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let hosts = build_hosts(
            &ips,
            vec![result("127.0.0.1", 3306, State::Open)],
            false,
            false,
            Detector::embedded(),
        );

        let port = &hosts[0].open[0];
        assert_eq!(port.service, "mysql");
        assert_eq!(port.version, None);
        assert_eq!(port.confidence, Some("low"));
    }

    #[test]
    fn terminal_renders_the_heuristic_os_section() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let mut hosts = build_hosts(
            &ips,
            vec![result("127.0.0.1", 22, State::Open)],
            false,
            false,
            Detector::embedded(),
        );
        hosts[0].os = Some(OsGuess {
            family: crate::os::Family::Linux,
            confidence: crate::os::Confidence::Medium,
            evidence: vec!["OpenSSH service signature".to_string()],
        });
        let text = render_terminal_without_banner(
            &hosts,
            1,
            1,
            Duration::from_millis(1),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(text.contains("OS Detection:"), "{text}");
        assert!(text.contains("OS: Linux"), "{text}");
        assert!(text.contains("Confidence: Medium"), "{text}");
        assert!(text.contains("- OpenSSH service signature"), "{text}");
    }

    #[test]
    fn terminal_without_banner_keeps_the_report() {
        let text = render_terminal_without_banner(
            &[],
            0,
            0,
            Duration::from_millis(1),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(!text.contains(ASCII_LOGO), "{text}");
        assert!(text.contains("hosts, 0 open ports"), "{text}");
    }

    #[test]
    fn terminal_starts_with_logo_but_json_does_not() {
        let text = render_terminal(
            &[],
            0,
            0,
            Duration::from_millis(1),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(text.starts_with(ASCII_LOGO), "{text}");
        assert!(text.contains("|_|  |_| |_| |_|\\__,_| .__/"), "{text}");

        let report = Report {
            schema_version: JSON_SCHEMA_VERSION,
            hosts_scanned: 0,
            ports_per_host: 0,
            duration_ms: 1,
            hosts: Vec::new(),
        };
        assert!(!render_json(&report).contains(" _ __ _ __ ___"));
    }

    #[test]
    fn terminal_shows_detected_version_in_service_column() {
        let host = HostOut {
            ip: "127.0.0.1".into(),
            open: vec![PortOut {
                port: 22,
                state: "open",
                service: "ssh".into(),
                version: Some("9.6".into()),
                confidence: Some("high"),
                banner: None,
            }],
            closed: 0,
            filtered: 0,
            filtered_ports: Vec::new(),
            proto: "tcp",
            open_filtered: 0,
            open_filtered_ports: Vec::new(),
            os: None,
        };
        let text = render_terminal(
            &[host],
            1,
            1,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(text.contains("ssh 9.6"), "{text}");
    }

    #[test]
    fn build_hosts_separates_udp_silence_from_tcp_filtered() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        let hosts = build_hosts(
            &ips,
            vec![
                result("127.0.0.1", 53, State::Open),
                result("127.0.0.1", 123, State::OpenFiltered),
                result("127.0.0.1", 161, State::OpenFiltered),
                result("127.0.0.1", 81, State::Filtered),
            ],
            false,
            true,
            Detector::embedded(),
        );

        let host = &hosts[0];
        assert_eq!(host.proto, "udp");
        assert_eq!(host.open_filtered, 2);
        assert_eq!(host.open_filtered_ports, vec![123, 161]);
        assert_eq!(host.filtered, 1);
        assert_eq!(host.filtered_ports, vec![81]);

        let only_silent = build_hosts(
            &ips,
            vec![result("127.0.0.1", 123, State::OpenFiltered)],
            false,
            true,
            Detector::embedded(),
        );
        assert_eq!(only_silent.len(), 1, "UDP silence must be reported");
    }

    #[test]
    fn terminal_renders_udp_rows_and_open_filtered_state() {
        let host = HostOut {
            ip: "127.0.0.1".into(),
            open: vec![PortOut {
                port: 53,
                state: "open",
                service: "dns".into(),
                version: None,
                confidence: Some("low"),
                banner: None,
            }],
            closed: 1,
            filtered: 0,
            filtered_ports: Vec::new(),
            proto: "udp",
            open_filtered: 1,
            open_filtered_ports: vec![123],
            os: None,
        };
        let text = render_terminal(
            &[host],
            1,
            3,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(text.contains("53/udp"), "{text}");
        assert!(text.contains("123/udp"), "{text}");
        assert!(text.contains("open|filtered"), "{text}");
        assert!(text.contains("1 open|filtered"), "{text}");
        assert!(!text.contains("53/tcp"), "{text}");
    }

    #[test]
    fn empty_hosts_are_kept_only_when_requested() {
        let ips: Vec<IpAddr> = vec!["127.0.0.1".parse().unwrap()];
        assert!(build_hosts(&ips, Vec::new(), false, false, Detector::embedded()).is_empty());
        assert_eq!(
            build_hosts(&ips, Vec::new(), true, false, Detector::embedded()).len(),
            1
        );
    }

    #[test]
    fn json_has_stable_field_order() {
        let report = Report {
            schema_version: JSON_SCHEMA_VERSION,
            hosts_scanned: 1,
            ports_per_host: 2,
            duration_ms: 3,
            hosts: Vec::new(),
        };
        let json = render_json(&report);
        let positions: Vec<usize> = [
            "schema_version",
            "hosts_scanned",
            "ports_per_host",
            "duration_ms",
            "hosts",
        ]
        .iter()
        .map(|key| json.find(&format!("\"{key}\"")).unwrap())
        .collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn terminal_lists_few_filtered_ports_but_not_many() {
        let host = HostOut {
            ip: "127.0.0.1".into(),
            open: vec![PortOut {
                port: 22,
                state: "open",
                service: "ssh".into(),
                version: None,
                confidence: Some("high"),
                banner: Some("SSH-2.0-test".into()),
            }],
            closed: 0,
            filtered: 2,
            filtered_ports: vec![80, 81],
            proto: "tcp",
            open_filtered: 0,
            open_filtered_ports: Vec::new(),
            os: None,
        };
        let text = render_terminal(
            &[host],
            1,
            3,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(text.contains("22/tcp"));
        assert!(text.contains("80/tcp"));
        assert!(text.contains("81/tcp"));

        let many = HostOut {
            ip: "127.0.0.1".into(),
            open: Vec::new(),
            closed: 0,
            filtered: 26,
            filtered_ports: (1..=26).collect(),
            proto: "tcp",
            open_filtered: 0,
            open_filtered_ports: Vec::new(),
            os: None,
        };
        let text = render_terminal(
            &[many],
            1,
            26,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary::fixed(1),
        );
        assert!(!text.contains("1/tcp"));
    }

    #[test]
    fn terminal_reports_concurrency_changes() {
        let changed = render_terminal(
            &[],
            1,
            1,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary {
                start: 8,
                end: 4,
                adaptations: 1,
            },
        );
        assert!(changed.contains("concurrency: 8 → 4, 1 adaptation"));

        let fixed = render_terminal(
            &[],
            1,
            1,
            Duration::from_millis(100),
            &[],
            AdaptiveSummary::fixed(8),
        );
        assert!(fixed.contains("concurrency: 8 → 8, 0 adaptations"));
    }
}
