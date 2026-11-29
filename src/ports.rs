//! Port selection: explicit specs, the built-in top list and nmap's frequency
//! table when it is available.

use std::{collections::HashSet, sync::OnceLock};

/// Embedded frequency list; see `data/top-ports.txt` for its source and license.
const TOP_PORTS_DATA: &str = include_str!("../data/top-ports.txt");

/// Parse the embedded list once, ignoring comments and blank lines.
fn embedded_ports() -> &'static [u16] {
    static PORTS: OnceLock<Vec<u16>> = OnceLock::new();
    PORTS.get_or_init(|| {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for line in TOP_PORTS_DATA.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Ok(port) = line.parse::<u16>() {
                if seen.insert(port) {
                    out.push(port);
                }
            }
        }
        out
    })
}

/// Parse `"80"`, `"20-100"` or `"22,80,443,8000-8100"` into a sorted, deduplicated
/// list of ports.
pub fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        let bad = || format!("invalid port expression: {part}");
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.parse().map_err(|_| bad())?;
            let b: u16 = b.parse().map_err(|_| bad())?;
            if a > b {
                return Err(bad());
            }
            out.extend(a..=b);
        } else {
            out.push(part.parse().map_err(|_| bad())?);
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn clamp_top(n: usize) -> usize {
    n.clamp(1, 65535)
}

/// The N most common TCP ports from the embedded list. If N is larger than the
/// list, the remaining slots are filled with the lowest unused port numbers so
/// that `--top N` always means N ports.
pub fn top_ports(n: usize) -> Vec<u16> {
    let n = clamp_top(n);
    let embedded = embedded_ports();
    if n <= embedded.len() {
        return embedded[..n].to_vec();
    }

    let mut out = embedded.to_vec();
    let mut seen: HashSet<u16> = out.iter().copied().collect();
    let mut port: u32 = 1;
    while out.len() < n && port <= 65535 {
        let candidate = port as u16;
        if seen.insert(candidate) {
            out.push(candidate);
        }
        port += 1;
    }
    out
}

/// Select ports with the historical precedence: `--all` > `--top` > `--ports` >
/// the default top 1000.
pub fn select_ports(
    all: bool,
    top: Option<usize>,
    ports: Option<&str>,
) -> Result<Vec<u16>, String> {
    if all {
        Ok((1..=65535u16).collect())
    } else if let Some(n) = top {
        Ok(top_ports(n))
    } else if let Some(spec) = ports {
        parse_ports(spec)
    } else {
        Ok(top_ports(1000))
    }
}

/// Best-effort service label for a port number.
pub fn service_name(port: u16) -> &'static str {
    match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 => "netbios-ssn",
        143 => "imap",
        161 => "snmp",
        389 => "ldap",
        443 => "https",
        445 => "smb",
        636 => "ldaps",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        2375 | 2376 => "docker",
        3306 => "mysql",
        3389 => "rdp",
        5060 => "sip",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        8080 | 8000 | 8008 | 8081 | 8888 => "http-alt",
        8443 => "https-alt",
        9200 => "elasticsearch",
        9929 => "nping-echo",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_single_port() {
        assert_eq!(parse_ports("80").unwrap(), vec![80]);
    }

    #[test]
    fn parses_ranges_and_lists() {
        assert_eq!(
            parse_ports("22,80,100-102").unwrap(),
            vec![22, 80, 100, 101, 102]
        );
    }

    #[test]
    fn dedups_and_sorts() {
        assert_eq!(
            parse_ports("443,80,80,79-81").unwrap(),
            vec![79, 80, 81, 443]
        );
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(parse_ports("abc").is_err());
        assert!(parse_ports("100-50").is_err());
        assert!(parse_ports("70000").is_err());
        assert!(parse_ports("").is_err());
        assert!(parse_ports(",").is_err());
    }

    #[test]
    fn known_services() {
        assert_eq!(service_name(22), "ssh");
        assert_eq!(service_name(65000), "unknown");
    }

    #[test]
    fn embedded_list_is_valid_and_unique() {
        let ports = embedded_ports();
        assert!(ports.len() >= 1000);
        assert!(ports.iter().all(|p| *p >= 1));
        let mut sorted = ports.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), ports.len());
    }

    #[test]
    fn top_ports_returns_requested_count() {
        for n in [1, 1000, 1001, 65535, 70000] {
            assert_eq!(top_ports(n).len(), n.min(65535));
        }
    }

    #[test]
    fn top_ports_fills_beyond_the_embedded_list() {
        let all = top_ports(65535);
        let mut sorted = all.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted, (1..=65535u16).collect::<Vec<_>>());
    }

    #[test]
    fn top_ports_clamps_to_valid_range() {
        assert_eq!(clamp_top(0), 1);
        assert_eq!(clamp_top(70000), 65535);
        assert_eq!(top_ports(0).len(), 1);
    }

    #[test]
    fn select_ports_keeps_historical_precedence() {
        assert_eq!(select_ports(true, Some(2), Some("1")).unwrap().len(), 65535);
        assert_eq!(select_ports(false, Some(2), Some("1")).unwrap().len(), 2);
        assert_eq!(
            select_ports(false, None, Some("22,80")).unwrap(),
            vec![22, 80]
        );
        assert_eq!(select_ports(false, None, None).unwrap().len(), 1000);
    }

    #[test]
    fn select_ports_propagates_parse_errors() {
        assert!(select_ports(false, None, Some("nope")).is_err());
    }
}
