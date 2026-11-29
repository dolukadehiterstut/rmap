//! Port selection: explicit specs, the built-in top list and nmap's frequency
//! table when it is available.

use std::collections::HashSet;

/// Most commonly used ports (roughly ordered by frequency)
const TOP_PORTS: [u16; 50] = [
    80, 443, 22, 21, 25, 53, 110, 111, 135, 139, 143, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 23, 8000, 8888, 5432, 6379, 27017, 9200, 11211, 5000, 3000, 1433, 1521, 2049, 5060, 5985,
    5984, 6443, 9000, 9090, 10000, 8081, 8008, 49152, 161, 389, 636, 873, 2375, 2376, 4444,
];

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

/// Exact "top N" ports from nmap's own frequency table, if nmap is installed.
fn load_nmap_top(n: usize) -> Option<Vec<u16>> {
    let text = [
        "/usr/share/nmap/nmap-services",
        "/usr/local/share/nmap/nmap-services",
        "/opt/homebrew/share/nmap/nmap-services",
        r"C:\Program Files (x86)\Nmap\nmap-services",
        r"C:\Program Files\Nmap\nmap-services",
    ]
    .iter()
    .find_map(|p| std::fs::read_to_string(p).ok())?;

    let mut v: Vec<(f64, u16)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut it = line.split_whitespace();
        let _name = it.next();
        let (Some(pp), Some(fr)) = (it.next(), it.next()) else {
            continue;
        };
        let Some((port, proto)) = pp.split_once('/') else {
            continue;
        };
        if proto != "tcp" {
            continue;
        }
        let (Ok(port), Ok(freq)) = (port.parse::<u16>(), fr.parse::<f64>()) else {
            continue;
        };
        v.push((freq, port));
    }
    v.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut seen = HashSet::new();
    let ports: Vec<u16> = v
        .into_iter()
        .filter(|(_, p)| seen.insert(*p))
        .map(|(_, p)| p)
        .take(n)
        .collect();
    if ports.is_empty() {
        None
    } else {
        Some(ports)
    }
}

/// Fallback approximation: well-known hot ports first, then the lowest port numbers.
fn builtin_top(n: usize) -> Vec<u16> {
    let mut out: Vec<u16> = TOP_PORTS.to_vec();
    let mut p: u32 = 1;
    while out.len() < n && p <= 65535 {
        let port = p as u16;
        if !out.contains(&port) {
            out.push(port);
        }
        p += 1;
    }
    out.truncate(n);
    out
}

fn clamp_top(n: usize) -> usize {
    n.clamp(1, 65535)
}

/// The N most common TCP ports, clamped to the valid port range.
pub fn top_ports(n: usize, quiet: bool) -> Vec<u16> {
    let n = clamp_top(n);
    if let Some(v) = load_nmap_top(n) {
        return v;
    }
    if !quiet {
        eprintln!(
            "note: nmap-services not found, using a built-in approximation of the top {n} ports \
             (install nmap to use its exact list)"
        );
    }
    builtin_top(n)
}

/// Select ports with the historical precedence: `--all` > `--top` > `--ports` >
/// the default top 1000.
pub fn select_ports(
    all: bool,
    top: Option<usize>,
    ports: Option<&str>,
    quiet: bool,
) -> Result<Vec<u16>, String> {
    if all {
        Ok((1..=65535u16).collect())
    } else if let Some(n) = top {
        Ok(top_ports(n, quiet))
    } else if let Some(spec) = ports {
        parse_ports(spec)
    } else {
        Ok(top_ports(1000, quiet))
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
    fn builtin_top_has_requested_size_and_no_duplicates() {
        let v = builtin_top(1000);
        assert_eq!(v.len(), 1000);
        let mut d = v.clone();
        d.sort_unstable();
        d.dedup();
        assert_eq!(d.len(), 1000);
    }

    #[test]
    fn top_ports_clamps_to_valid_range() {
        assert_eq!(clamp_top(0), 1);
        assert_eq!(clamp_top(70000), 65535);
        assert_eq!(top_ports(0, true).len(), 1);
    }

    #[test]
    fn select_ports_keeps_historical_precedence() {
        assert_eq!(
            select_ports(true, Some(2), Some("1"), true).unwrap().len(),
            65535
        );
        assert_eq!(
            select_ports(false, Some(2), Some("1"), true).unwrap().len(),
            2
        );
        assert_eq!(
            select_ports(false, None, Some("22,80"), true).unwrap(),
            vec![22, 80]
        );
        assert_eq!(select_ports(false, None, None, true).unwrap().len(), 1000);
    }

    #[test]
    fn select_ports_propagates_parse_errors() {
        assert!(select_ports(false, None, Some("nope"), true).is_err());
    }
}
