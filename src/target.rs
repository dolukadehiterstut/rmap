//! Target parsing and host discovery.

use std::{
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use futures::future::join_all;
use ipnet::IpNet;
use tokio::{
    net::{lookup_host, TcpStream},
    time::timeout,
};

/// Guard against accidentally iterating an entire IPv6 prefix (e.g. a /64)
/// into memory. Callers can still scan larger ranges with explicit `-p` work.
pub const MAX_CIDR_HOSTS: usize = 4096;

/// Fold IPv4-mapped IPv6 addresses such as `::ffff:127.0.0.1` into IPv4 so
/// reports and socket families stay consistent across platforms.
pub fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        ip => ip,
    }
}

/// Parse an IP literal or CIDR without DNS. Shared by [`resolve`] and the
/// fuzz targets so malformed input can be tested deterministically and without
/// network access.
pub fn parse_literal(target: &str) -> Option<Vec<IpAddr>> {
    if let Ok(net) = target.parse::<IpNet>() {
        return Some(net.hosts().take(MAX_CIDR_HOSTS).map(normalize).collect());
    }
    target.parse::<IpAddr>().ok().map(|ip| vec![normalize(ip)])
}

/// Resolve a target string to IP addresses. IPv4/IPv6 literals and CIDR ranges
/// are accepted; hostnames keep the historical first-address behaviour.
pub async fn resolve(target: &str) -> Vec<IpAddr> {
    if let Some(ips) = parse_literal(target) {
        return ips;
    }
    match lookup_host((target, 0)).await {
        Ok(mut addrs) => addrs
            .next()
            .map(|a| normalize(a.ip()))
            .into_iter()
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Is the host up? If the connection is accepted OR refused (RST), the host is alive.
pub async fn host_alive(ip: IpAddr, dur: Duration) -> bool {
    let probes = [80u16, 443, 22, 445, 3389].map(|p| async move {
        match timeout(dur, TcpStream::connect(SocketAddr::new(ip, p))).await {
            Ok(Ok(_)) => true,
            Ok(Err(e)) => e.kind() == ErrorKind::ConnectionRefused,
            Err(_) => false,
        }
    });
    join_all(probes).await.into_iter().any(|x| x)
}

/// Estimate the round-trip time: an accepted or refused connection takes about one RTT.
pub async fn measure_rtt(ip: IpAddr) -> Option<Duration> {
    let probes = [80u16, 443, 22, 53].map(|p| async move {
        let t = Instant::now();
        match timeout(
            Duration::from_millis(2000),
            TcpStream::connect(SocketAddr::new(ip, p)),
        )
        .await
        {
            Ok(Ok(_)) => Some(t.elapsed()),
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => Some(t.elapsed()),
            _ => None,
        }
    });
    join_all(probes).await.into_iter().flatten().min()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_cidr_hosts() {
        let ips = resolve("192.168.1.0/30").await;
        assert_eq!(ips.len(), 2);
    }

    #[test]
    fn parse_literal_is_pure_and_caps_cidr_hosts() {
        assert!(parse_literal("").is_none());
        assert!(parse_literal("not-a-host").is_none());
        assert_eq!(
            parse_literal("::ffff:127.0.0.1"),
            Some(vec!["127.0.0.1".parse::<IpAddr>().unwrap()])
        );
        assert_eq!(
            parse_literal("2001:db8::/64").unwrap().len(),
            MAX_CIDR_HOSTS
        );
    }

    #[tokio::test]
    async fn resolves_ip_literal_without_dns() {
        let ips = resolve("127.0.0.1").await;
        assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
    }

    #[tokio::test]
    async fn resolves_ipv6_literal_and_mapped_ipv4() {
        assert_eq!(resolve("::1").await, vec!["::1".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            resolve("::ffff:127.0.0.1").await,
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn resolves_ipv6_cidr_with_a_size_guard() {
        let ips = resolve("2001:db8::/126").await;
        assert!((2..=4).contains(&ips.len()), "{ips:?}");
        assert!(ips.iter().all(|ip| ip.is_ipv6()));

        let capped = resolve("2001:db8::/64").await;
        assert_eq!(capped.len(), MAX_CIDR_HOSTS);
    }

    #[tokio::test]
    async fn unresolvable_target_yields_no_hosts() {
        assert!(resolve("does-not-exist.invalid").await.is_empty());
    }

    #[tokio::test]
    async fn loopback_counts_as_alive() {
        let ip = "127.0.0.1".parse().unwrap();
        assert!(host_alive(ip, Duration::from_millis(200)).await);
    }

    #[tokio::test]
    async fn loopback_has_a_measurable_rtt() {
        let ip = "127.0.0.1".parse().unwrap();
        assert!(measure_rtt(ip).await.is_some());
    }

    #[tokio::test]
    async fn ipv6_loopback_is_probed_with_tcp_not_ndp() {
        let ip = "::1".parse().unwrap();
        // Both helpers use TCP connect/refuse (or accept), never raw NDP.
        assert!(host_alive(ip, Duration::from_millis(200)).await);
        assert!(measure_rtt(ip).await.is_some());
    }
}
