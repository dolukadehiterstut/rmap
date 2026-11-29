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

/// Resolve a target string to IP addresses. CIDR ranges are expanded, IP
/// literals are used directly and hostnames resolve to the first address.
pub async fn resolve(target: &str) -> Vec<IpAddr> {
    if let Ok(net) = target.parse::<IpNet>() {
        return net.hosts().collect();
    }
    if let Ok(ip) = target.parse::<IpAddr>() {
        return vec![ip];
    }
    match lookup_host((target, 0)).await {
        Ok(mut addrs) => addrs.next().map(|a| vec![a.ip()]).unwrap_or_default(),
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

    #[tokio::test]
    async fn resolves_ip_literal_without_dns() {
        let ips = resolve("127.0.0.1").await;
        assert_eq!(ips, vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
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
}
