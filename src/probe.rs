//! Lightweight banner probing for open TCP connections.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const BANNER_READ_MS: u64 = 300;
const HTTP_READ_MS: u64 = 500;
const PROBE_READ_MS: u64 = 500;
const MAX_BANNER_CHARS: usize = 80;

/// Pick the most informative line from a raw response.
fn banner_line(buf: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    let line = text
        .lines()
        .find(|l| {
            let lower = l.to_ascii_lowercase();
            lower.starts_with("server:") || lower.starts_with("version ")
        })
        .or_else(|| text.lines().next())?;
    Some(line.trim().chars().take(MAX_BANNER_CHARS).collect())
}

/// Read a short banner from an open connection. HTTP-like ports that stay
/// silent are probed with a `HEAD / HTTP/1.0` request.
pub async fn grab_banner(s: &mut TcpStream, port: u16) -> Option<String> {
    let mut buf = [0u8; 512];
    let mut n = match timeout(Duration::from_millis(BANNER_READ_MS), s.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    if n == 0 && matches!(port, 80 | 8000 | 8008 | 8080 | 8081 | 8888) {
        s.write_all(b"HEAD / HTTP/1.0\r\n\r\n").await.ok()?;
        n = match timeout(Duration::from_millis(HTTP_READ_MS), s.read(&mut buf)).await {
            Ok(Ok(n)) => n,
            _ => 0,
        };
    }
    if n == 0 {
        return None;
    }
    banner_line(&buf[..n])
}

/// Payloads for services that wait for the client before answering. Other
/// services greet on connect and are already covered by `grab_banner`.
fn active_probe(port: u16) -> Option<&'static [u8]> {
    match port {
        11211 => Some(b"version\r\n"),
        6379 => Some(b"INFO\r\n"),
        _ => None,
    }
}

/// Read a banner, optionally sending a small service-specific probe first if
/// the server stayed silent. `active` is controlled by `--service`.
pub async fn grab_service_banner(s: &mut TcpStream, port: u16, active: bool) -> Option<String> {
    if let Some(banner) = grab_banner(s, port).await {
        return Some(banner);
    }
    if !active {
        return None;
    }
    let payload = active_probe(port)?;
    s.write_all(payload).await.ok()?;

    let mut buf = [0u8; 1024];
    let n = match timeout(Duration::from_millis(PROBE_READ_MS), s.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    text.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("redis_version:"))
        .map(|l| l.trim().chars().take(MAX_BANNER_CHARS).collect())
        .or_else(|| banner_line(&buf[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn reads_a_server_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let banner = grab_banner(&mut client, 22).await;
        assert_eq!(banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn http_fallback_extracts_server_header() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 256];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(b"HTTP/1.0 200 OK\r\nServer: nginx/1.25\r\n\r\n")
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let banner = grab_banner(&mut client, 80).await;
        assert_eq!(banner.as_deref(), Some("Server: nginx/1.25"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn silent_server_yields_no_banner() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
            drop(socket);
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        assert_eq!(grab_banner(&mut client, 12345).await, None);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn banner_is_truncated_to_eighty_chars() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket
                .write_all(format!("{}\r\n", "x".repeat(200)).as_bytes())
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let banner = grab_banner(&mut client, 22).await.unwrap();
        assert_eq!(banner.chars().count(), 80);
        server.await.unwrap();
    }

    #[test]
    fn active_probes_are_port_specific() {
        assert_eq!(active_probe(11211), Some(b"version\r\n".as_slice()));
        assert_eq!(active_probe(6379), Some(b"INFO\r\n".as_slice()));
        assert_eq!(active_probe(22), None);
    }

    #[tokio::test]
    async fn active_probe_reads_memcached_version() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 64];
            let n = socket.read(&mut request).await.unwrap();
            assert_eq!(&request[..n], b"version\r\n");
            socket.write_all(b"VERSION 1.6.21\r\n").await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let banner = grab_service_banner(&mut client, 11211, true).await;
        assert_eq!(banner.as_deref(), Some("VERSION 1.6.21"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn active_probe_extracts_redis_version_line() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 64];
            let n = socket.read(&mut request).await.unwrap();
            assert_eq!(&request[..n], b"INFO\r\n");
            socket
                .write_all(b"# Server\r\nredis_version:7.2.4\r\nredis_mode:standalone\r\n")
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let banner = grab_service_banner(&mut client, 6379, true).await;
        assert_eq!(banner.as_deref(), Some("redis_version:7.2.4"));
        server.await.unwrap();
    }
}
