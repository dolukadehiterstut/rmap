//! Lightweight banner probing for open TCP connections.

use std::time::Duration;

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

const BANNER_READ_MS: u64 = 300;
const HTTP_READ_MS: u64 = 500;
const MAX_BANNER_CHARS: usize = 80;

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
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    let line = text
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("server:"))
        .or_else(|| text.lines().next())?;
    Some(line.trim().chars().take(MAX_BANNER_CHARS).collect())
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
}
