//! End-to-end service detection tests using reproducible text fixtures and
//! loopback listeners (no packet captures are committed).

use std::{
    io::{Read, Write},
    net::TcpListener,
    process::Command,
};

use rmap::service::{detect, Confidence};
use serde_json::Value;

const BANNERS: &str = include_str!("fixtures/banners.txt");

#[test]
fn fixture_banners_detect_expected_services() {
    let mut cases = 0;
    for line in BANNERS.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('|').collect();
        assert_eq!(fields.len(), 6, "bad fixture line: {line}");
        let port: u16 = fields[1].parse().expect("fixture port");
        let found =
            detect(Some(fields[2]), port).unwrap_or_else(|| panic!("no service for {line}"));

        assert_eq!(found.name, fields[3], "fixture: {line}");
        assert_eq!(found.version.as_deref(), Some(fields[4]), "fixture: {line}");
        let expected = match fields[5] {
            "high" => Confidence::High,
            "medium" => Confidence::Medium,
            "low" => Confidence::Low,
            other => panic!("unknown confidence {other}"),
        };
        assert_eq!(found.confidence, expected, "fixture: {line}");
        cases += 1;
    }
    assert_eq!(cases, 7);
}

fn rmap(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

#[test]
fn service_flag_forces_active_probe_without_banner_flag() {
    // Active probes are keyed by well-known port, so bind 11211 explicitly.
    let listener = TcpListener::bind("127.0.0.1:11211").expect("bind test listener");
    let port = 11211;
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0u8; 64];
        let n = socket.read(&mut request).unwrap();
        assert_eq!(&request[..n], b"version\r\n");
        socket.write_all(b"VERSION 1.6.21\r\n").unwrap();
    });

    let output = rmap(&[
        "127.0.0.1",
        "-p",
        &port.to_string(),
        "-t",
        "500",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--service",
        "--json",
    ]);
    server.join().unwrap();

    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let open = &json["hosts"][0]["open"][0];
    assert_eq!(open["service"], "memcached");
    assert_eq!(open["version"], "1.6.21");
    assert_eq!(open["confidence"], "high");
}

#[test]
fn banner_flag_shows_detected_version_in_terminal() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
    });

    let output = rmap(&[
        "127.0.0.1",
        "-p",
        &port.to_string(),
        "-t",
        "500",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "-b",
    ]);
    server.join().unwrap();

    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("ssh 9.6"), "{text}");
}
