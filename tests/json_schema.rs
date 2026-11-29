//! Contract tests for the JSON output documented in `docs/json-schema.md`.

use std::io::Write;
use std::net::{TcpListener, UdpSocket};
use std::process::Command;

use serde_json::Value;

fn scan_open_port() -> (String, Value) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().unwrap().port();

    let output = Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-t",
            "500",
            "-c",
            "1",
            "--no-rescan",
            "--no-shuffle",
            "--json",
        ])
        .output()
        .expect("run rmap");

    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw = String::from_utf8(output.stdout).expect("utf-8 JSON");
    let json = serde_json::from_str(&raw).expect("valid JSON");
    (raw, json)
}

fn assert_key_order(raw: &str, keys: &[&str]) {
    let positions: Vec<usize> = keys
        .iter()
        .map(|key| {
            raw.find(&format!("\"{key}\":"))
                .unwrap_or_else(|| panic!("missing key {key:?} in {raw}"))
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "keys are not in the documented order: {keys:?}\n{raw}"
    );
}

#[test]
fn schema_version_is_three() {
    let (_, json) = scan_open_port();
    assert_eq!(json["schema_version"], "3");
}

#[test]
fn top_level_keys_are_in_documented_order() {
    let (raw, _) = scan_open_port();
    assert_key_order(
        &raw,
        &[
            "schema_version",
            "hosts_scanned",
            "ports_per_host",
            "duration_ms",
            "hosts",
        ],
    );
}

#[test]
fn host_and_port_keys_are_in_documented_order() {
    let (raw, json) = scan_open_port();
    assert_key_order(
        &raw,
        &[
            "ip",
            "open",
            "closed",
            "filtered",
            "filtered_ports",
            "proto",
            "open_filtered",
            "open_filtered_ports",
        ],
    );
    assert_key_order(
        &raw,
        &[
            "port",
            "state",
            "service",
            "version",
            "confidence",
            "banner",
        ],
    );

    let host = &json["hosts"][0];
    assert!(host["ip"].is_string());
    assert!(host["open"].is_array());
    assert!(host["closed"].is_u64());
    assert!(host["filtered"].is_u64());
    assert!(host["filtered_ports"].is_array());
    assert_eq!(host["proto"], "tcp");
    assert_eq!(host["open_filtered"], 0);
    assert_eq!(host["open_filtered_ports"], serde_json::json!([]));

    let open = &host["open"][0];
    assert!(open["port"].is_u64());
    assert_eq!(open["state"], "open");
    assert!(open["service"].is_string());
    assert!(open["version"].is_null() || open["version"].is_string());
    assert!(open["confidence"].is_null() || open["confidence"].is_string());
    assert!(open["banner"].is_null() || open["banner"].is_string());
}

#[test]
fn top_level_types_are_stable() {
    let (_, json) = scan_open_port();
    assert!(json["hosts_scanned"].is_u64());
    assert!(json["ports_per_host"].is_u64());
    assert!(json["duration_ms"].is_u64());
    assert!(json["hosts"].is_array());
}

#[test]
fn detected_service_fields_are_populated_with_banner() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
    });

    let output = Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args([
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
            "--json",
        ])
        .output()
        .expect("run rmap");
    server.join().unwrap();

    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let open = &json["hosts"][0]["open"][0];
    assert_eq!(open["service"], "ssh");
    assert_eq!(open["version"], "9.6");
    assert_eq!(open["confidence"], "high");
}

#[test]
fn udp_silence_uses_open_filtered_fields() {
    // Hold a bound socket without replying: the datagram is queued, no ICMP
    // port-unreachable is generated, so the port is open|filtered.
    let silent = UdpSocket::bind("127.0.0.1:0").expect("bind silent UDP socket");
    let port = silent.local_addr().unwrap().port();

    let output = Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args([
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-t",
            "100",
            "-c",
            "1",
            "--no-rescan",
            "--no-shuffle",
            "--udp",
            "--json",
        ])
        .output()
        .expect("run rmap");

    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let host = &json["hosts"][0];
    assert_eq!(host["proto"], "udp");
    assert_eq!(host["filtered"], 0);
    assert_eq!(host["filtered_ports"], serde_json::json!([]));
    assert_eq!(host["open_filtered"], 1);
    assert_eq!(host["open_filtered_ports"], serde_json::json!([port]));
}
