//! End-to-end checks for the opt-in, evidence-only OS heuristic.

use std::{
    io::Write,
    net::TcpListener,
    process::{Command, Output},
};

use serde_json::Value;

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("run rmap")
}

fn iis_listener() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n\r\n")
            .unwrap();
    });
    (port, server)
}

fn fast_args(port: &str) -> Vec<&str> {
    vec![
        "127.0.0.1",
        "-p",
        port,
        "-t",
        "500",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
    ]
}

#[test]
fn os_detect_adds_an_evidence_backed_guess_to_json() {
    let (port, server) = iis_listener();
    let port = port.to_string();
    let mut args = fast_args(&port);
    args.extend_from_slice(&["--os-detect", "--json"]);
    let output = rmap(&args);
    server.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let guess = &json["hosts"][0]["os"];
    assert_eq!(guess["family"], "windows");
    assert_eq!(guess["confidence"], "high");
    assert!(guess["evidence"].is_array());
    assert!(guess["evidence"][0].as_str().unwrap().contains("Windows"));
}

#[test]
fn default_scans_keep_the_v3_shape_without_an_os_key() {
    let (port, server) = iis_listener();
    let port = port.to_string();
    let mut args = fast_args(&port);
    args.push("--json");
    let output = rmap(&args);
    server.join().unwrap();
    assert!(output.status.success());

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert!(json["hosts"][0].get("os").is_none());
    assert_eq!(json["schema_version"], "3");
}

#[test]
fn terminal_report_shows_the_guess() {
    let (port, server) = iis_listener();
    let port = port.to_string();
    let mut args = fast_args(&port);
    args.extend_from_slice(&["--os-detect", "--no-banner"]);
    let output = rmap(&args);
    server.join().unwrap();
    assert!(output.status.success());

    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("OS Detection:"), "{text}");
    assert!(text.contains("OS: Windows"), "{text}");
    assert!(text.contains("Confidence: High"), "{text}");
}

#[test]
fn silent_host_is_reported_as_unknown() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (_socket, _) = listener.accept().unwrap();
    });
    let port = port.to_string();
    let mut args = fast_args(&port);
    args.extend_from_slice(&["--os-detect", "--json"]);
    let output = rmap(&args);
    server.join().unwrap();
    assert!(output.status.success());

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    let guess = &json["hosts"][0]["os"];
    assert_eq!(guess["family"], "unknown");
    assert_eq!(guess["confidence"], "unknown");
}
