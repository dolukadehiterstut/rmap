//! End-to-end UDP accuracy fixtures with known ground truth.
//!
//! Three distinct cases are checked: a responsive service (open), an unbound
//! port (closed via ICMP port-unreachable) and a port whose datagrams are
//! dropped by an iptables rule in an isolated network namespace. The drop case
//! skips itself where user namespaces / iptables are unavailable, but the
//! committed evidence under `benchmarks/evidence/` records a real run.

use std::{env, fs, net::UdpSocket, path::PathBuf, process::Command, thread, time::Duration};

use serde_json::Value;

fn rmap(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("run rmap");
    assert!(
        output.status.success(),
        "rmap failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("valid JSON")
}

fn free_udp_port() -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind UDP socket");
    socket.local_addr().unwrap().port()
}

#[test]
fn open_udp_service_is_reported_open() {
    let server = UdpSocket::bind("127.0.0.1:0").expect("bind UDP server");
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let responder = thread::spawn(move || {
        let mut buf = [0u8; 64];
        let (_, peer) = server.recv_from(&mut buf).expect("receive probe");
        server.send_to(b"pong", peer).expect("send response");
    });

    let port = port.to_string();
    let json = rmap(&[
        "127.0.0.1",
        "-p",
        &port,
        "-t",
        "300",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--udp",
        "--json",
    ]);
    responder.join().unwrap();

    let host = &json["hosts"][0];
    let opened = host["open"].as_array().expect("open array");
    assert_eq!(opened.len(), 1, "{host}");
    assert_eq!(opened[0]["port"], port.parse::<u64>().unwrap());
    assert_eq!(opened[0]["state"], "open");
    assert_eq!(opened[0]["banner"], "pong");
}

#[cfg(target_os = "linux")]
#[test]
fn closed_udp_port_is_reported_closed() {
    // ICMP delivery is best effort, so retry a few fresh ports before failing.
    let mut seen = Vec::new();
    for _ in 0..5 {
        let port = free_udp_port(); // bind then drop: nobody is listening
        let json = rmap(&[
            "127.0.0.1",
            "-p",
            &port.to_string(),
            "-t",
            "500",
            "-c",
            "1",
            "--no-rescan",
            "--no-shuffle",
            "--udp",
            "--json",
        ]);
        let host = &json["hosts"][0];
        let opened = host["open"].as_array().expect("open array");
        let silent = host["open_filtered_ports"]
            .as_array()
            .expect("silent array");
        if opened.is_empty() && silent.is_empty() && host["closed"].as_u64() == Some(1) {
            return;
        }
        seen.push((port, host.clone()));
    }
    panic!("expected a closed UDP port, got {seen:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn firewall_dropped_udp_packets_are_reported_open_filtered() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = root.join("benchmarks/scripts/udp_ns_probe.sh");
    if !script.exists() {
        panic!("missing UDP namespace fixture: {}", script.display());
    }
    for tool in ["unshare", "bash", "python3", "ip", "iptables"] {
        if Command::new("sh")
            .args(["-c", &format!("command -v {tool} >/dev/null")])
            .status()
            .map(|s| !s.success())
            .unwrap_or(true)
        {
            eprintln!("skipping firewall-drop test: {tool} is unavailable");
            return;
        }
    }

    let ports_file = env::temp_dir().join(format!("rmap-udp-ports-{}.json", std::process::id()));
    let _ = fs::remove_file(&ports_file);
    let output = Command::new("unshare")
        .args(["-Urn", "bash"])
        .arg(&script)
        .env("RMAP_BIN", env!("CARGO_BIN_EXE_rmap"))
        .env("UDP_PORTS_FILE", &ports_file)
        .output();
    let output = match output {
        Ok(value) if value.status.success() => value,
        Ok(value) => {
            let stderr = String::from_utf8_lossy(&value.stderr);
            if stderr.contains("Operation not permitted") || stderr.contains("permission denied") {
                eprintln!("skipping firewall-drop test: namespaces unavailable: {stderr}");
                return;
            }
            panic!("UDP namespace fixture failed: {stderr}");
        }
        Err(error) => {
            eprintln!("skipping firewall-drop test: cannot run unshare: {error}");
            return;
        }
    };

    let json: Value = serde_json::from_slice(&output.stdout).expect("valid JSON from namespace");
    let ports: Value =
        serde_json::from_str(&fs::read_to_string(&ports_file).expect("read fixture ports"))
            .expect("valid fixture ports");
    let _ = fs::remove_file(&ports_file);

    assert_eq!(json["hosts"][0]["proto"], "udp");
    let opened: Vec<u64> = json["hosts"][0]["open"]
        .as_array()
        .expect("open array")
        .iter()
        .map(|port| port["port"].as_u64().unwrap())
        .collect();
    let silent: Vec<u64> = json["hosts"][0]["open_filtered_ports"]
        .as_array()
        .expect("silent array")
        .iter()
        .map(|value| value.as_u64().unwrap())
        .collect();

    let open_port = ports["open"].as_u64().unwrap();
    let drop_port = ports["drop"].as_u64().unwrap();
    assert!(opened.contains(&open_port), "open service missing: {json}");
    assert!(
        silent.contains(&drop_port),
        "dropped UDP port must be open|filtered: {json}"
    );
}
