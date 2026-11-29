//! End-to-end UDP coverage: connected-socket classification, loopback responses,
//! ICMP refusal, silence (`open|filtered`) and the `--udp` CLI output.
//!
//! No packet captures are committed; every fixture is produced by a loopback
//! socket inside the test.

use std::{
    io::ErrorKind,
    net::{IpAddr, UdpSocket},
    process::{Command, Output},
    thread,
    time::Duration,
};

use rmap::{
    udp::{classify, probe_port, run_udp_pass, UdpOutcome},
    State,
};

fn loopback() -> IpAddr {
    "127.0.0.1".parse().unwrap()
}

fn rmap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rmap"))
        .args(args)
        .output()
        .expect("failed to run rmap")
}

fn stdout(output: &Output) -> String {
    assert!(
        output.status.success(),
        "rmap failed with status {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn classify_covers_responded_closed_and_silent() {
    assert_eq!(classify(Some(Ok(8))), UdpOutcome::Responded);
    assert_eq!(
        classify(Some(Err(ErrorKind::ConnectionRefused))),
        UdpOutcome::Closed
    );
    assert_eq!(classify(Some(Ok(0))), UdpOutcome::Silent);
    assert_eq!(classify(None), UdpOutcome::Silent);
}

#[tokio::test]
async fn udp_pass_maps_loopback_response_to_open() {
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

    let results = run_udp_pass(
        vec![(loopback(), port)],
        1,
        Duration::from_millis(500),
        None,
        "test",
        true,
    )
    .await;
    responder.join().unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, port);
    assert_eq!(results[0].2, State::Open);
    assert_eq!(results[0].3.as_deref(), Some("pong"));
}

#[tokio::test]
async fn udp_pass_maps_silence_to_open_filtered() {
    // Holding the bound socket without replying queues the datagram: no ICMP
    // port-unreachable is generated, so the port cannot be classified further.
    let silent = UdpSocket::bind("127.0.0.1:0").expect("bind silent UDP port");
    let port = silent.local_addr().unwrap().port();

    let results = run_udp_pass(
        vec![(loopback(), port)],
        1,
        Duration::from_millis(100),
        None,
        "test",
        true,
    )
    .await;

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].2, State::OpenFiltered);
    assert!(results[0].3.is_none());
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn icmp_port_unreachable_is_closed() {
    // Linux surfaces ICMP port-unreachable on a connected UDP socket as
    // ConnectionRefused. Other platforms may stay silent, hence the cfg gate.
    // ICMP delivery is best-effort on loopback, so retry a few fresh ports
    // instead of failing on a single delayed/lost unreachable message.
    let mut outcomes = Vec::new();
    for _ in 0..5 {
        let probe = UdpSocket::bind("127.0.0.1:0").expect("bind probe port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let (outcome, banner) = probe_port(loopback(), port, Duration::from_millis(500)).await;
        if outcome == UdpOutcome::Closed {
            assert!(banner.is_none());
            return;
        }
        outcomes.push(outcome);
    }
    panic!("expected ICMP port-unreachable as Closed, got {outcomes:?}");
}

#[test]
fn cli_udp_reports_silent_port_as_open_filtered() {
    let silent = UdpSocket::bind("127.0.0.1:0").expect("bind silent UDP port");
    let port = silent.local_addr().unwrap().port();
    let port = port.to_string();

    let output = rmap(&[
        "127.0.0.1",
        "-p",
        &port,
        "-t",
        "100",
        "-c",
        "1",
        "--no-rescan",
        "--no-shuffle",
        "--udp",
    ]);
    let text = stdout(&output);

    assert!(text.contains(&format!("{port}/udp")), "{text}");
    assert!(text.contains("open|filtered"), "{text}");
    assert!(text.contains("1 open|filtered"), "{text}");
    assert!(!text.contains("/tcp"), "{text}");
}

#[test]
fn cli_udp_reports_response_as_open_without_tcp_rescan() {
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
    let output = rmap(&[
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
    ]);
    responder.join().unwrap();
    let text = stdout(&output);

    assert!(text.contains(&format!("{port}/udp")), "{text}");
    assert!(text.contains("pong"), "{text}");
    assert!(!text.contains("rescan"), "{text}");
}
