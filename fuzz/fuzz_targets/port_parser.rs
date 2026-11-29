#![no_main]

use libfuzzer_sys::fuzz_target;
use rmap::{parse_ports, service_name};

// Single ports, ranges, comma lists, duplicates, empty input, invalid bytes and
// boundary values (0 and 65535) all pass through the production parser.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(ports) = parse_ports(&text) {
        assert!(ports.windows(2).all(|pair| pair[0] < pair[1]));
        for port in ports {
            assert!(port <= u16::MAX);
            let _ = service_name(port);
        }
    }
});
