#![no_main]

use libfuzzer_sys::fuzz_target;
use rmap::service::Detector;

// Malformed TOML, wrong field types, missing fields, invalid/oversized regexes
// and complex patterns must return errors without panicking or hanging.
fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    if let Ok(detector) = Detector::from_toml(&text) {
        // A successfully compiled table must remain usable on arbitrary input.
        let _ = detector.detect(Some(&text), 80);
    }
});
