#![no_main]
use libfuzzer_sys::fuzz_target;
use tunneld_proto::{decode, Envelope};

fuzz_target!(|data: &[u8]| {
    // Smoke target: ensure protocol decoding never panics on arbitrary input.
    let _ = decode::<Envelope>(data);
});
