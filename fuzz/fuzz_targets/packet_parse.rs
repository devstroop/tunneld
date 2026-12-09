#![no_main]
use libfuzzer_sys::fuzz_target;
use tunneld_proto::packet::{IcmpMessage, IpPacket};

fuzz_target!(|data: &[u8]| {
    let _ = IpPacket::parse(data);
    let _ = IcmpMessage::parse(data);
});
