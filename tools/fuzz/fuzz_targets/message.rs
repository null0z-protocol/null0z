//! A message from a peer (spec: "Network"): any bytes decode or are refused, and what decodes is written back
//! as the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Some(message) = peer::Message::decode(bytes) {
        assert_eq!(message.encode(), bytes, "one encoding for a message");
    }
});
