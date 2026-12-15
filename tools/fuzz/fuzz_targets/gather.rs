//! A circuit message's parts as a hop takes them (`docs/network.md`, section 6): any bodies give messages, wait
//! for more, or are refused.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut gather = circuit::message::Gather::default();
    for body in bytes.chunks_exact(circuit::BODY) {
        let _ = gather.take(body.try_into().expect("a body's length"));
    }
});
