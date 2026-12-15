//! Cells from strangers on four links to one relay (`docs/network.md`, section 7): whatever they hold, the relay
//! answers or ends circuits, and never panics.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static KEYS: LazyLock<[u8; 64]> = LazyLock::new(|| [7; 64]);

fuzz_target!(|bytes: &[u8]| {
    let mut relay = circuit::relay::Relay::<u8>::new(circuit::Keys::new(*KEYS), [1; 32]);
    // Each cell is a byte naming its link, then the cell; links 0 to 3, and every name reachable on link 9.
    for chunk in bytes.chunks(1 + circuit::CELL) {
        let [from, cell @ ..] = chunk else { continue };
        if let Some(cell) = circuit::Cell::decode(cell) {
            let _ = relay.take(from % 4, &cell, |_| Some(9), [5; 32]);
        }
    }
});
