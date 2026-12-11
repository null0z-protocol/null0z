//! A wrapped packet handed to a node (spec: "Network", paths): any bytes open to a layer or to nothing.
#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static KEYS: LazyLock<route::Keys> = LazyLock::new(|| route::Keys::new([7; 64]));

fuzz_target!(|bytes: &[u8]| {
    let _ = KEYS.peel(bytes, &[9; 32]);
});
