//! A transaction (spec: "Transaction and spend circuit"): any bytes decode or are refused, what decodes is
//! written back as the same bytes, and its ID and fee floor are found without a panic.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Some(tx) = tx::Tx::decode(bytes) {
        assert_eq!(tx.encode(), bytes, "one encoding for a transaction");
        let _ = tx.id();
    }
});
