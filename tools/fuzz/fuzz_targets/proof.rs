//! The proof's verifier (spec: "Transaction and spend circuit"): a transaction of any bytes is checked and
//! refused, never taken and never a crash of the process.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Some(tx) = tx::Tx::decode(bytes) {
        assert!(tx.proof.is_empty() || !proof::checks(&tx, 0), "no fuzzer makes a proof");
    }
});
