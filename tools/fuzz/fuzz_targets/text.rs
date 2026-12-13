//! Text a person pastes into the wallet (spec: "Wallets"): an address or a disclosure of any text parses or is
//! refused.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = wallet::parse(text);
    let _ = wallet::Disclosure::parse(text);
});
