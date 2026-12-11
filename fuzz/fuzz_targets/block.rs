//! A block, its header and its coinbase (spec: "Consensus"): any bytes decode or are refused, and what decodes
//! is written back as the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Some(block) = state::Block::decode(bytes) {
        assert_eq!(block.encode(), bytes, "one encoding for a block");
        let _ = (block.header.id(), block.txs_root());
    }
    let mut rest = bytes;
    if let Some(header) = chain::Header::decode(&mut rest) {
        assert_eq!(header.encode(), &bytes[..bytes.len() - rest.len()], "one encoding for a header");
    }
    if let Some(end) = chain::End::decode(bytes) {
        assert_eq!(end.encode(), bytes, "one encoding for a chain's end");
    }
    if let Some(coinbase) = coinbase::Coinbase::decode(bytes) {
        assert_eq!(coinbase.encode(), bytes, "one encoding for a coinbase");
    }
});
