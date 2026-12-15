//! A cell from a link (`docs/network.md`, section 3): any bytes decode to a cell or to nothing, and a cell is
//! written back as the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    if let Some(cell) = circuit::Cell::decode(bytes) {
        assert_eq!(cell.encode()[..], *bytes, "one encoding for a cell");
    }
});
