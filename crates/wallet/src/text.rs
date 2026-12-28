//! Addresses and lock values as text (spec: "Keys and addresses"): the network's prefix, a kind letter, the bytes
//! jumbled with a checksum.

use crate::u_parse;
use hash::{Digest, Tag, hash};
use keys::Address;
use libcrux_ml_kem::mlkem1024::{self, MlKem1024PublicKey};

/// Bytes of an ML-KEM-1024 key.
pub(crate) const KEM: usize = 1568;

/// An address as text: the network's prefix (`nlz`, `nlzt1` on the public test network), `s`, then the ML-KEM key,
/// the two owner tags and an eight-byte checksum, jumbled (`hash::jumble`) and in hex (3,414 characters on a test
/// network: it is passed as a file or a QR code, not typed). Provisional.
#[must_use]
pub fn text(address: &Address) -> String {
    named('s', &[&address.kem.as_slice()[..], &address.owner, &address.owner2].concat())
}

/// The address in `text`, or `None` if it is not one, its checksum fails or its key is not an ML-KEM key. A unified
/// address gives its shielded receiver: this wallet always pays shielded where it can.
#[must_use]
pub fn parse(text: &str) -> Option<Address> {
    if let Some((_, address)) = u_parse(text) {
        return Some(address);
    }
    let bytes = unnamed('s', KEM + 128, text)?;
    let b = &mut &bytes[..];
    let kem = MlKem1024PublicKey::from(*tx::take::<KEM>(b)?);
    let address = Address { kem, owner: *tx::take(b)?, owner2: *tx::take(b)? };
    mlkem1024::validate_public_key(&address.kem).then_some(address)
}

/// A swap's secret (`s`) or its lock (`k`) as text: 32 bytes and a checksum in hex.
#[must_use]
pub fn lock_text(kind: char, bytes: &[u8; 32]) -> String {
    coded(kind, bytes)
}

/// The secret (`s`) or lock (`k`) in `text`, or `None` if it is not one or its checksum fails.
#[must_use]
pub fn lock_parse(kind: char, text: &str) -> Option<[u8; 32]> {
    decoded(kind, 32, text)?.try_into().ok()
}

/// The relay's word in `text`, in hex as `node --word` prints it, with the end of its chain of links if it carries one:
/// `None` if it is no word.
#[must_use]
pub fn claim_parse(text: &str) -> Option<tx::Claim> {
    let linked = text.len() != 2 * tx::Claim::LEN;
    let bytes = unhex(text, tx::Claim::LEN + if linked { size_of::<Digest>() } else { 0 })?;
    tx::Claim::decode(&mut &bytes[..], linked)
}

/// The start of an address's text on this network: `nlz`, then `t` and its number on a test network.
pub(crate) fn prefix() -> String {
    let test = tx::NETWORK.strip_prefix(b"null0z testnet ").map(String::from_utf8_lossy);
    format!("nlz{}", test.map_or(String::new(), |number| format!("t{number}")))
}

/// An address as people compare it: the network's prefix and `kind`, then `bytes` and an eight-byte checksum over
/// them, the network and the kind, all jumbled, in hex.
pub(crate) fn named(kind: char, bytes: &[u8]) -> String {
    let mut all = [bytes, &named_check(kind, bytes)].concat();
    hash::jumble(&mut all, false);
    let hex = all.iter().map(|byte| format!("{byte:02x}"));
    std::iter::once(format!("{}{kind}", prefix())).chain(hex).collect()
}

/// The `len` bytes [`named`] wrote, if the prefix and checksum hold.
fn unnamed(kind: char, len: usize, text: &str) -> Option<Vec<u8>> {
    let hex = text.strip_prefix(&prefix())?.strip_prefix(kind)?;
    let mut all = unhex(hex, len + 8)?;
    hash::jumble(&mut all, true);
    let check = all.split_off(len);
    (check == named_check(kind, &all)).then_some(all)
}

fn named_check(kind: char, bytes: &[u8]) -> [u8; 8] {
    let digest = hash(Tag::Check, &[tx::NETWORK, kind.to_string().as_bytes(), bytes]);
    std::array::from_fn(|i| digest[i])
}

/// `count` bytes from `hex`, if it is that many in lower-case hex.
pub(crate) fn unhex(hex: &str, count: usize) -> Option<Vec<u8>> {
    let hex =
        Some(hex).filter(|hex| hex.len() == 2 * count && hex.bytes().all(|b| b"0123456789abcdef".contains(&b)))?;
    (0..count).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect()
}

/// `kind`, then `bytes` and their checksum in hex.
pub(crate) fn coded(kind: char, bytes: &[u8]) -> String {
    coded_for(kind, tx::NETWORK, bytes)
}

/// [`coded`], its checksum of `network`'s: none for what every network's wallet must read, such as sealed words.
pub(crate) fn coded_for(kind: char, network: &[u8], bytes: &[u8]) -> String {
    let check = checksum(network, bytes);
    let hex = bytes.iter().chain(&check).map(|byte| format!("{byte:02x}"));
    std::iter::once(kind.to_string()).chain(hex).collect()
}

/// The `len` bytes [`coded`] wrote after `kind`, if the checksum holds.
pub(crate) fn decoded(kind: char, len: usize, text: &str) -> Option<Vec<u8>> {
    decoded_for(kind, tx::NETWORK, len, text)
}

/// The `len` bytes [`coded_for`] wrote after `kind` for `network`, if the checksum holds.
pub(crate) fn decoded_for(kind: char, network: &[u8], len: usize, text: &str) -> Option<Vec<u8>> {
    let mut bytes = unhex(text.strip_prefix(kind)?, len + 4)?;
    let check = bytes.split_off(len);
    (check == checksum(network, &bytes)).then_some(bytes)
}

pub(crate) fn checksum(network: &[u8], bytes: &[u8]) -> [u8; 4] {
    let digest = hash(Tag::Check, &[network, bytes]);
    [digest[0], digest[1], digest[2], digest[3]]
}
