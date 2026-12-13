//! Transparent addresses as text (spec: "Transparent addresses"): Bech32m (BIP 350), the network's prefix, a
//! version, the 48 bytes, and a six-character checksum. 88 characters on the main network, 89 on a test network,
//! in an alphabet with no `1`, `b`, `i` or `o`; any four mistyped characters are caught, and an address of another
//! network is refused by its prefix.

use crate::NETWORK;
use keys::TAddr;

/// The checksum constant of Bech32m (BIP 350).
pub const BECH32M: u32 = 0x2bc8_30a3;
/// The checksum constant of Bech32 (BIP 173), which Bitcoin's version 0 witness addresses use.
pub const BECH32: u32 = 1;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// The version of the address format, the first character after the separator.
const VERSION: u8 = 0;

/// `t_addr` as text: `nlz1` on the main network, `tnlz1` on the public test network, `rnlz1` on the local one, then
/// the version and the address. Provisional until the main network starts.
#[must_use]
pub fn t_text(t_addr: &TAddr) -> String {
    bech32(prefix(), &[&[VERSION][..], &fives(t_addr)].concat(), BECH32M)
}

/// The address in `text`, if it is one of this network's of this version and its checksum holds. Upper case is
/// read as well, all of it or none.
#[must_use]
pub fn t_parse(text: &str) -> Option<TAddr> {
    let (prefix, groups) = unbech32(text, BECH32M)?;
    let (&version, groups) = groups.split_first()?;
    (prefix == self::prefix() && version == VERSION).then(|| eights(groups)?.try_into().ok()).flatten()
}

/// `groups` of five bits under `prefix`, with the checksum `constant` gives (BIP 173, BIP 350).
#[must_use]
pub fn bech32(prefix: &str, groups: &[u8], constant: u32) -> String {
    let check = polymod(&[&expand(prefix)[..], groups, &[0; 6]].concat()) ^ constant;
    let checksum = (0..6).map(|i| u8::try_from((check >> (5 * (5 - i))) & 31).unwrap_or(0));
    let chars: String =
        groups.iter().copied().chain(checksum).map(|group| char::from(CHARSET[usize::from(group)])).collect();
    format!("{prefix}1{chars}")
}

/// `bytes` as groups of five bits, the last filled out with zeros.
#[must_use]
pub fn fives(bytes: &[u8]) -> Vec<u8> {
    let (mut groups, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for byte in bytes {
        (acc, bits) = ((acc << 8) | u32::from(*byte), bits + 8);
        while bits >= 5 {
            bits -= 5;
            groups.push(u8::try_from((acc >> bits) & 31).unwrap_or(0));
        }
    }
    if bits > 0 {
        groups.push(u8::try_from((acc << (5 - bits)) & 31).unwrap_or(0));
    }
    groups
}

/// The bytes of `groups`, if what is left over is under a byte and zeros.
fn eights(groups: &[u8]) -> Option<Vec<u8>> {
    let (mut bytes, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for group in groups {
        (acc, bits) = (((acc << 5) | u32::from(*group)) & 0xfff, bits + 5);
        if bits >= 8 {
            bits -= 8;
            bytes.push(u8::try_from((acc >> bits) & 0xff).ok()?);
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(bytes)
}

/// The prefix and the groups of `text` before its checksum, if the checksum is `constant`'s.
fn unbech32(text: &str, constant: u32) -> Option<(String, Vec<u8>)> {
    let lower = text.to_ascii_lowercase();
    if text.len() > 90 || (text != lower && text != text.to_ascii_uppercase()) {
        return None;
    }
    let (prefix, data) = lower.rsplit_once('1')?;
    let groups: Vec<u8> =
        data.bytes().map(|c| CHARSET.iter().position(|&d| d == c)?.try_into().ok()).collect::<Option<_>>()?;
    let ok = !prefix.is_empty() && prefix.bytes().all(|c| (33..=126).contains(&c)) && groups.len() >= 6;
    let checked = ok && polymod(&[&expand(prefix)[..], &groups].concat()) == constant;
    checked.then(|| (prefix.to_string(), groups[..groups.len() - 6].to_vec()))
}

fn prefix() -> &'static str {
    match NETWORK {
        b"null0z testnet 1" => "tnlz",
        b"null0z testnet 0" => "rnlz",
        _ => "nlz",
    }
}

fn expand(prefix: &str) -> Vec<u8> {
    prefix.bytes().map(|c| c >> 5).chain([0]).chain(prefix.bytes().map(|c| c & 31)).collect()
}

fn polymod(values: &[u8]) -> u32 {
    const GENERATOR: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    values.iter().fold(1, |check, value| {
        let top = check >> 25;
        let check = ((check & 0x01ff_ffff) << 5) ^ u32::from(*value);
        (0..5).filter(|i| (top >> i) & 1 == 1).fold(check, |check, i| check ^ GENERATOR[i])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BIP 350's valid Bech32m strings, and two of its invalid ones.
    #[test]
    fn the_checksum_is_bip_350s() {
        for valid in ["A1LQFN3A", "a1lqfn3a", "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", "?1v759aa"] {
            let (prefix, groups) = unbech32(valid, BECH32M).unwrap();
            assert_eq!(bech32(&prefix, &groups, BECH32M), valid.to_ascii_lowercase());
        }
        assert!(unbech32("qyrz8wqd2c9m", BECH32M).is_none(), "no separator");
        assert!(unbech32("au1s5cgom", BECH32M).is_none(), "a character outside the set");
    }

    #[test]
    fn an_address_is_88_or_89_characters_and_a_typo_is_caught() {
        let t_addr: TAddr = std::array::from_fn(|i| u8::try_from(i * 7 % 256).unwrap());
        let text = t_text(&t_addr);
        assert_eq!(text.len(), prefix().len() + 85);
        assert!(text.starts_with(&format!("{}1q", prefix())));
        assert_eq!(t_parse(&text), Some(t_addr));
        assert_eq!(t_parse(&text.to_ascii_uppercase()), Some(t_addr));
        for at in prefix().len() + 1..text.len() {
            let mut typo = text.clone().into_bytes();
            typo[at] = if typo[at] == b'q' { b'p' } else { b'q' };
            assert_eq!(t_parse(std::str::from_utf8(&typo).unwrap()), None, "a change at {at}");
        }
        let swapped = format!("{}{}{}", &text[..10], &text[11..12], &text[10..11]) + &text[12..];
        assert!(swapped == text || t_parse(&swapped).is_none());
        assert_eq!(
            t_parse(&bech32("nlzx", &[&[VERSION][..], &fives(&t_addr)].concat(), BECH32M)),
            None,
            "another network"
        );
        assert_eq!(t_parse(&bech32(prefix(), &[&[1][..], &fives(&t_addr)].concat(), BECH32M)), None, "another version");
        assert_eq!(t_parse(&bech32(prefix(), &[&[VERSION][..], &fives(&t_addr)].concat(), BECH32)), None, "Bech32");
    }
}
