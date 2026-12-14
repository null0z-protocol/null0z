//! Transparent addresses as text (spec: "Transparent addresses"): Bech32m (BIP 350), the network's prefix, a
//! version, the 48 bytes, and a six-character checksum. 88 characters on the main network, 89 on a test network,
//! in an alphabet with no `1`, `b`, `i` or `o`; any four mistyped characters are caught, and an address of another
//! network is refused by its prefix. A unified address (ZIP 316's form) carries a transparent and a shielded
//! receiver in one string.

use crate::{KEM, NETWORK};
use hash::{Tag, hash};
use keys::{Address, T_ADDR, TAddr};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024PublicKey};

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
    let (prefix, groups) = unbech32(text, BECH32M, 90)?;
    let (&version, groups) = groups.split_first()?;
    (prefix == self::prefix() && version == VERSION).then(|| eights(groups)?.try_into().ok()).flatten()
}

/// A transparent and a shielded receiver as one text, for a payer to use the shielded one if it can and an
/// exchange the transparent one alone: the network's prefix and `u`, then the version, and the two receivers with an
/// eight-byte checksum over them and the network, jumbled (`hash::jumble`), in Bech32m. About 2,800 characters: a
/// file, a paste or a QR code, never typed. Bech32m's own checksum guarantees nothing past 90 characters, so a
/// changed receiver is caught by the jumble, which spreads any change over the whole, and the checksum inside it.
/// Provisional.
#[must_use]
pub fn u_text(t_addr: &TAddr, address: &Address) -> String {
    let receivers = [&t_addr[..], address.kem.as_slice(), &address.owner, &address.owner2].concat();
    let mut all = [&receivers[..], &u_check(&receivers)].concat();
    hash::jumble(&mut all, false);
    bech32(&format!("{}u", prefix()), &[&[VERSION][..], &fives(&all)].concat(), BECH32M)
}

/// The two receivers in `text`, if it is this network's unified address of this version, its checksums hold and
/// its key is an ML-KEM key.
#[must_use]
pub fn u_parse(text: &str) -> Option<(TAddr, Address)> {
    let (prefix, groups) = unbech32(text, BECH32M, U_TEXT)?;
    let (&version, groups) = groups.split_first()?;
    if prefix != format!("{}u", self::prefix()) || version != VERSION {
        return None;
    }
    let mut all = eights(groups).filter(|all| all.len() == U_BYTES + 8)?;
    hash::jumble(&mut all, true);
    let check = all.split_off(U_BYTES);
    if check != u_check(&all) {
        return None;
    }
    let b = &mut &all[..];
    let t_addr = *crate::take::<T_ADDR>(b)?;
    let kem = MlKem1024PublicKey::from(*crate::take::<KEM>(b)?);
    let address = Address { kem, owner: *crate::take(b)?, owner2: *crate::take(b)? };
    mlkem1024::validate_public_key(&address.kem).then_some((t_addr, address))
}

/// The receivers' bytes in a unified address: the transparent address, the ML-KEM key and the two owner tags.
const U_BYTES: usize = T_ADDR + KEM + 128;
/// The most characters a unified address takes: its prefix, the separator, the version, the groups and Bech32m's
/// checksum.
const U_TEXT: usize = 6 + 1 + 1 + (8 * (U_BYTES + 8)).div_ceil(5) + 6;

fn u_check(receivers: &[u8]) -> [u8; 8] {
    let digest = hash(Tag::Check, &[NETWORK, b"u", receivers]);
    std::array::from_fn(|i| digest[i])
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

/// A segwit address of another chain (BIP 173 for version 0, BIP 350 after): its prefix, witness version and
/// program, if it is one. A swap's coins on Bitcoin or Litecoin are paid out to it.
#[must_use]
pub fn segwit_parse(text: &str) -> Option<(String, u8, Vec<u8>)> {
    let (prefix, groups) = unbech32(text, BECH32, 90).or_else(|| unbech32(text, BECH32M, 90))?;
    let (version, data) = groups.split_first()?;
    let program = eights(data)?;
    let constant = if *version == 0 { BECH32 } else { BECH32M };
    let fits = (2..=40).contains(&program.len()) && (*version != 0 || matches!(program.len(), 20 | 32));
    (*version <= 16 && fits && unbech32(text, constant, 90).is_some()).then_some((prefix, *version, program))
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

/// The prefix and the groups of `text` before its checksum, if it is at most `most` characters and the checksum is
/// `constant`'s.
fn unbech32(text: &str, constant: u32, most: usize) -> Option<(String, Vec<u8>)> {
    let lower = text.to_ascii_lowercase();
    if text.len() > most || (text != lower && text != text.to_ascii_uppercase()) {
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
            let (prefix, groups) = unbech32(valid, BECH32M, 90).unwrap();
            assert_eq!(bech32(&prefix, &groups, BECH32M), valid.to_ascii_lowercase());
        }
        assert!(unbech32("qyrz8wqd2c9m", BECH32M, 90).is_none(), "no separator");
        assert!(unbech32("au1s5cgom", BECH32M, 90).is_none(), "a character outside the set");
    }

    /// BIP 173's and BIP 350's addresses: a witness program of each version, and a checksum of the wrong kind.
    #[test]
    fn another_chains_segwit_address_is_read_as_bip_173_and_350_have_it() {
        let read = |text| segwit_parse(text).map(|(prefix, version, program)| (prefix, version, hex(&program)));
        let v0 = read("BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
        assert_eq!(v0, Some(("bc".into(), 0, "751e76e8199196d454941c45d1b3a323f1433bd6".into())));
        let p2wsh = read("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3").unwrap();
        assert_eq!((p2wsh.1, p2wsh.2.len()), (0, 64));
        let v1 = read("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
        assert_eq!(
            v1,
            Some(("bc".into(), 1, "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798".into()))
        );
        let program = fives(&[7; 32]);
        let wrong = bech32("bc", &[&[1][..], &program].concat(), BECH32);
        assert_eq!(read(&wrong), None, "version 1 under BIP 173's checksum");
        assert_eq!(read("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"), None, "a typo");
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |text, byte| text + &format!("{byte:02x}"))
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

    #[test]
    fn a_unified_address_gives_both_receivers_and_refuses_any_change() {
        let seed = [3; 32];
        let (t_addr, address) = (keys::t_address(&keys::transparent(&seed, 0)), keys::address(&seed, 0));
        let text = u_text(&t_addr, &address);
        assert_eq!(text.len(), prefix().len() + 2813);
        assert!(text.len() <= U_TEXT);
        let (t, a) = u_parse(&text).unwrap();
        assert_eq!(
            (t, a.kem.as_slice(), a.owner, a.owner2),
            (t_addr, address.kem.as_slice(), address.owner, address.owner2)
        );
        assert!(u_parse(&text.to_ascii_uppercase()).is_some());
        assert_eq!(t_parse(&text), None, "not a transparent address");
        for at in [prefix().len() + 3, text.len() / 2, text.len() - 7, text.len() - 1] {
            let mut typo = text.clone().into_bytes();
            typo[at] = if typo[at] == b'q' { b'p' } else { b'q' };
            assert!(u_parse(std::str::from_utf8(&typo).unwrap()).is_none(), "a change at {at}");
        }
        let other = keys::address(&seed, 1);
        let mut swapped = [&t_addr[..], other.kem.as_slice(), &other.owner, &other.owner2].concat();
        swapped.extend(u_check(&[&t_addr[..], address.kem.as_slice(), &address.owner, &address.owner2].concat()));
        hash::jumble(&mut swapped, false);
        let forged = bech32(&format!("{}u", prefix()), &[&[VERSION][..], &fives(&swapped)].concat(), BECH32M);
        assert!(u_parse(&forged).is_none(), "a shielded receiver swapped under the old checksum");
    }
}
