//! Services at key addresses (`docs/network.md` section 9): a service's address, the directories that keep its
//! descriptor for a period, and the descriptor itself, signed by the service and sealed so a directory learns
//! nothing from it without the address.
//!
//! An address is `base32(name || checksum || version) + ".nlz"`, 56 letters before the suffix: the name is the
//! first 32 bytes of the hash of the service's ML-DSA-87 key (`keys::node_name`, as a node's name is), the checksum
//! 2 bytes of `TupleHash256("check"; "service", name, version)`, the version 1.

#![forbid(unsafe_code)]

mod descriptor;
mod directory;

pub use descriptor::{Descriptor, Point, Refused, open, seal};
pub use directory::{Directory, NEVER, RECENT, stamp};

use hash::{Tag, hash};

/// The address's version.
pub const VERSION: u8 = 1;
/// The suffix every address ends in (provisional, the planner's to name).
pub const SUFFIX: &str = ".nlz";
/// Letters of an address before its suffix.
pub const LETTERS: usize = 56;
/// Replicas of a descriptor, each at its own place on the ring (Tor's `hsdir_n_replicas`).
pub const REPLICAS: u8 = 2;
/// Directories after each replica's place that keep it (Tor's `hsdir_spread_store`).
pub const SPREAD: usize = 4;
/// Blocks in a service's period (provisional): a day.
pub const PERIOD: u64 = 24 * 3_600 / chain::TARGET;
/// Relays at or after an index on the ring of registered relays that keep it: those of its replica and of the other,
/// which takes its relays first, four times over, since the ring a client draws from leaves out relays not yet fit
/// (provisional).
pub const ARC: usize = 4 * REPLICAS as usize * SPREAD;

/// RFC 4648's base32 letters, lower case, as Tor's addresses are written.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A service's address: the name its key hashes to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address(pub [u8; 32]);

impl Address {
    /// The address of the service whose identity key is `key`.
    #[must_use]
    pub fn of(key: &[u8; keys::T_KEY]) -> Address {
        Address(keys::node_name(key))
    }

    /// The address written as `text`, if it is one: the right length, the suffix, base32, version 1 and the checksum
    /// right. Upper case is taken, as a person may type it.
    #[must_use]
    pub fn parse(text: &str) -> Option<Address> {
        let letters = text.to_ascii_lowercase();
        let letters = letters.strip_suffix(SUFFIX)?;
        let bytes = decode(letters.as_bytes())?;
        let (name, rest) = bytes.split_first_chunk::<32>()?;
        let address = Address(*name);
        (rest[..2] == address.checksum() && rest[2] == VERSION).then_some(address)
    }

    /// Where the descriptor of `period` is kept for `replica`: the index a client asks the directories for.
    #[must_use]
    pub fn index(&self, period: u64, replica: u8) -> [u8; 32] {
        first(&hash(Tag::Index, &[&self.0, &period.to_le_bytes(), &[replica]]))
    }

    fn checksum(&self) -> [u8; 2] {
        let digest = hash(Tag::Check, &[b"service", &self.0, &[VERSION]]);
        [digest[0], digest[1]]
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut bytes = self.0.to_vec();
        bytes.extend(self.checksum());
        bytes.push(VERSION);
        write!(f, "{}{SUFFIX}", encode(&bytes))
    }
}

/// The directories that keep `address`'s descriptor of `period`, in the order a client asks them: for each replica,
/// the `SPREAD` relays at or after its index on the ring, none twice. `ring` is the relays fit to be directories
/// (bonded two whole periods, checks of the last stretch passed) and `seed` the ID of the block 12 before the period.
#[must_use]
pub fn directories(address: &Address, period: u64, ring: &[[u8; 32]], seed: &[u8]) -> Vec<[u8; 32]> {
    let placed = placed(ring, seed);
    let mut chosen = Vec::new();
    for replica in 0..REPLICAS {
        let index = address.index(period, replica);
        let start = placed.partition_point(|(place, _)| *place < index);
        let mut taken = 0;
        for (_, relay) in placed.iter().cycle().skip(start).take(placed.len()) {
            if taken == SPREAD {
                break;
            }
            if !chosen.contains(relay) {
                chosen.push(*relay);
                taken += 1;
            }
        }
    }
    chosen
}

/// Whether the relay `own` keeps descriptors at `index` for the period of `seed`: whether it is one of the `ARC`
/// relays at or after the index on the ring of `ring`, the relays registered (review finding 153: a directory's
/// store then holds its arc alone, and one who fills it fills one directory's).
#[must_use]
pub fn keeps(index: &[u8; 32], own: &[u8; 32], ring: &[[u8; 32]], seed: &[u8]) -> bool {
    let placed = placed(ring, seed);
    let start = placed.partition_point(|(place, _)| place < index);
    placed.iter().cycle().skip(start).take(ARC.min(placed.len())).any(|(_, relay)| relay == own)
}

/// The ring: each relay at its place for `seed`, in order of place, each once.
fn placed(ring: &[[u8; 32]], seed: &[u8]) -> Vec<([u8; 32], [u8; 32])> {
    let mut placed: Vec<([u8; 32], [u8; 32])> =
        ring.iter().map(|relay| (first(&hash(Tag::Ring, &[relay, seed])), *relay)).collect();
    placed.sort_unstable();
    placed.dedup_by_key(|(_, relay)| *relay);
    placed
}

fn first(digest: &hash::Digest) -> [u8; 32] {
    std::array::from_fn(|i| digest[i])
}

/// `bytes` in base32, no padding: 35 bytes make 56 letters.
fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut bits, mut held) = (0u32, 0u32);
    for &byte in bytes {
        held = (held << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32[(held >> bits) as usize & 31]));
        }
    }
    if bits > 0 {
        out.push(char::from(BASE32[(held << (5 - bits)) as usize & 31]));
    }
    out
}

/// The 35 bytes of `LETTERS` base32 letters, or `None` for another length or a letter not in the set.
fn decode(letters: &[u8]) -> Option<Vec<u8>> {
    if letters.len() != LETTERS {
        return None;
    }
    let mut out = Vec::new();
    let (mut bits, mut held) = (0u32, 0u32);
    for letter in letters {
        let value = BASE32.iter().position(|b| b == letter)?;
        held = (held << 5) | u32::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((held >> bits) & 0xff).ok()?);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_56_letters_and_reads_back() {
        let key = keys::Identity::new([3; 32]);
        let address = Address::of(key.key());
        let text = address.to_string();
        assert_eq!(text.len(), LETTERS + SUFFIX.len());
        assert_eq!(Address::parse(&text), Some(address));
        assert_eq!(Address::parse(&text.to_ascii_uppercase()), Some(address));
    }

    #[test]
    fn a_mistyped_address_is_refused() {
        let text = Address([7; 32]).to_string();
        for at in [0, 20, 55] {
            let mut typo = text.clone().into_bytes();
            typo[at] = if typo[at] == b'a' { b'b' } else { b'a' };
            assert_eq!(Address::parse(std::str::from_utf8(&typo).unwrap()), None, "letter {at}");
        }
        assert_eq!(Address::parse(&text[1..]), None);
        assert_eq!(Address::parse(text.trim_end_matches(SUFFIX)), None);
        assert_eq!(Address::parse(&text.replace(".nlz", ".onion")), None);
    }

    #[test]
    fn each_period_has_its_own_index() {
        let address = Address([1; 32]);
        assert_ne!(address.index(5, 0), address.index(6, 0));
        assert_ne!(address.index(5, 0), address.index(5, 1));
        assert_ne!(address.index(5, 0), Address([2; 32]).index(5, 0));
    }

    #[test]
    fn eight_directories_none_twice_and_the_seed_moves_them() {
        let ring: Vec<[u8; 32]> = (0..40u8).map(|i| [i; 32]).collect();
        let address = Address([9; 32]);
        let chosen = directories(&address, 3, &ring, b"seed a");
        assert_eq!(chosen.len(), usize::from(REPLICAS) * SPREAD);
        let mut unique = chosen.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), chosen.len());
        assert_eq!(directories(&address, 3, &ring, b"seed a"), chosen);
        assert_ne!(directories(&address, 3, &ring, b"seed b"), chosen);
        assert_eq!(directories(&address, 3, &ring[..5], b"seed a").len(), 5);
        assert_eq!(directories(&address, 3, &[], b"seed a"), Vec::<[u8; 32]>::new());
    }
}
