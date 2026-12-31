//! A call to a full contract as a transaction brings it (spec: "Full contracts"): to a program that somebody put on the
//! chain, which keeps a store of its own and says what becomes of what it is given.
//!
//! All of it is in the transaction's ID, and so signed for. How much of the stores the chain loads for a call, and how
//! long it may work on it, stands here too, so a block's work is known before any of it is done.

use crate::asset::{Asset, DEPOSIT, FREEZABLE};
use crate::{LEAST, STEP, take};
use hash::{Digest, Tag, hash};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet};

/// The height from which full contracts are called and put on the chain.
pub const FULL_FROM: u64 = 1;
/// The most steps of a block's calls together.
pub const BLOCK: u64 = 1_000_000_000;
/// The most bytes of a program.
pub const PROGRAM: usize = 131_072;
/// The most bytes of a call's words.
pub const WORDS: usize = 8_192;
/// The most tokens and objects a call gives.
pub const GIVES: usize = 4;
/// The most contracts a call names, and the most keys of them all.
pub const CONTRACTS: usize = 8;
/// The most keys a call names, of every contract's store together.
pub const KEYS: usize = 64;
/// The most bytes of a key.
pub const KEY: usize = 128;
/// The most steps of a call.
pub const STEPS: u64 = 100_000_000;
/// The most steps of the calls of a relay's block together: those of one call. Every voter does them before it votes,
/// and a turn is short.
pub const RELAYED: u64 = STEPS;
/// The steps that one step of the fee pays for: a block full of them costs what a block full of bytes does.
pub const FEE_STEPS: u64 = 400_000;
/// The steps each byte of a program takes that is put on the chain: every node reads it.
pub const READ: u64 = 48;
/// The steps each key takes that a call names: every node looks it up.
pub const NAME: u64 = 20_000;

/// The keys a call reads or writes of each contract's store. A contract it calls through another is named too, if need be
/// with no keys.
pub type Names = BTreeMap<TAddr, BTreeSet<Vec<u8>>>;

/// The contract a call is to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// One this very call puts on the chain, by its program.
    New(Vec<u8>),
    /// The one at this address.
    At(TAddr),
}

/// A call to a full contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Full {
    /// The contract.
    pub to: To,
    /// The words for its program.
    pub words: Vec<u8>,
    /// The coins it is given, no fewer than lie on what it is given beside them ([`Full::holds`]).
    pub coins: u64,
    /// The coins for what the contracts' stores grow by, a multiple of [`DEPOSIT`]; what is left of them comes back. The
    /// program is not told of them, so nobody makes a contract pay for what another keeps in it.
    pub lays: u64,
    /// The tokens and objects it is given, none that can be frozen: their issuer could not reach them there.
    pub gives: Vec<Asset>,
    /// The address for what comes back.
    pub back: TAddr,
    /// The least that a yes pays there, or the call is a no whatever its contracts say: coins, those that lie on what comes
    /// there among them, and tokens and objects.
    pub least: (u64, Vec<Asset>),
    /// The last block the transaction may be in.
    pub until: u64,
    /// The most steps, of every contract it comes to.
    pub most: u64,
    /// What it names of the stores.
    pub names: Names,
}

/// What a program is on the chain, whoever puts it there.
#[must_use]
pub fn program(bytes: &[u8]) -> Digest {
    hash(Tag::Program, &[bytes])
}

impl Full {
    /// What is left of its coins once each thing it gives lies on its own deposit: none if they are too few.
    #[must_use]
    pub fn holds(&self) -> Option<u64> {
        self.gives.iter().try_fold(self.coins, |left, thing| left.checked_sub(thing.deposit()))
    }

    /// The steps it takes before any program runs: for what it names, and for a program it puts on the chain.
    #[must_use]
    pub fn begins(&self) -> u64 {
        let new = if let To::New(program) = &self.to { program.len() as u64 } else { 0 };
        self.keys() as u64 * NAME + new * READ
    }

    /// The least fee for the most steps it may take.
    #[must_use]
    pub fn floor(&self) -> u64 {
        STEP * self.most.div_ceil(FEE_STEPS)
    }

    fn keys(&self) -> usize {
        self.names.values().map(BTreeSet::len).sum()
    }

    /// Whether it is within every bound, and whatever may come back of it can be a coin.
    fn within(&self) -> bool {
        let new = if let To::New(program) = &self.to { program.len() } else { 1 };
        let back = self.coins.checked_add(self.lays);
        (1..=PROGRAM).contains(&new)
            && self.words.len() <= WORDS
            && self.lays.is_multiple_of(DEPOSIT)
            && self.holds().is_some()
            && back.is_some_and(|back| back == 0 || back >= LEAST)
            && self.gives.len() <= GIVES
            && self.least.1.len() <= GIVES
            && self.gives.iter().all(|thing| thing.marks() & FREEZABLE == 0)
            && self.names.len() <= CONTRACTS
            && self.keys() <= KEYS
            && self.names.values().flatten().all(|key| key.len() <= KEY)
            && (self.begins()..=STEPS).contains(&self.most)
    }

    /// Its bytes on the wire: 0 and the address, or 1, the program's length as a `u32` and the program | the words'
    /// length u16 | words | coins u64 | what it lays u64 | how many things u8 | each ([`Asset::encode`]) | the address for
    /// what comes back 48 | the least coins there u64 | how many things at least u8 | each | the last block u64 | the most
    /// steps u64 | how many contracts are named u8 | each: its address 48 | how many keys u8 | each key behind its length
    /// u8. The contracts and each one's keys rise.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let small = |n: usize| u8::try_from(n).unwrap_or(u8::MAX);
        let mut b = match &self.to {
            To::At(at) => [&[0][..], at].concat(),
            To::New(new) => [&[1][..], &u32::try_from(new.len()).unwrap_or(u32::MAX).to_le_bytes(), new].concat(),
        };
        b.extend(crate::count(self.words.len()).to_le_bytes());
        b.extend(&self.words);
        b.extend([self.coins, self.lays].map(u64::to_le_bytes).concat());
        let things = |b: &mut Vec<u8>, things: &[Asset]| {
            b.push(small(things.len()));
            b.extend(things.iter().flat_map(Asset::encode));
        };
        things(&mut b, &self.gives);
        b.extend(self.back);
        b.extend(self.least.0.to_le_bytes());
        things(&mut b, &self.least.1);
        b.extend([self.until, self.most].map(u64::to_le_bytes).concat());
        b.push(small(self.names.len()));
        for (at, keys) in &self.names {
            b.extend(at);
            b.push(small(keys.len()));
            b.extend(keys.iter().flat_map(|key| [&[small(key.len())][..], key].concat()));
        }
        b
    }

    /// Reads one from the front of `b`, if it is within every bound and has the one form it may have.
    pub fn decode(b: &mut &[u8]) -> Option<Full> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
        let small = |b: &mut &[u8]| Some(usize::from(take::<1>(b)?[0]));
        let to = match take(b)? {
            [0] => To::At(*take(b)?),
            [1] => {
                let long = u32::from_le_bytes(*take(b)?);
                To::New(some(b, usize::try_from(long).ok()?)?)
            }
            _ => return None,
        };
        let long = usize::from(u16::from_le_bytes(*take(b)?));
        let words = some(b, long)?;
        let things = |b: &mut &[u8]| (0..small(b)?).map(|_| Asset::decode(b)).collect::<Option<Vec<_>>>();
        let (coins, lays, gives) = (number(b)?, number(b)?, things(b)?);
        let (back, least) = (*take(b)?, (number(b)?, things(b)?));
        let (until, most) = (number(b)?, number(b)?);
        let mut names = Names::new();
        for _ in 0..small(b)? {
            let (at, mut keys) = (*take(b)?, BTreeSet::new());
            for _ in 0..small(b)? {
                let long = small(b)?;
                let key = some(b, long)?;
                keys.last().is_none_or(|last| *last < key).then_some(())?;
                keys.insert(key);
            }
            names.last_key_value().is_none_or(|(last, _)| *last < at).then_some(())?;
            names.insert(at, keys);
        }
        Some(Full { to, words, coins, lays, gives, back, least, until, most, names }).filter(Full::within)
    }
}

/// Takes so many bytes from the front of `b`.
fn some(b: &mut &[u8], long: usize) -> Option<Vec<u8>> {
    let (bytes, rest) = b.split_at_checked(long)?;
    *b = rest;
    Some(bytes.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PUBLIC_ONLY, Token};

    fn full() -> Full {
        let boat = Asset::Object { issuer: [3; 48], marks: 0, data: vec![1; 300] };
        let keys = |keys: &[&[u8]]| keys.iter().map(|key| key.to_vec()).collect();
        Full {
            to: To::At([7; 48]),
            words: b"some words".to_vec(),
            coins: 20_000,
            lays: 3 * DEPOSIT,
            gives: vec![boat.clone()],
            back: [1; 48],
            least: (12_000, vec![boat]),
            until: 9,
            most: 1_000_000,
            names: [([7; 48], keys(&[b"", b"a", b"ab"])), ([8; 48], keys(&[]))].into(),
        }
    }

    fn read(full: &Full) -> Option<Full> {
        let bytes = full.encode();
        let mut rest = &bytes[..];
        Full::decode(&mut rest).filter(|_| rest.is_empty())
    }

    #[test]
    fn its_bytes_have_one_form() {
        for one in [full(), Full { to: To::New(vec![5; 100]), ..full() }] {
            assert_eq!(read(&one).as_ref(), Some(&one));
            let bytes = one.encode();
            assert!((0..bytes.len()).all(|to| Full::decode(&mut &bytes[..to]).is_none()), "none of it can be left out");
        }
        // The keys `a` and `ab` the other way round, and one twice; then the two contracts.
        let bytes = full().encode();
        let end = bytes.len() - 49;
        assert_eq!(&bytes[end - 6..end], b"\0\x01a\x02ab");
        for keys in [b"\0\x02ab\x01a", b"\0\x01a\x01aa"] {
            assert!(Full::decode(&mut &[&bytes[..end - 6], keys, &bytes[end..]].concat()[..]).is_none());
        }
        for last in [6, 7] {
            assert!(Full::decode(&mut &[&bytes[..end], &[last; 48][..], &[0]].concat()[..]).is_none());
        }
        assert!(Full::decode(&mut &[&[2][..], &bytes[1..]].concat()[..]).is_none(), "no such kind");
    }

    #[test]
    fn it_is_within_its_bounds() {
        let names = |contracts: u8, keys: u8, long: usize| -> Names {
            let keys: BTreeSet<_> = (0..keys).map(|n| vec![n; long]).collect();
            (0..contracts).map(|n| ([n; 48], keys.clone())).collect()
        };
        let freezes = Token { issuer: [3; 48], name: [0; 16], marks: PUBLIC_ONLY | FREEZABLE, places: 0 };
        let oars = |token| Asset::Token(token, 5);
        let new = |long| Full { to: To::New(vec![5; long]), names: Names::new(), most: 10_000_000, ..full() };
        let empty = Full { coins: 0, lays: 0, gives: vec![], ..full() };
        for (one, yes, why) in [
            (new(PROGRAM), true, "the longest program"),
            (new(PROGRAM + 1), false, "a longer one"),
            (new(0), false, "none"),
            (Full { most: 100 * READ, ..new(100) }, true, "what reading it takes"),
            (Full { most: 100 * READ - 1, ..new(100) }, false, "less than that"),
            (Full { words: vec![0; WORDS], ..full() }, true, "the most words"),
            (Full { words: vec![0; WORDS + 1], ..full() }, false, "more"),
            (Full { coins: 19_999, ..full() }, false, "less than lies under what it gives"),
            (Full { lays: DEPOSIT + 1, ..full() }, false, "part of a deposit"),
            (empty.clone(), true, "nothing given"),
            (Full { coins: LEAST, ..empty.clone() }, true, "the least coin"),
            (Full { coins: LEAST - 1, ..empty.clone() }, false, "less than a coin"),
            (Full { coins: 1, lays: DEPOSIT, ..empty.clone() }, true, "it comes back with the rest"),
            (Full { coins: u64::MAX, lays: DEPOSIT, ..empty }, false, "more than there can be"),
            (
                Full { coins: 50_000, gives: vec![oars(Token { marks: 0, ..freezes }); GIVES], ..full() },
                true,
                "four things",
            ),
            (Full { coins: 50_000, gives: vec![oars(Token { marks: 0, ..freezes }); 5], ..full() }, false, "five"),
            (Full { gives: vec![oars(Token { marks: PUBLIC_ONLY, ..freezes })], ..full() }, true, "what stays public"),
            (Full { least: (u64::MAX, vec![oars(freezes); GIVES]), ..full() }, true, "four things at least"),
            (Full { least: (0, vec![oars(freezes); 5]), ..full() }, false, "five"),
            (Full { gives: vec![oars(freezes)], ..full() }, false, "what can be frozen"),
            (Full { names: names(8, 0, 0), ..full() }, true, "eight contracts"),
            (Full { names: names(9, 0, 0), ..full() }, false, "nine"),
            (Full { names: names(1, 64, KEY), most: 64 * NAME, ..full() }, true, "64 keys, each the longest"),
            (Full { names: names(1, 64, KEY), most: 64 * NAME - 1, ..full() }, false, "less than they take"),
            (Full { names: names(5, 13, 1), most: STEPS, ..full() }, false, "65 keys"),
            (Full { names: names(1, 1, KEY + 1), ..full() }, false, "a longer key"),
            (Full { most: STEPS, ..full() }, true, "the most steps"),
            (Full { most: STEPS + 1, ..full() }, false, "more"),
        ] {
            assert_eq!(read(&one).is_some(), yes, "{why}");
        }
    }
}
