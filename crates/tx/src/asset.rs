//! What a transparent output may carry beside its coins: an amount of a token, or an object, a small record under
//! an issuer's name. Both are public, held by the output's address and moved by spending it, as coins are.
//!
//! An issuer is a transparent address. Only a transaction that spends a coin of the issuer's, and so bears its
//! signature, makes or destroys its tokens and makes, changes or destroys its objects; any other transaction
//! carries out exactly what it carried in. An output that carries something holds a deposit in coins, by its
//! size, which comes back when it is spent. No transaction with a bond carries anything.
//!
//! What bears no mark may go into the shielded pool, where a note holds it, and come out again ([`Crosses`]). A
//! transaction with a shielded part makes and destroys nothing, and carries one thing alone.

use crate::{STEP, take};
use hash::{Digest, Second, Tag, hash, second};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet};

/// The height from which a block's transactions may carry tokens and objects.
pub const ASSETS_FROM: u64 = 0;
/// Most bytes in an object's data.
pub const DATA: usize = 1_024;
/// The coins an output holds for carrying a token, or for each [`CHUNK`] bytes begun of an object's data and at
/// least once: 0.0001 coin, so that what every node keeps is paid for while it is kept.
pub const DEPOSIT: u64 = 10 * STEP;
/// The bytes of an object's data one [`DEPOSIT`] covers.
pub const CHUNK: usize = 256;
/// The mark of a token or an object that can never be shielded.
pub const PUBLIC_ONLY: u8 = 1;
/// The most decimal places a token shows: a dollar's cents are 2, and 18 is the most any common token uses.
pub const PLACES: u8 = 18;
/// The mark of a token whose issuer can freeze, take back and destroy the coins that carry it. Such a token is
/// [`PUBLIC_ONLY`] too: a freeze reaches nothing that is shielded.
pub const FREEZABLE: u8 = 2;

/// A token: its issuer, its name among that issuer's tokens, its marks and its places. Both are part of what it is:
/// the same name with other marks or places is another token, so no token gains or loses a mark or changes how it
/// is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token {
    /// The address whose signature makes and destroys it.
    pub issuer: TAddr,
    /// The issuer's name for it, padded with zeros.
    pub name: [u8; 16],
    /// Nothing, [`PUBLIC_ONLY`], or that and [`FREEZABLE`].
    pub marks: u8,
    /// The decimal places a wallet shows its amounts with, at most [`PLACES`]: 2 shows 1,050 units as 10.50. The
    /// chain counts whole units and reads nothing else into it.
    pub places: u8,
}

/// What an output carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asset {
    /// An amount of a token, never 0.
    Token(Token, u64),
    /// An object: a record of its issuer's, of at most [`DATA`] bytes.
    Object {
        /// The address whose signature makes, changes and destroys it.
        issuer: TAddr,
        /// Nothing or [`PUBLIC_ONLY`], from its making: with other marks it is another object.
        marks: u8,
        /// What it says, which only its issuer reads a meaning into.
        data: Vec<u8>,
    },
}

/// What crosses between the open and the shielded pool in a transaction, and which way: public words of its proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Crosses {
    /// What it is ([`Asset::id`]), all zeros where nothing crosses.
    pub asset: Digest,
    /// How much goes into the pool.
    pub enters: u64,
    /// How much comes out of it.
    pub leaves: u64,
}

impl Crosses {
    /// Nothing crosses, whatever moves within the pool: the proof says no more.
    pub const NONE: Crosses = Crosses { asset: [0; 64], enters: 0, leaves: 0 };
}

impl Asset {
    /// What a note says it is, whatever the amount: 32 bytes under each hash of its kind and its other bytes on the
    /// wire but the amount. Under one alone, whoever broke it could find a second form for a thing and so turn it into
    /// another.
    #[must_use]
    pub fn id(&self) -> Digest {
        let mut form = self.encode();
        if let Asset::Token(..) = self {
            form.truncate(form.len() - 8);
        }
        let halves = [hash(Tag::Asset, &[&form]), second(Second::Asset, &[&form])];
        std::array::from_fn(|i| halves[i / 32][i % 32])
    }

    /// How much there is of it: of an object, one.
    #[must_use]
    pub fn amount(&self) -> u64 {
        match self {
            Asset::Token(_, amount) => *amount,
            Asset::Object { .. } => 1,
        }
    }

    /// Its marks.
    #[must_use]
    pub fn marks(&self) -> u8 {
        match self {
            Asset::Token(token, _) => token.marks,
            Asset::Object { marks, .. } => *marks,
        }
    }

    /// Whether `other` is the same thing, whatever the amounts: another amount of one token, or an object alike in
    /// every byte.
    #[must_use]
    pub fn alike(&self, other: &Asset) -> bool {
        match (self, other) {
            (Asset::Token(token, _), Asset::Token(other, _)) => token == other,
            _ => self == other,
        }
    }

    /// The least coins the output that carries it holds.
    #[must_use]
    pub fn deposit(&self) -> u64 {
        match self {
            Asset::Token(..) => DEPOSIT,
            Asset::Object { data, .. } => DEPOSIT * data.len().div_ceil(CHUNK).max(1) as u64,
        }
    }

    /// Its bytes on the wire: 0, the issuer, the name, the marks, the places and the amount; or 1, the issuer, the
    /// marks, the data's length as a `u16` and the data.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Asset::Token(token, amount) => {
                [&[0][..], &token.issuer, &token.name, &[token.marks, token.places], &amount.to_le_bytes()].concat()
            }
            Asset::Object { issuer, marks, data } => {
                let len = u16::try_from(data.len()).unwrap_or(u16::MAX).to_le_bytes();
                [&[1][..], issuer, &[*marks], &len, data].concat()
            }
        }
    }

    /// Reads one from the front of `b`, if it is a token's amount above 0, with at most [`PLACES`], or an object
    /// within [`DATA`], with marks that a token or an object may have.
    pub fn decode(b: &mut &[u8]) -> Option<Asset> {
        match take::<1>(b)?[0] {
            0 => {
                let (issuer, name, [marks, places]) = (*take(b)?, *take(b)?, *take(b)?);
                let token = Token { issuer, name, marks, places };
                let marked = marks <= PUBLIC_ONLY || marks == PUBLIC_ONLY | FREEZABLE;
                Some(u64::from_le_bytes(*take(b)?))
                    .filter(|&amount| amount > 0 && marked && places <= PLACES)
                    .map(|amount| Asset::Token(token, amount))
            }
            1 => {
                let (issuer, marks) = (*take(b)?, take::<1>(b)?[0]);
                let len = usize::from(u16::from_le_bytes(*take(b)?));
                let (data, rest) = b.split_at_checked(len).filter(|_| len <= DATA && marks <= PUBLIC_ONLY)?;
                *b = rest;
                Some(Asset::Object { issuer, marks, data: data.to_vec() })
            }
            _ => None,
        }
    }
}

/// What a transaction changes of the tokens and objects there are, given what its inputs carried and what its
/// outputs carry: each token it makes or destroys with the amounts in and out, and every issuer whose leave it
/// needs, because the amounts of a token of theirs differ or their objects in are not their objects out.
#[must_use]
pub fn changes<'a>(
    spent: impl IntoIterator<Item = &'a Asset>,
    made: impl IntoIterator<Item = &'a Asset>,
) -> (Vec<(Token, u128, u128)>, BTreeSet<TAddr>) {
    let (mut tokens, mut objects) = (BTreeMap::<Token, (u128, u128)>::new(), BTreeMap::<_, i64>::new());
    for (asset, out) in spent.into_iter().map(|asset| (asset, false)).chain(made.into_iter().map(|asset| (asset, true)))
    {
        match asset {
            Asset::Token(token, amount) => {
                let (gone, come) = tokens.entry(*token).or_default();
                *if out { come } else { gone } += u128::from(*amount);
            }
            Asset::Object { issuer, marks, data } => {
                *objects.entry((issuer, marks, data)).or_default() += if out { 1 } else { -1 };
            }
        }
    }
    let changed: Vec<_> = tokens
        .into_iter()
        .filter(|(_, (gone, come))| gone != come)
        .map(|(token, (gone, come))| (token, gone, come))
        .collect();
    let objects = objects.into_iter().filter(|(_, count)| *count != 0).map(|((issuer, ..), _)| *issuer);
    let issuers = changed.iter().map(|(token, ..)| token.issuer).chain(objects).collect();
    (changed, issuers)
}
