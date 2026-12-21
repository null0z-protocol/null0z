//! What a transparent output may carry beside its coins: an amount of a token, or an object, a small record under
//! an issuer's name. Both are public, held by the output's address and moved by spending it, as coins are.
//!
//! An issuer is a transparent address. Only a transaction that spends a coin of the issuer's, and so bears its
//! signature, makes or destroys its tokens and makes, changes or destroys its objects; any other transaction
//! carries out exactly what it carried in. An output that carries something holds a deposit in coins, by its
//! size, which comes back when it is spent. Only a transaction with nothing shielded and no bond carries anything,
//! and a coin that carries something is spent only in such a one: the spend's proof and a bond speak of coins alone.

use crate::{STEP, take};
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet};

/// The height from which a block's transactions may carry tokens and objects: not set on the public test network.
pub const ASSETS_FROM: u64 = if cfg!(feature = "public-test-network") { u64::MAX } else { 0 };
/// Most bytes in an object's data.
pub const DATA: usize = 1_024;
/// The coins an output holds for carrying a token, or for each [`CHUNK`] bytes begun of an object's data and at
/// least once: 0.0001 coin, so that what every node keeps is paid for while it is kept.
pub const DEPOSIT: u64 = 10 * STEP;
/// The bytes of an object's data one [`DEPOSIT`] covers.
pub const CHUNK: usize = 256;
/// The mark of a token or an object that can never be shielded.
pub const PUBLIC_ONLY: u8 = 1;
/// The mark of a token whose issuer can freeze, take back and destroy the coins that carry it. Such a token is
/// [`PUBLIC_ONLY`] too: a freeze reaches nothing that is shielded.
pub const FREEZABLE: u8 = 2;

/// A token: its issuer, its name among that issuer's tokens, and its marks. The marks are part of what it is: the
/// same name with other marks is another token, so no token gains or loses a mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token {
    /// The address whose signature makes and destroys it.
    pub issuer: TAddr,
    /// The issuer's name for it, padded with zeros.
    pub name: [u8; 16],
    /// Nothing, [`PUBLIC_ONLY`], or that and [`FREEZABLE`].
    pub marks: u8,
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

impl Asset {
    /// The least coins the output that carries it holds.
    #[must_use]
    pub fn deposit(&self) -> u64 {
        match self {
            Asset::Token(..) => DEPOSIT,
            Asset::Object { data, .. } => DEPOSIT * data.len().div_ceil(CHUNK).max(1) as u64,
        }
    }

    /// Its bytes on the wire: 0, the issuer, the name, the marks and the amount; or 1, the issuer, the marks, the
    /// data's length as a `u16` and the data.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Asset::Token(token, amount) => {
                [&[0][..], &token.issuer, &token.name, &[token.marks], &amount.to_le_bytes()].concat()
            }
            Asset::Object { issuer, marks, data } => {
                let len = u16::try_from(data.len()).unwrap_or(u16::MAX).to_le_bytes();
                [&[1][..], issuer, &[*marks], &len, data].concat()
            }
        }
    }

    /// Reads one from the front of `b`, if it is a token's amount above 0 or an object within [`DATA`], with marks
    /// that a token or an object may have.
    pub fn decode(b: &mut &[u8]) -> Option<Asset> {
        match take::<1>(b)?[0] {
            0 => {
                let token = Token { issuer: *take(b)?, name: *take(b)?, marks: take::<1>(b)?[0] };
                Some(u64::from_le_bytes(*take(b)?))
                    .filter(|&amount| {
                        amount > 0 && (token.marks <= PUBLIC_ONLY || token.marks == PUBLIC_ONLY | FREEZABLE)
                    })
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
