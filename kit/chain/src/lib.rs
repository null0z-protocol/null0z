//! What a full contract is written with (spec: "Full contracts"): how it is told of a call, what it keeps, and what it asks
//! the chain to do.
//!
//! A contract is a function from a [`Call`] to a yes, `Some(())`, or a no, `None`, which [`program!`] makes a program of. A
//! panic is a no as well. What it keeps and asks for is done after a yes alone, in order, all of it or nothing.
//!
//! **A height is a step of time,** 300 seconds on the main network and 60 on the test network, and no block's number. Today
//! each has one block. Several may come to share one, and one may have no block of its own. Code can never be changed, so it
//! is written for that from the start: it takes two calls at one height for no sign that they are in one block.

#![no_std]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

pub mod machine;

/// An address, a person's or a contract's.
pub type Address = [u8; 48];

/// The coins that lie under a token, or under each 256 bytes begun of an object, where an address has it.
pub const DEPOSIT: u64 = 10_000;
/// The fewest coins that are paid.
pub const LEAST: u64 = 1_000;

/// A call, as the chain tells a contract of it.
pub struct Call {
    /// The contract's own address: the issuer of its tokens and objects.
    pub me: Address,
    /// Who calls: an address that signed the transaction, or the contract that asked for it.
    pub by: Address,
    /// The block's height: a step of time that other blocks may share, never less than in a call before.
    pub height: u64,
    /// The median of the last eleven blocks' times, in seconds since the start of 1970: never less than in a call before.
    pub time: u64,
    /// The contract's coins before this call.
    pub had: u64,
    /// The coins this call gives it, with those that lie under what it gives.
    pub coins: u64,
    /// The tokens and objects this call gives it.
    pub gives: Vec<Thing>,
    /// What the caller says.
    pub words: Vec<u8>,
}

/// A token: whose it is, its name, its marks and the decimal places it is shown with.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Token {
    /// The address that makes and destroys it.
    pub issuer: Address,
    /// Its name, padded with zeros.
    pub name: [u8; 16],
    /// 0, or 1 if it can never be shielded. One with other marks is another token.
    pub marks: u8,
    /// The decimal places, 18 at most.
    pub places: u8,
}

/// An amount of a token, or an object.
#[derive(Clone, PartialEq, Eq)]
pub enum Thing {
    /// So much of a token, never 0.
    Token(Token, u64),
    /// An object.
    Object {
        /// The address that makes, changes and destroys it.
        issuer: Address,
        /// As a token's.
        marks: u8,
        /// What it says, at most 1,024 bytes.
        data: Vec<u8>,
    },
}

impl Token {
    /// Its bytes: the issuer, the name, the marks, the places.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.issuer[..], &self.name, &[self.marks, self.places]].concat()
    }

    /// Reads one from the front of `b`.
    pub fn decode(b: &mut &[u8]) -> Option<Self> {
        let (issuer, name, [marks, places]) = (take(b)?, take(b)?, take(b)?);
        Some(Self { issuer, name, marks, places })
    }
}

impl Thing {
    /// Its bytes, as the chain has them.
    ///
    /// # Panics
    /// If an object says more than 1,024 bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Token(token, amount) => [&[0][..], &token.encode(), &amount.to_le_bytes()].concat(),
            Self::Object { issuer, marks, data } => {
                let long = u16::try_from(data.len()).expect("at most 1,024 bytes").to_le_bytes();
                [&[1][..], issuer, &[*marks], &long, data].concat()
            }
        }
    }

    /// Reads one from the front of `b`.
    pub fn decode(b: &mut &[u8]) -> Option<Self> {
        match take(b)? {
            [0] => Some(Self::Token(Token::decode(b)?, number(b)?)),
            [1] => {
                let (issuer, [marks], long) = (take(b)?, take(b)?, take(b)?);
                let (data, rest) = b.split_at_checked(usize::from(u16::from_le_bytes(long)))?;
                *b = rest;
                Some(Self::Object { issuer, marks, data: data.to_vec() })
            }
            _ => None,
        }
    }
}

impl Call {
    fn decode(mut b: &[u8]) -> Option<Self> {
        let b = &mut b;
        let (me, by, height, time) = (take(b)?, take(b)?, number(b)?, number(b)?);
        let (had, coins) = (number(b)?, number(b)?);
        let gives = (0..number(b)?).map(|_| Thing::decode(b)).collect::<Option<_>>()?;
        Some(Self { me, by, height, time, had, coins, gives, words: b.to_vec() })
    }
}

/// Takes `N` bytes from the front of `b`.
pub fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (bytes, rest) = b.split_first_chunk()?;
    *b = rest;
    Some(*bytes)
}

/// Takes a number of 8 bytes from the front of `b`, the lowest first.
pub fn number(b: &mut &[u8]) -> Option<u64> {
    take(b).map(u64::from_le_bytes)
}

/// What lies under a key of the contract's store.
#[must_use]
pub fn get(key: &[u8]) -> Option<Vec<u8>> {
    let mut value = vec![0; 1_024];
    let long = machine::read(key, &mut value)?;
    value.truncate(long);
    Some(value)
}

/// What a height gives to draw from, at least 6 under the call's own: nobody knew it before that height, so it is chance to
/// whoever fixed the height beforehand. It is one for all blocks of a height, and a height with no block has one too. A
/// contract's first call finds none, and so may any other: the same call finds it later.
#[must_use]
pub fn chance(height: u64) -> Option<[u8; 64]> {
    get(&[&[0][..], &height.to_le_bytes()].concat())?.try_into().ok()
}

/// Keeps a value of at most 1,024 bytes under a key of at most 128 from now on; under the key is nothing if the value has
/// no bytes. A key that begins with 0 is the chain's.
pub fn set(key: &[u8], value: &[u8]) {
    machine::keep(key, value);
}

/// The chain's hash of some bytes.
#[must_use]
pub fn hash(what: &[u8]) -> [u8; 64] {
    machine::hash_of(what)
}

/// Pays coins, and a token or an object on them, to an address, or if there is none to where the caller wants what comes
/// back. At least [`LEAST`], and as many as lie under what they carry ([`DEPOSIT`]).
pub fn pay(to: Option<&Address>, coins: u64, carries: Option<&Thing>) {
    pays(0, to, coins, carries);
}

/// Makes so much of a token, or an object, whose issuer the contract is, and pays it as [`pay`] does. What it is may follow
/// from the block the call comes to stand in; what a contract has may not, since the call names it before.
pub fn issue(to: Option<&Address>, coins: u64, thing: &Thing) {
    pays(4, to, coins, Some(thing));
}

fn pays(kind: u8, to: Option<&Address>, coins: u64, carries: Option<&Thing>) {
    let to = to.map_or(vec![0], |to| [&[1][..], to].concat());
    let carries = carries.map_or(vec![], Thing::encode);
    machine::request(&[&[kind][..], &to, &coins.to_le_bytes(), &carries].concat());
}

/// Makes so much of a token, or an object, whose issuer the contract is. The contract has it then, to give to another.
pub fn make(thing: &Thing) {
    machine::request(&[&[1][..], &thing.encode()].concat());
}

/// Destroys so much of a token, or an object, whose issuer the contract is and which it has.
pub fn destroy(thing: &Thing) {
    machine::request(&[&[2][..], &thing.encode()].concat());
}

/// Calls another contract, once this one has said yes. If that says no, so does this one.
///
/// # Panics
/// If it is given more than 255 things.
pub fn call(to: &Address, coins: u64, gives: &[Thing], words: &[u8]) {
    let many = u8::try_from(gives.len()).expect("few things");
    let gives: Vec<u8> = gives.iter().flat_map(Thing::encode).collect();
    machine::request(&[&[3][..], to, &coins.to_le_bytes(), &[many], &gives, words].concat());
}
