//! What a block's calls to full contracts do (spec: "Full contracts"): one after another, each its contract's program first
//! and then what that asked for, the contracts it calls included; all of it or nothing.
//!
//! It knows no chain, no clock and no disk. What the contracts have is handed to it, and so is who runs the programs: that
//! may be done apart from the node, which then does the rest again on its own numbers.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use hash::Digest;
use keys::TAddr;
use machine::{Broken, Kept, Ran, Said};
use std::collections::BTreeMap;
use tx::{Asset, CHUNK, DEPOSIT, FREEZABLE, Full, LEAST, To, full, take};

pub mod apart;
pub mod wire;

pub use apart::{Contracts, Machine, ended, longest, results, tried};

/// The most requests a program makes in one call.
pub const ASKS: usize = 16;
/// The most calls one transaction comes to, its own included.
pub const CALLS: usize = 8;
// What a transaction may hold is what the machine takes.
const _: () = assert!(machine::SIZE == full::PROGRAM && machine::KEY == full::KEY);
/// The steps each request takes.
pub const ASK: u64 = 20_000;
/// The steps each byte of a request takes: what comes of it stands in the block for good.
pub const ASKED: u64 = 100;
/// The steps each byte takes of a key that is written, of what lay under it and of what lies there from now on: every
/// node holds both until no other chain can take the block back.
pub const WRITE: u64 = 1_000;

/// What the chain keeps of a contract, of its store only what is needed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contract {
    /// The hash of its program.
    pub program: Digest,
    /// The bytes of its program.
    pub long: u64,
    /// Its coins, in smallest units, beside those that lie under its size ([`deposit`]).
    pub coins: u64,
    /// The bytes of its program and of all its store.
    pub size: u64,
    /// Its store. Under a key that begins with 0 the chain keeps how much of a token or an object it has ([`thing`]).
    pub kept: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// A transaction's call, and what the transaction says beside it.
#[derive(Clone, Copy, Debug)]
pub struct Call<'a> {
    /// The contract's address ([`tx::Tx::contract`]).
    pub to: TAddr,
    /// An address whose signature the transaction bears.
    pub by: TAddr,
    /// The call.
    pub full: &'a Full,
}

/// A coin that comes out of a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Out {
    /// Whose it is.
    pub to: TAddr,
    /// How much, in smallest units.
    pub coins: u64,
    /// What it carries.
    pub carries: Option<Asset>,
}

/// A call that has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    /// Whether it was a yes. After a no everything is as it was before, and what it was given comes back.
    pub yes: bool,
    /// The steps it took.
    pub steps: u64,
    /// The coins that come out, in order.
    pub outs: Vec<Out>,
    /// What contracts made of their tokens and objects, or destroyed where it says false, in order.
    pub made: Vec<(bool, Asset)>,
}

/// What a call came to that it did not name: a contract, and there a key if it is not the contract itself.
pub type Unnamed = (TAddr, Option<Vec<u8>>);

/// The key under which a contract's store has how much of a token or an object there is, 8 bytes, the lowest first.
#[must_use]
pub fn thing(asset: &Asset) -> Vec<u8> {
    [&[0][..], &asset.id()].concat()
}

/// The height of a block whose chance a program reads under this key, if it is one: 0 and the height, 8 bytes, the lowest first.
/// Whoever hands out a store puts it there; it is no part of it.
#[must_use]
pub fn chance(key: &[u8]) -> Option<u64> {
    key.strip_prefix(&[0]).and_then(|height| height.try_into().ok()).map(u64::from_le_bytes)
}

/// The coins that lie under a contract of so many bytes, brought by whoever made it grow.
#[must_use]
pub fn deposit(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64).saturating_mul(DEPOSIT)
}

/// The steps it takes to read the programs of these contracts, each program once. Whoever calls one pays for all it
/// names, since whoever does the block has to have them at hand.
#[must_use]
pub fn reads<'a>(named: impl Iterator<Item = &'a Contract>) -> u64 {
    let programs: BTreeMap<_, _> = named.map(|one| (one.program, one.long)).collect();
    programs.values().fold(0, |all: u64, long| all.saturating_add(long.saturating_mul(full::READ)))
}

/// What comes back after a no: each thing on its own coins, and the rest of them all on the first.
fn returns(full: &Full) -> Option<Vec<Out>> {
    let rest = full.holds()?.checked_add(full.lays)?;
    let out = |thing: &Asset| Out { to: full.back, coins: thing.deposit(), carries: Some(thing.clone()) };
    let mut outs: Vec<_> = full.gives.iter().map(out).collect();
    match outs.first_mut() {
        Some(first) => first.coins += rest,
        None if rest > 0 => outs.push(Out { to: full.back, coins: rest, carries: None }),
        None => {}
    }
    Some(outs)
}

/// Whether no less comes to the call's place than it says must ([`Full::least`]).
fn enough(full: &Full, outs: &[Out]) -> bool {
    let (mut coins, mut things) = (0u64, BTreeMap::<Digest, u64>::new());
    for out in outs.iter().filter(|out| out.to == full.back) {
        coins = coins.saturating_add(out.coins);
        if let Some(thing) = &out.carries {
            let sum = things.entry(thing.id()).or_default();
            *sum = sum.saturating_add(thing.amount());
        }
    }
    let there = |thing: &Asset| {
        let sum = things.get_mut(&thing.id())?;
        *sum = sum.checked_sub(thing.amount())?;
        Some(())
    };
    coins >= full.least.0 && full.least.1.iter().try_for_each(there).is_some()
}

/// Does a block's calls in their order. `now` is the block's height and the time told, the median of the last eleven.
/// `contracts` are those they come to, with what they name of the stores, and are left as they are after the block.
/// `run` runs the program of a hash with words, what was named of its store, and the most steps.
///
/// # Errors
/// [`Broken`] if `run` is, or if it answers what no machine would. What `contracts` is then means nothing.
pub fn does(
    now: (u64, u64),
    contracts: &mut BTreeMap<TAddr, Contract>,
    calls: &[Call<'_>],
    mut run: impl FnMut(&Digest, &[u8], Kept, u64) -> Result<Ran, Broken>,
) -> Result<Vec<Done>, Broken> {
    calls.iter().map(|call| tries(now, contracts, call, &mut run).map(|(done, _)| done)).collect()
}

/// Does one call as [`does`] does, and says beside it what the call should have named and did not, where it is a no for
/// that: whoever makes a call tries it before it is signed, and names one thing more each time.
fn tries(
    now: (u64, u64),
    contracts: &mut BTreeMap<TAddr, Contract>,
    call: &Call<'_>,
    run: &mut impl FnMut(&Digest, &[u8], Kept, u64) -> Result<Ran, Broken>,
) -> Result<(Done, Option<Unnamed>), Broken> {
    let left = call.full.most;
    let (calls, sizes, was, outs, made) = (0, BTreeMap::new(), vec![], vec![], vec![]);
    let mut turn = Turn { now, contracts, run, call, left, calls, sizes, was, outs, made, unnamed: None };
    let yes = match turn.whole() {
        Err(Stop::Broken) => return Err(Broken),
        ended => ended.is_ok(),
    };
    let steps = call.full.most - turn.left;
    if yes {
        return Ok((Done { yes, steps, outs: turn.outs, made: turn.made }, None));
    }
    let outs = turn.undone().and_then(|()| returns(call.full)).ok_or(Broken)?;
    Ok((Done { yes, steps, outs, made: vec![] }, turn.unnamed))
}

/// Why a call ends early.
enum Stop {
    No,
    Broken,
}

impl From<Broken> for Stop {
    fn from(_: Broken) -> Self {
        Self::Broken
    }
}

type Step = Result<(), Stop>;

fn need(it: bool) -> Step {
    if it { Ok(()) } else { Err(Stop::No) }
}

/// What a call changed, as it was before.
enum Was {
    /// This contract was not there.
    None(TAddr),
    Coins(TAddr, u64),
    Under(TAddr, Vec<u8>, Option<Vec<u8>>),
}

/// One transaction's call while it is being done.
struct Turn<'a, R> {
    now: (u64, u64),
    contracts: &'a mut BTreeMap<TAddr, Contract>,
    run: &'a mut R,
    call: &'a Call<'a>,
    left: u64,
    calls: usize,
    /// How large each contract it came to was before.
    sizes: BTreeMap<TAddr, u64>,
    was: Vec<Was>,
    outs: Vec<Out>,
    made: Vec<(bool, Asset)>,
    unnamed: Option<Unnamed>,
}

impl<R: FnMut(&Digest, &[u8], Kept, u64) -> Result<Ran, Broken>> Turn<'_, R> {
    fn whole(&mut self) -> Step {
        let Call { to, by, full } = *self.call;
        let reads = reads(full.names.keys().chain([&to]).filter_map(|at| self.contracts.get(at)));
        self.takes(full.begins().saturating_add(reads))?;
        if let To::New(new) = &full.to {
            need(!self.contracts.contains_key(&to))?;
            let (program, long) = (full::program(new), new.len() as u64);
            self.contracts.insert(to, Contract { program, long, coins: 0, size: long, kept: BTreeMap::new() });
            self.was.push(Was::None(to));
            self.sizes.insert(to, 0);
        }
        self.calls(by, to, &full.words, (full.coins, &full.gives))?;
        need(enough(full, &self.outs))?;
        let mut lays = full.lays;
        for (at, size) in std::mem::take(&mut self.sizes) {
            let [was, is] = [size, self.contracts.get(&at).ok_or(Stop::Broken)?.size].map(deposit);
            lays = lays.checked_sub(is.saturating_sub(was)).ok_or(Stop::No)?;
            // What it no longer needs is the contract's.
            self.coins(at, |has| has.checked_add(was.saturating_sub(is)))?;
        }
        if lays > 0 {
            self.outs.push(Out { to: full.back, coins: lays, carries: None });
        }
        Ok(())
    }

    /// Calls a contract. Its program's words are its own address, who calls (an address, or the contract that asked
    /// for it), the height, the median time of the last eleven blocks, the coins it had before, the coins it is
    /// given, how many things and those, and then the call's own.
    fn calls(&mut self, by: TAddr, to: TAddr, words: &[u8], (coins, gives): (u64, &[Asset])) -> Step {
        self.calls += 1;
        need(self.calls <= CALLS)?;
        // Named, so that whoever makes the block has its program at hand.
        if to != self.call.to && !self.call.full.names.contains_key(&to) {
            self.unnamed = Some((to, None));
            return Err(Stop::No);
        }
        let Contract { program, coins: had, size, .. } = *self.contracts.get(&to).ok_or(Stop::No)?;
        self.sizes.entry(to).or_insert(size);
        self.coins(to, |has| has.checked_add(coins))?;
        for given in gives {
            self.things(to, given, u64::checked_add)?;
        }
        let (height, time) = self.now;
        let numbers = [height, time, had, coins, gives.len() as u64].map(u64::to_le_bytes).concat();
        let listed: Vec<u8> = gives.iter().flat_map(Asset::encode).collect();
        let named = self.call.full.names.get(&to).into_iter().flatten();
        let named = named.map(|key| (key.clone(), self.contracts[&to].kept.get(key).cloned())).collect();
        let ran = (self.run)(&program, &[&to[..], &by, &numbers, &listed, words].concat(), named, self.left)?;
        self.left = self.left.checked_sub(ran.steps).ok_or(Stop::Broken)?;
        let (wrote, asks) = match ran.said {
            Said::Yes(wrote, asks) => (wrote, asks),
            Said::No => return Err(Stop::No),
            Said::Unnamed(key) => {
                self.unnamed = Some((to, Some(key)));
                return Err(Stop::No);
            }
        };
        for (key, value) in wrote {
            // What begins with 0 is the chain's to write.
            need(key.first() != Some(&0))?;
            self.keeps(to, key, value)?;
        }
        need(asks.len() <= ASKS)?;
        for ask in asks {
            self.takes(ASK + ask.len() as u64 * ASKED)?;
            self.asked(to, &ask)?;
        }
        Ok(())
    }

    /// Does what a contract asks for: a byte for the kind of request, then its words, and nothing after them.
    fn asked(&mut self, of: TAddr, ask: &[u8]) -> Step {
        let (kind, mut b) = ask.split_first().ok_or(Stop::No)?;
        let b = &mut b;
        match kind {
            // Pays coins, and a token or an object on them, to where the call's answer goes or to an address. What is made
            // for that (4) the contract never has, so its store and the call's names say nothing of it.
            0 | 4 => {
                let to = match take(b).ok_or(Stop::No)? {
                    [0] => self.call.full.back,
                    [1] => *take(b).ok_or(Stop::No)?,
                    _ => return Err(Stop::No),
                };
                let coins = number(b)?;
                let carries = if b.is_empty() { None } else { Some(asset(b)?) };
                need(coins >= carries.as_ref().map_or(LEAST, Asset::deposit))?;
                self.coins(of, |has| has.checked_sub(coins))?;
                if *kind == 0 {
                    carries.iter().try_for_each(|thing| self.things(of, thing, u64::checked_sub))?;
                } else {
                    let thing = carries.as_ref().ok_or(Stop::No)?;
                    // The block says it twice: what is made, and what comes out.
                    self.takes(thing.encode().len() as u64 * ASKED)?;
                    own(of, thing)?;
                    self.made.push((true, thing.clone()));
                }
                self.outs.push(Out { to, coins, carries });
            }
            // Makes, or destroys, a token or an object of its own.
            1 | 2 => {
                let thing = asset(b)?;
                own(of, &thing)?;
                self.things(of, &thing, if *kind == 1 { u64::checked_add } else { u64::checked_sub })?;
                self.made.push((*kind == 1, thing));
            }
            // Calls a contract: which, the coins, how many things and those, and the words.
            3 => {
                let (to, coins, [many]) = (*take(b).ok_or(Stop::No)?, number(b)?, *take(b).ok_or(Stop::No)?);
                let gives = (0..many).map(|_| asset(b)).collect::<Result<Vec<_>, _>>()?;
                // As a transaction's call: the program called is told the coins under what it is given among its coins.
                need(gives.iter().try_fold(coins, |left, thing| left.checked_sub(thing.deposit())).is_some())?;
                self.coins(of, |has| has.checked_sub(coins))?;
                gives.iter().try_for_each(|thing| self.things(of, thing, u64::checked_sub))?;
                return self.calls(of, to, b, (coins, &gives));
            }
            _ => return Err(Stop::No),
        }
        need(b.is_empty())
    }

    /// Takes so many of the steps that are left.
    fn takes(&mut self, steps: u64) -> Step {
        self.left = self.left.checked_sub(steps).ok_or(Stop::No)?;
        Ok(())
    }

    /// Changes a contract's coins.
    fn coins(&mut self, at: TAddr, to: impl Fn(u64) -> Option<u64>) -> Step {
        let contract = self.contracts.get_mut(&at).ok_or(Stop::No)?;
        let is = to(contract.coins).ok_or(Stop::No)?;
        self.was.push(Was::Coins(at, std::mem::replace(&mut contract.coins, is)));
        Ok(())
    }

    /// Changes how much a contract has of a token or an object, by what `thing` is of it.
    fn things(&mut self, at: TAddr, of: &Asset, to: impl Fn(u64, u64) -> Option<u64>) -> Step {
        let key = thing(of);
        self.named(at, &key)?;
        let contract = self.contracts.get(&at).ok_or(Stop::No)?;
        let has = contract.kept.get(&key).map_or(Some([0; 8]), |has| has.as_slice().try_into().ok());
        let is = to(u64::from_le_bytes(has.ok_or(Stop::Broken)?), of.amount()).ok_or(Stop::No)?;
        self.keeps(at, key, (is > 0).then(|| is.to_le_bytes().to_vec()))
    }

    /// Whether the call named the key. Asked before anything is read there: whoever tries a call has what it names and no
    /// more.
    fn named(&mut self, at: TAddr, key: &[u8]) -> Step {
        if self.call.full.names.get(&at).is_some_and(|keys| keys.contains(key)) {
            return Ok(());
        }
        self.unnamed = Some((at, Some(key.to_vec())));
        Err(Stop::No)
    }

    /// Puts a value under a key that the call named, or takes away what is there.
    fn keeps(&mut self, at: TAddr, key: Vec<u8>, value: Option<Vec<u8>>) -> Step {
        self.named(at, &key)?;
        let long = |value: &Option<Vec<u8>>| value.as_ref().map_or(0, Vec::len);
        let (key_long, is_long) = (key.len(), long(&value));
        let was = self.contracts.get_mut(&at).ok_or(Stop::No)?.keeps(&key, value)?;
        let bytes = key_long + long(&was) + is_long;
        self.was.push(Was::Under(at, key, was));
        self.takes(bytes as u64 * WRITE)
    }

    /// Puts everything back as it was, the last change first.
    fn undone(&mut self) -> Option<()> {
        for was in std::mem::take(&mut self.was).into_iter().rev() {
            match was {
                Was::None(at) => drop(self.contracts.remove(&at)?),
                Was::Coins(at, coins) => self.contracts.get_mut(&at)?.coins = coins,
                Was::Under(at, key, value) => drop(self.contracts.get_mut(&at)?.keeps(&key, value).ok()?),
            }
        }
        Some(())
    }
}

impl Contract {
    /// Puts a value under a key, or none, and gives what was there. [`Broken`] if its size is not that of its store.
    fn keeps(&mut self, key: &[u8], value: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, Broken> {
        let long = |value: &Option<Vec<u8>>| value.as_ref().map_or(0, |value| (key.len() + value.len()) as u64);
        let more = long(&value);
        let was = match value {
            Some(value) => self.kept.insert(key.to_vec(), value),
            None => self.kept.remove(key),
        };
        let size = self.size.checked_sub(long(&was)).and_then(|size| size.checked_add(more));
        self.size = size.ok_or(Broken)?;
        Ok(was)
    }
}

/// Whether a contract may make this: it is the issuer, and nobody can freeze it.
fn own(of: TAddr, thing: &Asset) -> Step {
    let (Asset::Token(tx::Token { issuer, .. }, _) | Asset::Object { issuer, .. }) = thing;
    need(*issuer == of && thing.marks() & FREEZABLE == 0)
}

fn number(b: &mut &[u8]) -> Result<u64, Stop> {
    take(b).map(|n| u64::from_le_bytes(*n)).ok_or(Stop::No)
}

fn asset(b: &mut &[u8]) -> Result<Asset, Stop> {
    Asset::decode(b).ok_or(Stop::No)
}

#[cfg(test)]
mod tests;
