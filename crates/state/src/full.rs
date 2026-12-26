//! The full contracts on the chain (spec: "Full contracts"), and what a block's calls make of them.
//!
//! A block's calls are done after everything else in it has been checked, each on what the one before left. What they
//! name of the stores is taken out for that, so whoever does them needs no more of the state.

use crate::{Reject, State, check, laid};
use calls::wire::Wire;
use calls::{Call, Contract, Contracts, Done, Machine};
use hash::Digest;
use keys::TAddr;
use machine::Broken;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use tx::{Asset, To, Token, Tx, full};

/// Every full contract there is, and each program once.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Fulls {
    contracts: HashMap<TAddr, Contract>,
    programs: HashMap<Digest, Vec<u8>>,
}

/// A contract a block changed: its address, the coins and the size it had, or none for a new one, and what lay under
/// each key the block wrote.
type Before = (TAddr, (Option<(u64, u64)>, Vec<(Vec<u8>, Option<Vec<u8>>)>));

/// What takes a block's calls back: the contracts as they were, and the programs that were not there.
pub(crate) type Back = (Vec<Before>, Vec<Digest>);

/// The steps that the calls of some of a block's transactions may take ([`Work::fits`]).
#[derive(Default)]
pub struct Work(u64);

/// What a block's calls are done with: taken out of the state, so that they can be done with the chain let go.
pub struct Asked {
    /// The block's height and the time its contracts are told, the median of the last blocks' (`State::time`).
    now: (u64, u64),
    /// Of each transaction with a call, the contract and whose the first coin is that it spends.
    of: Vec<(TAddr, TAddr)>,
    contracts: Contracts,
    programs: Vec<Vec<u8>>,
}

/// What a block's calls came to.
#[derive(Default)]
pub struct Came {
    /// How each ended, in the order of their transactions.
    pub(crate) done: Vec<Done>,
    /// What the block says of it (`Block::results`).
    pub results: Vec<u8>,
    before: Contracts,
    after: Contracts,
}

impl Work {
    /// Whether a block can hold `tx` beside those counted in, and counts it in if so.
    pub fn fits(&mut self, tx: &Tx) -> bool {
        let steps = self.0 + tx.full.as_ref().map_or(0, |full| full.most);
        let fits = steps <= full::BLOCK;
        if fits {
            self.0 = steps;
        }
        fits
    }
}

impl Asked {
    /// Does the calls of `txs`, the transactions this was asked for.
    ///
    /// # Errors
    /// [`Broken`] if this computer cannot, which says nothing of the transactions.
    pub fn came(self, txs: &[Tx], machine: &Machine) -> Result<Came, Broken> {
        if self.of.is_empty() {
            return Ok(Came::default());
        }
        let fulls = txs.iter().filter_map(|tx| tx.full.as_ref());
        let calls: Vec<_> = self.of.iter().zip(fulls).map(|(&(to, by), full)| Call { to, by, full }).collect();
        let mut after = self.contracts.clone();
        let (done, results) = machine.does(self.now, &mut after, &self.programs, &calls)?;
        Ok(Came { done, results, before: self.contracts, after })
    }
}

impl State {
    /// Counts in `supply` the tokens that the calls that ended so made and destroyed.
    pub(super) fn issued(&self, done: &[Done], supply: &mut BTreeMap<Token, u128>) {
        for (makes, thing) in done.iter().flat_map(|done| &done.made) {
            if let Asset::Token(token, amount) = thing {
                let there = supply.entry(*token).or_insert_with(|| self.supply(token));
                let change = if *makes { u128::saturating_add } else { u128::saturating_sub };
                *there = change(*there, u128::from(*amount));
            }
        }
    }

    /// Puts what `txs` pay in the open among the unspent, what comes out of a call after its transaction's own, and says
    /// where each lies.
    pub(super) fn paid(&mut self, txs: &[Tx], done: Vec<Done>) -> Vec<(Digest, u32)> {
        let (mut done, mut made) = (done.into_iter(), vec![]);
        for tx in txs {
            let (id, outs) = (tx.id(), if tx.full.is_some() { done.next() } else { None });
            let own = tx.t_outputs.iter().map(|out| ((out.value, out.t_addr), None));
            let outs = outs.into_iter().flat_map(|done| done.outs).map(|out| ((out.coins, out.to), out.carries));
            for (at, (coin, carries)) in (0u32..).map(|i| (id, i)).zip(own.chain(outs)) {
                made.push(at);
                self.unspent.insert(at, coin);
                self.carried.extend(carries.map(|thing| (at, thing)));
            }
            self.carried.extend(laid(tx, id));
        }
        made
    }

    /// The full contract at `at`, if there is one.
    #[must_use]
    pub fn contract(&self, at: &TAddr) -> Option<&Contract> {
        self.full.contracts.get(at)
    }

    /// The full contract at `at`, if there is one, with what a call in the next block finds under these keys: of its
    /// store, and of the chain's blocks ([`calls::chance`]) those that code is shown.
    #[must_use]
    pub fn finds(&self, at: &TAddr, keys: &BTreeSet<Vec<u8>>) -> Option<Contract> {
        let whole = self.contract(at)?;
        let under = |key: &Vec<u8>| match calls::chance(key) {
            Some(height) => self.shown(height).map(|chance| chance.to_vec()),
            None => whole.kept.get(key).cloned(),
        };
        let kept = keys.iter().filter_map(|key| Some((key.clone(), under(key)?))).collect();
        Some(Contract { kept, ..*whole })
    }

    /// The program with this hash, if a full contract there is has it.
    #[must_use]
    pub fn program(&self, id: &Digest) -> Option<&[u8]> {
        self.full.programs.get(id).map(Vec::as_slice)
    }

    /// What the calls of the next block's transactions are done with, or none if they may take more steps than a block
    /// has, or one spends no coin there is.
    #[must_use]
    pub fn asks(&self, txs: &[Tx]) -> Option<Asked> {
        let (mut work, mut of, mut contracts) = (Work::default(), vec![], Contracts::new());
        for tx in txs {
            let Some(full) = &tx.full else { continue };
            let to = tx.contract()?;
            work.fits(tx).then_some(())?;
            let (_, by) = tx.t_inputs.first().and_then(|input| self.unspent(&input.tx, input.index))?;
            of.push((to, by));
            for (at, keys) in full.names.iter().chain([(&to, &BTreeSet::new())]) {
                let Some(found) = self.finds(at, keys) else { continue };
                contracts.entry(*at).or_insert(Contract { kept: BTreeMap::new(), ..found }).kept.extend(found.kept);
            }
        }
        let programs: BTreeSet<_> = contracts.values().map(|contract| contract.program).collect();
        let programs = programs.iter().filter_map(|program| self.full.programs.get(program).cloned()).collect();
        Some(Asked { now: (self.height, self.time()), of, contracts, programs })
    }
}

impl Fulls {
    /// The rules for `tx` in the block at `height` that need no program run.
    pub fn admit(&self, tx: &Tx, height: u64) -> Result<(), Reject> {
        // What a contract has it was given by a call: coins that lie at its address are nobody's.
        check(!tx.t_outputs.iter().any(|out| self.contracts.contains_key(&out.t_addr)), Reject::Contract)?;
        let Some(full) = &tx.full else { return Ok(()) };
        let there = if let To::At(at) = &full.to { self.contracts.contains_key(at) } else { true };
        let begun = (tx::FULL_FROM..).contains(&height);
        check(begun && there && !self.contracts.contains_key(&full.back), Reject::Contract)?;
        check(height <= full.until, Reject::Late)?;
        let named = full.names.keys().copied().chain(tx.contract());
        let reads = calls::reads(named.filter_map(|at| self.contracts.get(&at)));
        check(full.begins().saturating_add(reads) <= full.most, Reject::Steps)
    }

    pub fn is_empty(&self) -> bool {
        self.contracts.is_empty()
    }

    pub fn contracts(&self) -> impl Iterator<Item = (&TAddr, &Contract)> {
        self.contracts.iter()
    }

    /// The coins contracts have, with those that lie under their size.
    pub fn coins(&self) -> u64 {
        self.contracts.values().map(|has| has.coins + calls::deposit(has.size)).sum() // below the supply
    }

    /// Puts in place what the calls of `txs` came to, and gives what takes it back.
    pub fn put(&mut self, txs: &[Tx], came: Came) -> Back {
        let (mut contracts, mut programs) = (vec![], vec![]);
        for (at, mut now) in came.after {
            let was = came.before.get(&at);
            let had = |key: &Vec<u8>| was.and_then(|was| was.kept.get(key));
            let keys: BTreeSet<_> =
                was.iter().flat_map(|was| was.kept.keys()).chain(now.kept.keys()).cloned().collect();
            let wrote = keys.into_iter().filter(|key| had(key) != now.kept.get(key));
            let under: Vec<_> = wrote.map(|key| (had(&key).cloned(), key)).map(|(value, key)| (key, value)).collect();
            let sums = was.map(|was| (was.coins, was.size));
            if under.is_empty() && sums == Some((now.coins, now.size)) {
                continue;
            }
            let whole = self.contracts.entry(at).or_insert_with(|| Contract { kept: BTreeMap::new(), ..now });
            (whole.coins, whole.size) = (now.coins, now.size);
            for (key, _) in &under {
                puts(whole, key.clone(), now.kept.remove(key));
            }
            contracts.push((at, (sums, under)));
        }
        for tx in txs {
            let (Some(To::New(new)), Some(at)) = (tx.full.as_ref().map(|full| &full.to), tx.contract()) else {
                continue;
            };
            // A first call that was a no leaves nothing on the chain.
            let program = full::program(new);
            if self.contracts.contains_key(&at) && !self.programs.contains_key(&program) {
                self.programs.insert(program, new.clone());
                programs.push(program);
            }
        }
        (contracts, programs)
    }

    /// Takes a block's calls back.
    pub fn undo(&mut self, (contracts, programs): Back) {
        for (at, (sums, under)) in contracts {
            let (Some(sums), Some(whole)) = (sums, self.contracts.get_mut(&at)) else {
                self.contracts.remove(&at);
                continue;
            };
            (whole.coins, whole.size) = sums;
            for (key, value) in under {
                puts(whole, key, value);
            }
        }
        for program in programs {
            self.programs.remove(&program);
        }
    }
}

fn puts(contract: &mut Contract, key: Vec<u8>, value: Option<Vec<u8>>) {
    match value {
        Some(value) => drop(contract.kept.insert(key, value)),
        None => drop(contract.kept.remove(&key)),
    }
}

impl Wire for Fulls {
    fn put(&self, b: &mut Vec<u8>) {
        (self.contracts.len() as u64).put(b);
        for (at, contract) in &self.contracts {
            at.put(b);
            contract.put(b);
        }
        (self.programs.len() as u64).put(b);
        self.programs.values().for_each(|program| program.put(b));
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let contracts = (0..u64::get(b)?).map(|_| Wire::get(b)).collect::<Option<_>>()?;
        let programs: Vec<Vec<u8>> = Wire::get(b)?;
        let programs = programs.into_iter().map(|bytes| (full::program(&bytes), bytes)).collect();
        Some(Self { contracts, programs })
    }
}
