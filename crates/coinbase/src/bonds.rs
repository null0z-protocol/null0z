//! The relays' bonds as the chain holds them (spec: "How a relay is paid"): no coin anyone can spend, but an entry
//! from its posting to its return. A node, a wallet and the explorer keep them by these same rules.
//!
//! An entry's end falls on a period's end. There it is renewed for `money::TERM`, or returned in two notes whose
//! seals its posting carried: what it holds less the pay a wrong may still take, then the rest `money::HOLD` later.
//! Only its pay joins it meanwhile. A block's order: its postings and changes, its wrongs, the period's pay, the ends.

use crate::checks::{Checks, Name};
use hash::Digest;
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet};
use tx::{Bond, Entry, Tx, take};

/// What a return needs to be minted at any value: its `rho` and both commitments' `inner`.
type Sealed = [Digest; 3];

/// A bond the chain holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Held {
    /// The relay's name.
    pub name: Name,
    /// The address whose key signs the owner's changes.
    pub owner: TAddr,
    /// The height of its next end: its renewal or first return, or once `returning` its second.
    pub end: u64,
    /// What it held when it was posted or last renewed.
    pub posted: u64,
    /// What it holds: the bond and its pay.
    pub value: u64,
    /// The height its name has been registered since.
    pub since: u64,
    /// Whether its owner asked for no renewal.
    pub leaving: bool,
    /// Whether its owner took its name off the registry.
    pub revoked: bool,
    /// Whether its first return is minted: it is no relay's bond now, and its name is free.
    pub returning: bool,
    /// Its pay a wrong may still take: the height it came at, the name that earned it and the amount.
    pub pays: Vec<(u64, Name, u64)>,
    returns: [Sealed; 2],
}

impl Held {
    /// What counts for its relay: what was posted, so its pay of a term counts from the next, or less once a wrong
    /// took pay it was renewed with.
    #[must_use]
    pub fn counts(&self) -> u64 {
        self.posted.min(self.value)
    }

    /// Whether its relay is registered by it.
    #[must_use]
    pub fn live(&self) -> bool {
        !self.revoked && !self.returning
    }

    /// Its pay that a wrong of the relay `name` proved in block `height` takes.
    fn owed(&self, name: &Name, height: u64) -> u64 {
        let pays = self.pays.iter().filter(|(at, of, _)| of == name && at.saturating_add(money::HOLD) > height);
        pays.map(|(.., amount)| amount).sum()
    }
}

/// Every bond the chain holds.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Bonds {
    held: BTreeMap<Entry, Held>,
    /// The entries by their next end.
    ends: BTreeSet<(u64, Entry)>,
}

/// What a block did to the bonds.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct Step {
    /// Each entry it changed as it was before, or none for one it posted: what [`Bonds::undo`] takes.
    pub before: Vec<(Entry, Option<Held>)>,
    /// The returns it minted.
    pub minted: Vec<Return>,
}

/// A return the chain minted: a note its posting sealed, at what the entry held. Its value and its commitment enter
/// its pool in the block after the one that minted it, so nothing that block's miner has yet to know is in its
/// header, and this is kept between the two.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Return {
    /// The entry it returns.
    pub entry: Entry,
    /// Which of its two returns.
    pub index: u8,
    /// The pool it enters, the newest at the block after the one that minted it.
    pub pool: u32,
    /// The value, which the sealed note gives as the value posted.
    pub value: u64,
    /// Its first commitment, for the tree.
    pub cm: Digest,
    /// Its second.
    pub cm2: Digest,
}

impl Return {
    /// The return as bytes, for a saved state or undo.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let numbers = [&[self.index][..], &self.pool.to_le_bytes(), &self.value.to_le_bytes()].concat();
        [&self.entry[..], &numbers, &self.cm, &self.cm2].concat()
    }

    /// The return [`Return::encode`] wrote, from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Return> {
        let (entry, [index], pool) = (*take(b)?, *take::<1>(b)?, u32::from_le_bytes(*take(b)?));
        Some(Return { entry, index, pool, value: u64::from_le_bytes(*take(b)?), cm: *take(b)?, cm2: *take(b)? })
    }
}

impl Bonds {
    /// The entry `at`.
    #[must_use]
    pub fn get(&self, at: &Entry) -> Option<&Held> {
        self.held.get(at)
    }

    /// Every entry, in order of where it was posted.
    pub fn iter(&self) -> impl Iterator<Item = (&Entry, &Held)> {
        self.held.iter()
    }

    /// The relays registered now, each with its entry, in order of name.
    #[must_use]
    pub fn registered(&self) -> Vec<(Entry, &Held)> {
        let live = self.held.iter().filter(|(_, bond)| bond.live());
        let names: BTreeMap<Name, (Entry, &Held)> = live.map(|(at, bond)| (bond.name, (*at, bond))).collect();
        names.into_values().collect()
    }

    /// Each relay registered now and what it counts, for [`Checks::hold`].
    #[must_use]
    pub fn counts(&self) -> Vec<(Name, u64)> {
        self.registered().into_iter().map(|(_, held)| (held.name, held.counts())).collect()
    }

    /// The coins the entries hold together.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.held.values().map(|bond| bond.value).sum() // each part of the supply
    }

    /// Whether `change`, a posting or a change of an entry, may go in the next block, `bond` being the bond in force and
    /// `spends` whether its transaction spends a coin at an address. A posting needs the bond in force and a name no
    /// live entry has, and its owner's signature, which the caller checks (`Bond::signed`); a change needs an entry not yet returned and a coin spent at its owner's address. Both that name
    /// a relay need its word that this owner may (`tx::Claim`), fresh after a last block of time `time`.
    pub fn admits(&self, change: &Bond, (bond, time): (u64, u64), spends: impl Fn(&TAddr) -> bool) -> bool {
        let free = |claim: &tx::Claim| {
            let name = claim.name();
            claim.fresh(time) && !self.held.values().any(|held| held.live() && held.name == name)
        };
        let owned = |at: &Entry| self.held.get(at).is_some_and(|held| !held.returning && spends(&held.owner));
        match change {
            Bond::Post { claim, .. } => {
                change.posts() >= bond && free(claim) && change.owner().is_some_and(|owner| claim.holds(&owner))
            }
            Bond::Leave(at) | Bond::Revoke(at) => owned(at),
            Bond::Rename(at, claim) => {
                let held = |held: &Held| claim.holds(&held.owner);
                owned(at) && free(claim) && self.held.get(at).is_some_and(held)
            }
        }
    }

    /// Whether no two of a block's `txs` post or rename to one name: [`Bonds::admits`] judges each against the chain
    /// before the block, and cannot see the other.
    #[must_use]
    pub fn apart(txs: &[Tx]) -> bool {
        let mut names = BTreeSet::new();
        txs.iter().filter_map(|tx| tx.bond.as_ref()?.name()).all(|name| names.insert(name))
    }

    /// The pay a wrong of the relay `name` proved in block `height` takes back, whichever entries hold it.
    #[must_use]
    pub fn owed(&self, name: &Name, height: u64) -> u64 {
        self.held.values().map(|bond| bond.owed(name, height)).sum()
    }

    /// Takes block `height` with its `txs`, each admitted: the wrongs proved of the relays `wronged`, the period's
    /// `pay` of each entry under the name that earned it ([`crate::relay_pay`]), and `bond`, the bond in force as the
    /// block comes, with `checks` after the block's reports, which judge the entries that end here.
    pub fn next(
        &mut self,
        height: u64,
        txs: &[Tx],
        wronged: &[Name],
        pay: &[(Entry, Name, u64)],
        (bond, checks): (u64, &Checks),
    ) -> Step {
        let mut step = Step::default();
        for tx in txs {
            self.posted(height, tx, &mut step);
        }
        for name in wronged {
            let of: Vec<Entry> =
                self.held.iter().filter(|(_, held)| held.owed(name, height) > 0).map(|(at, _)| *at).collect();
            for at in of {
                self.change(at, &mut step, |held| {
                    held.value = held.value.saturating_sub(held.owed(name, height));
                    held.pays.retain(|(_, by, _)| by != name);
                });
            }
        }
        for (at, name, amount) in pay {
            self.change(*at, &mut step, |held| {
                held.pays.retain(|(came, ..)| came.saturating_add(money::HOLD) > height);
                held.pays.push((height, *name, *amount));
                held.value = held.value.saturating_add(*amount);
            });
        }
        let ending: Vec<Entry> = self.ends.range((height, [0; 64])..(height + 1, [0; 64])).map(|(_, at)| *at).collect();
        for at in ending {
            self.ended(at, height, bond, checks, &mut step);
        }
        step
    }

    /// Takes a block off again, given what it changed. Only the latest [`Step`]'s fits.
    pub fn undo(&mut self, before: Vec<(Entry, Option<Held>)>) {
        for (at, held) in before {
            self.put(at, held);
        }
    }

    /// Takes `tx`'s posting or change in block `height`.
    fn posted(&mut self, height: u64, tx: &Tx, step: &mut Step) {
        match &tx.bond {
            None => {}
            Some(post @ Bond::Post { claim, returns, .. }) => {
                let (posted, rhos) = (returns[0].value, (Bond::rho(tx, 0), Bond::rho(tx, 1)));
                let (Some(owner), (Some(first), Some(second))) = (post.owner(), rhos) else { return };
                let held = Held {
                    name: claim.name(),
                    owner,
                    end: height.saturating_add(money::TERM).div_ceil(money::WEEK).saturating_mul(money::WEEK),
                    posted,
                    value: posted,
                    since: height,
                    leaving: false,
                    revoked: false,
                    returning: false,
                    pays: vec![],
                    returns: [
                        [first, returns[0].inner, returns[0].inner2],
                        [second, returns[1].inner, returns[1].inner2],
                    ],
                };
                let at = tx.id();
                step.before.push((at, self.put(at, Some(held))));
            }
            Some(Bond::Leave(at)) => self.change(*at, step, |held| held.leaving = true),
            Some(Bond::Revoke(at)) => self.change(*at, step, |held| held.revoked = true),
            Some(Bond::Rename(at, claim)) => self.change(*at, step, |held| {
                (held.name, held.revoked, held.since) = (claim.name(), false, height);
            }),
        }
    }

    /// The end of the entry `at`, which falls at `height`: renewed, or its next return minted. A relay judged in its
    /// last period with no check passed is not renewed; one no report judged is.
    fn ended(&mut self, at: Entry, height: u64, bond: u64, checks: &Checks, step: &mut Step) {
        let mut minted = None;
        self.change(at, step, |held| {
            let count = checks.tally(&held.name);
            let dead = count.judged > 0 && count.passed == 0;
            if !held.returning && !held.leaving && !held.revoked && !dead && held.value >= bond {
                (held.posted, held.end) = (held.value, held.end.saturating_add(money::TERM));
                return;
            }
            let index = usize::from(held.returning);
            held.pays.retain(|(came, ..)| came.saturating_add(money::HOLD) > height);
            let kept = held.pays.iter().map(|(.., amount)| amount).sum::<u64>();
            let value = if held.returning { held.value } else { held.value.saturating_sub(kept) };
            let [rho, inner, inner2] = held.returns[index];
            let (cm, cm2) = (note::commitment(value, &rho, &inner), note::commitment2(value, &rho, &inner2));
            let pool = money::pool_at(height + 1);
            minted = Some(Return { entry: at, index: u8::from(held.returning), pool, value, cm, cm2 });
            (held.value, held.end) = (held.value - value, height.saturating_add(money::HOLD));
            held.returning = true;
        });
        if minted.as_ref().is_some_and(|ret| ret.index == 1) {
            self.put(at, None);
        }
        step.minted.extend(minted.filter(|ret| ret.value > 0));
    }

    /// Changes the entry `at`, keeping in `step` what it was before the block.
    fn change(&mut self, at: Entry, step: &mut Step, change: impl FnOnce(&mut Held)) {
        let Some(mut held) = self.held.get(&at).cloned() else { return };
        change(&mut held);
        let before = self.put(at, Some(held));
        if !step.before.iter().any(|(changed, _)| *changed == at) {
            step.before.push((at, before));
        }
    }

    /// Sets the entry `at`, or takes it out, with its places in both indexes. Returns what was there.
    fn put(&mut self, at: Entry, held: Option<Held>) -> Option<Held> {
        let before = self.held.remove(&at);
        if let Some(before) = &before {
            self.ends.remove(&(before.end, at));
        }
        if let Some(held) = held {
            self.ends.insert((held.end, at));
            self.held.insert(at, held);
        }
        before
    }

    /// The bonds as bytes, for a node or wallet to save.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = (self.held.len() as u64).to_le_bytes().to_vec();
        self.held.iter().for_each(|(at, held)| b.extend(written(at, held)));
        b
    }

    /// The bonds [`Bonds::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Bonds> {
        let mut bonds = Bonds::default();
        for _ in 0..u64::from_le_bytes(*take(b)?) {
            let (at, held) = read(b)?;
            bonds.put(at, Some(held));
        }
        Some(bonds)
    }
}

/// An entry as bytes, for a saved state or undo.
#[must_use]
pub fn written(at: &Entry, held: &Held) -> Vec<u8> {
    let flags = u8::from(held.leaving) | u8::from(held.revoked) << 1 | u8::from(held.returning) << 2;
    let mut b = [&at[..], &held.name, &held.owner, &[flags]].concat();
    for n in [held.end, held.posted, held.value, held.since, held.pays.len() as u64] {
        b.extend(n.to_le_bytes());
    }
    for (at, name, amount) in &held.pays {
        b.extend([&at.to_le_bytes()[..], name, &amount.to_le_bytes()].concat());
    }
    held.returns.iter().flatten().for_each(|part| b.extend(part));
    b
}

/// The entry [`written`] wrote, from the front of `b`.
#[must_use]
pub fn read(b: &mut &[u8]) -> Option<(Entry, Held)> {
    let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
    let (at, name, owner, [flags]) = (*take(b)?, *take(b)?, *take(b)?, *take::<1>(b)?);
    let (end, posted, value, since) = (number(b)?, number(b)?, number(b)?, number(b)?);
    let pays = (0..number(b)?).map(|_| Some((number(b)?, *take(b)?, number(b)?))).collect::<Option<_>>()?;
    let mut sealed = || Some([*take(b)?, *take(b)?, *take(b)?]);
    let returns = [sealed()?, sealed()?];
    let [leaving, revoked, returning] = [1, 2, 4].map(|flag| flags & flag != 0);
    Some((at, Held { name, owner, end, posted, value, since, leaving, revoked, returning, pays, returns }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use money::{HOLD, TERM, WEEK};
    use note::Note;
    use std::sync::LazyLock;
    use tx::{Claim, Minted};

    static OWNER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[1; 32], 0));
    const BOND: u64 = 1_000;
    static OWNER_KEYS: LazyLock<keys::Spend> = LazyLock::new(|| keys::transparent(&[5; 32], 0));
    static OWN: LazyLock<TAddr> = LazyLock::new(|| keys::t_address(&OWNER_KEYS));

    fn bare(nf: u8) -> Tx {
        Tx {
            version: 1,
            anchor: [0; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![[nf; 64]],
            outputs: vec![],
            moves: vec![],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
        }
    }

    /// The word of the relay of seed `name` that `OWN` may hold its bond.
    fn claim(name: u8) -> Claim {
        Claim::new(&keys::Identity::new([name; 32]), &OWN, 100, [1; 32])
    }

    fn name(seed: u8) -> Name {
        claim(seed).name()
    }

    /// A transaction that posts `value` for the relay of seed `name`, its first nullifier of `nf`.
    fn post(nf: u8, name: u8, value: u64) -> Tx {
        let mut tx = bare(nf);
        let returns = [0, 1].map(|index| {
            let note = Note { value, rho: Bond::rho(&tx, index).unwrap(), memo: [0; note::MEMO], lock: None };
            let (output, inner, inner2) = note::seal(&note, &OWNER, [index; 32]);
            Minted { value, inner, inner2, output }
        });
        tx.bond = Some(Bond::post(claim(name), &OWNER_KEYS, returns));
        tx
    }

    fn change(nf: u8, bond: Bond) -> Tx {
        Tx { bond: Some(bond), ..bare(nf) }
    }

    fn admits(bonds: &Bonds, tx: &Tx, bond: u64, spends: impl Fn(&TAddr) -> bool) -> bool {
        bonds.admits(tx.bond.as_ref().unwrap(), (bond, 0), spends)
    }

    /// Takes a block and checks that its undo gives back what was, and that what was saved opens the same.
    fn step(bonds: &mut Bonds, height: u64, txs: &[Tx], wronged: &[Name], pay: &[(Entry, Name, u64)]) -> Step {
        judged(bonds, height, txs, wronged, pay, &Checks::default())
    }

    fn judged(
        bonds: &mut Bonds,
        height: u64,
        txs: &[Tx],
        wronged: &[Name],
        pay: &[(Entry, Name, u64)],
        checks: &Checks,
    ) -> Step {
        let before = bonds.clone();
        let step = bonds.next(height, txs, wronged, pay, (BOND, checks));
        let (mut undone, after) = (bonds.clone(), bonds.encode());
        undone.undo(step.before.clone());
        assert!(undone == before, "block {height} undone");
        assert_eq!(Bonds::decode(&mut &after[..]).as_ref(), Some(&*bonds), "block {height} saved");
        step
    }

    /// Whether both commitments of `ret` are of its value, under what `posting` sealed.
    fn opens(ret: &Return, posting: &Tx) -> bool {
        let Some(Bond::Post { returns, .. }) = &posting.bond else { return false };
        let (rho, sealed) = (Bond::rho(posting, ret.index).unwrap(), &returns[usize::from(ret.index)]);
        ret.cm == note::commitment(ret.value, &rho, &sealed.inner)
            && ret.cm2 == note::commitment2(ret.value, &rho, &sealed.inner2)
    }

    #[test]
    fn a_bond_renews_then_leaves_in_two_returns_that_hold_its_bond_and_all_its_pay() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        step(&mut bonds, 3, std::slice::from_ref(&posting), &[], &[]);
        assert_eq!(bonds.total(), BOND);
        let end = bonds.get(&at).unwrap().end;
        assert!(end.is_multiple_of(WEEK) && (3 + TERM..3 + TERM + WEEK).contains(&end));
        let name = name(7);
        // Pay joins it, and counts for nothing until it renews.
        step(&mut bonds, WEEK, &[], &[], &[(at, name, 10)]);
        assert_eq!((bonds.total(), bonds.counts()), (BOND + 10, vec![(name, BOND)]));
        assert!(step(&mut bonds, end, &[], &[], &[(at, name, 20)]).minted.is_empty(), "renewed, not judged");
        assert_eq!(bonds.counts(), [(name, BOND + 30)], "what it holds, the period's pay with it");
        let last = end + TERM;
        step(&mut bonds, end + 1, &[change(3, Bond::Leave(at))], &[], &[]);
        // The first return: less the pay of the last 13 periods.
        step(&mut bonds, last - WEEK, &[], &[], &[(at, name, 30)]);
        let first = step(&mut bonds, last, &[], &[], &[(at, name, 40)]);
        assert_eq!((first.minted.len(), first.minted[0].value, first.minted[0].index), (1, BOND + 30, 0));
        assert_eq!(first.minted[0].pool, money::pool_at(last + 1), "it enters the next block");
        assert!(opens(&first.minted[0], &posting), "its posting's seal opens it at its new value");
        assert!(bonds.registered().is_empty() && bonds.total() == 70);
        assert!(admits(&bonds, &post(9, 7, BOND), BOND, |_| false), "its name is free");
        assert!(!admits(&bonds, &change(9, Bond::Revoke(at)), BOND, |_| true), "and it takes no change");
        let second = step(&mut bonds, last + HOLD, &[], &[], &[]);
        assert_eq!((second.minted.len(), second.minted[0].value, second.minted[0].index), (1, 70, 1));
        assert!(opens(&second.minted[0], &posting));
        assert_eq!(bonds, Bonds::default(), "nothing is left");
    }

    #[test]
    fn a_wrong_takes_the_pay_of_the_last_13_periods_by_the_name_that_earned_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let (at, old, new) = (posting.id(), name(7), name(8));
        step(&mut bonds, 1, &[posting], &[], &[]);
        step(&mut bonds, WEEK, &[], &[], &[(at, old, 10)]);
        step(&mut bonds, 2 * WEEK, &[], &[], &[(at, old, 20)]);
        step(&mut bonds, 2 * WEEK + 1, &[change(2, Bond::Rename(at, claim(8)))], &[], &[]);
        assert_eq!(bonds.get(&at).unwrap().since, 2 * WEEK + 1, "a rename starts it again");
        step(&mut bonds, 3 * WEEK, &[], &[], &[(at, new, 40)]);
        assert_eq!((bonds.owed(&old, WEEK + HOLD - 1), bonds.owed(&old, WEEK + HOLD)), (30, 20), "a quarter each");
        // Between the returns.
        let end = bonds.get(&at).unwrap().end;
        step(&mut bonds, end - 2 * WEEK, &[change(3, Bond::Revoke(at))], &[], &[(at, old, 50), (at, new, 60)]);
        assert_eq!(bonds.registered().len(), 0);
        let first = step(&mut bonds, end, &[], &[], &[]);
        assert_eq!((first.minted[0].value, bonds.total()), (BOND + 70, 110));
        step(&mut bonds, end + 2, &[], &[old], &[]);
        assert_eq!((bonds.total(), bonds.owed(&old, end + 2), bonds.owed(&new, end + 2)), (60, 0, 60));
        step(&mut bonds, end + 3, &[], &[new], &[]);
        let second = step(&mut bonds, end + HOLD, &[], &[], &[]);
        assert!(second.minted.is_empty() && bonds == Bonds::default(), "nothing is left to return");
    }

    #[test]
    fn a_posting_needs_the_bond_and_a_free_name_and_a_change_its_owners_coin() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        assert!(admits(&bonds, &posting, BOND, |_| false) && !admits(&bonds, &posting, BOND + 1, |_| false));
        let late = |time| bonds.admits(posting.bond.as_ref().unwrap(), (BOND, time), |_| false);
        assert!(late(100) && !late(101), "a relay's word ends at its time");
        let thief = keys::transparent(&[6; 32], 0);
        let mut stolen = post(1, 7, BOND);
        if let Some(Bond::Post { key, other, .. }) = &mut stolen.bond {
            (**key, *other) = (*thief.ml_dsa.verification_key.as_ref(), keys::t_other(&thief));
        }
        assert!(!admits(&bonds, &stolen, BOND, |_| true), "the relay named another owner");
        step(&mut bonds, 1, &[posting], &[], &[]);
        let (owner, other) = (|t_addr: &TAddr| *t_addr == *OWN, |t_addr: &TAddr| *t_addr == [6; keys::T_ADDR]);
        assert!(!admits(&bonds, &post(2, 7, BOND), BOND, owner), "a live entry has the name");
        for bond in [Bond::Leave(at), Bond::Revoke(at), Bond::Rename(at, claim(8))] {
            let tx = change(3, bond);
            assert!(admits(&bonds, &tx, BOND, owner) && !admits(&bonds, &tx, BOND, other));
        }
        assert!(!admits(&bonds, &change(3, Bond::Leave([9; 64])), BOND, owner), "no such entry");
        assert!(!admits(&bonds, &change(3, Bond::Rename(at, claim(7))), BOND, owner), "its own name is not free");
        let word = Claim::new(&keys::Identity::new([8; 32]), &[6; keys::T_ADDR], 100, [1; 32]);
        assert!(!admits(&bonds, &change(3, Bond::Rename(at, word)), BOND, owner), "the new relay named another owner");
        assert!(!Bonds::apart(&[post(4, 8, BOND), change(5, Bond::Rename(at, claim(8)))]), "two to one name");
        // Revoked, its name is free, and a rename registers it again.
        step(&mut bonds, 2, &[change(6, Bond::Revoke(at))], &[], &[]);
        assert!(bonds.registered().is_empty() && admits(&bonds, &post(2, 7, BOND), BOND, owner));
        step(&mut bonds, 3, &[change(7, Bond::Rename(at, claim(7)))], &[], &[]);
        assert_eq!((bonds.registered().len(), bonds.get(&at).unwrap().since), (1, 3));
    }

    #[test]
    fn a_name_is_registered_since_its_posting_or_rename_and_a_renewal_keeps_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        let since = |bonds: &Bonds| bonds.registered().iter().map(|(_, held)| held.since).collect::<Vec<_>>();
        step(&mut bonds, 2, &[posting], &[], &[]);
        let end = bonds.get(&at).unwrap().end;
        step(&mut bonds, end, &[], &[], &[]);
        assert_eq!((since(&bonds), bonds.get(&at).unwrap().end), (vec![2], end + TERM), "kept through a renewal");
        step(&mut bonds, end + 1, &[change(2, Bond::Rename(at, claim(8)))], &[], &[]);
        assert_eq!(since(&bonds), [end + 1]);
        // Off and on again under its own name, in one block too.
        let changes = [change(3, Bond::Revoke(at)), change(4, Bond::Rename(at, claim(8)))];
        step(&mut bonds, end + 2, &changes, &[], &[]);
        assert_eq!(since(&bonds), [end + 2]);
        step(&mut bonds, end + 3, &[change(5, Bond::Leave(at))], &[], &[]);
        step(&mut bonds, end + TERM, &[], &[], &[]);
        assert_eq!(since(&bonds), [0; 0]);
        step(&mut bonds, end + TERM + 1, &[post(6, 8, BOND)], &[], &[]);
        assert_eq!(since(&bonds), [end + TERM + 1], "posted again, it starts again");
    }

    #[test]
    fn a_relay_renamed_in_a_periods_last_block_is_paid_once_under_the_name_that_earned_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, money::BOND));
        // Each of the two checks the other, and one that reported nothing would earn nothing.
        let both = [keys::Identity::new([1; 32]), keys::Identity::new([2; 32])];
        let names = [name(1), name(2)];
        let (at, old, new, last) = (posting.id(), names[0], name(8), 2 * WEEK);
        step(&mut bonds, WEEK, &[posting, change(9, Bond::Rename(at, claim(1)))], &[], &[]);
        let mut checks = Checks::default();
        for height in WEEK + 1..=last {
            checks.turn(height, &[0; 64], &names);
            checks.hold(height, &bonds.counts());
            let stretch = (height / money::STRETCH).saturating_sub(1);
            for (by, checked) in [(&both[0], names[1]), (&both[1], old)] {
                let (key, signature) = (Box::new(*by.key()), Box::new([0; keys::T_SIGNATURE]));
                let report = crate::checks::Report { key, stretch, checked: vec![(checked, true)], signature };
                checks.count(height, &report);
            }
        }
        // The block's pay is of the relays registered as it comes.
        let counted = crate::counted(&bonds, &checks);
        let (pay, _) = crate::relay_pay(last, 1_000 * money::COIN, money::BOND, &counted, &checks);
        assert!(
            matches!(pay[..], [(paid, name, value)] if paid == at && name == old && value > 0),
            "{pay:?} {counted:?}"
        );
        step(&mut bonds, last, &[change(2, Bond::Rename(at, claim(8)))], &[], &pay);
        assert_eq!((bonds.counts(), bonds.total()), (vec![(new, money::BOND)], money::BOND + pay[0].2));
        assert_eq!((bonds.owed(&old, last + 1), bonds.owed(&new, last + 1)), (pay[0].2, 0));
        step(&mut bonds, last + 1, &[], &[old], &[]);
        assert_eq!(bonds.total(), money::BOND, "a wrong of the old name takes it");
    }

    #[test]
    fn a_relay_judged_with_no_check_passed_is_returned_and_one_not_judged_is_renewed() {
        for (passed, reported, returned) in [(false, true, true), (true, true, false), (false, false, false)] {
            let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
            step(&mut bonds, 1, &[posting], &[], &[]);
            let end = bonds.registered()[0].1.end;
            let (name, by) = (name(7), keys::Identity::new([2; 32]));
            let checker = keys::node_name(by.key());
            let mut checks = Checks::default();
            let (key, signature) = (Box::new(*by.key()), Box::new([0; keys::T_SIGNATURE]));
            let report = crate::checks::Report { key, stretch: 1, checked: vec![(name, passed)], signature };
            checks.turn(money::STRETCH, &[0; 64], &[name, checker]);
            checks.turn(2 * money::STRETCH, &[0; 64], &[]);
            assert!(!reported || checks.count(2 * money::STRETCH, &report));
            checks.turn(3 * money::STRETCH, &[0; 64], &[]);
            assert_eq!(checks.tally(&name).judged, u64::from(reported));
            let ended = judged(&mut bonds, end, &[], &[], &[], &checks);
            assert_eq!(!ended.minted.is_empty(), returned, "passed {passed}, reported {reported}");
        }
    }
}
