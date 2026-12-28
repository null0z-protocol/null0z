//! The relays' part of the chain's state (spec: "How a relay is paid"): their bonds, the checks they make of each
//! other, the coins set aside for them and the bond in force. No transaction carries what becomes of it, so a node, a
//! wallet and the explorer each work it out, block by block, by this one step: one unit of difference in a return and
//! a wallet's trees are no longer the chain's.

use crate::bonds::{Bonds, Held, Return};
use crate::checks::{Checks, Name, Report};
use crate::wrong::Wrong;
use hash::Digest;
use std::collections::BTreeMap;
use tx::{Claim, Entry, Tx, take};

/// The relays' part of the state after a block.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Registry {
    /// The coins set aside for the relays and not yet paid.
    pub pool: u64,
    /// The bond in force: paused through the launch year, then set each period ([`crate::next_bond`]).
    pub bond: u64,
    /// Who checks whom in this stretch, and each relay's count of the period.
    pub checks: Checks,
    /// The bonds.
    pub bonds: Bonds,
    /// The returns the block minted, which the next puts in the newest pool.
    pub returned: Vec<Return>,
    /// What is set aside for voting, once relays make the blocks.
    pub votes: Votes,
    /// The last words of the relays' names, which a node keeps and a wallet does not.
    pub words: Words,
}

/// The last word of each relay's name to hold a bond, by its time: a name's words only rise, whichever bonds they are
/// for. One is kept for as long as a word of its time is good ([`Claim::fresh`]).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Words(BTreeMap<Name, u64>);

impl Words {
    /// Whether `claim` is later than the last word of its name, if one is kept.
    #[must_use]
    pub fn admits(&self, claim: &Claim) -> bool {
        self.0.get(&claim.name()).is_none_or(|last| claim.until > *last)
    }

    /// Whether none is kept.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Takes the words of a block's `txs`, each admitted at `time`, the median of the blocks before it, and lets those
    /// go that are good no longer then.
    pub fn take(&mut self, txs: &[Tx], time: u64) {
        self.0.retain(|_, until| time <= *until);
        self.0.extend(txs.iter().filter_map(|tx| tx.bond.as_ref()?.claim()).map(|claim| (claim.name(), claim.until)));
    }

    /// The words as bytes, for whoever keeps them.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = (self.0.len() as u64).to_le_bytes().to_vec();
        self.0.iter().for_each(|(name, until)| b.extend([&name[..], &until.to_le_bytes()].concat()));
        b
    }

    /// What [`Words::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Words> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
        (0..number(b)?).map(|_| Some((*take(b)?, number(b)?))).collect::<Option<_>>().map(Words)
    }
}

/// What relays that vote are paid once they make the blocks: half the payments' fees. A vote is in no block, so the
/// chain goes by what is: the coins a relay held through the period, and for how many of its places in the draw it
/// showed its link.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Votes {
    /// The coins set aside and not yet paid.
    pub pot: u64,
    /// Each relay's places settled in the period, and how many of them with its link.
    pub places: BTreeMap<Name, (u64, u64)>,
}

impl Votes {
    /// Counts a place of the relay `name`, and whether it `shown` its link for it. Returns what it had before.
    pub fn count(&mut self, name: Name, shown: bool) -> Option<(u64, u64)> {
        let (had, showed) = self.places.get(&name).copied().unwrap_or_default();
        self.places.insert(name, (had + 1, showed + u64::from(shown)))
    }

    /// The votes' part as bytes, for whoever keeps it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [self.pot.to_le_bytes(), (self.places.len() as u64).to_le_bytes()].concat();
        for (name, (had, shown)) in &self.places {
            b.extend([&name[..], &had.to_le_bytes(), &shown.to_le_bytes()].concat());
        }
        b
    }

    /// What [`Votes::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Votes> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
        let pot = number(b)?;
        let places = (0..number(b)?).map(|_| Some((*take(b)?, (number(b)?, number(b)?)))).collect::<Option<_>>()?;
        Some(Votes { pot, places })
    }

    /// Each relay's part of the pot, `relays` being those the period counts: by its coins, less the part of its places
    /// it left empty. What is not earned stays in the pot.
    fn pay(&mut self, relays: &[crate::Counted]) -> Vec<(Entry, Name, u64)> {
        let (pot, all) = (u128::from(self.pot), relays.iter().map(|relay| u128::from(relay.2)).sum::<u128>());
        let part = |&(at, name, coins): &crate::Counted| {
            let (had, shown) = self.places.get(&name).copied().filter(|(had, _)| *had > 0).unwrap_or((1, 1));
            let whole = (pot * u128::from(coins)).checked_div(all)?;
            let earned = u64::try_from(whole * u128::from(shown) / u128::from(had)).ok()?;
            (earned > 0).then_some((at, name, earned))
        };
        let paid: Vec<_> = relays.iter().filter_map(part).collect();
        self.pot -= paid.iter().map(|(.., value)| value).sum::<u64>(); // each a part of the pot
        self.places.clear();
        paid
    }
}

/// What a block changed beside the parts of a [`Registry`] that are kept whole.
pub struct Changed {
    /// The pay it put into bonds, each with the name that earned it.
    pub paid: Vec<(Entry, Name, u64)>,
    /// The bonds as they were before it: what [`Bonds::undo`] takes.
    pub before: Vec<(Entry, Option<Held>)>,
}

impl Default for Registry {
    fn default() -> Self {
        let (checks, bonds, votes, words) = Default::default();
        Registry { pool: 0, bond: money::BOND, checks, bonds, returned: vec![], votes, words }
    }
}

impl Registry {
    /// Takes the block at `height` with the ID `id`, its transactions each admitted and its wrongs proved. `None`, and
    /// the registry is then of no block, if a report does not count or the sums are no chain's.
    pub fn next(
        &mut self,
        (height, id): (u64, &Digest),
        txs: &[Tx],
        reports: &[Report],
        wrongs: &[Wrong],
    ) -> Option<Changed> {
        let counts = self.bonds.counts();
        self.checks.take(height, id, &self.bonds.chains(), reports).then_some(())?;
        // Pay follows the least each relay counted through the period, this block's coming the last of it.
        self.checks.hold(height, &counts);
        let relays = crate::counted(&self.bonds, &self.checks);
        let mut step = self.bonds.take(height, txs, wrongs);
        // What a wrong takes joins the pool with the block's share.
        let pool = self.pool.checked_add(money::relay_share(height))?.checked_add(step.taken)?;
        let (mut paid, pool) = crate::relay_pay(height, pool, self.bond, &relays, &self.checks);
        if height.is_multiple_of(money::WEEK) {
            paid.extend(self.votes.pay(&relays));
        }
        self.bonds.settle(height, &paid, (self.bond, &self.checks), &mut step);
        (self.pool, self.bond) = (pool, crate::next_bond(height, self.bond, &relays));
        self.returned = step.minted;
        Some(Changed { paid, before: step.before })
    }

    /// Takes a block in the step `height`, once relays make the blocks and the step itself has been taken
    /// ([`Registry::next`] with nothing in it): its transactions, reports and wrongs, `of` giving the step of the block
    /// a vote was given after by its number, and its payments' `fees`, half of them for passing payments and half for
    /// voting. `None`, and the registry is then of no block, as there.
    pub fn within(
        &mut self,
        (height, fees): (u64, u64),
        txs: &[Tx],
        reports: &[Report],
        wrongs: &[Wrong],
        of: impl Fn(u64) -> u64,
    ) -> Option<Changed> {
        reports.iter().all(|report| self.checks.reported(height, report)).then_some(())?;
        let step = self.bonds.within(height, txs, wrongs, of);
        self.pool = self.pool.checked_add(step.taken)?.checked_add(fees - fees / 2)?;
        self.votes.pot = self.votes.pot.checked_add(fees / 2)?;
        Some(Changed { paid: vec![], before: step.before })
    }

    /// The registry as bytes, for whoever keeps it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = [self.pool.to_le_bytes(), self.bond.to_le_bytes()].concat();
        b.extend(self.checks.encode());
        b.extend(self.bonds.encode());
        b.extend((self.returned.len() as u64).to_le_bytes());
        self.returned.iter().for_each(|ret| b.extend(ret.encode()));
        b
    }

    /// The registry [`Registry::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Registry> {
        let (pool, bond) = (u64::from_le_bytes(*take(b)?), u64::from_le_bytes(*take(b)?));
        let (checks, bonds) = (Checks::decode(b)?, Bonds::decode(b)?);
        let returned = (0..u64::from_le_bytes(*take(b)?)).map(|_| Return::decode(b)).collect::<Option<_>>()?;
        Some(Registry { pool, bond, checks, bonds, returned, ..Registry::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_set_aside_for_voting_goes_by_coins_and_by_the_places_with_their_link() {
        let mut votes = Votes { pot: 1_001, places: BTreeMap::new() };
        let relays = [(1, 100), (2, 100), (3, 200), (4, 0)].map(|(n, coins)| ([n; 64], [n; 32], coins));
        assert_eq!(votes.count([1; 32], true), None);
        assert_eq!(votes.count([1; 32], false), Some((1, 1)));
        votes.count([2; 32], true);
        votes.count([9; 32], true);
        assert_eq!(Votes::decode(&mut &votes.encode()[..]).as_ref(), Some(&votes));
        // Half of its places; every one; none fell on it; no coins. One more is registered no longer.
        let paid = votes.pay(&relays);
        assert_eq!(paid.iter().map(|(.., value)| *value).collect::<Vec<_>>(), [125, 250, 500]);
        assert_eq!(votes, Votes { pot: 126, places: BTreeMap::new() }, "what is not earned waits");
        assert!(votes.pay(&[]).is_empty() && votes.pot == 126);
    }
}
