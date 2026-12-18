//! The relays' part of the chain's state (spec: "How a relay is paid"): their bonds, the checks they make of each
//! other, the coins set aside for them and the bond in force. No transaction carries what becomes of it, so a node, a
//! wallet and the explorer each work it out, block by block, by this one step: one unit of difference in a return and
//! a wallet's trees are no longer the chain's.

use crate::bonds::{Bonds, Held, Return};
use crate::checks::{Checks, Name, Report};
use crate::wrong::Wrong;
use hash::Digest;
use tx::{Entry, Tx, take};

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
        let (checks, bonds) = (Checks::default(), Bonds::default());
        Registry { pool: 0, bond: money::BOND, checks, bonds, returned: vec![] }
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
        let names: Vec<Name> = counts.iter().map(|(name, _)| *name).collect();
        self.checks.take(height, id, &names, reports).then_some(())?;
        // Pay follows the least each relay counted through the period, this block's coming the last of it.
        self.checks.hold(height, &counts);
        let relays = crate::counted(&self.bonds, &self.checks);
        // What a wrong takes back joins the pool with the block's share.
        let taken = wrongs.iter().try_fold(money::relay_share(height), |sum, wrong| sum.checked_add(wrong.taken))?;
        let (paid, pool) = crate::relay_pay(height, self.pool.checked_add(taken)?, self.bond, &relays, &self.checks);
        let wronged: Vec<Name> = wrongs.iter().map(Wrong::name).collect();
        let step = self.bonds.next(height, txs, &wronged, &paid, (self.bond, &self.checks));
        (self.pool, self.bond) = (pool, crate::next_bond(height, self.bond, &relays));
        self.returned = step.minted;
        Some(Changed { paid, before: step.before })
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
        Some(Registry { pool, bond, checks, bonds, returned })
    }
}
