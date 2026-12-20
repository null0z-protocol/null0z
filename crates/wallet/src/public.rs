//! Transparent coins (spec: "Transparent pool"): the wallet's coins among a block's outputs, and paying from them.

use crate::spending::funded;
use crate::total;
use hash::Digest;
use keys::{Seed, TAddr};
use tx::{TOutput, Tx};

/// A transparent output paid to the wallet: public coins, to be shielded before they are spent on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Public {
    /// The transaction that made it.
    pub tx: Digest,
    /// Which of that transaction's transparent outputs.
    pub index: u32,
    /// The transparent address it was paid to.
    pub address: u32,
    /// Amount in smallest units.
    pub value: u64,
}

impl Public {
    /// What names the coin among those a sent payment spends (`Ledger::sent`): its transaction's ID with its place
    /// there over the last bytes. An ID is a hash, so no two coins and no nullifier share one.
    #[must_use]
    pub fn mark(&self) -> Digest {
        mark(self.tx, self.index)
    }
}

/// [`Public::mark`] of output `index` of the transaction `tx`.
pub(crate) fn mark(tx: Digest, index: u32) -> Digest {
    let mut mark = tx;
    mark[60..].copy_from_slice(&index.to_le_bytes());
    mark
}

/// The wallet's transparent outputs among those of `txs`. `t_addrs[i]` is transparent address `i`
/// (`keys::t_address`), which the wallet keeps because making one is slow. Whether an output is still unspent is
/// for the chain to say.
#[must_use]
pub fn transparent<'a>(t_addrs: &[TAddr], txs: impl IntoIterator<Item = &'a Tx>) -> Vec<Public> {
    let mut found = Vec::new();
    for tx in txs {
        for (index, out) in (0u32..).zip(&tx.t_outputs) {
            let address = (0u32..).zip(t_addrs).find(|(_, t_addr)| **t_addr == out.t_addr);
            found.extend(address.map(|(address, _)| Public { tx: tx.id(), index, address, value: out.value }));
        }
    }
    found
}

/// A signed transaction spending the wallet's transparent `coins` to `to`, in the open, or `None` unless the coins
/// are exactly the outputs plus the fee (change is an output like any other, to a new address). Makes each paying
/// address's keys, which is slow. The default is to shield received coins instead (spec: "Transparent pool"). `bond` is
/// the change of a relay's bond it carries: one of the coins is then at the bond's `owner`.
#[must_use]
pub fn pay(
    seed: &Seed,
    coins: &[Public],
    to: Vec<TOutput>,
    bond: Option<tx::Bond>,
    fee: u64,
    height: u64,
    randomness: [u8; 32],
) -> Option<Tx> {
    let out = to.iter().try_fold(fee, |sum, out| sum.checked_add(out.value))?;
    let tx = Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: height,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: to,
        fee,
        proof: vec![],
        bond,
    };
    (total(coins)? == out).then(|| funded(seed, coins, tx, None, randomness))
}
