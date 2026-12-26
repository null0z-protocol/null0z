//! Transparent coins (spec: "Transparent pool"): the wallet's coins among a block's outputs, and paying from them.

use crate::spending::funded;
use crate::{crumbs, total};
use calls::Done;
use hash::Digest;
use keys::{Seed, TAddr};
use state::Block;
use std::collections::HashMap;
use tx::{Asset, TOutput, Tx};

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

/// How the calls of a block's transactions to full contracts ended, by the transaction's ID.
pub type Came = HashMap<Digest, Done>;

/// How the calls of `block`'s transactions ended, as it says. None if that is not what a block says.
pub(crate) fn came(block: &Block) -> Option<Came> {
    let called: Vec<Digest> = block.txs.iter().filter(|tx| tx.full.is_some()).map(Tx::id).collect();
    if called.is_empty() {
        return Some(Came::new());
    }
    let ended = calls::ended(&block.results).filter(|ended| ended.len() == called.len())?;
    Some(called.into_iter().zip(ended).collect())
}

/// The wallet's transparent outputs among those of `txs` that carry nothing beside their coins. `t_addrs[i]` is
/// transparent address `i` (`keys::t_address`), which the wallet keeps because making one is slow. Whether an
/// output is still unspent is for the chain to say.
///
/// An output that carries a token or an object is no coin to pay with: a payment that spent it and dropped what
/// it carries would be refused, so anyone could stop a wallet's payments by sending it one. Those are [`held`].
#[must_use]
pub fn transparent<'a>(t_addrs: &[TAddr], txs: impl IntoIterator<Item = &'a Tx>, came: &'a Came) -> Vec<Public> {
    outputs(t_addrs, txs, came).filter_map(|(coin, asset)| asset.is_none().then_some(coin)).collect()
}

/// The wallet's transparent outputs among those of `txs` that carry a token or an object, each with what it
/// carries.
#[must_use]
pub fn held<'a>(t_addrs: &[TAddr], txs: impl IntoIterator<Item = &'a Tx>, came: &'a Came) -> Vec<(Public, Asset)> {
    outputs(t_addrs, txs, came).filter_map(|(coin, asset)| Some((coin, asset?.clone()))).collect()
}

/// Every output of `txs` at one of `t_addrs`, with what it carries: a transaction's own, and behind them what came out
/// of its call.
pub(crate) fn outputs<'a>(
    t_addrs: &[TAddr],
    txs: impl IntoIterator<Item = &'a Tx>,
    came: &'a Came,
) -> impl Iterator<Item = (Public, Option<&'a Asset>)> {
    txs.into_iter().flat_map(move |tx| {
        let id = tx.id();
        let own = tx.t_outputs.iter().enumerate().map(|(at, out)| (out.t_addr, out.value, tx.carried_by(at)));
        let outs =
            came.get(&id).into_iter().flat_map(|done| &done.outs).map(|out| (out.to, out.coins, out.carries.as_ref()));
        (0u32..).zip(own.chain(outs)).filter_map(move |(index, (to, value, asset))| {
            let address = u32::try_from(t_addrs.iter().position(|t_addr| *t_addr == to)?).ok()?;
            Some((Public { tx: id, index, address, value }, asset))
        })
    })
}

/// A signed transaction that gives what `held` carries to the output `to`, which holds its deposit and may hold more,
/// the fee and the more paid from the wallet's plain `coins` and what is left of them sent to `change`, or paid as fee
/// too where an output cannot hold so little ([`crumbs`]); or `None` if the coins do not cover them. Nothing is made,
/// changed or destroyed, so no issuer signs.
#[must_use]
pub fn give(
    seed: &Seed,
    (held, asset): (&Public, Asset),
    coins: &[Public],
    (to, change): (TOutput, TAddr),
    (fee, height): (u64, u64),
    randomness: [u8; 32],
) -> Option<Tx> {
    to.value.checked_sub(held.value)?;
    carry(seed, &[std::slice::from_ref(held), coins].concat(), asset, (to, change), (fee, height), randomness)
}

/// A signed transaction that spends all of `coins` to the output `to`, which carries `asset`, and what is left of them to
/// `change` as [`give`] does. Where no coin carried it, this makes it: its issuer signs, by a coin of its own among them.
#[must_use]
pub fn carry(
    seed: &Seed,
    coins: &[Public],
    asset: Asset,
    (to, change): (TOutput, TAddr),
    (fee, height): (u64, u64),
    randomness: [u8; 32],
) -> Option<Tx> {
    let left = total(coins)?.checked_sub(fee)?.checked_sub(to.value)?;
    let (left, fee) = (left - crumbs(left), fee + crumbs(left));
    let back = (left > 0).then_some(TOutput { value: left, t_addr: change });
    let to = [to].into_iter().chain(back).collect();
    let mut tx = open(to, None, fee, height);
    tx.carried = vec![(0, asset)];
    Some(funded(seed, (coins, 0), tx, None, randomness))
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
    let tx = open(to, bond, fee, height);
    (total(coins)? == out).then(|| funded(seed, (coins, 0), tx, None, randomness))
}

/// A transaction with nothing shielded that pays `to`, with no inputs yet.
pub(crate) fn open(to: Vec<TOutput>, bond: Option<tx::Bond>, fee: u64, height: u64) -> Tx {
    Tx {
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
        carried: vec![],
        calls: vec![],
        full: None,
        seals: vec![],
    }
}
