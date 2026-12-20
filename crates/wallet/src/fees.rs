//! What a payment pays (spec: "Wallets"): its fee by the shape of its notes and how full blocks are, the coins chosen
//! to pay it, and the transparent coins gathered for one.

use crate::{Coin, Public, Spent, total};
use std::cmp::Reverse;
use std::collections::BTreeSet;

/// The smallest standard shape for `coins` notes spent and `pays` payments beside the change.
pub(crate) fn shape(coins: usize, pays: usize) -> Option<(usize, usize)> {
    tx::SHAPES.iter().find(|(ins, outs)| coins <= *ins && pays < *outs).copied()
}

/// The fee a transaction of `coins` notes and `pays` payments with `open` public bytes (`tx::open_bytes`) pays: the
/// floor. `None` if no shape is large enough.
#[must_use]
pub fn fee(coins: usize, pays: usize, open: usize) -> Option<u64> {
    shape(coins, pays).map(|(_, outs)| tx::fee_floor(outs, open))
}

/// That fee at `scale` times the floor (`Ledger::scale`).
#[must_use]
pub fn fee_at(coins: usize, pays: usize, open: usize, scale: u64) -> Option<u64> {
    fee(coins, pays, open)?.checked_mul(scale)
}

/// The fee of a payment to no one of `coins` notes worth `sum` with the transparent coins it shields, at `scale`: the
/// floor of the shape with room for a note for each digit of what is left. The coins' values are the
/// chain's to see, rewards' or public coins', so no note of the change may hold a rest that, with the fee, gives
/// their sum back. The change depends on the fee and the fee on the shape, so each shape is tried in turn.
#[must_use]
pub fn spread(coins: usize, sum: u64, open: usize, scale: u64) -> Option<u64> {
    (0..tx::SHAPES[tx::SHAPES.len() - 1].1).find_map(|pays| {
        let fee = fee_at(coins, pays, open, scale)?;
        (shape(coins, digits(sum.checked_sub(fee)?).saturating_sub(1)) == shape(coins, pays)).then_some(fee)
    })
}

/// The fee of shielding `amount` from coins of `open` public bytes at `scale`, paid beside it, so the notes hold the
/// amount whole: the floor of the shape with room for a note for each of its digits. What a person is told and what
/// the payment pays are both this.
#[must_use]
pub fn shield_fee(amount: u64, open: usize, scale: u64) -> Option<u64> {
    fee_at(0, digits(amount).clamp(1, tx::SHAPES[tx::SHAPES.len() - 1].1) - 1, open, scale)
}

/// The most coins of one public address spent together: a quarter of a block's room for public bytes.
pub(crate) const TOGETHER: usize = 128;

/// The public coins at the wallet's address `address` that are worth their place at `scale`, the largest first: all of
/// them, or the `TOGETHER` largest. A coin takes most of a step, so one of less than a step is left: anyone may pay
/// an address many of them.
#[must_use]
pub fn together(coins: &[Public], address: u32, scale: u64) -> Vec<Public> {
    let worth = |coin: &&Public| coin.address == address && coin.value >= tx::STEP.saturating_mul(scale);
    let mut coins: Vec<Public> = coins.iter().filter(worth).cloned().collect();
    coins.sort_by_key(|coin| Reverse(coin.value));
    coins.truncate(TOGETHER);
    coins
}

/// The address whose public coins, [`together`] at `scale`, hold the most: the one a shielding takes when none is named.
/// `None` if no address holds any worth their place.
#[must_use]
pub fn fullest(coins: &[Public], scale: u64) -> Option<u32> {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let held = addresses.into_iter().map(|address| (total(&together(coins, address, scale)), address));
    held.filter(|(sum, _)| sum.is_some_and(|sum| sum > 0)).max_by_key(|(sum, _)| *sum).map(|(_, address)| address)
}

/// The public coins that pay `amount` in the open in the block at height `block`, and the fee at `scale`: the fewest
/// of one address's coins [`together`], the largest first, from the address that pays with the fewest, or the coins
/// of those that hold most, the last as far as it needs. The rest of an address's coins wait for the next payment, so
/// an address holding several pays several times a block: a coin of a payment not yet mined is spent by no other, and
/// its change only once it is mined. What is left is change, for an address never used
/// ([`Ledger::next`](crate::Ledger::next)). `None` if they hold too little, or too little in one block's room.
#[must_use]
pub fn gather(coins: &[Public], amount: u64, block: u64, scale: u64) -> Option<(Vec<Public>, u64)> {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let mut held: Vec<Vec<Public>> = addresses.into_iter().map(|address| together(coins, address, scale)).collect();
    let pays = |coins: &[Public], addresses: usize| {
        let open = tx::open_bytes(coins.len(), addresses, 2, block);
        let fee = fee_at(0, 0, open, scale)?;
        (open <= tx::TRANSPARENT && total(coins)? >= amount.checked_add(fee)?).then_some(fee)
    };
    let fewest = |these: &Vec<Public>| (1..=these.len()).find_map(|n| pays(&these[..n], 1).map(|fee| (n, fee)));
    let alone = held.iter().filter_map(|these| Some((these, fewest(these)?)));
    if let Some((these, (n, fee))) = alone.min_by_key(|(_, (n, _))| *n) {
        return Some((these[..n].to_vec(), fee));
    }
    held.sort_by_key(|these| Reverse(total(these)));
    let mut taken = vec![];
    held.into_iter().zip(1..).find_map(|(these, addresses)| {
        these.into_iter().find_map(|coin| {
            taken.push(coin);
            pays(&taken, addresses).map(|fee| (taken.clone(), fee))
        })
    })
}

/// How many digits of `value` are not 0: the notes of common values it is written as.
pub(crate) fn digits(value: u64) -> usize {
    std::iter::successors(Some(value), |left| Some(left / 10).filter(|left| *left > 0)).filter(|v| v % 10 > 0).count()
}

/// The fewest of `notes`, largest first, that hold `amount` for `pays` payments and the fee of the shape they
/// take, with `open` public bytes, at `scale` times the floor (`Ledger::scale`), and that fee. A locked note is left
/// out: a saved note is spent on purpose. `None` if they hold too little.
#[must_use]
pub fn choose<'a>(
    notes: impl IntoIterator<Item = &'a Coin>,
    pays: usize,
    amount: u64,
    open: usize,
    scale: u64,
) -> Option<(Vec<Spent<'a>>, u64)> {
    let plain = notes.into_iter().filter(|(coin, _)| coin.note.lock.is_none() && coin.note.value > 0);
    let mut plain: Vec<Spent> = plain.map(|(coin, path)| (coin, *path)).collect();
    plain.sort_by_key(|(coin, _)| (Reverse(coin.pool), Reverse(coin.note.value)));
    // One pool's notes in a transaction, the newest pool's first, then the pool before's: a payment from that pool
    // keeps all its notes there, change included, so nothing of it shows; they move later alone, as any note there
    // does.
    let mut pools: Vec<u32> = plain.iter().map(|(coin, _)| coin.pool).collect();
    pools.dedup();
    pools.into_iter().find_map(|pool| {
        let these: Vec<Spent> = plain.iter().filter(|(coin, _)| coin.pool == pool).copied().collect();
        (0..=these.len()).find_map(|count| {
            let (fee, coins) = (fee_at(count, pays, open, scale)?, &these[..count]);
            let held = coins.iter().try_fold(0u64, |sum, (coin, _)| sum.checked_add(coin.note.value))?;
            (held >= amount.checked_add(fee)?).then(|| (coins.to_vec(), fee))
        })
    })
}
